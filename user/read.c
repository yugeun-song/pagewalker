#include "read.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <linux/pci_regs.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define BASE_HEX 16
#define ENTRY_SHIFT 3U
#define MIN_PAGE_SHIFT 12U
#define MAX_PAGE_SHIFT 16U
#define PCI_BAR_COUNT ((PCI_BASE_ADDRESS_5 - PCI_BASE_ADDRESS_0) / sizeof(__u32) + 1)

/* Human string for a PW_STOP_* early-termination code. */
const char *describe_stop_reason(unsigned int code)
{
    switch (code) {
    case PW_STOP_UNMAPPED:
        return "a page in the range is not mapped";
    case PW_STOP_FAULT:
        return "a read faulted (hole / reserved / bad frame)";
    case PW_STOP_NONCANON:
        return "address not representable";
    case PW_STOP_TOOBIG:
        return "size exceeded the per-call maximum";
    case PW_STOP_MMIO:
        return "a page is not System RAM (MMIO/reserved); pass --allow-mmio";
    case PW_STOP_NOTKERNEL:
        return "not a kernel address";
    default:
        return "unknown";
    }
}

/*
 * Parse a size argument. Unlike the address (which is hex), a size is decimal by
 * default; an explicit 0x / 0b prefix switches base, and a K/M/G (optionally
 * KiB/MiB/GiB) suffix multiplies by a power of 1024. A leading sign, an empty
 * string, trailing junk, or an overflow is rejected.
 */
int parse_size(unsigned long long *mut_out, const char *text_nullable)
{
    if (text_nullable == NULL || text_nullable[0] == '\0' || text_nullable[0] == '-' ||
        text_nullable[0] == '+' || isspace((unsigned char)text_nullable[0]) != 0) {
        return -1;
    }

    const char *digits = text_nullable;
    int base = 10;

    if (digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
        base = 16;
        digits += 2;
    } else if (digits[0] == '0' && (digits[1] == 'b' || digits[1] == 'B')) {
        base = 2;
        digits += 2;
    }
    if (isdigit((unsigned char)digits[0]) == 0 &&
        (base != BASE_HEX || isxdigit((unsigned char)digits[0]) == 0)) {
        return -1;
    }

    char *end = NULL;

    errno = 0;
    unsigned long long value = strtoull(digits, &end, base);
    if (errno != 0 || end == digits) {
        return -1;
    }

    unsigned long long multiplier = 1;

    if (*end != '\0') {
        switch (toupper((unsigned char)*end)) {
        case 'K':
            multiplier = 1ULL << 10;
            break;
        case 'M':
            multiplier = 1ULL << 20;
            break;
        case 'G':
            multiplier = 1ULL << 30;
            break;
        default:
            return -1;
        }
        ++end;
        if (*end == 'i' || *end == 'I') { /* KiB style */
            ++end;
        }
        if (*end == 'b' || *end == 'B') {
            ++end;
        }
        if (*end != '\0') {
            return -1;
        }
    }
    if (value > ULLONG_MAX / multiplier) { /* overflow */
        return -1;
    }

    *mut_out = value * multiplier;
    return 0;
}

/*
 * Parse a virtual address: hex (with or without a 0x prefix), as the tool has
 * always taken it. A leading sign or empty string is rejected so "-1" is not
 * silently wrapped to ULLONG_MAX.
 */
int parse_vaddr(unsigned long long *mut_out, const char *text_nullable)
{
    if (text_nullable == NULL || text_nullable[0] == '\0' || text_nullable[0] == '-' ||
        text_nullable[0] == '+' || isspace((unsigned char)text_nullable[0]) != 0) {
        return -1;
    }

    char *end = NULL;

    errno = 0;
    unsigned long long value = strtoull(text_nullable, &end, BASE_HEX);
    if (errno != 0 || *end != '\0' || end == text_nullable) {
        return -1;
    }

    *mut_out = value;
    return 0;
}

int pagewalker_ioctl(int fd, unsigned long command, void *mut_request)
{
    int status = ioctl(fd, command, mut_request);

    if (status < 0) {
        return -errno;
    }
    return status == 0 ? 0 : -EPROTO;
}

int is_valid_walk_reply(const struct pagewalker_result *info, unsigned long long vaddr)
{
    unsigned int shift = info->page_shift;
    if (info->target_vaddr != vaddr || info->is_valid < 0 || info->is_valid > 1 ||
        info->paging_level < PAGING_LEVEL_3 || info->paging_level > PAGING_LEVEL_5 ||
        shift < MIN_PAGE_SHIFT || shift > MAX_PAGE_SHIFT || info->va_bits >= 64) {
        return 0;
    }

    unsigned int index_bits = shift - ENTRY_SHIFT;
    unsigned int root_shift = shift + ((unsigned int)info->paging_level - 1) * index_bits;
    if (info->va_bits <= root_shift || info->va_bits > root_shift + index_bits ||
        info->pgd_idx >= (1ULL << (info->va_bits - root_shift))) {
        return 0;
    }
    unsigned long long entries = 1ULL << index_bits;
    if (info->p4d_idx >= entries || info->pud_idx >= entries ||
        info->pmd_idx >= entries || info->pte_idx >= entries) {
        return 0;
    }
    if (info->is_valid == 0) {
        return 1;
    }
    if (info->mapping_level < PW_LEAF_PTE || info->mapping_level > PW_LEAF_P4D ||
        info->mapping_level > (unsigned int)info->paging_level || info->is_contiguous > 1) {
        return 0;
    }

    unsigned int leaf_shift = shift + (info->mapping_level - PW_LEAF_PTE) * index_bits;
    unsigned long long leaf_size = 1ULL << leaf_shift;
    unsigned long long span = info->page_size;
    if ((span & (span - 1)) != 0 || span < leaf_size || span > (1ULL << info->va_bits) ||
        (span != leaf_size) != (info->is_contiguous != 0)) {
        return 0;
    }
    return (info->page_base_phys & (span - 1)) == 0 &&
           info->page_offset == (vaddr & (span - 1)) &&
           info->page_offset <= ULLONG_MAX - info->page_base_phys &&
           info->final_phys_addr == info->page_base_phys + info->page_offset &&
           info->root_table_phys == info->pgd_base_phys;
}

int is_valid_inspect_reply(const struct pagewalker_inspect_request *reply, unsigned int pid,
                           unsigned int flags, unsigned long long vaddr)
{
    unsigned int vma = PW_MAP_VMA_IO | PW_MAP_VMA_PFNMAP | PW_MAP_VMA_MIXEDMAP |
                       PW_MAP_VMA_FILE | PW_MAP_VMA_HUGETLB;
    unsigned int backing = PW_MAP_SYSTEM_RAM | PW_MAP_IOMEM | PW_MAP_PCI_BAR |
                           PW_MAP_PCIE | PW_MAP_VMALLOC_RANGE;
    unsigned int mapping = reply->mapping_flags;
    if (reply->pid != pid || reply->flags != flags || reply->vaddr != vaddr || reply->pad != 0 ||
        reply->info.value_at_phys != 0 || is_valid_walk_reply(&reply->info, vaddr) == 0 ||
        (mapping & ~(vma | PW_MAP_VMA | backing)) != 0 ||
        ((mapping & vma) != 0 && (mapping & PW_MAP_VMA) == 0) ||
        ((mapping & backing) != 0 && reply->info.is_valid == 0)) {
        return 0;
    }
    if (((flags & PW_INSPECT_F_KERNEL) != 0 && (mapping & PW_MAP_VMA) != 0) ||
        ((flags & PW_INSPECT_F_KERNEL) == 0 && (mapping & PW_MAP_VMALLOC_RANGE) != 0)) {
        return 0;
    }
    if ((mapping & PW_MAP_PCI_BAR) == 0) {
        return (mapping & PW_MAP_PCIE) == 0;
    }
    return reply->pci_bus <= UCHAR_MAX && reply->pci_devfn <= UCHAR_MAX &&
           reply->pci_bar < PCI_BAR_COUNT && reply->pci_start <= reply->info.final_phys_addr &&
           reply->info.final_phys_addr <= reply->pci_end;
}

static int is_valid_read_status(const struct pagewalker_read_request *reply)
{
    if (reply->pad != 0 || is_valid_walk_reply(&reply->info, reply->vaddr) == 0) {
        return 0;
    }
    switch (reply->stopped) {
    case PW_STOP_OK:
        return reply->bytes_read == reply->size;
    case PW_STOP_UNMAPPED:
    case PW_STOP_FAULT:
    case PW_STOP_MMIO:
        return reply->bytes_read < reply->size;
    case PW_STOP_NOTKERNEL:
        if ((reply->flags & PW_READ_F_KERNEL) == 0) {
            return 0;
        }
        __attribute__((fallthrough));
    case PW_STOP_NONCANON:
        return reply->bytes_read == 0 && reply->info.is_valid == 0;
    default:
        return 0;
    }
}

int do_read(unsigned char *mut_buf_nullable, unsigned long long *mut_got,
            unsigned int *mut_stopped, struct pagewalker_result *mut_info, int fd,
            int is_kernel, int is_mmio_allowed, unsigned int pid, unsigned long long start,
            unsigned long long size)
{
    *mut_got = 0;
    if (size != 0 && mut_buf_nullable == NULL) {
        return -EINVAL;
    }
    if (size != 0 && size - 1 > ULLONG_MAX - start) {
        return -EOVERFLOW;
    }

    unsigned long long done = 0;
    unsigned int flags = ((is_kernel != 0) ? PW_READ_F_KERNEL : 0) |
                         ((is_mmio_allowed != 0) ? PW_READ_F_ALLOW_MMIO : 0);
    struct pagewalker_result first_info;
    unsigned int stopped;

    do {
        struct pagewalker_read_request request;
        unsigned long long chunk = size - done;

        if (chunk > PW_READ_MAX) {
            chunk = PW_READ_MAX;
        }

        memset(&request, 0, sizeof(request));
        request.pid = pid;
        request.flags = flags;
        request.vaddr = start + done;
        request.size = chunk;
        if (mut_buf_nullable != NULL) {
            request.ubuf = (unsigned long long)((uintptr_t)(mut_buf_nullable + done));
        }

        unsigned long long ubuf = request.ubuf;
        int status = pagewalker_ioctl(fd, PAGEWALKER_IOC_READ, &request);
        if (status < 0) {
            return status;
        }
        if (request.pid != pid || request.flags != flags || request.vaddr != start + done ||
            request.size != chunk || request.ubuf != ubuf || is_valid_read_status(&request) == 0) {
            return -EPROTO;
        }

        if (done == 0) {
            first_info = request.info;
        }
        done += request.bytes_read;
        stopped = request.stopped;

        if (stopped != PW_STOP_OK) {
            break;
        }
    } while (done < size);

    *mut_got = done;
    *mut_stopped = stopped;
    *mut_info = first_info;
    return 0;
}
