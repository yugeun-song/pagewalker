#define _GNU_SOURCE

#include "selftest_vm.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../include/pagewalker_common.h"
#include "inspect.h"
#include "report.h"

#define MATRIX_PAGES 32U
#define MATRIX_ITERATIONS 1536U
#define MATRIX_LIMIT 1000000U
#define MATRIX_SEED 0xD1B54A32D192ED03ULL
#define SPARSE_PROBES 64U
#define RACE_ITERATIONS 2048U
#define WALK_THREADS 4U
#define WALKS_PER_THREAD 256U
#define READ_SIGNAL_INTERVAL_US 250
#define READ_SIGNAL_ATTEMPTS 4U
#define NONBLOCK_ATTEMPTS 4U
#define FIXTURE_VALUE 0xB6CD98E55BD32F71ULL
#define PAGEMAP_PRESENT (1ULL << 63)
#define PAGEMAP_PFN_MASK ((1ULL << 55) - 1)

enum page_kind {
    PAGE_ANONYMOUS,
    PAGE_READ_ONLY,
    PAGE_PRIVATE_FILE,
    PAGE_SHARED_FILE,
    PAGE_LAZY,
    PAGE_HOLE,
    PAGE_KIND_COUNT,
};

static unsigned long long next_random(unsigned long long *mut_state)
{
    unsigned long long state = *mut_state;

    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    *mut_state = state;
    return state;
}

static int parse_setting(unsigned long long *mut_value, const char *name,
                         unsigned long long max)
{
    const char *text = getenv(name);
    if (text == NULL) {
        return 0;
    }
    if (text[0] < '0' || text[0] > '9') {
        return -1;
    }

    char *end = NULL;

    errno = 0;
    unsigned long long value = strtoull(text, &end, 0);

    if (errno != 0 || *end != '\0' || value == 0 || value > max) {
        return -1;
    }
    *mut_value = value;
    return 0;
}

static int check_geometry(const struct pagewalker_result *info, unsigned long long vaddr)
{
    unsigned long long span = info->page_size;

    return info->is_valid == 1 && info->target_vaddr == vaddr && span != 0 &&
           (span & (span - 1)) == 0 && info->page_offset == (vaddr & (span - 1)) &&
           (info->page_base_phys & (span - 1)) == 0 &&
           info->final_phys_addr == info->page_base_phys + info->page_offset &&
           info->root_table_phys == info->pgd_base_phys && info->root_table_phys != 0;
}

static int check_base_tables(const struct pagewalker_result *info, size_t page_size)
{
    return info->mapping_level == PW_LEAF_PTE && info->is_contiguous == 0 &&
           info->page_shift < 64 && (1ULL << info->page_shift) == page_size &&
           info->page_size == page_size && info->pgd_val == info->pgd_readback &&
           info->p4d_val == info->p4d_readback && info->pud_val == info->pud_readback &&
           info->pmd_val == info->pmd_readback && info->pte_val == info->pte_readback;
}

static int check_pagemap(int fd, const struct pagewalker_result *info, size_t page_size)
{
    unsigned long long entry;
    off_t slot = (off_t)(info->target_vaddr / page_size * sizeof(entry));

    if (pread(fd, &entry, sizeof(entry), slot) != (ssize_t)sizeof(entry) ||
        (entry & PAGEMAP_PRESENT) == 0) {
        return -1;
    }
    unsigned long long pfn = entry & PAGEMAP_PFN_MASK;

    return pfn == info->final_phys_addr / page_size ? 0 : -1;
}

static int prepare_matrix(unsigned char *mut_region, const enum page_kind *kinds,
                          size_t page_size, int file_fd, unsigned long long *mut_state)
{
    for (size_t i = 0; i < MATRIX_PAGES; ++i) {
        unsigned char *page = mut_region + i * page_size;
        enum page_kind kind = kinds[i];

        if (kind == PAGE_HOLE) {
            if (munmap(page, page_size) < 0) {
                return -1;
            }
            continue;
        }

        int flags = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
        int backing_fd = -1;
        off_t offset = 0;
        if (kind == PAGE_PRIVATE_FILE || kind == PAGE_SHARED_FILE) {
            flags = MAP_FIXED | ((kind == PAGE_SHARED_FILE) ? MAP_SHARED : MAP_PRIVATE);
            backing_fd = file_fd;
            offset = (off_t)(i * page_size);
        }
        if (mmap(page, page_size, PROT_READ | PROT_WRITE, flags, backing_fd, offset) == MAP_FAILED) {
            return -1;
        }
        if (kind != PAGE_LAZY) {
            for (size_t byte = 0; byte < page_size; ++byte) {
                page[byte] = (unsigned char)next_random(mut_state);
            }
        }
        if (kind == PAGE_READ_ONLY && mprotect(page, page_size, PROT_READ) < 0) {
            return -1;
        }
    }
    return 0;
}

static int check_matrix_point(int fd, int pagemap, const unsigned char *region,
                              size_t index, size_t page_size, unsigned int flags)
{
    unsigned long long address = (uintptr_t)(region + index);
    struct pagewalker_request walk = {
        .pid = (unsigned int)getpid(),
        .info.target_vaddr = address,
    };
    struct pagewalker_inspect_request inspect = {
        .pid = walk.pid,
        .vaddr = address,
    };
    int is_present = (flags & PW_MAP_SYSTEM_RAM) != 0;

    if (ioctl(fd, PAGEWALKER_IOC_GET_INFO, &walk) < 0 ||
        ioctl(fd, PAGEWALKER_IOC_INSPECT, &inspect) < 0 ||
        walk.info.is_valid != is_present || inspect.info.is_valid != is_present ||
        inspect.info.value_at_phys != 0 || inspect.mapping_flags != flags) {
        printf("  point: valid=%d/%d wanted=%d flags=0x%x errno=%d\n",
               walk.info.is_valid, inspect.info.is_valid, is_present, inspect.mapping_flags, errno);
        return -1;
    }
    if (is_present == 0) {
        return 0;
    }

    unsigned long long value;

    memcpy(&value, region + index, sizeof(value));
    if (walk.info.value_at_phys != value ||
        check_geometry(&walk.info, address) == 0 || check_geometry(&inspect.info, address) == 0 ||
        check_base_tables(&walk.info, page_size) == 0 ||
        check_base_tables(&inspect.info, page_size) == 0 ||
        check_pagemap(pagemap, &walk.info, page_size) < 0 ||
        inspect.info.final_phys_addr != walk.info.final_phys_addr) {
        printf("  point: geometry, table read-back, PFN or content mismatch at offset=%zu\n", index);
        return -1;
    }
    return 0;
}

static int check_matrix_range(int fd, unsigned char *mut_bytes, const unsigned char *region,
                              const enum page_kind *kinds, size_t page_size, size_t offset,
                              size_t length)
{
    size_t expected = 0;
    while (expected < length) {
        size_t index = offset + expected;
        enum page_kind kind = kinds[index / page_size];
        if (kind == PAGE_HOLE || kind == PAGE_LAZY) {
            break;
        }
        size_t step = page_size - (index % page_size);
        expected += (step < length - expected) ? step : length - expected;
    }

    struct pagewalker_read_request req = {
        .pid = (unsigned int)getpid(),
        .vaddr = (uintptr_t)(region + offset),
        .size = length,
        .ubuf = (uintptr_t)mut_bytes,
    };
    unsigned int stop = (expected == length) ? PW_STOP_OK : PW_STOP_UNMAPPED;

    memset(mut_bytes, 0xBD, length + 1);
    if (ioctl(fd, PAGEWALKER_IOC_READ, &req) < 0 || req.bytes_read != expected ||
        req.stopped != stop || (expected != 0 && memcmp(mut_bytes, region + offset, expected) != 0) ||
        mut_bytes[expected] != 0xBD) {
        printf("  range: offset=%zu length=%zu got=%llu/%u expected=%zu/%u errno=%d\n",
               offset, length, req.bytes_read, req.stopped, expected, stop, errno);
        return -1;
    }
    return 0;
}

int run_walk_matrix(int fd, size_t page_size)
{
    unsigned long long seed = MATRIX_SEED;
    unsigned long long iterations = MATRIX_ITERATIONS;

    if (parse_setting(&seed, "PW_SEED", UINT64_MAX) < 0 ||
        parse_setting(&iterations, "PW_ITERATIONS", MATRIX_LIMIT) < 0) {
        printf("CASE matrix   FAIL  (invalid PW_SEED or PW_ITERATIONS)\n");
        return 1;
    }
    printf("CASE matrix   seed=0x%llx iterations=%llu\n", seed, iterations);

    size_t total = MATRIX_PAGES * page_size;
    unsigned char *region = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char *bytes = malloc(total + 1);
    int file = memfd_create("pagewalker-matrix", MFD_CLOEXEC);
    int pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    int result = 1;

    if (region == MAP_FAILED || bytes == NULL || file < 0 || pagemap < 0 ||
        ftruncate(file, (off_t)total) < 0) {
        printf("CASE matrix   FAIL  (setup errno=%d)\n", errno);
        goto out;
    }

    enum page_kind kinds[MATRIX_PAGES];
    unsigned long long state = seed;

    for (size_t i = 0; i < MATRIX_PAGES; ++i) {
        kinds[i] = (i < PAGE_KIND_COUNT) ? (enum page_kind)i :
                                           (enum page_kind)(next_random(&state) % PAGE_KIND_COUNT);
    }
    if (prepare_matrix(region, kinds, page_size, file, &state) < 0) {
        printf("CASE matrix   FAIL  (mapping errno=%d)\n", errno);
        goto out;
    }

    for (unsigned long long i = 0; i < iterations + MATRIX_PAGES; ++i) {
        size_t page = (i < MATRIX_PAGES) ? (size_t)i : next_random(&state) % MATRIX_PAGES;
        enum page_kind kind = kinds[page];
        size_t offset = page * page_size + next_random(&state) % page_size;
        size_t length = next_random(&state) % (3 * page_size) + 1;
        if (length > total - offset) {
            length = total - offset;
        }
        unsigned int flags = 0;
        if (kind != PAGE_HOLE) {
            flags = PW_MAP_VMA;
            if (kind != PAGE_LAZY) {
                flags |= PW_MAP_SYSTEM_RAM;
            }
            if (kind == PAGE_PRIVATE_FILE || kind == PAGE_SHARED_FILE) {
                flags |= PW_MAP_VMA_FILE;
            }
        }
        if (check_matrix_point(fd, pagemap, region, offset & ~(sizeof(uint64_t) - 1), page_size,
                               flags) < 0 ||
            check_matrix_range(fd, bytes, region, kinds, page_size, offset, length) < 0) {
            printf("CASE matrix   FAIL  (iteration=%llu page=%zu kind=%d)\n", i, page, kind);
            goto out;
        }
    }
    printf("CASE matrix   PASS  (%llu address/range pairs)\n", iterations + MATRIX_PAGES);
    result = 0;

out:
    if (pagemap >= 0) {
        close(pagemap);
    }
    if (file >= 0) {
        close(file);
    }
    free(bytes);
    if (region != MAP_FAILED) {
        munmap(region, total);
    }
    return result;
}

static int check_sparse_point(int fd, int pagemap, const uint64_t *page, size_t page_size)
{
    unsigned long long address = (uintptr_t)page;
    struct pagewalker_request walk = { .pid = (unsigned int)getpid(), .info.target_vaddr = address };

    if (ioctl(fd, PAGEWALKER_IOC_GET_INFO, &walk) < 0 ||
        check_geometry(&walk.info, address) == 0 || check_base_tables(&walk.info, page_size) == 0 ||
        check_pagemap(pagemap, &walk.info, page_size) < 0 || walk.info.value_at_phys != *page) {
        return -1;
    }

    const struct pagewalker_result *info = &walk.info;
    unsigned int shift = info->page_shift;
    unsigned int index_bits = shift - 3;
    unsigned long long mask = (1ULL << index_bits) - 1;
    unsigned long long indexes[] = {
        info->pte_idx,
        info->pmd_idx,
        info->pud_idx,
        info->p4d_idx,
        info->pgd_idx,
    };
    unsigned int root = (unsigned int)info->paging_level - 1;
    if (root < PAGING_LEVEL_3 - 1 || root > PAGING_LEVEL_5 - 1) {
        return -1;
    }
    for (unsigned int level = 0; level < root; ++level) {
        if (indexes[level] != ((address >> shift) & mask)) {
            return -1;
        }
        shift += index_bits;
    }
    if (shift >= info->va_bits || info->va_bits >= 64) {
        return -1;
    }
    mask = (1ULL << (info->va_bits - shift)) - 1;
    return indexes[PAGING_LEVEL_5 - 1] == ((address >> shift) & mask) ? 0 : -1;
}

int run_sparse_walks(int fd, size_t page_size)
{
    struct pagewalker_request walk = {
        .pid = (unsigned int)getpid(),
        .info.target_vaddr = (uintptr_t)&walk,
    };
    int pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (pagemap < 0 || ioctl(fd, PAGEWALKER_IOC_GET_INFO, &walk) < 0 ||
        walk.info.va_bits < 32 || walk.info.va_bits >= 64) {
        printf("CASE sparse   FAIL  (paging geometry or pagemap unavailable)\n");
        if (pagemap >= 0) {
            close(pagemap);
        }
        return 1;
    }

    unsigned int user_bits = walk.info.va_bits;
#if !defined(__aarch64__)
    --user_bits;
#endif
    unsigned long long state = MATRIX_SEED;
    uintptr_t high_half = 1ULL << (user_bits - 1);
    uintptr_t mask = (2 * high_half - 1) & ~(uintptr_t)(page_size - 1);
    uint64_t *pages[SPARSE_PROBES] = { 0 };
    size_t count = 0;
    int result = 1;

    for (unsigned int i = 0; i < 2 * SPARSE_PROBES && count < SPARSE_PROBES; ++i) {
        uintptr_t address = ((uintptr_t)next_random(&state) & mask) | high_half;
        uint64_t *page = mmap((void *)address, page_size, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);

        if (page == MAP_FAILED) {
            if (errno == EEXIST) {
                continue;
            }
            printf("  sparse: mmap(0x%llx) errno=%d\n", (unsigned long long)address, errno);
            goto out;
        }
        pages[count] = page;
        ++count;
        *page = next_random(&state);
        if ((uintptr_t)page != address || check_sparse_point(fd, pagemap, page, page_size) < 0) {
            printf("  sparse: translation mismatch at 0x%llx\n", (unsigned long long)address);
            goto out;
        }
    }
    if (count == SPARSE_PROBES) {
        result = 0;
    }

out:
    for (size_t i = 0; i < count; ++i) {
        munmap(pages[i], page_size);
    }
    close(pagemap);
    printf("CASE sparse   %s  (%zu addresses in upper %u-bit user range)\n",
           (result == 0) ? "PASS" : "FAIL", count, user_bits);
    return result;
}

static int check_read(int fd, struct pagewalker_read_request *mut_req,
                      unsigned long long bytes, unsigned int stopped, int error)
{
    errno = 0;
    int ret = ioctl(fd, PAGEWALKER_IOC_READ, mut_req);

    if (error != 0) {
        if (ret == -1 && errno == error) {
            return 0;
        }
    } else if (ret == 0 && mut_req->bytes_read == bytes && mut_req->stopped == stopped) {
        return 0;
    }
    printf("  read: size=%llu ret=%d errno=%d bytes=%llu stop=%u expected=%llu/%u errno=%d\n",
           mut_req->size, ret, errno, mut_req->bytes_read, mut_req->stopped, bytes, stopped, error);
    return -1;
}

static void interrupt_read(int signal_number)
{
    (void)signal_number;
}

static int check_interrupted_read(const struct pagewalker_read_request *request)
{
    pid_t child = fork();
    if (child < 0) {
        return 1;
    }
    if (child == 0) {
        struct sigaction handler = { .sa_handler = interrupt_read };
        struct itimerval timer = {
            .it_interval.tv_usec = READ_SIGNAL_INTERVAL_US,
            .it_value.tv_usec = READ_SIGNAL_INTERVAL_US,
        };

        sigemptyset(&handler.sa_mask);
        if (sigaction(SIGALRM, &handler, NULL) < 0) {
            _exit(1);
        }
        for (unsigned int i = 0; i < READ_SIGNAL_ATTEMPTS; ++i) {
            int fd = open(PAGEWALKER_PATH, O_RDWR | O_CLOEXEC);
            struct pagewalker_read_request read = *request;

            read.pid = (unsigned int)getpid();
            if (fd < 0 || setitimer(ITIMER_REAL, &timer, NULL) < 0) {
                _exit(1);
            }
            int status = ioctl(fd, PAGEWALKER_IOC_READ, &read);
            int error = errno;
            const struct itimerval stop = { 0 };

            if (setitimer(ITIMER_REAL, &stop, NULL) < 0) {
                _exit(1);
            }
            if (status == -1 && error == EINTR) {
                read.size = 0;
                _exit(check_read(fd, &read, 0, PW_STOP_OK, ESHUTDOWN) == 0 ? 0 : 1);
            }
            close(fd);
            if (status != 0) {
                _exit(1);
            }
        }
        _exit(2);
    }

    int status;
    pid_t waited;

    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

struct concurrent_read {
    struct pagewalker_read_request request;
    int fd;
    int status;
    int is_done;
};

static void *read_in_thread(void *mut_arg)
{
    struct concurrent_read *read = mut_arg;

    read->status = check_read(read->fd, &read->request, PW_READ_MAX, PW_STOP_TOOBIG, 0);
    __atomic_store_n(&read->is_done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int check_nonblocking_read(const struct pagewalker_read_request *request)
{
    int fd = open(PAGEWALKER_PATH, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return 1;
    }

    int found_busy = 0;
    int result = 2;
    struct pagewalker_request probe = {
        .pid = (unsigned int)getpid(),
        .info.target_vaddr = (uintptr_t)&probe,
    };

    for (unsigned int i = 0; i < NONBLOCK_ATTEMPTS && found_busy == 0; ++i) {
        struct concurrent_read read = { .request = *request, .fd = fd };
        pthread_t thread;
        if (pthread_create(&thread, NULL, read_in_thread, &read) != 0) {
            result = 1;
            break;
        }

        int has_error = 0;
        while (__atomic_load_n(&read.is_done, __ATOMIC_ACQUIRE) == 0) {
            struct pollfd descriptor = { .fd = fd, .events = POLLOUT };
            int ready = poll(&descriptor, 1, 0);

            if (ready == 0) {
                int status = ioctl(fd, PAGEWALKER_IOC_GET_INFO, &probe);
                if (status == -1 && errno == EAGAIN) {
                    found_busy = 1;
                    break;
                }
                if (status != 0) {
                    has_error = 1;
                    break;
                }
            } else if (ready < 0 || descriptor.revents != POLLOUT) {
                has_error = 1;
                break;
            } else {
                sched_yield();
            }
        }
        if (pthread_join(thread, NULL) != 0) {
            exit(EXIT_FAILURE);
        }
        if (has_error != 0 || read.status != 0 || ioctl(fd, PAGEWALKER_IOC_GET_INFO, &probe) != 0 ||
            probe.info.is_valid != 1) {
            result = 1;
            break;
        }
        if (found_busy != 0) {
            result = 0;
        }
    }
    close(fd);
    return result;
}

int run_read_limits(int fd, size_t page_size)
{
    size_t size = PW_READ_MAX + page_size;
    unsigned char *source = mmap(NULL, size, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char *dest = malloc(size);
    int result = 1;

    if (source == MAP_FAILED || dest == NULL) {
        printf("CASE limits   FAIL  (setup errno=%d)\n", errno);
        goto out;
    }
    memset(source, 0x6F, size);
    memset(dest, 0xDC, size);

    struct pagewalker_read_request req = {
        .pid = (unsigned int)getpid(),
        .vaddr = (uintptr_t)source,
        .ubuf = (uintptr_t)dest,
        .size = size,
    };

    if (check_read(fd, &req, PW_READ_MAX, PW_STOP_TOOBIG, 0) < 0 ||
        memcmp(source, dest, PW_READ_MAX) != 0 || dest[PW_READ_MAX] != 0xDC) {
        goto out;
    }
    int interrupted = check_interrupted_read(&req);
    const char *signal_status = interrupted == 0 ? "PASS" : "FAIL";

    if (interrupted == 2) {
        signal_status = "SKIP";
    }
    printf("CASE signal   %s  (interrupted READ drops its session)\n", signal_status);
    if (interrupted == 1) {
        goto out;
    }
    int nonblocking = check_nonblocking_read(&req);
    const char *nonblock_status = nonblocking == 0 ? "PASS" : "FAIL";

    if (nonblocking == 2) {
        nonblock_status = "SKIP";
    }
    printf("CASE nonblock %s  (busy READ slot returns EAGAIN and becomes ready again)\n",
           nonblock_status);
    if (nonblocking == 1) {
        goto out;
    }
    req.size = 0;
    req.ubuf = 0;
    if (check_read(fd, &req, 0, PW_STOP_OK, 0) < 0 || req.info.is_valid != 1) {
        goto out;
    }
    if (mprotect(source, page_size, PROT_NONE) < 0) {
        printf("  PROT_NONE: mprotect errno=%d\n", errno);
        goto out;
    }
    req.ubuf = (uintptr_t)dest;
    req.size = 1;
    dest[0] = 0;
    if (check_read(fd, &req, 1, PW_STOP_OK, 0) < 0 || dest[0] != 0x6F) {
        goto out;
    }

    result = 0;

out:
    free(dest);
    if (source != MAP_FAILED) {
        munmap(source, size);
    }
    printf("CASE limits   %s\n", result == 0 ? "PASS" : "FAIL");
    return result;
}

struct rejected_request {
    const char *name;
    unsigned long operation;
    void *request;
    int error;
    unsigned int stop;
};

static int check_session_drop(int surviving, const struct rejected_request *test)
{
    int fd = open(PAGEWALKER_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("  session: %s open errno=%d\n", test->name, errno);
        return -1;
    }
    int alias = dup(fd);
    if (alias < 0) {
        printf("  session: %s dup errno=%d\n", test->name, errno);
        close(fd);
        return -1;
    }

    int status = ioctl(fd, test->operation, test->request);
    int error = errno;
    int has_expected_result;

    if (test->error == 0) {
        const struct pagewalker_read_request *read = test->request;

        has_expected_result = status == 0 && read->bytes_read == 0 && read->stopped == test->stop;
    } else {
        has_expected_result = status == -1 && error == test->error;
    }

    struct pagewalker_request probe = {
        .pid = (unsigned int)getpid(),
        .info.target_vaddr = (uintptr_t)&probe,
    };
    int was_dropped = ioctl(fd, PAGEWALKER_IOC_GET_INFO, &probe) == -1 && errno == ESHUTDOWN;

    close(fd);
    int was_alias_dropped = ioctl(alias, PAGEWALKER_IOC_GET_INFO, &probe) == -1 && errno == ESHUTDOWN;

    close(alias);
    int is_surviving = ioctl(surviving, PAGEWALKER_IOC_GET_INFO, &probe) == 0 && probe.info.is_valid == 1;

    if (has_expected_result == 0 || was_dropped == 0 || was_alias_dropped == 0 || is_surviving == 0) {
        printf("  session: %s result=%d errno=%d dropped=%d alias=%d independent=%d\n",
               test->name, status, error, was_dropped, was_alias_dropped, is_surviving);
        return -1;
    }
    return 0;
}

int run_session_errors(int fd, size_t page_size)
{
    struct pagewalker_request *read_only = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (read_only == MAP_FAILED) {
        printf("CASE session  FAIL  (mmap errno=%d)\n", errno);
        return 1;
    }
    unsigned int pid = (unsigned int)getpid();
    uint64_t value = FIXTURE_VALUE;
    unsigned long long vaddr = (uintptr_t)&value;
    *read_only = (struct pagewalker_request){ .pid = pid, .info.target_vaddr = vaddr };

    if (mprotect(read_only, page_size, PROT_READ) < 0) {
        printf("CASE session  FAIL  (mprotect errno=%d)\n", errno);
        munmap(read_only, page_size);
        return 1;
    }

    struct pagewalker_request bad_pid = { .info.target_vaddr = vaddr };
    struct pagewalker_inspect_request bad_inspect = { .pid = pid, .flags = 1U << 31, .vaddr = vaddr };
    struct pagewalker_inspect_request bad_va = { .flags = PW_INSPECT_F_KERNEL, .vaddr = vaddr };
    struct pagewalker_read_request bad_read = { .pid = pid, .flags = 1U << 31, .vaddr = vaddr };
    struct pagewalker_read_request wrap = { .pid = pid, .vaddr = UINT64_MAX, .size = 2 };
    struct pagewalker_read_request wrap_after_limit = {
        .pid = pid,
        .vaddr = UINT64_MAX - PW_READ_MAX + 1,
        .size = PW_READ_MAX + 1,
    };
    struct pagewalker_read_request bad_buffer = { .pid = pid, .vaddr = vaddr, .size = 1 };
    struct pagewalker_read_request overlap = {
        .pid = pid,
        .vaddr = vaddr,
        .size = 1,
        .ubuf = (uintptr_t)&overlap,
    };
    struct pagewalker_read_request not_kernel = { .flags = PW_READ_F_KERNEL, .vaddr = vaddr };
    struct pagewalker_read_request not_canonical = { .pid = pid, .vaddr = 0xDEAD000000000000ULL };
    const struct rejected_request tests[] = {
        { "unsupported ioctl", _IO(PAGEWALKER_IOC_MAGIC, PAGEWALKER_CMD_READ), NULL, ENOTTY, 0 },
        { "request copy", PAGEWALKER_IOC_READ, NULL, EFAULT, 0 },
        { "result copy", PAGEWALKER_IOC_GET_INFO, read_only, EFAULT, 0 },
        { "PID", PAGEWALKER_IOC_GET_INFO, &bad_pid, EINVAL, 0 },
        { "inspect flags", PAGEWALKER_IOC_INSPECT, &bad_inspect, EINVAL, 0 },
        { "inspect address", PAGEWALKER_IOC_INSPECT, &bad_va, EADDRNOTAVAIL, 0 },
        { "read flags", PAGEWALKER_IOC_READ, &bad_read, EINVAL, 0 },
        { "address overflow", PAGEWALKER_IOC_READ, &wrap, EOVERFLOW, 0 },
        { "overflow before clamping", PAGEWALKER_IOC_READ, &wrap_after_limit, EOVERFLOW, 0 },
        { "read destination", PAGEWALKER_IOC_READ, &bad_buffer, EFAULT, 0 },
        { "overlapping destination", PAGEWALKER_IOC_READ, &overlap, EINVAL, 0 },
        { "user half", PAGEWALKER_IOC_READ, &not_kernel, 0, PW_STOP_NOTKERNEL },
        { "noncanonical", PAGEWALKER_IOC_READ, &not_canonical, 0, PW_STOP_NONCANON },
    };
    size_t count = sizeof(tests) / sizeof(tests[0]);
    int result = 0;

    for (size_t i = 0; i < count; ++i) {
        if (check_session_drop(fd, &tests[i]) < 0) {
            result = 1;
        }
    }
    munmap(read_only, page_size);
    printf("CASE session  %s  (%zu invalid requests and isolated file descriptors)\n",
           result == 0 ? "PASS" : "FAIL", count);
    return result;
}

int run_multiplexing(void)
{
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    int first = open(PAGEWALKER_PATH, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    int second = open(PAGEWALKER_PATH, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    int result = 1;

    if (epoll_fd < 0 || first < 0 || second < 0) {
        printf("CASE epoll    FAIL  (setup errno=%d)\n", errno);
        goto out;
    }
    struct epoll_event event = { .events = EPOLLOUT | EPOLLET, .data.fd = first };

    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, first, &event) < 0) {
        goto out;
    }
    event.data.fd = second;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, second, &event) < 0) {
        goto out;
    }

    struct epoll_event events[2];
    int count = epoll_wait(epoll_fd, events, 2, 0);

    if (count != 2 || events[0].events != EPOLLOUT || events[1].events != EPOLLOUT ||
        events[0].data.fd == events[1].data.fd ||
        ioctl(first, _IO(PAGEWALKER_IOC_MAGIC, PAGEWALKER_CMD_READ), NULL) != -1 || errno != ENOTTY) {
        goto out;
    }
    count = epoll_wait(epoll_fd, events, 2, 0);
    if (count != 1 || events[0].data.fd != first || events[0].events != (EPOLLERR | EPOLLHUP)) {
        goto out;
    }

    struct pollfd descriptors[] = { { .fd = first, .events = POLLOUT },
                                    { .fd = second, .events = POLLOUT } };
    struct pagewalker_request request = {
        .pid = (unsigned int)getpid(),
        .info.target_vaddr = (uintptr_t)&request,
    };

    if (poll(descriptors, 2, 0) != 2 || descriptors[0].revents != (POLLERR | POLLHUP) ||
        descriptors[1].revents != POLLOUT || ioctl(second, PAGEWALKER_IOC_GET_INFO, &request) != 0 ||
        request.info.is_valid != 1) {
        goto out;
    }
    result = 0;

out:
    if (epoll_fd >= 0) {
        close(epoll_fd);
    }
    if (first >= 0) {
        close(first);
    }
    if (second >= 0) {
        close(second);
    }
    printf("CASE epoll    %s  (two sessions, write readiness and isolated hangup)\n",
           result == 0 ? "PASS" : "FAIL");
    return result;
}

static int check_thp_walk(int fd, unsigned long long vaddr, unsigned long long span,
                          unsigned int level)
{
    struct pagewalker_request walk = {
        .pid = (unsigned int)getpid(),
        .info.target_vaddr = vaddr,
    };

    if (ioctl(fd, PAGEWALKER_IOC_GET_INFO, &walk) < 0 ||
        check_geometry(&walk.info, vaddr) == 0 || walk.info.page_size != span ||
        walk.info.mapping_level != level || walk.info.value_at_phys != FIXTURE_VALUE) {
        printf("  THP: size=%llu/%llu level=%u/%u valid=%d errno=%d\n",
               walk.info.page_size, span, walk.info.mapping_level, level, walk.info.is_valid, errno);
        return -1;
    }
    return 0;
}

int run_thp_test(int fd, size_t page_size)
{
    FILE *file = fopen("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", "r");
    if (file == NULL) {
        printf("CASE thp      SKIP  (no PMD THP size)\n");
        return 2;
    }

    size_t span;
    int fields = fscanf(file, "%zu", &span);

    fclose(file);
    if (fields != 1 || span <= page_size || (span & (span - 1)) != 0 || span > SIZE_MAX / 2) {
        printf("CASE thp      FAIL  (invalid PMD THP size)\n");
        return 1;
    }

    unsigned char *region = mmap(NULL, 2 * span, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) {
        printf("CASE thp      FAIL  (mmap errno=%d)\n", errno);
        return 1;
    }

    uintptr_t aligned = ((uintptr_t)region + (span - 1)) & ~(uintptr_t)(span - 1);
    unsigned char *huge = (unsigned char *)aligned;
    int result = 1;

    if (madvise(huge, span, MADV_NOHUGEPAGE) < 0) {
        printf("  THP: MADV_NOHUGEPAGE errno=%d\n", errno);
        goto out;
    }
    for (size_t offset = 0; offset < span; offset += page_size) {
        const uint64_t value = FIXTURE_VALUE;

        memcpy(huge + offset, &value, sizeof(value));
    }
    if (check_thp_walk(fd, aligned + page_size, page_size, PW_LEAF_PTE) < 0 ||
        madvise(huge, span, MADV_HUGEPAGE) < 0) {
        goto out;
    }
    if (madvise(huge, span, MADV_COLLAPSE) < 0) {
        printf("  THP: MADV_COLLAPSE errno=%d\n", errno);
        if (errno == EINVAL || errno == ENOMEM || errno == EAGAIN) {
            result = 2;
        }
        goto out;
    }
    if (check_thp_walk(fd, aligned, span, PW_LEAF_PMD) < 0 ||
        check_thp_walk(fd, aligned + span - page_size, span, PW_LEAF_PMD) < 0 ||
        mprotect(huge + page_size, page_size, PROT_READ) < 0 ||
        check_thp_walk(fd, aligned + page_size, page_size, PW_LEAF_PTE) < 0) {
        goto out;
    }
    result = 0;

out:
    munmap(region, 2 * span);
    const char *status = "FAIL";
    if (result == 0) {
        status = "PASS";
    } else if (result == 2) {
        status = "SKIP";
    }
    printf("CASE thp      %s  (PTE/PMD/split, span=%zu bytes)\n", status, span);
    return result;
}

static _Noreturn void churn_mapping(void *mut_region, size_t page_size, int file,
                                    unsigned int *mut_transitions)
{
    for (;;) {
        if (mmap(mut_region, page_size, PROT_READ, MAP_PRIVATE | MAP_FIXED, file, 0) == MAP_FAILED) {
            _exit(1);
        }
        const volatile uint64_t *value = mut_region;

        if (*value != FIXTURE_VALUE) {
            _exit(1);
        }
        __atomic_add_fetch(mut_transitions, 1U, __ATOMIC_RELEASE);
        sched_yield();
        if (madvise(mut_region, page_size, MADV_DONTNEED) < 0 ||
            munmap(mut_region, page_size) < 0) {
            _exit(1);
        }
        sched_yield();
    }
}

int run_mapping_race(int fd, size_t page_size)
{
    void *region = mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned int *transitions = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int file = memfd_create("pagewalker-race", MFD_CLOEXEC);
    const uint64_t value = FIXTURE_VALUE;
    int result = 1;

    if (region == MAP_FAILED || transitions == MAP_FAILED || file < 0 ||
        ftruncate(file, (off_t)page_size) < 0 ||
        pwrite(file, &value, sizeof(value), 0) != (ssize_t)sizeof(value)) {
        printf("CASE race     FAIL  (setup errno=%d)\n", errno);
        goto out;
    }

    pid_t child = fork();
    if (child < 0) {
        printf("CASE race     FAIL  (fork errno=%d)\n", errno);
        goto out;
    }
    if (child == 0) {
        churn_mapping(region, page_size, file, transitions);
    }

    unsigned int mapped = 0;
    unsigned int unmapped = 0;
    unsigned int before = __atomic_load_n(transitions, __ATOMIC_ACQUIRE);

    for (unsigned int i = 0; i < RACE_ITERATIONS; ++i) {
        uint64_t found = 0;
        struct pagewalker_read_request req = {
            .pid = (unsigned int)child,
            .vaddr = (uintptr_t)region,
            .ubuf = (uintptr_t)&found,
            .size = sizeof(found),
        };

        if (ioctl(fd, PAGEWALKER_IOC_READ, &req) < 0) {
            printf("  race: read errno=%d at iteration=%u\n", errno, i);
            break;
        }
        if (req.bytes_read == sizeof(found) && found == value && req.stopped == PW_STOP_OK) {
            ++mapped;
        } else if (req.bytes_read == 0 && req.stopped == PW_STOP_UNMAPPED) {
            ++unmapped;
        } else {
            printf("  race: bytes=%llu stop=%u at iteration=%u\n", req.bytes_read, req.stopped, i);
            break;
        }
        sched_yield();
    }

    unsigned int changes = __atomic_load_n(transitions, __ATOMIC_ACQUIRE) - before;
    int status = 0;

    int killed = kill(child, SIGTERM);
    pid_t waited = waitpid(child, &status, 0);
    struct pagewalker_read_request req = { .pid = (unsigned int)child, .vaddr = (uintptr_t)region };

    if (killed == 0 && waited == child &&
        WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM &&
        mapped + unmapped == RACE_ITERATIONS && mapped != 0 && unmapped != 0 && changes != 0 &&
        check_read(fd, &req, 0, PW_STOP_OK, ESRCH) == 0) {
        result = 0;
    }
    printf("CASE race     %s  (mapped=%u unmapped=%u remaps=%u)\n",
           (result == 0) ? "PASS" : "FAIL", mapped, unmapped, changes);

out:
    if (file >= 0) {
        close(file);
    }
    if (transitions != MAP_FAILED) {
        munmap(transitions, page_size);
    }
    if (region != MAP_FAILED) {
        munmap(region, page_size);
    }
    return result;
}

struct parallel_walk {
    const unsigned char *page;
    const unsigned int *start;
    size_t page_size;
    int fd;
    int pagemap;
    unsigned int checked;
};

static void *check_parallel_walks(void *mut_arg)
{
    struct parallel_walk *work = mut_arg;

    while (__atomic_load_n(work->start, __ATOMIC_ACQUIRE) == 0) {
        sched_yield();
    }

    for (unsigned int i = 0; i < WALKS_PER_THREAD; ++i) {
        size_t offset = i * sizeof(uint64_t) % work->page_size;
        uint64_t value = 0;
        struct pagewalker_read_request request = {
            .pid = (unsigned int)getpid(),
            .vaddr = (uintptr_t)(work->page + offset),
            .size = sizeof(value),
            .ubuf = (uintptr_t)&value,
        };

        if (check_matrix_point(work->fd, work->pagemap, work->page, offset, work->page_size,
                               PW_MAP_VMA | PW_MAP_SYSTEM_RAM) < 0 ||
            check_read(work->fd, &request, sizeof(value), PW_STOP_OK, 0) < 0 ||
            memcmp(&value, work->page + offset, sizeof(value)) != 0) {
            break;
        }
        ++work->checked;
    }
    return NULL;
}

int run_parallel_walks(int fd, size_t page_size)
{
    size_t length = WALK_THREADS * page_size;
    unsigned char *region = mmap(NULL, length, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    int other = open(PAGEWALKER_PATH, O_RDWR | O_CLOEXEC);
    int result = 1;

    if (region == MAP_FAILED || pagemap < 0 || other < 0) {
        printf("CASE parallel FAIL  (setup errno=%d)\n", errno);
        goto out;
    }

    struct parallel_walk work[WALK_THREADS];
    pthread_t threads[WALK_THREADS];
    unsigned int start = 0;
    unsigned int created = 0;
    unsigned int checked = 0;

    for (; created < WALK_THREADS; ++created) {
        unsigned char *page = region + created * page_size;

        memset(page, (int)(created + 1), page_size);
        work[created] = (struct parallel_walk){
            .page = page,
            .start = &start,
            .page_size = page_size,
            .fd = (created % 2 == 0) ? fd : other,
            .pagemap = pagemap,
        };
        int status = pthread_create(&threads[created], NULL, check_parallel_walks, &work[created]);
        if (status != 0) {
            printf("  parallel: pthread_create: %s\n", strerror(status));
            break;
        }
    }
    __atomic_store_n(&start, 1U, __ATOMIC_RELEASE);
    for (unsigned int i = 0; i < created; ++i) {
        int status = pthread_join(threads[i], NULL);
        if (status != 0) {
            printf("CASE parallel FAIL  (pthread_join: %s)\n", strerror(status));
            exit(EXIT_FAILURE);
        }
        checked += work[i].checked;
    }
    if (checked == WALK_THREADS * WALKS_PER_THREAD) {
        result = 0;
    }
    printf("CASE parallel %s  (%u threads, %u ioctl triplets across two shared sessions)\n",
           (result == 0) ? "PASS" : "FAIL", created, checked);

out:
    if (other >= 0) {
        close(other);
    }
    if (pagemap >= 0) {
        close(pagemap);
    }
    if (region != MAP_FAILED) {
        munmap(region, length);
    }
    return result;
}

static int check_kernel_ram(int fd, unsigned long long vaddr, unsigned long long phys,
                            enum pw_kernel_area area)
{
    struct pagewalker_inspect_request inspect = { .flags = PW_INSPECT_F_KERNEL, .vaddr = vaddr };

    if (ioctl(fd, PAGEWALKER_IOC_INSPECT, &inspect) < 0) {
        return -errno;
    }
    enum pw_kernel_area found_area = find_kernel_area(vaddr, inspect.info.final_phys_addr);
    unsigned int flags = PW_MAP_SYSTEM_RAM;
    if (area == PW_AREA_VMALLOC) {
        flags |= PW_MAP_VMALLOC_RANGE;
    }

    if (check_geometry(&inspect.info, vaddr) == 0 || inspect.mapping_flags != flags ||
        inspect.info.value_at_phys != 0 || (phys != 0 && phys != inspect.info.final_phys_addr) ||
        found_area != area) {
        printf("  RAM: VA=0x%llx PA=0x%llx valid=%d flags=0x%x area=%d/%d\n", vaddr,
               inspect.info.final_phys_addr, inspect.info.is_valid, inspect.mapping_flags,
               found_area, area);
        return -EINVAL;
    }

    uint64_t value = 0;
    struct pagewalker_read_request read = {
        .flags = PW_READ_F_KERNEL,
        .vaddr = vaddr,
        .ubuf = (uintptr_t)&value,
        .size = sizeof(value),
    };

    if (check_read(fd, &read, sizeof(value), PW_STOP_OK, 0) < 0 || value != FIXTURE_VALUE) {
        return -EIO;
    }
    printf("  RAM: %s leaf=%u span=%llu bytes\n",
           (area == PW_AREA_VMALLOC) ? "vmalloc" : "direct map",
           inspect.info.mapping_level, inspect.info.page_size);
    return 0;
}

static int check_pci_user_mapping(int fd, const struct pagewalker_inspect_request *kernel)
{
    char path[128];

    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%04x:%02x:%02x.%u/resource",
             kernel->pci_domain, kernel->pci_bus, kernel->pci_devfn >> 3, kernel->pci_devfn & 7U);
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return -errno;
    }

    unsigned long long start;
    unsigned long long end;
    int fields = fscanf(file, "%llx %llx", &start, &end);

    fclose(file);
    if (fields != 2 || kernel->pci_start != start || kernel->pci_end != end) {
        return -ERANGE;
    }

    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%04x:%02x:%02x.%u/resource%u",
             kernel->pci_domain, kernel->pci_bus, kernel->pci_devfn >> 3, kernel->pci_devfn & 7U,
             kernel->pci_bar);

    int resource = open(path, O_RDONLY | O_CLOEXEC);
    if (resource < 0) {
        return -errno;
    }

    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    void *region = mmap(NULL, page_size, PROT_READ, MAP_SHARED, resource, 0);
    int saved_errno = errno;

    close(resource);
    if (region == MAP_FAILED) {
        return -saved_errno;
    }

    unsigned long long vaddr = (uintptr_t)region + (kernel->pci_start & (page_size - 1));
    struct pagewalker_inspect_request inspect = { .pid = (unsigned int)getpid(), .vaddr = vaddr };
    unsigned char value = 0x9A;
    struct pagewalker_read_request read = {
        .pid = inspect.pid,
        .vaddr = vaddr,
        .flags = PW_READ_F_ALLOW_MMIO,
        .size = sizeof(value),
        .ubuf = (uintptr_t)&value,
    };
    int result = -EINVAL;
    unsigned int flags = PW_MAP_VMA | PW_MAP_VMA_IO | PW_MAP_VMA_PFNMAP | PW_MAP_VMA_FILE;
    flags |= kernel->mapping_flags & ~PW_MAP_VMALLOC_RANGE;

    if (ioctl(fd, PAGEWALKER_IOC_INSPECT, &inspect) == 0 &&
        check_geometry(&inspect.info, vaddr) != 0 &&
        inspect.mapping_flags == flags &&
        inspect.info.final_phys_addr == kernel->pci_start && inspect.info.value_at_phys == 0 &&
        check_read(fd, &read, 0, PW_STOP_MMIO, 0) == 0 && value == 0x9A) {
        result = 0;
    }

    munmap(region, page_size);
    return result;
}

static int check_inspect_cli(unsigned long long vaddr, const char *bus)
{
    if (getenv("PW_CHECK_CLI") == NULL) {
        return 0;
    }

    int pipe_fds[2];
    if (pipe(pipe_fds) < 0) {
        return -errno;
    }

    char address[32];

    snprintf(address, sizeof(address), "0x%llx", vaddr);
    pid_t child = fork();
    if (child == 0) {
        close(pipe_fds[0]);
        if (dup2(pipe_fds[1], STDOUT_FILENO) >= 0) {
            close(pipe_fds[1]);
            execl("/pagewalkerctl", "pagewalkerctl", "--inspect", "-k", address, (char *)NULL);
        }
        _exit(1);
    }

    close(pipe_fds[1]);
    if (child < 0) {
        close(pipe_fds[0]);
        return -1;
    }

    char output[BUFFER_SIZE + 1024];
    size_t used = 0;
    ssize_t bytes;

    do {
        bytes = read(pipe_fds[0], output + used, sizeof(output) - 1 - used);
        if (bytes > 0) {
            used += (size_t)bytes;
        }
    } while (bytes > 0 || (bytes < 0 && errno == EINTR));
    output[used] = '\0';
    close(pipe_fds[0]);

    int status = 0;
    char expected[32];

    snprintf(expected, sizeof(expected), "%s memory BAR 0", bus);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        bytes < 0 || strstr(output, "Allocation : ioremap") == NULL ||
        strstr(output, expected) == NULL || strstr(output, "Content at Phys") != NULL) {
        printf("  %s: CLI inspection output mismatch\n%s\n", bus, output);
        return -1;
    }
    return 0;
}

static int check_kernel_bar(int fd, unsigned long long vaddr, unsigned long long phys,
                            int is_pcie)
{
    const char *name = (is_pcie != 0) ? "PCIe" : "PCI";
    if (vaddr == 0) {
        printf("  %s: fixture device missing or BAR mapping unavailable\n", name);
        return 2;
    }

    unsigned int flags = PW_MAP_IOMEM | PW_MAP_PCI_BAR | PW_MAP_VMALLOC_RANGE;
    if (is_pcie != 0) {
        flags |= PW_MAP_PCIE;
    }

    struct pagewalker_inspect_request inspect = { .flags = PW_INSPECT_F_KERNEL, .vaddr = vaddr };
    unsigned char value = 0x9A;
    struct pagewalker_read_request read = {
        .flags = PW_READ_F_KERNEL,
        .vaddr = vaddr,
        .size = sizeof(value),
        .ubuf = (uintptr_t)&value,
    };

    if (ioctl(fd, PAGEWALKER_IOC_INSPECT, &inspect) < 0 ||
        check_geometry(&inspect.info, vaddr) == 0 || inspect.mapping_flags != flags ||
        inspect.info.value_at_phys != 0 || inspect.info.final_phys_addr != phys ||
        inspect.pci_bar != 0 || inspect.pci_start != phys || inspect.pci_end < phys ||
        find_kernel_area(vaddr, phys) != PW_AREA_IOREMAP ||
        check_read(fd, &read, 0, PW_STOP_MMIO, 0) < 0 || value != 0x9A) {
        printf("  %s: ioremap/BAR/stop mismatch (flags=0x%x, PA=0x%llx, errno=%d)\n",
               name, inspect.mapping_flags, inspect.info.final_phys_addr, errno);
        return 1;
    }

    unsigned long long last = vaddr + (inspect.pci_end - inspect.pci_start);
    struct pagewalker_inspect_request endpoint = { .flags = PW_INSPECT_F_KERNEL, .vaddr = last };

    if (ioctl(fd, PAGEWALKER_IOC_INSPECT, &endpoint) < 0 ||
        check_geometry(&endpoint.info, last) == 0 || endpoint.info.final_phys_addr != inspect.pci_end ||
        endpoint.mapping_flags != inspect.mapping_flags || endpoint.pci_start != inspect.pci_start ||
        endpoint.pci_end != inspect.pci_end || find_kernel_area(last, inspect.pci_end) != PW_AREA_IOREMAP) {
        printf("  %s: last byte of BAR did not resolve to the same resource\n", name);
        return 1;
    }

    int result = check_pci_user_mapping(fd, &inspect);
    if (result != 0) {
        printf("  %s: userspace resource mapping failed (%s)\n", name, strerror(-result));
        return 1;
    }
    if (check_inspect_cli(vaddr, name) < 0) {
        return 1;
    }
    printf("  %s: kernel ioremap and userspace PFNMAP verified, reads blocked\n", name);
    return 0;
}

int run_kernel_fixtures(int fd)
{
    FILE *file = fopen("/sys/module/pagewalker_fixture/parameters/targets", "r");
    if (file == NULL) {
        printf("CASE fixtures SKIP  (pagewalker_fixture unavailable)\n");
        return 2;
    }

    unsigned long long direct;
    unsigned long long direct_phys;
    unsigned long long vmalloc;
    unsigned long long pci;
    unsigned long long pci_phys;
    unsigned long long pcie;
    unsigned long long pcie_phys;
    int fields = fscanf(file, "%llx %llx %llx %llx %llx %llx %llx",
                        &direct, &direct_phys, &vmalloc, &pci, &pci_phys, &pcie, &pcie_phys);

    fclose(file);
    if (fields != 7) {
        printf("CASE fixtures FAIL  (invalid fixture addresses)\n");
        return 1;
    }

    int result = check_kernel_ram(fd, direct, direct_phys, PW_AREA_NONE);
    if (result == -EOPNOTSUPP) {
        printf("CASE fixtures SKIP  (kernel walk unsupported)\n");
        return 2;
    }
    if (result != 0 || check_kernel_ram(fd, vmalloc, 0, PW_AREA_VMALLOC) != 0) {
        printf("CASE fixtures FAIL  (RAM mapping mismatch, direct-map status=%d)\n", result);
        return 1;
    }

    int pci_result = check_kernel_bar(fd, pci, pci_phys, 0);
    int pcie_result = check_kernel_bar(fd, pcie, pcie_phys, 1);
    if (pci_result == 1 || pcie_result == 1) {
        printf("CASE fixtures FAIL\n");
        return 1;
    }
    if (pci_result == 2 || pcie_result == 2) {
        printf("CASE fixtures SKIP  (RAM checks passed, PCI coverage incomplete)\n");
        return 2;
    }
    printf("CASE fixtures PASS\n");
    return 0;
}
