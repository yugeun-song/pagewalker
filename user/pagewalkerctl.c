#define _POSIX_C_SOURCE 200809L

#include "pagewalkerctl.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../include/pagewalker_common.h"
#include "abi_layout.h"
#include "dump.h"
#include "read.h"
#include "report.h"
#include "symbols.h"

static void print_usage(FILE *mut_stream, const char *prog_name)
{
    fprintf(mut_stream,
            "Usage:\n"
            "  %s [dump options] <pid> <address|symbol> [size]\n"
            "  %s [dump options] -k <0xaddr|symbol> [size]\n"
            "  %s --inspect <pid> <address|symbol>\n"
            "  %s -k --inspect <0xaddr|symbol>\n"
            "\n"
            "Walk one virtual address. With size, dump up to that many bytes.\n"
            "Process addresses are hexadecimal or global/static ELF symbols.\n"
            "For local, stack, or heap data, use the address from the running process.\n"
            "Kernel addresses use a 0x prefix or a symbol from /proc/kallsyms.\n"
            "\n"
            "Walk options:\n"
            "  -k, --kernel        walk the kernel address space; no PID argument\n"
            "      --inspect       report mapping attributes without reading target bytes\n"
            "  -h, --help          show this help\n"
            "\n"
            "Dump options:\n"
            "  -f, --format FMT    hex (default), raw, or cjk (alias: utf8)\n"
            "  -x, --hex           hexdump with an ASCII gutter\n"
            "  -c, --cjk           hexdump with a UTF-8 / CJK-aware text gutter\n"
            "  -r, --raw           raw bytes to stdout, for piping (refuses a TTY)\n"
            "  -F, --force         allow raw output even when stdout is a terminal\n"
            "  -w, --cols N        bytes per hexdump line (1..256, default 16)\n"
            "  -g, --group N       bytes per hex group; 0 disables grouping (default 8)\n"
            "  -u, --upper         uppercase hex digits\n"
            "      --no-report     print only the byte dump, not the walk report\n"
            "      --allow-mmio    permit non-System-RAM reads with --kernel\n"
            "\n"
            "size accepts decimal, 0x hex, 0b binary, and K/M/G suffixes (e.g. 256, 0x40, 2K).\n"
            "Use --inspect without a size or dump options.\n"
            "Memory operations require CAP_SYS_RAWIO. Run them only in a disposable VM.\n",
            prog_name, prog_name, prog_name, prog_name);
}

static unsigned int get_system_pid_max(void)
{
    FILE *file = fopen(PID_MAX_FILE, "r");
    unsigned int max = PID_MAX_FALLBACK;

    if (file != NULL) {
        if (fscanf(file, "%u", &max) != 1) {
            max = PID_MAX_FALLBACK;
        }
        fclose(file);
        file = NULL;
    }
    return max;
}

static int parse_decimal(unsigned int *mut_value, const char *text, unsigned int min,
                         unsigned int max)
{
    for (const char *digit = text; *digit != '\0'; ++digit) {
        if (isdigit((unsigned char)*digit) == 0) {
            return -1;
        }
    }

    if (text[0] == '\0') {
        return -1;
    }
    errno = 0;
    unsigned long value = strtoul(text, NULL, BASE_DECIMAL);

    if (errno != 0 || value < min || value > max) {
        return -1;
    }
    *mut_value = (unsigned int)value;
    return 0;
}

static void print_ioctl_error(const char *operation, int error)
{
    switch (error) {
    case EPROTO:
        fprintf(stderr, "Error: %s returned an invalid reply.\n", operation);
        break;
    case ENOTTY:
        fprintf(stderr, "Error: %s is unsupported by the loaded pagewalker module.\n", operation);
        break;
    case ESHUTDOWN:
        fprintf(stderr, "Error: pagewalker dropped the session during %s.\n", operation);
        break;
    case EINTR:
        fprintf(stderr, "Error: %s was interrupted.\n", operation);
        break;
    default:
        fprintf(stderr, "Error: %s: %s\n", operation, strerror(error));
        break;
    }
}

int main(int argc, char *argv[])
{
    check_abi_layout();

    int is_kernel = 0;
    int is_forced = 0;
    int is_mmio_allowed = 0;
    int should_skip_report = 0;
    int should_inspect = 0;
    int has_dump_options = 0;
    unsigned int cols = 16;
    unsigned int group = 8;
    int is_uppercase = 0;
    enum out_fmt fmt = FMT_HEX;

    enum {
        OPT_ALLOW_MMIO = 1000,
        OPT_NO_REPORT,
        OPT_INSPECT,
    };
    static struct option s_long_options[] = {
        { "help", no_argument, NULL, 'h' },
        { "kernel", no_argument, NULL, 'k' },
        { "raw", no_argument, NULL, 'r' },
        { "hex", no_argument, NULL, 'x' },
        { "cjk", no_argument, NULL, 'c' },
        { "force", no_argument, NULL, 'F' },
        { "upper", no_argument, NULL, 'u' },
        { "format", required_argument, NULL, 'f' },
        { "cols", required_argument, NULL, 'w' },
        { "group", required_argument, NULL, 'g' },
        { "allow-mmio", no_argument, NULL, OPT_ALLOW_MMIO },
        { "no-report", no_argument, NULL, OPT_NO_REPORT },
        { "inspect", no_argument, NULL, OPT_INSPECT },
        { NULL, 0, NULL, 0 },
    };

    for (int opt = getopt_long(argc, argv, "hkrxcFuf:w:g:", s_long_options, NULL); opt != -1;
         opt = getopt_long(argc, argv, "hkrxcFuf:w:g:", s_long_options, NULL)) {
        if (opt != 'k' && opt != 'h' && opt != OPT_INSPECT) {
            has_dump_options = 1;
        }
        switch (opt) {
        case 'h':
            print_usage(stdout, argv[0]);
            return 0;
        case 'k':
            is_kernel = 1;
            break;
        case 'r':
            fmt = FMT_RAW;
            break;
        case 'x':
            fmt = FMT_HEX;
            break;
        case 'c':
            fmt = FMT_CJK;
            break;
        case 'F':
            is_forced = 1;
            break;
        case 'u':
            is_uppercase = 1;
            break;
        case OPT_ALLOW_MMIO:
            is_mmio_allowed = 1;
            break;
        case OPT_NO_REPORT:
            should_skip_report = 1;
            break;
        case OPT_INSPECT:
            should_inspect = 1;
            break;
        case 'w':
            if (parse_decimal(&cols, optarg, 1, 256) < 0) {
                fprintf(stderr, "Error: --cols must be 1..256.\n");
                return EXIT_FAILURE;
            }
            break;
        case 'g':
            if (parse_decimal(&group, optarg, 0, 256) < 0) {
                fprintf(stderr, "Error: --group must be 0..256 (0 = no grouping).\n");
                return EXIT_FAILURE;
            }
            break;
        case 'f':
            if (strcmp(optarg, "hex") == 0) {
                fmt = FMT_HEX;
            } else if (strcmp(optarg, "raw") == 0) {
                fmt = FMT_RAW;
            } else if (strcmp(optarg, "cjk") == 0 || strcmp(optarg, "utf8") == 0) {
                fmt = FMT_CJK;
            } else {
                fprintf(stderr, "Error: unknown format '%s' (hex|raw|cjk).\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        default:
            print_usage(stderr, argv[0]);
            return EXIT_FAILURE;
        }
    }

    int operand_count = argc - optind;
    unsigned int pid = 0;
    unsigned long long start = 0;
    unsigned long long size = 0;
    int has_size = 0;

    int required_operands = is_kernel != 0 ? 1 : 2;
    if (should_inspect != 0 && (operand_count != required_operands || has_dump_options != 0)) {
        fprintf(stderr, "Error: --inspect requires an address without a size or dump options.\n");
        return EXIT_FAILURE;
    }
    if (is_mmio_allowed != 0 && is_kernel == 0) {
        fprintf(stderr, "Error: --allow-mmio requires --kernel.\n");
        return EXIT_FAILURE;
    }
    if (fmt == FMT_RAW && operand_count == required_operands) {
        fprintf(stderr, "Error: raw output requires a size.\n");
        return EXIT_FAILURE;
    }
    if (operand_count >= required_operands && argv[optind + required_operands - 1][0] == '\0') {
        fprintf(stderr, "Error: expected an address or symbol.\n");
        return EXIT_FAILURE;
    }

    if (is_kernel != 0) {
        if (operand_count < 1 || operand_count > 2) {
            fprintf(stderr, "Error: expected <symbol|0xaddr> [size].\n");
            return EXIT_FAILURE;
        }

        int status = resolve_ksym(&start, argv[optind]);
        if (status == 1) {
            fprintf(stderr, "Error: symbol '%s' not found in /proc/kallsyms.\n", argv[optind]);
            return EXIT_FAILURE;
        }
        if (status == 2) {
            fprintf(stderr,
                    "Error: '%s' resolves to 0 (kernel.kptr_restrict hides symbol addresses). Run as root; if kptr_restrict=2 even root is blocked, so lower it or pass -k 0x<address> directly.\n",
                    argv[optind]);
            return EXIT_FAILURE;
        }
        if (status == 3) {
            fprintf(stderr, "Error: cannot read /proc/kallsyms.\n");
            return EXIT_FAILURE;
        }
        if (status == 4) {
            fprintf(stderr, "Error: invalid kernel address '%s'.\n", argv[optind]);
            return EXIT_FAILURE;
        }
        if (operand_count == 2) {
            if (parse_size(&size, argv[optind + 1]) != 0) {
                fprintf(stderr, "Error: invalid size '%s'.\n", argv[optind + 1]);
                return EXIT_FAILURE;
            }
            has_size = 1;
        }
    } else {
        if (operand_count < 2) {
            fprintf(stderr, "Error: too few arguments.\n");
            return EXIT_FAILURE;
        }
        if (operand_count > 3) {
            fprintf(stderr, "Error: too many arguments.\n");
            return EXIT_FAILURE;
        }

        if (parse_decimal(&pid, argv[optind], 1, UINT_MAX) < 0) {
            fprintf(stderr, "Error: Invalid PID.\n");
            return EXIT_FAILURE;
        }
        if (pid > get_system_pid_max()) {
            fprintf(stderr, "Error: PID out of range.\n");
            return EXIT_FAILURE;
        }

        /*
         * The target is a hex address, or a symbol resolved against the process
         * itself. A 0x prefix or an all-hex-digit token is an address; anything
         * with a non-hex character is a symbol name, looked up in the process's
         * own objects. Resolution and its failure live here, in the CLI - the
         * kernel only ever sees a (pid, address) pair.
         */
        const char *target = argv[optind + 1];
        int has_hex_prefix = target[0] == '0' && (target[1] == 'x' || target[1] == 'X');
        int is_hex = target[0] != '\0' && target[strspn(target, "0123456789abcdefABCDEF")] == '\0';

        if (has_hex_prefix != 0 || is_hex != 0) {
            if (parse_vaddr(&start, target) != 0) {
                fprintf(stderr, "Error: Invalid Address.\n");
                return EXIT_FAILURE;
            }
        } else {
            char message[256];

            if (resolve_user_sym(&start, message, sizeof(message), pid, target) != 0) {
                fprintf(stderr, "Error: %s\n", message);
                return EXIT_FAILURE;
            }
            fprintf(stderr, "resolved %s in PID %u -> 0x%llx\n", target, pid, start);
        }

        if (operand_count == 3) {
            if (parse_size(&size, argv[optind + 2]) != 0) {
                fprintf(stderr, "Error: invalid size '%s'.\n", argv[optind + 2]);
                return EXIT_FAILURE;
            }
            has_size = 1;
        }
    }

    if (size > (256ULL << 20)) {
        fprintf(stderr, "Error: size too large (max 256 MiB per invocation).\n");
        return EXIT_FAILURE;
    }
    if (size != 0 && size - 1 > ULLONG_MAX - start) {
        fprintf(stderr, "Error: the address range exceeds the virtual address space.\n");
        return EXIT_FAILURE;
    }

    int fd = open(PAGEWALKER_PATH, O_RDWR);
    if (fd < 0) {
        switch (errno) {
        case EACCES:
            fprintf(stderr,
                    "Error: cannot open %s: Permission denied (run as root, e.g. with sudo).\n",
                    PAGEWALKER_PATH);
            break;
        case ENOENT:
            fprintf(stderr, "Error: %s not found (is the module loaded?).\n", PAGEWALKER_PATH);
            break;
        case EPERM:
            fprintf(stderr,
                    "Error: cannot open %s: Operation not permitted (CAP_SYS_RAWIO is required).\n",
                    PAGEWALKER_PATH);
            break;
        default:
            perror("Error opening device");
            break;
        }
        return EXIT_FAILURE;
    }

    int ret_code = EXIT_FAILURE;
    unsigned char *data = NULL;

    if (should_inspect != 0) {
        unsigned int flags = (is_kernel != 0) ? PW_INSPECT_F_KERNEL : 0;
        struct pagewalker_inspect_request request = {
            .pid = pid,
            .flags = flags,
            .vaddr = start,
        };
        char buf[BUFFER_SIZE];

        int status = pagewalker_ioctl(fd, PAGEWALKER_IOC_INSPECT, &request);
        if (status < 0 || is_valid_inspect_reply(&request, pid, flags, start) == 0) {
            print_ioctl_error("INSPECT", status < 0 ? -status : EPROTO);
            goto out_close_fd;
        }
        build_report(buf, &request.info, pid, is_kernel, 0);
        printf("%s", buf);
        print_mapping(&request);
        ret_code = 0;
        goto out_close_fd;
    }

    /* Legacy path: a process walk with no dump uses command 1 verbatim. */
    if (is_kernel == 0 && has_size == 0) {
        struct pagewalker_request req;
        char buf[BUFFER_SIZE];

        memset(&req, 0, sizeof(req));
        req.pid = pid;
        req.info.target_vaddr = start;

        int status = pagewalker_ioctl(fd, PAGEWALKER_IOC_GET_INFO, &req);
        if (status < 0) {
            switch (-status) {
            case ESRCH:
                fprintf(stderr, "Error: PID %u not found.\n", req.pid);
                break;
            case EADDRNOTAVAIL:
                fprintf(stderr, "Error: 0x%llx is not a canonical address.\n", start);
                break;
            case EINVAL:
                fprintf(stderr, "Error: PID %u is out of range.\n", req.pid);
                break;
            default:
                print_ioctl_error("GET_INFO", -status);
                break;
            }
            goto out_close_fd;
        }
        if (req.pid != pid || req.padding != 0 || is_valid_walk_reply(&req.info, start) == 0) {
            print_ioctl_error("GET_INFO", EPROTO);
            goto out_close_fd;
        }

        build_report(buf, &req.info, req.pid, 0, 1);
        printf("%s", buf);
        ret_code = 0;
        goto out_close_fd;
    }

    /* Read path (command 2): fills the walk of the start address and the bytes. */
    {
        struct pagewalker_result info;
        unsigned long long got = 0;
        unsigned int stopped = PW_STOP_OK;

        memset(&info, 0, sizeof(info));
        if (size != 0) {
            data = malloc(size);
            if (data == NULL) {
                fprintf(stderr, "Error: out of memory for %llu bytes.\n", size);
                goto out_close_fd;
            }
        }

        int status = do_read(data, &got, &stopped, &info, fd, is_kernel, is_mmio_allowed, pid,
                             start, size);
        if (status < 0) {
            switch (-status) {
            case ESRCH:
                fprintf(stderr, "Error: PID %u not found.\n", pid);
                break;
            case EINVAL:
                fprintf(stderr, "Error: PID %u is out of range.\n", pid);
                break;
            case EOPNOTSUPP:
                fprintf(stderr,
                        "Error: kernel-space walk is not supported on this arm64 configuration (52-bit PA / LPA2).\n");
                break;
            default:
                print_ioctl_error("READ", -status);
                break;
            }
            goto out_free_data;
        }
        if (stopped == PW_STOP_NONCANON || stopped == PW_STOP_NOTKERNEL) {
            fprintf(stderr, "Error: 0x%llx is not a %s address.\n", start,
                    (stopped == PW_STOP_NOTKERNEL) ? "kernel" : "canonical");
            goto out_free_data;
        }

        if (fmt == FMT_RAW) {
            if (is_forced == 0 && isatty(STDOUT_FILENO) != 0) {
                fprintf(stderr,
                        "Error: refusing to write raw bytes to a terminal; pipe the output or pass -F.\n");
                goto out_free_data;
            }
            if (got != 0 && fwrite(data, 1, (size_t)got, stdout) != (size_t)got) {
                perror("write");
                goto out_free_data;
            }
            if (stopped != PW_STOP_OK) {
                fprintf(stderr, "Note: stopped after %llu of %llu bytes (%s).\n", got, size,
                        describe_stop_reason(stopped));
            }
        } else {
            char buf[BUFFER_SIZE];

            if (should_skip_report == 0) {
                build_report(buf, &info, pid, is_kernel, 1);
                printf("%s", buf);
            }
            if (size != 0) {
                char page_size_text[32];

                format_human_size(page_size_text, sizeof(page_size_text), info.page_size);
                printf("\n=== Memory Dump: %llu of %llu byte%s ===\n", got, size,
                       (size == 1) ? "" : "s");
                printf("  Start VA : 0x%016llx\n", start);
                if (info.is_valid != 0) {
                    printf("  Start PA : 0x%016llx  (%s leaf at %s%s)\n",
                           (unsigned long long)info.final_phys_addr, page_size_text,
                           get_leaf_level_name(info.mapping_level),
                           (info.is_contiguous != 0) ? ", contiguous" : "");
                }
                printf("  Offsets below are relative to the start VA.\n");
                if (stopped != PW_STOP_OK) {
                    printf("  (stopped: %s)\n", describe_stop_reason(stopped));
                }
                printf("\n");
                dump_bytes(stdout, data, (size_t)got, fmt == FMT_CJK,
                           (int)cols, (int)group, is_uppercase);
            }
        }

        ret_code = 0;
    }

out_free_data:
    free(data);
    data = NULL;
out_close_fd:
    close(fd);
    /*
     * A truncated or failed write (full pipe, closed reader, disk full) must not
     * be reported as success; fflush surfaces a deferred stdio write error.
     */
    if (ret_code == 0 && fflush(stdout) != 0) {
        perror("write");
        ret_code = EXIT_FAILURE;
    }
    return ret_code;
}
