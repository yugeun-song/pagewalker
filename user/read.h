#ifndef USER_READ_H
#define USER_READ_H

#include "../include/pagewalker_common.h"

/* Parse a size argument (decimal by default; 0x/0b prefix; K/M/G suffix). */
int parse_size(unsigned long long *mut_out, const char *text_nullable);

/* Parse a virtual address (hex, with or without a 0x prefix). */
int parse_vaddr(unsigned long long *mut_out, const char *text_nullable);

/* Human string for a PW_STOP_* early-termination code. */
const char *describe_stop_reason(unsigned int code);

int pagewalker_ioctl(int fd, unsigned long command, void *mut_request);
int is_valid_walk_reply(const struct pagewalker_result *info, unsigned long long vaddr);
int is_valid_inspect_reply(const struct pagewalker_inspect_request *reply, unsigned int pid,
                           unsigned int flags, unsigned long long vaddr);

/*
 * Drive command 2 to copy `size` bytes starting at `start` into `mut_buf_nullable`,
 * looping over the kernel's PW_READ_MAX per-call ceiling. The walk of the first
 * address is captured in *mut_info. A short return stops the loop; *mut_stopped
 * carries the PW_STOP_* code and *mut_got the number of bytes copied. Returns 0
 * or a negative errno. On error *mut_got is zero and the buffer must be discarded.
 */
int do_read(unsigned char *mut_buf_nullable, unsigned long long *mut_got,
            unsigned int *mut_stopped, struct pagewalker_result *mut_info, int fd,
            int is_kernel, int is_mmio_allowed, unsigned int pid, unsigned long long start,
            unsigned long long size);

#endif /* USER_READ_H */
