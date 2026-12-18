#ifndef USER_SELFTEST_VM_H
#define USER_SELFTEST_VM_H

#include <stddef.h>

int run_walk_matrix(int fd, size_t page_size);
int run_sparse_walks(int fd, size_t page_size);
int run_thp_test(int fd, size_t page_size);
int run_read_limits(int fd, size_t page_size);
int run_session_errors(int fd, size_t page_size);
int run_multiplexing(void);
int run_mapping_race(int fd, size_t page_size);
int run_parallel_walks(int fd, size_t page_size);
int run_kernel_fixtures(int fd);

#endif /* USER_SELFTEST_VM_H */
