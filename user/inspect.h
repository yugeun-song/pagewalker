#ifndef USER_INSPECT_H
#define USER_INSPECT_H

enum pw_kernel_area {
    PW_AREA_UNKNOWN,
    PW_AREA_NONE,
    PW_AREA_IOREMAP,
    PW_AREA_VMALLOC,
    PW_AREA_VMAP,
    PW_AREA_OTHER,
};

enum pw_kernel_area find_kernel_area(unsigned long long vaddr, unsigned long long phys);

#endif /* USER_INSPECT_H */
