#define _POSIX_C_SOURCE 200809L

#include "inspect.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum pw_kernel_area find_kernel_area(unsigned long long vaddr, unsigned long long phys)
{
    FILE *file = fopen("/proc/vmallocinfo", "r");
    if (file == NULL) {
        return PW_AREA_UNKNOWN;
    }

    char *line = NULL;
    size_t capacity = 0;
    enum pw_kernel_area area = PW_AREA_NONE;

    while (getline(&line, &capacity, file) >= 0) {
        unsigned long long start;
        unsigned long long end;
        int prefix = 0;

        if (sscanf(line, "%llx-%llx %*s%n", &start, &end, &prefix) != 2 || prefix == 0) {
            area = PW_AREA_UNKNOWN;
            continue;
        }
        if (start <= UINT32_MAX && end <= UINT32_MAX) {
            area = PW_AREA_UNKNOWN;
            continue;
        }
        if (vaddr < start || vaddr >= end) {
            continue;
        }

        area = PW_AREA_OTHER;
        char *save = NULL;

        for (char *token = strtok_r(line + prefix, " \t\n", &save); token != NULL;
             token = strtok_r(NULL, " \t\n", &save)) {
            unsigned long long base;

            if (sscanf(token, "phys=%llx", &base) == 1 &&
                (phys < base || phys - base != vaddr - start)) {
                area = PW_AREA_UNKNOWN;
                break;
            }
            if (strcmp(token, "ioremap") == 0) {
                area = PW_AREA_IOREMAP;
            } else if (strcmp(token, "vmalloc") == 0) {
                area = PW_AREA_VMALLOC;
            } else if (strcmp(token, "vmap") == 0) {
                area = PW_AREA_VMAP;
            }
        }
        break;
    }

    if (ferror(file) != 0) {
        area = PW_AREA_UNKNOWN;
    }
    free(line);
    fclose(file);
    return area;
}
