#ifndef P521_UTIL_IMPL_H
#define P521_UTIL_IMPL_H

/* Volatile stores prevent dead-store elimination of explicit workspace wipes.
 * This does not promise to erase compiler-created register/spill copies. */
static void p521_memclear(void *memory, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)memory;
    while (len != 0) {
        *p++ = 0;
        --len;
    }
}

#endif
