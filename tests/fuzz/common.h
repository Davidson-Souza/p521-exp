#ifndef P521_FUZZ_COMMON_H
#define P521_FUZZ_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include "backend.h"

#define FZ_MAX_INPUT 4096
#define FZ_CASES 14
#define FZ_MAX_BACKENDS 2

typedef struct {
    const unsigned char *data;
    size_t size, pos;
} fz_input;

typedef struct {
    const fz_backend *api;
    p521_context *ctx;
    p521_scratch *scratch;
} fz_instance;

unsigned int fz_u8(fz_input *input);
unsigned int fz_u16(fz_input *input);
uint32_t fz_u32(fz_input *input);
void fz_take(fz_input *input, unsigned char *output, size_t len);
const unsigned char *fz_rest(fz_input *input, size_t *len);
void fz_check(int condition, const char *file, int line, const char *expression);
#define FZ_CHECK(c) fz_check(!!(c), __FILE__, __LINE__, #c)
void fz_equal(const char *label, const void *a, const void *b, size_t len);
void fz_key(unsigned char key[66], int normalize);
void fz_profiles(unsigned int operation, unsigned int flags, fz_input *input,
                  fz_instance *backends, size_t count);

#endif
