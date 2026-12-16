#ifndef P521_FUZZ_GO_H
#define P521_FUZZ_GO_H

#include "../../include/p521.h"

/* Single-threaded harness oracle: -1 only when P521_FUZZ_GO is unset,
 * otherwise 0 for cryptographic rejection and 1 for success. Configured
 * process/protocol failures are fatal, never a disabled-oracle fallback. */
void fz_go_init(void);
void fz_go_cleanup(void);
int fz_go_expand(unsigned char *out, size_t outlen, const char *tag,
                 const p521_hash_part *parts, size_t count);
int fz_go_schnorr_sign(unsigned char out132[132], const unsigned char secret66[66],
                      const unsigned char *msg, size_t len,
                      const unsigned char aux32[32]);
int fz_go_schnorr_verify(const unsigned char public66[66], const unsigned char *msg,
                        size_t len, const unsigned char sig132[132]);
int fz_go_hd(unsigned char out197[197], const unsigned char *seed, size_t seedlen,
             const uint32_t *path, size_t count, unsigned char neuter_at);

#endif
