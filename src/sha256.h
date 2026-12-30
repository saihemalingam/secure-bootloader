/**
 * @file sha256.h
 * @brief SHA-256 (FIPS 180-4) — compact original implementation.
 *
 * Written from the FIPS 180-4 specification for this portfolio project.
 * On production targets this would typically be replaced by the MCU
 * vendor's hardware-accelerated / certified implementation behind the
 * same interface.
 */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN (32U)
#define SHA256_BLOCK_LEN  (64U)

typedef struct {
    uint32_t state[8];
    uint64_t bit_length;
    uint8_t  block[SHA256_BLOCK_LEN];
    size_t   block_len;
} sha256_ctx_t;

void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t length);
void sha256_final(sha256_ctx_t *ctx, uint8_t digest[SHA256_DIGEST_LEN]);

/** One-shot convenience wrapper. */
void sha256_compute(const uint8_t *data, size_t length,
                    uint8_t digest[SHA256_DIGEST_LEN]);

#endif /* SHA256_H */
