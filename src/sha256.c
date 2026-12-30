#include "sha256.h"

#include <string.h>

/* Round constants: fractional parts of cube roots of first 64 primes. */
static const uint32_t k_round[64] = {
    0x428A2F98UL, 0x71374491UL, 0xB5C0FBCFUL, 0xE9B5DBA5UL,
    0x3956C25BUL, 0x59F111F1UL, 0x923F82A4UL, 0xAB1C5ED5UL,
    0xD807AA98UL, 0x12835B01UL, 0x243185BEUL, 0x550C7DC3UL,
    0x72BE5D74UL, 0x80DEB1FEUL, 0x9BDC06A7UL, 0xC19BF174UL,
    0xE49B69C1UL, 0xEFBE4786UL, 0x0FC19DC6UL, 0x240CA1CCUL,
    0x2DE92C6FUL, 0x4A7484AAUL, 0x5CB0A9DCUL, 0x76F988DAUL,
    0x983E5152UL, 0xA831C66DUL, 0xB00327C8UL, 0xBF597FC7UL,
    0xC6E00BF3UL, 0xD5A79147UL, 0x06CA6351UL, 0x14292967UL,
    0x27B70A85UL, 0x2E1B2138UL, 0x4D2C6DFCUL, 0x53380D13UL,
    0x650A7354UL, 0x766A0ABBUL, 0x81C2C92EUL, 0x92722C85UL,
    0xA2BFE8A1UL, 0xA81A664BUL, 0xC24B8B70UL, 0xC76C51A3UL,
    0xD192E819UL, 0xD6990624UL, 0xF40E3585UL, 0x106AA070UL,
    0x19A4C116UL, 0x1E376C08UL, 0x2748774CUL, 0x34B0BCB5UL,
    0x391C0CB3UL, 0x4ED8AA4AUL, 0x5B9CCA4FUL, 0x682E6FF3UL,
    0x748F82EEUL, 0x78A5636FUL, 0x84C87814UL, 0x8CC70208UL,
    0x90BEFFFAUL, 0xA4506CEBUL, 0xBEF9A3F7UL, 0xC67178F2UL
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32U - (n))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTR((x), 2U) ^ ROTR((x), 13U) ^ ROTR((x), 22U))
#define EP1(x) (ROTR((x), 6U) ^ ROTR((x), 11U) ^ ROTR((x), 25U))
#define SIG0(x) (ROTR((x), 7U) ^ ROTR((x), 18U) ^ ((x) >> 3U))
#define SIG1(x) (ROTR((x), 17U) ^ ROTR((x), 19U) ^ ((x) >> 10U))

static void transform(sha256_ctx_t *ctx, const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i = 0U;

    for (i = 0U; i < 16U; i++) {
        w[i] = ((uint32_t)block[i * 4U] << 24U) |
               ((uint32_t)block[(i * 4U) + 1U] << 16U) |
               ((uint32_t)block[(i * 4U) + 2U] << 8U) |
               (uint32_t)block[(i * 4U) + 3U];
    }
    for (i = 16U; i < 64U; i++) {
        w[i] = SIG1(w[i - 2U]) + w[i - 7U] + SIG0(w[i - 15U]) + w[i - 16U];
    }

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2];
    d = ctx->state[3]; e = ctx->state[4]; f = ctx->state[5];
    g = ctx->state[6]; h = ctx->state[7];

    for (i = 0U; i < 64U; i++) {
        uint32_t t1 = h + EP1(e) + CH(e, f, g) + k_round[i] + w[i];
        uint32_t t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c;
    ctx->state[3] += d; ctx->state[4] += e; ctx->state[5] += f;
    ctx->state[6] += g; ctx->state[7] += h;
}

void sha256_init(sha256_ctx_t *ctx)
{
    if (ctx != NULL) {
        /* Initial hash values: fractional parts of square roots of
         * the first 8 primes. */
        ctx->state[0] = 0x6A09E667UL; ctx->state[1] = 0xBB67AE85UL;
        ctx->state[2] = 0x3C6EF372UL; ctx->state[3] = 0xA54FF53AUL;
        ctx->state[4] = 0x510E527FUL; ctx->state[5] = 0x9B05688CUL;
        ctx->state[6] = 0x1F83D9ABUL; ctx->state[7] = 0x5BE0CD19UL;
        ctx->bit_length = 0U;
        ctx->block_len = 0U;
        (void)memset(ctx->block, 0, sizeof(ctx->block));
    }
}

void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t length)
{
    size_t i = 0U;

    if ((ctx != NULL) && (data != NULL)) {
        for (i = 0U; i < length; i++) {
            ctx->block[ctx->block_len] = data[i];
            ctx->block_len++;
            if (ctx->block_len == SHA256_BLOCK_LEN) {
                transform(ctx, ctx->block);
                ctx->bit_length += 512U;
                ctx->block_len = 0U;
            }
        }
    }
}

void sha256_final(sha256_ctx_t *ctx, uint8_t digest[SHA256_DIGEST_LEN])
{
    size_t i = 0U;

    if ((ctx != NULL) && (digest != NULL)) {
        i = ctx->block_len;

        /* Pad: 0x80 then zeros, leaving 8 bytes for the bit length. */
        if (ctx->block_len < 56U) {
            ctx->block[i] = 0x80U;
            i++;
            while (i < 56U) {
                ctx->block[i] = 0x00U;
                i++;
            }
        } else {
            ctx->block[i] = 0x80U;
            i++;
            while (i < SHA256_BLOCK_LEN) {
                ctx->block[i] = 0x00U;
                i++;
            }
            transform(ctx, ctx->block);
            (void)memset(ctx->block, 0, 56U);
        }

        ctx->bit_length += (uint64_t)ctx->block_len * 8U;
        ctx->block[63] = (uint8_t)(ctx->bit_length);
        ctx->block[62] = (uint8_t)(ctx->bit_length >> 8U);
        ctx->block[61] = (uint8_t)(ctx->bit_length >> 16U);
        ctx->block[60] = (uint8_t)(ctx->bit_length >> 24U);
        ctx->block[59] = (uint8_t)(ctx->bit_length >> 32U);
        ctx->block[58] = (uint8_t)(ctx->bit_length >> 40U);
        ctx->block[57] = (uint8_t)(ctx->bit_length >> 48U);
        ctx->block[56] = (uint8_t)(ctx->bit_length >> 56U);
        transform(ctx, ctx->block);

        for (i = 0U; i < 8U; i++) {
            digest[(i * 4U)]      = (uint8_t)(ctx->state[i] >> 24U);
            digest[(i * 4U) + 1U] = (uint8_t)(ctx->state[i] >> 16U);
            digest[(i * 4U) + 2U] = (uint8_t)(ctx->state[i] >> 8U);
            digest[(i * 4U) + 3U] = (uint8_t)(ctx->state[i]);
        }
    }
}

void sha256_compute(const uint8_t *data, size_t length,
                    uint8_t digest[SHA256_DIGEST_LEN])
{
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, length);
    sha256_final(&ctx, digest);
}
