/* Host unit tests: CRC32, SHA-256 known vectors, bootloader flows. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "bootloader.h"
#include "crc32.h"
#include "sha256.h"

static int g_checks = 0;
#define CHECK(cond) do { g_checks++; assert(cond); } while (0)

static void test_crc32(void)
{
    const uint8_t *check = (const uint8_t *)"123456789";
    uint32_t crc = 0U;

    CHECK(crc32_compute(check, 9U) == 0xCBF43926UL);
    CHECK(crc32_compute((const uint8_t *)"", 0U) == 0U);

    /* Incremental must match one-shot. */
    crc = crc32_update(0xFFFFFFFFUL, check, 4U);
    crc = crc32_update(crc, &check[4], 5U) ^ 0xFFFFFFFFUL;
    CHECK(crc == 0xCBF43926UL);
}

static void test_sha256(void)
{
    /* FIPS 180-4 example: SHA-256("abc"). */
    static const uint8_t expected_abc[SHA256_DIGEST_LEN] = {
        0xBAU, 0x78U, 0x16U, 0xBFU, 0x8FU, 0x01U, 0xCFU, 0xEAU,
        0x41U, 0x41U, 0x40U, 0xDEU, 0x5DU, 0xAEU, 0x22U, 0x23U,
        0xB0U, 0x03U, 0x61U, 0xA3U, 0x96U, 0x17U, 0x7AU, 0x9CU,
        0xB4U, 0x10U, 0xFFU, 0x61U, 0xF2U, 0x00U, 0x15U, 0xADU
    };
    /* SHA-256 of the empty string. */
    static const uint8_t expected_empty[SHA256_DIGEST_LEN] = {
        0xE3U, 0xB0U, 0xC4U, 0x42U, 0x98U, 0xFCU, 0x1CU, 0x14U,
        0x9AU, 0xFBU, 0xF4U, 0xC8U, 0x99U, 0x6FU, 0xB9U, 0x24U,
        0x27U, 0xAEU, 0x41U, 0xE4U, 0x64U, 0x9BU, 0x93U, 0x4CU,
        0xA4U, 0x95U, 0x99U, 0x1BU, 0x78U, 0x52U, 0xB8U, 0x55U
    };
    uint8_t digest[SHA256_DIGEST_LEN];
    sha256_ctx_t ctx;
    uint8_t long_msg[200];
    uint8_t digest2[SHA256_DIGEST_LEN];
    size_t i = 0U;

    sha256_compute((const uint8_t *)"abc", 3U, digest);
    CHECK(memcmp(digest, expected_abc, SHA256_DIGEST_LEN) == 0);

    sha256_compute((const uint8_t *)"", 0U, digest);
    CHECK(memcmp(digest, expected_empty, SHA256_DIGEST_LEN) == 0);

    /* Streaming in odd-sized chunks must match one-shot (multi-block). */
    for (i = 0U; i < sizeof(long_msg); i++) {
        long_msg[i] = (uint8_t)(i & 0xFFU);
    }
    sha256_compute(long_msg, sizeof(long_msg), digest);
    sha256_init(&ctx);
    sha256_update(&ctx, long_msg, 1U);
    sha256_update(&ctx, &long_msg[1], 63U);
    sha256_update(&ctx, &long_msg[64], sizeof(long_msg) - 64U);
    sha256_final(&ctx, digest2);
    CHECK(memcmp(digest, digest2, SHA256_DIGEST_LEN) == 0);
}

static size_t make_image(uint32_t version, const char *payload,
                         uint8_t *image, size_t capacity)
{
    size_t length = 0U;
    bl_status_t status = bl_build_image(version,
                                        (const uint8_t *)payload,
                                        strlen(payload),
                                        image, capacity, &length);
    CHECK(status == BL_OK);
    return length;
}

static void test_update_confirm_flow(void)
{
    bootloader_t bl;
    uint8_t image[512];
    size_t length = 0U;
    int bank = -1;

    bl_init(&bl);
    CHECK(bl_select_boot_bank(&bl) == -1);  /* nothing installed yet */

    /* Factory image v1: stage, trial-boot, confirm. */
    length = make_image(1U, "firmware-v1", image, sizeof(image));
    CHECK(bl_stage_update(&bl, image, length) == BL_OK);
    CHECK(bl.state == BL_STATE_PENDING);
    bank = bl_select_boot_bank(&bl);
    CHECK(bank == 0);
    CHECK(bl.state == BL_STATE_TRIAL);
    CHECK(bl_confirm_trial(&bl) == BL_OK);
    CHECK(bl.active_bank == 0);
    CHECK(bl_select_boot_bank(&bl) == 0);

    /* Update to v2 in the other bank, confirm, becomes active. */
    length = make_image(2U, "firmware-v2-with-fixes", image, sizeof(image));
    CHECK(bl_stage_update(&bl, image, length) == BL_OK);
    CHECK(bl.pending_bank == 1);
    CHECK(bl_select_boot_bank(&bl) == 1);
    CHECK(bl_confirm_trial(&bl) == BL_OK);
    CHECK(bl.active_bank == 1);
    CHECK(bl.banks[1].version == 2U);
    CHECK(bl.banks[0].state == BL_BANK_VALID);  /* old image retained */
}

static void test_rollback_flow(void)
{
    bootloader_t bl;
    uint8_t image[512];
    size_t length = 0U;
    int i = 0;

    bl_init(&bl);
    length = make_image(1U, "stable-v1", image, sizeof(image));
    CHECK(bl_stage_update(&bl, image, length) == BL_OK);
    CHECK(bl_select_boot_bank(&bl) == 0);
    CHECK(bl_confirm_trial(&bl) == BL_OK);

    /* Broken v2 never confirms: after max trial boots, rollback. */
    length = make_image(2U, "broken-v2", image, sizeof(image));
    CHECK(bl_stage_update(&bl, image, length) == BL_OK);
    for (i = 0; i < (int)BL_MAX_TRIAL_BOOTS; i++) {
        CHECK(bl_select_boot_bank(&bl) == 1);  /* trial attempts */
    }
    CHECK(bl_select_boot_bank(&bl) == 0);      /* rolled back */
    CHECK(bl.state == BL_STATE_ROLLBACK);
    CHECK(bl.banks[1].state == BL_BANK_INVALID);
    CHECK(bl.active_bank == 0);
}

static void test_rejections(void)
{
    bootloader_t bl;
    uint8_t image[512];
    size_t length = 0U;
    bl_image_header_t header;

    bl_init(&bl);
    length = make_image(5U, "firmware-v5", image, sizeof(image));
    CHECK(bl_verify_image(image, length, &header) == BL_OK);
    CHECK(header.version == 5U);
    CHECK(bl_stage_update(&bl, image, length) == BL_OK);
    CHECK(bl_select_boot_bank(&bl) == 0);
    CHECK(bl_confirm_trial(&bl) == BL_OK);

    /* Corrupted payload byte -> CRC mismatch. */
    length = make_image(6U, "firmware-v6", image, sizeof(image));
    image[length - 1U] ^= 0xFFU;
    CHECK(bl_verify_image(image, length, NULL) == BL_ERR_CRC_MISMATCH);
    CHECK(bl_stage_update(&bl, image, length) == BL_ERR_CRC_MISMATCH);
    CHECK(bl.state == BL_STATE_ERROR);
    CHECK(bl.active_bank == 0);  /* still on v5 */

    /* Tampered hash with fixed CRC -> hash mismatch. */
    length = make_image(6U, "firmware-v6", image, sizeof(image));
    {
        bl_image_header_t tampered;
        (void)memcpy(&tampered, image, sizeof(tampered));
        tampered.payload_sha256[0] ^= 0xFFU;
        (void)memcpy(image, &tampered, sizeof(tampered));
    }
    CHECK(bl_verify_image(image, length, NULL) == BL_ERR_HASH_MISMATCH);

    /* Bad magic. */
    length = make_image(6U, "firmware-v6", image, sizeof(image));
    image[0] ^= 0xFFU;
    CHECK(bl_verify_image(image, length, NULL) == BL_ERR_BAD_MAGIC);

    /* Anti-rollback: v4 must not stage over confirmed v5. */
    length = make_image(4U, "old-v4", image, sizeof(image));
    CHECK(bl_stage_update(&bl, image, length)
          == BL_ERR_VERSION_ROLLBACK);
    CHECK(bl.active_bank == 0);
}

int main(void)
{
    test_crc32();
    test_sha256();
    test_update_confirm_flow();
    test_rollback_flow();
    test_rejections();
    (void)printf("secure-bootloader: all %d checks passed\n", g_checks);
    return 0;
}
