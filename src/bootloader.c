#include "bootloader.h"

#include <string.h>

#include "crc32.h"

bl_status_t bl_build_image(uint32_t version,
                           const uint8_t *payload, size_t payload_length,
                           uint8_t *out_image, size_t out_capacity,
                           size_t *out_length)
{
    bl_status_t status = BL_OK;
    bl_image_header_t header;

    if ((payload == NULL) || (out_image == NULL) || (out_length == NULL)) {
        status = BL_ERR_NULL;
    } else if (out_capacity < (sizeof(header) + payload_length)) {
        status = BL_ERR_TOO_LARGE;
    } else {
        (void)memset(&header, 0, sizeof(header));
        header.magic = BL_IMAGE_MAGIC;
        header.version = version;
        header.payload_length = (uint32_t)payload_length;
        header.payload_crc32 = crc32_compute(payload, payload_length);
        sha256_compute(payload, payload_length, header.payload_sha256);
        header.entry_offset = 0U;

        (void)memcpy(out_image, &header, sizeof(header));
        (void)memcpy(&out_image[sizeof(header)], payload, payload_length);
        *out_length = sizeof(header) + payload_length;
    }
    return status;
}

void bl_init(bootloader_t *bl)
{
    if (bl != NULL) {
        (void)memset(bl, 0, sizeof(*bl));
        bl->state = BL_STATE_IDLE;
        bl->active_bank = -1;
        bl->pending_bank = -1;
    }
}

bl_status_t bl_verify_image(const uint8_t *image, size_t image_length,
                            bl_image_header_t *out_header)
{
    bl_status_t status = BL_OK;
    bl_image_header_t header;
    const uint8_t *payload = NULL;
    uint8_t digest[SHA256_DIGEST_LEN];

    if (image == NULL) {
        status = BL_ERR_NULL;
    } else if (image_length < sizeof(header)) {
        status = BL_ERR_TOO_LARGE;
    } else {
        (void)memcpy(&header, image, sizeof(header));
        payload = &image[sizeof(header)];

        if (header.magic != BL_IMAGE_MAGIC) {
            status = BL_ERR_BAD_MAGIC;
        } else if ((size_t)header.payload_length >
                   (image_length - sizeof(header))) {
            status = BL_ERR_TOO_LARGE;
        } else if (crc32_compute(payload, header.payload_length) !=
                   header.payload_crc32) {
            status = BL_ERR_CRC_MISMATCH;
        } else {
            sha256_compute(payload, header.payload_length, digest);
            if (memcmp(digest, header.payload_sha256,
                       SHA256_DIGEST_LEN) != 0) {
                status = BL_ERR_HASH_MISMATCH;
            } else if (out_header != NULL) {
                *out_header = header;
            }
        }
    }
    return status;
}

bl_status_t bl_stage_update(bootloader_t *bl,
                            const uint8_t *image, size_t image_length)
{
    bl_status_t status = BL_OK;
    bl_image_header_t header;
    int target = 0;

    if ((bl == NULL) || (image == NULL)) {
        status = BL_ERR_NULL;
    } else if (image_length > BL_BANK_CAPACITY) {
        status = BL_ERR_TOO_LARGE;
    } else if ((bl->state == BL_STATE_PENDING) ||
               (bl->state == BL_STATE_TRIAL)) {
        status = BL_ERR_BAD_STATE;  /* resolve current update first */
    } else {
        bl->state = BL_STATE_RECEIVING;
        target = (bl->active_bank == 0) ? 1 : 0;

        (void)memcpy(bl->banks[target].storage, image, image_length);

        bl->state = BL_STATE_VERIFYING;
        status = bl_verify_image(bl->banks[target].storage, image_length,
                                 &header);
        if (status != BL_OK) {
            bl->banks[target].state = BL_BANK_INVALID;
            bl->state = BL_STATE_ERROR;
        } else if ((bl->active_bank >= 0) &&
                   (header.version <
                    bl->banks[bl->active_bank].version)) {
            /* Anti-rollback: never stage an older version. */
            bl->banks[target].state = BL_BANK_INVALID;
            bl->state = BL_STATE_ERROR;
            status = BL_ERR_VERSION_ROLLBACK;
        } else {
            bl->banks[target].state = BL_BANK_PENDING;
            bl->banks[target].version = header.version;
            bl->banks[target].trial_attempts = 0U;
            bl->pending_bank = target;
            bl->state = BL_STATE_PENDING;
        }
    }
    return status;
}

int bl_select_boot_bank(bootloader_t *bl)
{
    int selected = -1;

    if (bl != NULL) {
        if ((bl->pending_bank >= 0) &&
            ((bl->banks[bl->pending_bank].state == BL_BANK_PENDING) ||
             (bl->banks[bl->pending_bank].state == BL_BANK_TRIAL))) {
            bl_bank_t *bank = &bl->banks[bl->pending_bank];

            if (bank->trial_attempts >= BL_MAX_TRIAL_BOOTS) {
                /* Trial never confirmed: roll back. */
                (void)bl_rollback(bl);
                selected = bl->active_bank;
            } else {
                bank->state = BL_BANK_TRIAL;
                bank->trial_attempts++;
                bl->state = BL_STATE_TRIAL;
                selected = bl->pending_bank;
            }
        } else {
            selected = bl->active_bank;
            if (selected >= 0) {
                bl->state = BL_STATE_IDLE;
            }
        }
    }
    return selected;
}

bl_status_t bl_confirm_trial(bootloader_t *bl)
{
    bl_status_t status = BL_OK;

    if (bl == NULL) {
        status = BL_ERR_NULL;
    } else if ((bl->pending_bank < 0) ||
               (bl->banks[bl->pending_bank].state != BL_BANK_TRIAL)) {
        status = BL_ERR_BAD_STATE;
    } else {
        if (bl->active_bank >= 0) {
            bl->banks[bl->active_bank].state = BL_BANK_VALID;
        }
        bl->banks[bl->pending_bank].state = BL_BANK_CONFIRMED;
        bl->banks[bl->pending_bank].trial_attempts = 0U;
        bl->active_bank = bl->pending_bank;
        bl->pending_bank = -1;
        bl->state = BL_STATE_CONFIRMED;
    }
    return status;
}

bl_status_t bl_rollback(bootloader_t *bl)
{
    bl_status_t status = BL_OK;

    if (bl == NULL) {
        status = BL_ERR_NULL;
    } else if (bl->pending_bank < 0) {
        status = BL_ERR_BAD_STATE;
    } else {
        bl->banks[bl->pending_bank].state = BL_BANK_INVALID;
        bl->banks[bl->pending_bank].trial_attempts = 0U;
        bl->pending_bank = -1;
        bl->state = BL_STATE_ROLLBACK;
    }
    return status;
}

const char *bl_state_name(bl_state_t state)
{
    const char *name = "UNKNOWN";

    switch (state) {
    case BL_STATE_IDLE:      name = "IDLE";      break;
    case BL_STATE_RECEIVING: name = "RECEIVING"; break;
    case BL_STATE_VERIFYING: name = "VERIFYING"; break;
    case BL_STATE_PENDING:   name = "PENDING";   break;
    case BL_STATE_TRIAL:     name = "TRIAL";     break;
    case BL_STATE_CONFIRMED: name = "CONFIRMED"; break;
    case BL_STATE_ROLLBACK:  name = "ROLLBACK";  break;
    case BL_STATE_ERROR:     name = "ERROR";     break;
    default:                 name = "UNKNOWN";   break;
    }
    return name;
}
