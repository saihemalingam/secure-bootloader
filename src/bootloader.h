/**
 * @file bootloader.h
 * @brief Dual-bank secure bootloader model with trial boot + rollback.
 *
 * Personal portfolio project by Sai Hema Lingam. Original code; no
 * employer code or confidential material. Flash is modeled with RAM
 * buffers so the logic is host-testable; on target, the bank storage
 * would sit behind a flash HAL.
 *
 * Update flow:
 *   stage image into inactive bank -> verify CRC32 + SHA-256 ->
 *   mark pending -> reboot boots pending bank as a trial ->
 *   application confirms (healthy) or trial attempts run out ->
 *   automatic rollback to the previously confirmed bank.
 */
#ifndef BOOTLOADER_H
#define BOOTLOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sha256.h"

#define BL_BANK_COUNT        (2U)
#define BL_BANK_CAPACITY     (4096U)
#define BL_IMAGE_MAGIC       (0xB00710ADUL)
#define BL_MAX_TRIAL_BOOTS   (3U)

typedef enum {
    BL_OK = 0,
    BL_ERR_NULL,
    BL_ERR_TOO_LARGE,
    BL_ERR_BAD_MAGIC,
    BL_ERR_CRC_MISMATCH,
    BL_ERR_HASH_MISMATCH,
    BL_ERR_NO_VALID_IMAGE,
    BL_ERR_BAD_STATE,
    BL_ERR_VERSION_ROLLBACK
} bl_status_t;

/** Bootloader state machine states. */
typedef enum {
    BL_STATE_IDLE = 0,     /* running confirmed image */
    BL_STATE_RECEIVING,    /* staging an update image */
    BL_STATE_VERIFYING,    /* checking CRC32 + SHA-256 */
    BL_STATE_PENDING,      /* verified update awaits trial boot */
    BL_STATE_TRIAL,        /* trial-booting the new image */
    BL_STATE_CONFIRMED,    /* trial image confirmed healthy */
    BL_STATE_ROLLBACK,     /* trial failed; reverting to old bank */
    BL_STATE_ERROR
} bl_state_t;

typedef enum {
    BL_BANK_EMPTY = 0,
    BL_BANK_VALID,         /* verified image present */
    BL_BANK_PENDING,       /* verified, awaiting trial boot */
    BL_BANK_TRIAL,         /* currently trial-booting */
    BL_BANK_CONFIRMED,     /* known-good active image */
    BL_BANK_INVALID        /* failed verification / rolled back */
} bl_bank_state_t;

/** Image header prepended to the payload in each bank. */
typedef struct {
    uint32_t magic;                          /* BL_IMAGE_MAGIC */
    uint32_t version;                        /* monotonic, anti-rollback */
    uint32_t payload_length;
    uint32_t payload_crc32;
    uint8_t  payload_sha256[SHA256_DIGEST_LEN];
    uint32_t entry_offset;                   /* entry point within payload */
} bl_image_header_t;

typedef struct {
    uint8_t         storage[BL_BANK_CAPACITY];  /* header + payload */
    bl_bank_state_t state;
    uint32_t        version;
    uint8_t         trial_attempts;
} bl_bank_t;

typedef struct {
    bl_bank_t  banks[BL_BANK_COUNT];
    bl_state_t state;
    int        active_bank;     /* confirmed bank index, -1 if none */
    int        pending_bank;    /* pending/trial bank index, -1 if none */
} bootloader_t;

/** Build a signed-style image (header + payload) into a caller buffer. */
bl_status_t bl_build_image(uint32_t version,
                           const uint8_t *payload, size_t payload_length,
                           uint8_t *out_image, size_t out_capacity,
                           size_t *out_length);

void        bl_init(bootloader_t *bl);

/** Verify an image buffer (magic, length, CRC32, SHA-256). */
bl_status_t bl_verify_image(const uint8_t *image, size_t image_length,
                            bl_image_header_t *out_header);

/**
 * Stage an update image into the inactive bank and mark it pending.
 * Rejects images older than the confirmed version (anti-rollback).
 */
bl_status_t bl_stage_update(bootloader_t *bl,
                            const uint8_t *image, size_t image_length);

/**
 * Decide which bank to boot. A pending bank is trial-booted (attempts
 * counted); after BL_MAX_TRIAL_BOOTS unconfirmed trials the bootloader
 * rolls back to the confirmed bank. Returns bank index or -1.
 */
int         bl_select_boot_bank(bootloader_t *bl);

/** Application calls this once the trial image proves healthy. */
bl_status_t bl_confirm_trial(bootloader_t *bl);

/** Force rollback of a pending/trial image. */
bl_status_t bl_rollback(bootloader_t *bl);

const char *bl_state_name(bl_state_t state);

#endif /* BOOTLOADER_H */
