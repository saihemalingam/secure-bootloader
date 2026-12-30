/**
 * @file crc32.h
 * @brief CRC-32 (IEEE 802.3, poly 0xEDB88320 reflected) — table-driven.
 * Personal portfolio project; original code, no employer material.
 */
#ifndef CRC32_H
#define CRC32_H

#include <stddef.h>
#include <stdint.h>

/** One-shot CRC32. Check value: crc32("123456789", 9) == 0xCBF43926. */
uint32_t crc32_compute(const uint8_t *data, size_t length);

/** Incremental update; seed with 0xFFFFFFFF, final-xor with 0xFFFFFFFF. */
uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t length);

#endif /* CRC32_H */
