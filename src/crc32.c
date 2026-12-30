#include "crc32.h"

static uint32_t s_table[256];
static int s_table_ready = 0;

static void build_table(void)
{
    uint32_t n = 0U;
    int k = 0;

    for (n = 0U; n < 256U; n++) {
        uint32_t c = n;
        for (k = 0; k < 8; k++) {
            c = ((c & 1U) != 0U) ? (0xEDB88320UL ^ (c >> 1U)) : (c >> 1U);
        }
        s_table[n] = c;
    }
    s_table_ready = 1;
}

uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t length)
{
    size_t i = 0U;

    if (s_table_ready == 0) {
        build_table();
    }
    if (data != NULL) {
        for (i = 0U; i < length; i++) {
            crc = s_table[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U);
        }
    }
    return crc;
}

uint32_t crc32_compute(const uint8_t *data, size_t length)
{
    return crc32_update(0xFFFFFFFFUL, data, length) ^ 0xFFFFFFFFUL;
}
