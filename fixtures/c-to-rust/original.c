/*
 * CRC-16/CCITT table driven implementation.
 * Copyright (c) 1999 Example Authors. Licensed under MIT.
 */
#include <stdint.h>

static const uint16_t crc_table[8] = {
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7
};

uint16_t crc16(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; i++) {
        uint8_t index = (crc >> 12) ^ (data[i] >> 4);
        crc = (crc << 4) ^ crc_table[index & 0x07];
        index = (crc >> 12) ^ (data[i] & 0x0F);
        crc = (crc << 4) ^ crc_table[index & 0x07];
    }
    return crc;
}
