//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
#include "lfnedap.h"
#include "crc16.h"
#include "parity.h"

#define NEDAP_FIXED_0 0x71
#define NEDAP_FIXED_1 0x40

static uint8_t nedap_parity(const uint8_t data[8]) {
    uint8_t ret = data[7] & 0xfe;
    unsigned i;

    for (i = 0; i < 7; i++) {
        ret ^= data[i];
    }
    return evenparity32(ret);
}

bool nedap_generate(uint8_t subtype, uint16_t customer_code, uint32_t card_number, bool long_format, uint8_t *data) {
    static const uint8_t translate_table[10] = {8, 2, 1, 12, 4, 5, 10, 13, 0, 9};
    bool six_digits = ((subtype >= 8) && (subtype <= 11));
    bool ret = ((data != NULL) && (subtype <= 15) && (customer_code <= (six_digits ? 0xff : 0xfff)) && (card_number <= (six_digits ? 999999 : 99999)));
    uint8_t buffer[7], i, tmp, carry = 0, id0, id1, id2, idxC0 = 0, idxC1, idxC2, idxC3, idxC4, idxC5;
    uint16_t checksum;
    uint8_t r0 = 0;
    uint8_t r1 = (uint8_t)((card_number % 100000) / 10000);
    uint8_t r2 = (uint8_t)((card_number % 10000) / 1000);
    uint8_t r3 = (uint8_t)((card_number % 1000) / 100);
    uint8_t r4 = (uint8_t)((card_number % 100) / 10);
    uint8_t r5 = (uint8_t)(card_number % 10);

    if (ret) {
        // first part
        idxC1 = (r1 + (customer_code & 7) + 7) % 10;
        if (six_digits) {
            r0 = (uint8_t)(card_number / 100000);
            idxC0 = (r0 + (customer_code & 7) + 7) % 10;
            idxC1 = (idxC0 + 1 + r1) % 10;
        }
        idxC2 = (idxC1 + 1 + r2) % 10;
        idxC3 = (idxC2 + 1 + r3) % 10;
        idxC4 = (idxC3 + 1 + r4) % 10;
        idxC5 = (idxC4 + 1 + r5) % 10;

        buffer[0] = 0xc0 | subtype;
        // Six-digit formats use an 8-bit customer code and one extra digit symbol.
        buffer[1] = six_digits ? (customer_code & 0xf0) | translate_table[idxC0] : customer_code >> 4;
        buffer[2] = ((customer_code & 0x0f) << 4) | translate_table[idxC1];
        buffer[3] = (translate_table[idxC2] << 4) | translate_table[idxC3];
        buffer[4] = (translate_table[idxC4] << 4) | translate_table[idxC5];

        // checksum
        init_table(CRC_XMODEM);
        checksum = crc16_xmodem(buffer, 5);

        buffer[6] = ((checksum & 0x000f) << 4) | (buffer[4] & 0x0f);
        buffer[5] = (checksum & 0x00f0) | ((buffer[4] & 0xf0) >> 4);
        buffer[4] = ((checksum & 0x0f00) >> 4) | (buffer[3] & 0x0f);
        buffer[3] = ((checksum & 0xf000) >> 8) | ((buffer[3] & 0xf0) >> 4);

        // carry calc
        for (i = 0; i < sizeof(buffer); i++) {
            tmp = buffer[sizeof(buffer) - 1 - i];
            data[7 - i] = ((tmp & 0x7f) << 1) | carry;
            carry = (tmp & 0x80) >> 7;
        }
        data[0] = 0xfe | carry;
        data[7] |= nedap_parity(data);

        // second part
        if (long_format) {
            id0 = (r0 << 4) | r1;
            id1 = (r2 << 4) | r3;
            id2 = (r4 << 4) | r5;
            buffer[0] = id2;
            buffer[1] = id1;
            buffer[2] = id0;
            buffer[3] = NEDAP_FIXED_0;
            buffer[4] = NEDAP_FIXED_1;
            checksum = crc16_xmodem(buffer, 5);

            data[8] = (id2 >> 1);
            data[9] = ((id2 & 0x01) << 7) | (id1 >> 2);
            data[10] = ((id1 & 0x03) << 6) | (id0 >> 3);
            data[11] = ((id0 & 0x07) << 5) | (NEDAP_FIXED_0 >> 4);
            data[12] = ((NEDAP_FIXED_0 & 0x0f) << 4) | (NEDAP_FIXED_1 >> 5);
            data[13] = ((NEDAP_FIXED_1 & 0x1f) << 3) | (checksum >> 15);
            data[14] = ((checksum >> 7) & 0xfc) | ((checksum >> 8) & 1);
            data[15] = checksum & 0xff;
        }
    }
    return ret;
}
