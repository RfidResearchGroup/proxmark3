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
#ifndef LFNEDAP_H
#define LFNEDAP_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "commonutil.h"
#include "crc16.h"
#include "parity.h"
#include "pm3_cmd.h"

#define NEDAP_ID_FIXED_0 0x71
#define NEDAP_ID_FIXED_1 0x40

// XS RF profile. Durations are carrier cycles unless noted otherwise.
#define NEDAP_XS_CARRIER_US 8 // 125 kHz; one ADC sample per carrier cycle.
#define NEDAP_XS_ID_BIT_CYCLES 64 // Biphase inverted, public identity.
#define NEDAP_XS_PREAMBLE_BIT_CYCLES 128 // NRZ, MSB first, command 0x9a.
#define NEDAP_XS_DATA_BIT_CYCLES 32 // Manchester TX; biphase inverted RX.
#define NEDAP_XS_PREAMBLE_CYCLES (8 * NEDAP_XS_PREAMBLE_BIT_CYCLES)
#define NEDAP_XS_GAP_CYCLES 1424 // Full field after 9A, before prefix||Chall.
#define NEDAP_XS_DATA_CYCLES (72 * NEDAP_XS_DATA_BIT_CYCLES) // 8 prefix bits + 64 challenge bits.
#define NEDAP_XS_TX_CYCLES (NEDAP_XS_PREAMBLE_CYCLES + NEDAP_XS_GAP_CYCLES + NEDAP_XS_DATA_CYCLES)
#define NEDAP_XS_TX_TAIL_CYCLES 2 // Final full-field DMA words before switching back to RX.
#define NEDAP_XS_CAPTURE_SAMPLES 8192 // RX limit: 65.536 ms; stop earlier on a complete frame.
#define NEDAP_XS_TX_PHASE 45 // SSC start delay in 8 MHz ticks (5.625 us), not carrier cycles.
#define NEDAP_XS_ID_SAMPLES 8192 // Power-of-two DMA ring; one 128-bit RF/64 identity.

static inline uint8_t nedap_identity_parity(const uint8_t data[8]) {
    uint8_t ret = data[7] & 0xfe;
    unsigned i;

    for (i = 0; i < 7; i++) {
        ret ^= data[i];
    }
    ret = evenparity8(ret);
    return ret;
}

static inline uint16_t nedap_identity_unpack(const uint8_t data[8], uint8_t payload[5]) {
    uint8_t hi, lo;
    uint16_t ret;

    payload[0] = (data[0] << 7) | (data[1] >> 1);
    payload[1] = (data[1] << 7) | (data[2] >> 1);
    payload[2] = (data[2] << 7) | (data[3] >> 1);
    payload[3] = ((data[4] & 0x1e) << 3) | ((data[5] & 0x1e) >> 1);
    payload[4] = ((data[6] & 0x1e) << 3) | ((data[7] & 0x1e) >> 1);
    hi = (data[3] << 7) | ((data[4] & 0xe0) >> 1) | ((data[4] & 1) << 3) | (data[5] >> 5);
    lo = (data[5] << 7) | ((data[6] & 0xe0) >> 1) | ((data[6] & 1) << 3) | (data[7] >> 5);
    ret = ((uint16_t)hi << 8) | lo;
    return ret;
}

static inline uint16_t nedap_identity_unpack_ext(const uint8_t data[8], uint8_t payload[5]) {
    uint16_t ret;

    payload[0] = (data[0] << 1) | (data[1] >> 7);
    payload[1] = (data[1] << 2) | (data[2] >> 6);
    payload[2] = (data[2] << 3) | (data[3] >> 5);
    payload[3] = (data[3] << 4) | (data[4] >> 4);
    payload[4] = (data[4] << 5) | (data[5] >> 3);
    ret = ((data[5] & 1) << 15) | ((data[6] & 0xfc) << 7) | ((data[6] & 1) << 8) | data[7];
    return ret;
}

static inline bool nedap_identity_ext_zeros(const uint8_t data[8]) {
    bool ret = (((data[0] & 0x80) | (data[1] & 0x40) | (data[2] & 0x20) | (data[3] & 0x10) | (data[4] & 0x08) | (data[5] & 0x06) | (data[6] & 0x02)) == 0);

    return ret;
}

static inline void nedap_identity_generate(uint8_t subType, uint16_t customerCode, uint32_t id, bool isLong, uint8_t *data) { // 8 or 16
    static const uint8_t translateTable[10] = {8, 2, 1, 12, 4, 5, 10, 13, 0, 9};
    uint8_t buffer[7], i, tmp, carry = 0, id0, id1, id2, idxC0 = 0, idxC1, idxC2, idxC3, idxC4, idxC5;
    uint16_t checksum;
    uint8_t r0 = 0;
    uint8_t r1 = (uint8_t)((id % 100000) / 10000);
    uint8_t r2 = (uint8_t)((id % 10000) / 1000);
    uint8_t r3 = (uint8_t)((id % 1000) / 100);
    uint8_t r4 = (uint8_t)((id % 100) / 10);
    uint8_t r5 = (uint8_t)(id % 10);
    bool six_digits = (subType >= 8) && (subType <= 11);

    // first part
    idxC1 = (r1 + (customerCode & 7) + 7) % 10;
    if (six_digits) {
        r0 = (uint8_t)(id / 100000);
        idxC0 = (r0 + (customerCode & 7) + 7) % 10;
        idxC1 = (idxC0 + 1 + r1) % 10;
    }
    idxC2 = (idxC1 + 1 + r2) % 10;
    idxC3 = (idxC2 + 1 + r3) % 10;
    idxC4 = (idxC3 + 1 + r4) % 10;
    idxC5 = (idxC4 + 1 + r5) % 10;

    buffer[0] = 0xc0 | (subType & 0x0F);
    // Six-digit formats use an 8-bit customer code and one extra digit symbol.
    buffer[1] = six_digits ? (customerCode & 0xF0) | translateTable[idxC0] : (customerCode & 0x0FF0) >> 4;
    buffer[2] = ((customerCode & 0x000F) << 4) | translateTable[idxC1];
    buffer[3] = (translateTable[idxC2] << 4) | translateTable[idxC3];
    buffer[4] = (translateTable[idxC4] << 4) | translateTable[idxC5];

    // checksum
    init_table(CRC_XMODEM);
    checksum = crc16_xmodem(buffer, 5);

    buffer[6] = ((checksum & 0x000F) << 4) | (buffer[4] & 0x0F);
    buffer[5] = (checksum & 0x00F0) | ((buffer[4] & 0xF0) >> 4);
    buffer[4] = ((checksum & 0x0F00) >> 4) | (buffer[3] & 0x0F);
    buffer[3] = ((checksum & 0xF000) >> 8) | ((buffer[3] & 0xF0) >> 4);

    // carry calc
    for (i = 0; i < sizeof(buffer); i++) {
        tmp = buffer[sizeof(buffer) - 1 - i];
        data[7 - i] = ((tmp & 0x7F) << 1) | carry;
        carry = (tmp & 0x80) >> 7;
    }
    data[0] = 0xFE | carry;
    data[7] |= nedap_identity_parity(data);

    // second part
    if (isLong) {
        id0 = (r0 << 4) | r1;
        id1 = (r2 << 4) | r3;
        id2 = (r4 << 4) | r5;
        buffer[0] = id2;
        buffer[1] = id1;
        buffer[2] = id0;
        buffer[3] = NEDAP_ID_FIXED_0;
        buffer[4] = NEDAP_ID_FIXED_1;
        checksum = crc16_xmodem(buffer, 5);

        data[8] = (id2 >> 1);
        data[9] = ((id2 & 0x01) << 7) | (id1 >> 2);
        data[10] = ((id1 & 0x03) << 6) | (id0 >> 3);
        data[11] = ((id0 & 0x07) << 5) | (NEDAP_ID_FIXED_0 >> 4);
        data[12] = ((NEDAP_ID_FIXED_0 & 0x0F) << 4) | (NEDAP_ID_FIXED_1 >> 5);
        data[13] = ((NEDAP_ID_FIXED_1 & 0x1F) << 3) | (checksum >> 15);
        data[14] = ((checksum >> 7) & 0xfc) | ((checksum >> 8) & 1);
        data[15] = checksum & 0xff;
    }
}

static inline bool nedap_xs_identity_valid(const uint8_t *d, unsigned len) {
    bool ret = ((len == 8) || (len == 16));
    uint8_t payload[5];
    uint16_t checksum;

    if (ret) {
        ret = ((d[0] == 0xff) && ((d[1] & 0xe0) == 0x80));
    }
    if (ret) {
        ret = (nedap_identity_parity(d) == (d[7] & 1));
    }
    if (ret) {
        checksum = nedap_identity_unpack(d, payload);
        init_table(CRC_XMODEM);
        ret = (crc16_xmodem(payload, sizeof(payload)) == checksum);
    }
    if (ret && (len == 16)) {
        ret = nedap_identity_ext_zeros(d + 8);
        if (ret) {
            checksum = nedap_identity_unpack_ext(d + 8, payload);
            ret = (crc16_xmodem(payload, sizeof(payload)) == checksum);
        }
    }
    return ret;
}

static inline void nedap_xs_calculate(const uint8_t id_card[8], const uint8_t input[8], const uint8_t key[16], uint8_t flags, uint8_t ctrl, uint8_t rand_r[8], nedap_auth_calculation_t *calculation, void (*encrypt)(void *, const void *, const void *), void (*decrypt)(void *, const void *, const void *)) {
    if (flags & NEDAP_AUTH_CARD_KEYS) {
        memset(calculation->kd, 0, sizeof(calculation->kd));
        memcpy(calculation->kchall, key, 8);
        memcpy(calculation->kresp, key + 8, 8);
    } else {
        memcpy(calculation->kd, id_card, sizeof(calculation->kd));
        xor(calculation->kd, key, sizeof(calculation->kd));
        xor(calculation->kd, key + 8, sizeof(calculation->kd));
        encrypt(calculation->kchall, key, calculation->kd);
        encrypt(calculation->kresp, key + 8, calculation->kd);
    }
    if (flags & NEDAP_AUTH_CHALLENGE) {
        memcpy(calculation->chall, input, 8);
        decrypt(rand_r, input, calculation->kchall);
    } else {
        memcpy(rand_r, input, 8);
        encrypt(calculation->chall, rand_r, calculation->kchall);
    }
    memcpy(calculation->expected_rand_rc, rand_r, sizeof(calculation->expected_rand_rc));
    xor(calculation->expected_rand_rc, id_card, sizeof(calculation->expected_rand_rc));
    calculation->expected_rand_rc[0] = (calculation->expected_rand_rc[0] & 0x0f) | (ctrl << 4);
    encrypt(calculation->expected_resp, calculation->expected_rand_rc, calculation->kresp);
}

typedef enum {
    NEDAP_XS_ID_FIRST,
    NEDAP_XS_ID_FULL,
    NEDAP_XS_ID_SECOND
} nedap_xs_identity_mode_t;

typedef struct {
    uint32_t history[64][2];
    bool levels[32];
    uint32_t samples;
    uint32_t first_samples;
    unsigned phase;
    unsigned following;
    bool locked;
    uint8_t id[16];
    uint8_t len;
} nedap_xs_identity_t;

// Validate the first block immediately; optionally acquire the extension.
static inline bool nedap_xs_identity_sample(nedap_xs_identity_t *s, bool level, nedap_xs_identity_mode_t mode) {
    bool ret = false, bit;
    unsigned phase = s->samples++ & 63;
    unsigned first;
    uint32_t *history;

    // The second block keeps the phase of the validated first block.
    if ((mode != NEDAP_XS_ID_SECOND) || ((phase & 31) == (s->phase & 31))) {
        bit = (level == s->levels[phase & 31]);
        s->levels[phase & 31] = level;
        if ((mode != NEDAP_XS_ID_SECOND) || (phase == s->phase)) {
            history = s->history[phase];
            history[0] = (history[0] << 1) | (history[1] >> 31);
            history[1] = (history[1] << 1) | bit;
            if (s->samples >= 63 * 64 + 33) {
                if (!s->locked) {
                    if ((history[0] >> 21) == 0x7fc) {
                        num_to_bytes(history[0], 4, s->id);
                        num_to_bytes(history[1], 4, s->id + 4);
                        if (nedap_xs_identity_valid(s->id, 8)) {
                            s->locked = true;
                            s->phase = phase;
                            s->following = 0;
                            s->first_samples = s->samples;
                            s->len = 8;
                            ret = (mode == NEDAP_XS_ID_FIRST);
                        }
                    }
                } else if (phase == s->phase) {
                    first = ((unsigned)s->id[0] << 8) | s->id[1];
                    ++s->following;
                    if ((mode != NEDAP_XS_ID_SECOND) && (s->following == 16) && ((history[1] & 0xffff) == first)) {
                        s->len = 8;
                        ret = true;
                    } else if (s->following == 64) {
                        num_to_bytes(history[0], 4, s->id + 8);
                        num_to_bytes(history[1], 4, s->id + 12);
                        if (nedap_xs_identity_valid(s->id, 16)) {
                            s->len = 16;
                            ret = true;
                        } else {
                            s->locked = false;
                        }
                    }
                }
            }
        }
    }
    return ret;
}

static inline uint8_t nedap_xs_prefix(uint8_t ctrl) {
    uint8_t ret = ctrl << 2;

    return ret;
}

static inline bool nedap_xs_full_field(const uint8_t x[8], uint8_t ctrl, uint32_t cycle) {
    bool ret = true, value;
    unsigned bit;
    uint8_t byte;

    if (cycle < NEDAP_XS_PREAMBLE_CYCLES) {
        ret = (0x9a >> (7 - cycle / NEDAP_XS_PREAMBLE_BIT_CYCLES)) & 1;
    } else if ((cycle >= NEDAP_XS_PREAMBLE_CYCLES + NEDAP_XS_GAP_CYCLES) && (cycle < NEDAP_XS_TX_CYCLES)) {
        cycle -= NEDAP_XS_PREAMBLE_CYCLES + NEDAP_XS_GAP_CYCLES;
        bit = cycle / NEDAP_XS_DATA_BIT_CYCLES;
        byte = (bit < 8) ? nedap_xs_prefix(ctrl) : x[(bit - 8) / 8];
        value = (byte >> (7 - bit % 8)) & 1;
        ret = value ^ ((cycle / (NEDAP_XS_DATA_BIT_CYCLES / 2)) & 1);
    }
    return ret;
}

typedef struct {
    uint8_t data[8];
    unsigned start;
    unsigned boundary_errors;
    bool found;
} nedap_xs_response_t;

// Eight central samples of a 16-cycle half-bit; avoid its RF transitions.
static inline unsigned nedap_xs_mean(const uint8_t *p) {
    unsigned ret = 0, i;

    for (i = 0; i < 8; i++) {
        ret += p[i];
    }
    ret /= 8;
    return ret;
}

static inline bool nedap_xs_decode_halves(const uint8_t halves[128], uint8_t data[8]) {
    bool ret = false, previous = false, l1, l2;
    unsigned lo = 255, hi = 0, i, bit, threshold, margin, a, b;

    for (i = 0; i < 128; i++) {
        if (halves[i] < lo) {
            lo = halves[i];
        }
        if (halves[i] > hi) {
            hi = halves[i];
        }
    }
    if (hi - lo >= 8) {
        threshold = (hi + lo) / 2;
        // Allow unequal half-bit amplitudes; boundary errors are still rejected.
        margin = (hi - lo) / 16;
        memset(data, 0, 8);
        ret = true;
        for (bit = 0; ret && (bit < 64); bit++) {
            a = halves[bit * 2];
            b = halves[bit * 2 + 1];
            if (((a + margin >= threshold) && (a <= threshold + margin)) || ((b + margin >= threshold) && (b <= threshold + margin))) {
                ret = false;
            } else {
                l1 = (a > threshold);
                l2 = (b > threshold);
                if ((bit != 0) && (l1 == previous)) {
                    ret = false;
                }
                if (ret) {
                    previous = l2;
                    data[bit / 8] = (data[bit / 8] << 1) | (l1 == l2);
                }
            }
        }
    }
    return ret;
}

static inline bool nedap_xs_marker(unsigned before, unsigned a, unsigned b, unsigned after) {
    bool ret;
    unsigned low = (a < b) ? a : b, high = (a > b) ? a : b;

    // The marker's equal halves must oppose both neighboring half-bits.
    ret = ((low >= before + 4) && (low >= after + 4)) || ((high + 4 <= before) && (high + 4 <= after));
    return ret;
}

static inline nedap_xs_response_t nedap_xs_frame_at(const uint8_t *samples, unsigned count, unsigned start) {
    nedap_xs_response_t ret = {.boundary_errors = 64}, data = {0};
    bool valid = ((start >= 33 * 32) && (start <= count) && (count - start >= (64 + 4) * 32));
    unsigned a, b, before, after, i;
    uint8_t halves[202], prefix[8], tail[8];
    const uint8_t *first;
    uint64_t p = 0, d = 0, t;

    // Central 8 samples of: preceding half-bit, two marker halves, first data half.
    if (valid) {
        a = nedap_xs_mean(samples + start - 28);
        b = nedap_xs_mean(samples + start - 12);
        before = nedap_xs_mean(samples + start - 44);
        after = nedap_xs_mean(samples + start + 4);
        valid = nedap_xs_marker(before, a, b, after);
    }

    // Response framing: at least 32 zero bits, 1, 64 data bits, 0000.
    if (valid) {
        first = samples + start - 33 * 32;
        for (i = 0; valid && (i < 128); i++) {
            halves[i] = nedap_xs_mean(first + i * 16 + 4);
            // A zero prefix requires strictly alternating half-bit levels.
            if ((i != 0) && (i < 64)) {
                valid = (halves[i] != halves[i - 1]);
                if (valid && (i > 1)) {
                    valid = ((halves[i] > halves[i - 1]) != (halves[i - 1] > halves[i - 2]));
                }
            }
        }
    }
    if (valid) {
        valid = nedap_xs_decode_halves(halves, prefix);
    }
    if (valid) {
        p = bytes_to_num(prefix, 8);
        valid = ((p >> 31) == 1);
    }

    // The three windows share half-bits; average each received half only once.
    if (valid) {
        for (i = 128; i < 194; i++) {
            halves[i] = nedap_xs_mean(first + i * 16 + 4);
        }
        valid = nedap_xs_decode_halves(halves + 66, data.data);
    }
    if (valid) {
        d = bytes_to_num(data.data, 8);
        valid = ((p & 0x7fffffffULL) == (d >> 33));
    }

    // Overlapping decodes must agree, including the final four zero bits.
    if (valid) {
        for (i = 194; i < 202; i++) {
            halves[i] = nedap_xs_mean(first + i * 16 + 4);
        }
        valid = nedap_xs_decode_halves(halves + 74, tail);
    }
    if (valid) {
        t = bytes_to_num(tail, 8);
        valid = (((t & 0xf) == 0) && ((t >> 4) == (d & 0x0fffffffffffffffULL)));
    }
    if (valid) {
        data.start = start;
        data.found = true;
        ret = data;
    }
    return ret;
}

#endif
