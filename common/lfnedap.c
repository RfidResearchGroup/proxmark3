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
#include <string.h>
#include "commonutil.h"
#include "pm3_cmd.h"
#include "crc16.h"
#include "parity.h"

uint8_t nedap_identity_parity(const uint8_t data[8]) {
    uint8_t ret = data[7] & 0xfe;
    unsigned i;

    for (i = 0; i < 7; i++) {
        ret ^= data[i];
    }
    ret = evenparity8(ret);
    return ret;
}

uint16_t nedap_identity_unpack(const uint8_t data[8], uint8_t payload[5]) {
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

uint16_t nedap_identity_unpack_ext(const uint8_t data[8], uint8_t payload[5]) {
    uint16_t ret;

    payload[0] = (data[0] << 1) | (data[1] >> 7);
    payload[1] = (data[1] << 2) | (data[2] >> 6);
    payload[2] = (data[2] << 3) | (data[3] >> 5);
    payload[3] = (data[3] << 4) | (data[4] >> 4);
    payload[4] = (data[4] << 5) | (data[5] >> 3);
    ret = ((data[5] & 1) << 15) | ((data[6] & 0xfc) << 7) | ((data[6] & 1) << 8) | data[7];
    return ret;
}

bool nedap_identity_ext_zeros(const uint8_t data[8]) {
    bool ret = (((data[0] & 0x80) | (data[1] & 0x40) | (data[2] & 0x20) | (data[3] & 0x10) | (data[4] & 0x08) | (data[5] & 0x06) | (data[6] & 0x02)) == 0);

    return ret;
}

void nedap_identity_generate(uint8_t subType, uint16_t customerCode, uint32_t id, bool isLong, uint8_t *data) { // 8 or 16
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

bool nedap_xs_identity_valid(const uint8_t *d, unsigned len) {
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

// Eight central samples of a 16-cycle half-bit; avoid its RF transitions.
static unsigned NEDAP_RAMFUNC nedap_xs_mean(const uint8_t *p) {
    unsigned ret = 0, i;

    for (i = 0; i < 8; i++) {
        ret += p[i];
    }
    ret /= 8;
    return ret;
}

unsigned nedap_xs_response_begin(const uint8_t *samples, unsigned count, unsigned data_start) {
    unsigned start = data_start, a, b, c;
    bool more = ((data_start >= 33 * 32) && (data_start <= count));

    if (more) {
        start -= 33 * 32;
        while (more && (start >= 32)) {
            a = nedap_xs_mean(samples + start - 28);
            b = nedap_xs_mean(samples + start - 12);
            c = nedap_xs_mean(samples + start + 4);
            more = ((a + 4 < b) && (c + 4 < b)) || ((b + 4 < a) && (b + 4 < c));
            if (more) {
                start -= 32;
            }
        }
    }
    return start;
}

static bool NEDAP_RAMFUNC nedap_xs_decode_halves(const uint8_t halves[128], uint8_t data[8]) {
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

bool NEDAP_RAMFUNC nedap_xs_marker(unsigned before, unsigned a, unsigned b, unsigned after) {
    bool ret;
    unsigned low = (a < b) ? a : b, high = (a > b) ? a : b;

    // The marker's equal halves must oppose both neighboring half-bits.
    ret = ((low >= before + 4) && (low >= after + 4)) || ((high + 4 <= before) && (high + 4 <= after));
    return ret;
}

nedap_xs_response_t NEDAP_RAMFUNC nedap_xs_frame_at(const uint8_t *samples, unsigned count, unsigned start) {
    nedap_xs_response_t ret = {0}, data = {0};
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

static int nedap_xs_gradient(const uint8_t *capture, unsigned at) {
    unsigned i;
    int ret = 0;

    for (i = 0; i < 3; i++) {
        ret += (int)capture[at + i] - capture[at - 3 + i];
    }
    return ret;
}

bool nedap_xs_challenge_start(const uint8_t *capture, unsigned count, unsigned start) {
    static const unsigned bits[] = {0, 1, 6, 7};
    unsigned i, at, edge;
    int gradient;
    bool ret = ((start <= count) && (count - start >= 8 * NEDAP_XS_DATA_BIT_CYCLES));

    // Reserved zero bits have rising Manchester transitions.
    for (i = 0; ret && (i < 4); i++) {
        at = start + bits[i] * NEDAP_XS_DATA_BIT_CYCLES + 16;
        gradient = 0;
        for (edge = at - 8; edge <= at + 8; edge++) {
            gradient = MAX(gradient, nedap_xs_gradient(capture, edge));
        }
        ret = (gradient >= 64);
    }
    return ret;
}

static bool nedap_xs_set_known(uint8_t mask[9], uint8_t values[9], unsigned bit, bool value) {
    uint8_t flag = 1U << (7 - bit % 8);
    bool ret = ((mask[bit / 8] & flag) == 0) || (((values[bit / 8] & flag) != 0) == value);

    if (ret) {
        SET_BIT_MSB(mask, bit);
        if (value) {
            SET_BIT_MSB(values, bit);
        } else {
            CLEAR_BIT_MSB(values, bit);
        }
    }
    return ret;
}

static int nedap_xs_fronts(const uint8_t *capture, unsigned anchor, uint8_t mask[9], uint8_t values[9]) {
    unsigned bit, at;
    int delta;
    bool valid = true, present = false;
    int ret = PM3_ENODATA;

    memset(mask, 0, 9);
    memset(values, 0, 9);
    if (anchor >= 3) {
        for (bit = 0; valid && (bit < 8); bit++) {
            if ((bit == 0) || (bit == 1) || (bit == 6) || (bit == 7)) {
                at = anchor + bit * NEDAP_XS_DATA_BIT_CYCLES;
                delta = nedap_xs_gradient(capture, at + 16);
                valid = (delta > -64);
                present |= (delta >= 64);
                if (valid && (bit != 6)) {
                    delta = nedap_xs_gradient(capture, at);
                    valid = (delta < 64);
                    present |= (delta <= -64);
                }
            }
        }
        if (!valid) {
            ret = PM3_ESOFT;
        } else if (present) {
            for (bit = 0; valid && (bit < 72); bit++) {
                at = anchor + bit * NEDAP_XS_DATA_BIT_CYCLES + 16;
                delta = nedap_xs_gradient(capture, at);
                if ((delta >= 64) || (delta <= -64)) {
                    valid = nedap_xs_set_known(mask, values, bit, (delta < 0));
                }
                at -= 16;
                delta = nedap_xs_gradient(capture, at);
                if (valid && ((delta >= 64) || (delta <= -64))) {
                    valid = nedap_xs_set_known(mask, values, bit, (delta > 0));
                    if (valid && (bit != 0)) {
                        valid = nedap_xs_set_known(mask, values, bit - 1, (delta > 0));
                    }
                }
            }
            ret = valid ? PM3_SUCCESS : PM3_ESOFT;
        }
    }
    return ret;
}

static unsigned nedap_xs_front_quality(const uint8_t *capture, unsigned anchor, unsigned bit) {
    int delta = nedap_xs_gradient(capture, anchor + bit * NEDAP_XS_DATA_BIT_CYCLES + 16);
    unsigned value = (delta < 0) ? -delta : delta;
    unsigned ret = (value >= 64) ? (value * 8) / 3 : 0;

    return ret;
}

static bool nedap_xs_decode(const uint8_t *capture, unsigned start, unsigned bit_count, unsigned minimum_contrast, const uint8_t mask[9], const uint8_t values[9], uint8_t rx[9], unsigned *quality) {
    unsigned bit, half, j, mean[2], contrast;
    uint8_t flag;
    bool value, known;
    bool ret = true;

    memset(rx, 0, 9);
    *quality = UINT32_MAX;
    for (bit = 0; ret && (bit < bit_count); bit++) {
        mean[0] = mean[1] = 0;
        for (half = 0; half < 2; half++) {
            for (j = 4; j < 12; j++) {
                mean[half] += capture[start + bit * NEDAP_XS_DATA_BIT_CYCLES + half * 16 + j];
            }
        }
        contrast = (mean[0] > mean[1]) ? mean[0] - mean[1] : mean[1] - mean[0];
        value = (mean[0] > mean[1]);
        flag = 1U << (7 - bit % 8);
        known = ((mask[bit / 8] & flag) != 0);
        if (contrast >= minimum_contrast) {
            if (known && (value != ((values[bit / 8] & flag) != 0))) {
                ret = false;
            }
        } else if (known) {
            value = ((values[bit / 8] & flag) != 0);
            contrast = nedap_xs_front_quality(capture, start, bit);
            ret = (contrast >= 64);
        } else {
            ret = false;
        }
        if (ret) {
            rx[bit / 8] = (rx[bit / 8] << 1) | value;
            if (contrast < *quality) {
                *quality = contrast;
            }
        }
    }
    ret = (ret && ((rx[0] & 0xc3) == 0));
    if (!ret) {
        *quality = 0;
    }
    return ret;
}

bool nedap_xs_decode_challenge(const uint8_t *capture, unsigned count, unsigned *start, uint8_t rx[9], unsigned *quality) {
    unsigned first = (*start >= NEDAP_XS_PHASE_BEFORE) ? *start - NEDAP_XS_PHASE_BEFORE : 0;
    unsigned last = *start + NEDAP_XS_PHASE_AFTER, phase, candidate_quality, best_start = *start, best_other_quality = 0, minimum_contrast;
    uint8_t candidate[9], mask[9], values[9];
    bool found = false, ret;
    int front_status;

    *quality = 0;
    for (phase = first; (*start <= count) && (count - *start >= NEDAP_XS_DATA_CYCLES + NEDAP_XS_PHASE_AFTER) && (phase <= last); phase++) {
        front_status = nedap_xs_fronts(capture, phase, mask, values);
        minimum_contrast = (front_status == PM3_ENODATA) ? 256 : 64;
        if (((front_status == PM3_SUCCESS) || (front_status == PM3_ENODATA)) && nedap_xs_decode(capture, phase, 72, minimum_contrast, mask, values, candidate, &candidate_quality)) {
            if (!found) {
                memcpy(rx, candidate, sizeof(candidate));
                *quality = candidate_quality;
                best_start = phase;
                found = true;
            } else if (memcmp(rx, candidate, sizeof(candidate)) != 0) {
                if (candidate_quality > *quality) {
                    best_other_quality = *quality;
                    memcpy(rx, candidate, sizeof(candidate));
                    *quality = candidate_quality;
                    best_start = phase;
                } else if (candidate_quality > best_other_quality) {
                    best_other_quality = candidate_quality;
                }
            } else if (candidate_quality > *quality) {
                *quality = candidate_quality;
                best_start = phase;
            }
        }
    }
    ret = (found && ((best_other_quality == 0) || (*quality > best_other_quality + 64)));
    if (ret) {
        *start = best_start;
    } else {
        memset(rx, 0, 9);
        *quality = 0;
    }
    return ret;
}

bool nedap_xs_challenge_prefix(const uint8_t *capture, unsigned count, unsigned edge) {
    unsigned first = (edge >= NEDAP_XS_PHASE_BEFORE) ? edge - NEDAP_XS_PHASE_BEFORE : 0;
    unsigned last = edge + NEDAP_XS_PHASE_AFTER, phase, quality;
    uint8_t mask[9] = {0}, rx[9];
    bool ret = false;

    for (phase = first; (edge <= count) && (count - edge >= 2 * NEDAP_XS_DATA_BIT_CYCLES + NEDAP_XS_PHASE_AFTER) && !ret && (phase <= last); phase++) {
        ret = nedap_xs_decode(capture, phase, 2, 256, mask, mask, rx, &quality) && (rx[0] == 0);
    }
    return ret;
}
