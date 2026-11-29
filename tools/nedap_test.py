#!/usr/bin/env python3
# Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Exercise the Nedap encoders, standalone waveform and XS helpers without hardware."""

import argparse
import binascii
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def function(source, name):
    match = re.search(r'^(?:static )?[^;{\n]*\b' + name + r'\([^;{]*\)\s*\{', source, re.M)
    if not match:
        raise ValueError('Function not found: ' + name)
    start, end, depth = match.start(), match.end(), 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end] + '\n'


def reference(cc, badge, subtype=5):
    # Equivalent symbol table: rolling index starts at customer & 7.
    table = (10, 13, 0, 9, 8, 2, 1, 12, 4, 5)
    previous, symbols = cc & 7, []
    digits = str(badge).zfill(6 if 8 <= subtype <= 11 else 5)
    for digit in digits:
        previous = (previous + int(digit) + 1) % 10
        symbols.append(table[previous])
    raw_cc = cc
    if 8 <= subtype <= 11:
        raw_cc = ((cc & 0xf0) << 4) | (symbols.pop(0) << 4) | (cc & 15)
    payload = bytes([0xc0 | subtype, raw_cc >> 4, (raw_cc & 15) << 4 | symbols[0],
                     symbols[1] << 4 | symbols[2], symbols[3] << 4 | symbols[4]])
    crc = binascii.crc_hqx(payload, 0)
    value = (0x3fe << 17) | (subtype << 12) | raw_cc
    for i, symbol in enumerate(symbols):
        value = (value << 4) | symbol
        if i < 4:
            value = (value << 4) | ((crc >> (12 - 4 * i)) & 15)
    first = ((value << 1) | (value.bit_count() & 1)).to_bytes(8, 'big')
    bcd = bytes.fromhex(digits.zfill(6))[::-1] + bytes.fromhex('71400000')
    tail = 0
    for byte in bcd:
        tail = (tail << 9) | byte
    return first + ((tail << 1) | (tail.bit_count() & 1)).to_bytes(8, 'big')


TEST = r'''
#ifdef NEDAP_REFERENCE
static void same_response(nedap_xs_response_t a, nedap_xs_response_t b) {
    assert(a.found == b.found && a.boundary_errors == b.boundary_errors);
    if (a.found) assert(a.start == b.start && memcmp(a.data, b.data, 8) == 0);
}
#endif

static nedap_xs_response_t checked_frame(const uint8_t *adc, unsigned count, unsigned start) {
    nedap_xs_response_t frame = nedap_xs_frame_at(adc, count, start);
#ifdef NEDAP_REFERENCE
    same_response(frame, reference_nedap_xs_frame_at(adc, count, start));
#endif
    return frame;
}

static void waveform(uint8_t *out, const uint8_t *raw, unsigned len,
                     unsigned clock, unsigned repeats, bool phase) {
    unsigned pos = 0;
    for (unsigned r = 0; r < repeats; r++) {
        for (unsigned i = 0; i < len * 8; i++) {
            bool bit = (raw[i / 8] >> (7 - i % 8)) & 1;
            phase = !phase;
            for (unsigned half = 0; half < 2; half++) {
                if (half && !bit) phase = !phase;
                for (unsigned j = 0; j < clock / 2; j++, pos++) {
                    out[pos] = (phase ? 200 : 55) + (int)(pos % 5) - 2;
                }
            }
        }
    }
}

static void standalone_waveform_tests(void) {
    uint8_t expected[8192];
    unsigned vectors_count = sizeof(vectors) / sizeof(vectors[0]);
    for (unsigned i = 0; i < vectors_count; i++) {
        if (i % 257 && i != vectors_count - 1) continue;
        const struct vector *v = vectors + i;
        for (unsigned len = 8; len <= 16; len += 8) {
            NEDAP_TAG tag = {.subType = v->subtype, .customerCode = v->cc, .id = v->badge, .bIsLong = len == 16};
            unsigned samples = len * 8 * 64;
            memset(arm_capture, 0xa5, sizeof(arm_bigbuf));
            int size = NedapPrepareBigBuffer(&tag);
            assert(size == (int)samples);
            waveform(expected, v->expected, len, 64, 1, true);
            for (unsigned j = 0; j < samples; j++) assert(arm_capture[j] == (expected[j] > 128));
            for (unsigned j = samples; j < sizeof(arm_bigbuf); j++) assert(arm_capture[j] == 0xa5);
            // Even block parity closes the modulation phase after one identity.
            assert(arm_capture[0] != arm_capture[samples - 1]);
        }
    }
    puts("Standalone waveform tests: OK");
}

static void signal_tests(void) {
    const uint8_t y[8] = {0x92, 0x96, 0xce, 0xbd, 0x4e, 0x63, 0x31, 0x67};
    for (unsigned ctrl = 0; ctrl < 16; ctrl++) {
        unsigned preamble = 0;
        for (unsigned bit = 0; bit < 8; bit++) {
            preamble = (preamble << 1) | nedap_xs_full_field(y, ctrl, bit * 128 + 64);
        }
        assert(preamble == 0x9a);
        uint8_t packet[9] = {0};
        for (unsigned bit = 0; bit < 72; bit++) {
            unsigned c = 1024 + 1424 + bit * 32;
            bool first = nedap_xs_full_field(y, ctrl, c + 8);
            assert(first != nedap_xs_full_field(y, ctrl, c + 24));
            packet[bit / 8] = (packet[bit / 8] << 1) | first;
        }
        assert(packet[0] == (ctrl << 2) && memcmp(packet + 1, y, 8) == 0);
        for (unsigned i = 1024; i < 2448; i++) assert(nedap_xs_full_field(y, ctrl, i));
        assert(nedap_xs_full_field(y, ctrl, 4752));
    }
}

static void auth_identity_tests(void) {
    const uint8_t id[16] = {0xff,0x93,0xf0,0x23,0xa1,0x89,0x34,0x4b,
                           0x0c,0x15,0x44,0x27,0x12,0x00,0x19,0x53};
    uint8_t adc[32768];
    assert(sizeof(lf_nedap_auth_t) == 277 && sizeof(lf_nedap_auth_response_t) == 113);
    assert(sizeof(lf_nedap_read_response_t) == 25);
    for (unsigned len = 8; len <= 16; len += 8) {
        for (unsigned polarity = 0; polarity < 2; polarity++) {
            waveform(adc, id, len, 64, 3, polarity);
            for (unsigned extended = 0; extended < 2; extended++) {
                for (unsigned offset = 0; offset < len * 8 * 64; offset += 31) {
                    nedap_xs_identity_t identity = {0};
                    bool found = false;
                    for (unsigned i = offset; i < len * 8 * 64 * 3; i++) {
                        if (!nedap_xs_identity_sample(&identity, adc[i] > 128, extended)) continue;
                        found = true;
                        break;
                    }
                    unsigned expected_len = extended ? len : 8;
                    assert(found && identity.len == expected_len && memcmp(identity.id, id, expected_len) == 0);
                    unsigned extra = !extended ? 0 : len == 8 ? 16 * 64 : 64 * 64;
                    assert(identity.samples == identity.first_samples + extra);
                    assert(identity.first_samples < len * 8 * 64 + 64 * 64 + 64);
                }
            }
        }
    }
    for (unsigned bad = 0; bad < 4; bad++) {
        uint8_t broken[16];
        memcpy(broken, id, sizeof(broken));
        if (bad == 0) broken[3] ^= 6;
        else if (bad == 1) broken[7] ^= 1;
        else if (bad == 2) broken[15] ^= 1;
        else { broken[8] ^= 0x80; broken[15] ^= 1; }
        waveform(adc, broken, 16, 64, 3, false);
        for (unsigned extended = 0; extended < 2; extended++) {
            nedap_xs_identity_t identity = {0};
            bool found = false;
            for (unsigned i = 0; i < 24576; i++) {
                if (nedap_xs_identity_sample(&identity, adc[i] > 128, extended)) { found = true; break; }
            }
            assert(found == (bad >= 2 && !extended));
        }
    }
    for (unsigned extended = 0; extended < 2; extended++) {
        nedap_xs_identity_t identity = {0};
        for (unsigned i = 0; i < 30000; i++) assert(!nedap_xs_identity_sample(&identity, true, extended));
    }
}

static void test_des_encrypt(void *out, const void *in, const void *key) {
    des_calls++;
    if (arm_running) for (unsigned i = 0; i < 16; i++) FPGA_SSC_DMA_RX_Remaining_Count();
    mbedtls_des_context ctx;
    mbedtls_des_setkey_enc(&ctx, key);
    mbedtls_des_crypt_ecb(&ctx, in, out);
    mbedtls_des_free(&ctx);
}

static void test_des_decrypt(void *out, const void *in, const void *key) {
    des_calls++;
    if (arm_running) for (unsigned i = 0; i < 16; i++) FPGA_SSC_DMA_RX_Remaining_Count();
    mbedtls_des_context ctx;
    mbedtls_des_setkey_dec(&ctx, key);
    mbedtls_des_crypt_ecb(&ctx, in, out);
    mbedtls_des_free(&ctx);
}

// Independent PyCryptodome vectors; ctrl changes only the high plaintext nibble.
static const uint8_t control_responses[16][8] = {
    {0x31, 0x71, 0x24, 0x66, 0xb4, 0xcb, 0x7f, 0x16},
    {0x33, 0x9b, 0x02, 0x36, 0xea, 0xa5, 0x75, 0xa0},
    {0x01, 0x34, 0x64, 0x2a, 0x8d, 0xd3, 0xfc, 0x53},
    {0xd1, 0xd2, 0x9f, 0x28, 0xf1, 0x70, 0x82, 0x9a},
    {0x10, 0xf1, 0x5f, 0x93, 0xd4, 0x2d, 0x86, 0x5f},
    {0x96, 0x4d, 0xa6, 0x21, 0x15, 0xd3, 0x1d, 0x37},
    {0x0c, 0x63, 0x79, 0x3a, 0x1e, 0xcb, 0x11, 0x1a},
    {0x4f, 0x12, 0xa7, 0xd1, 0xc8, 0xb0, 0x0c, 0x5e},
    {0x97, 0x8c, 0xa8, 0xb6, 0xcb, 0x89, 0xdd, 0x64},
    {0xdf, 0x18, 0x16, 0x05, 0xad, 0x9b, 0x2a, 0x20},
    {0xd8, 0xba, 0xc2, 0xd7, 0x43, 0xc0, 0x9a, 0x44},
    {0x8e, 0x16, 0x88, 0x28, 0x1e, 0x44, 0x5c, 0x99},
    {0x6b, 0x4a, 0xff, 0x0f, 0xe6, 0xab, 0x02, 0xa5},
    {0xdf, 0x21, 0x2c, 0xa2, 0x18, 0x49, 0x7d, 0xa2},
    {0xdc, 0xc2, 0x3d, 0xa2, 0xb5, 0x87, 0xc3, 0x12},
    {0x05, 0x26, 0xd6, 0xb1, 0xef, 0x37, 0x21, 0x14},
};

static void auth_crypto_tests(void) {
    const uint8_t id[8] = {0xff,0x93,0xf0,0x23,0xa1,0x89,0x34,0x4b};
    const uint8_t km[16] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                            0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x01};
    const uint8_t rnd[8] = {0x48,0xfd,0xfa,0x34,0xea,0xb1,0x08,0xf3};
    const uint8_t keys[16] = {0x39,0x74,0x61,0x8b,0x89,0x25,0x53,0x9b,
                              0x37,0xdc,0xba,0xeb,0x3c,0xde,0xcc,0x2e};
    const uint8_t chall[8] = {0x00,0x7e,0x6a,0x8a,0x43,0xfd,0xe9,0x51};
    const uint8_t kd[8] = {0xdd,0xf5,0xd2,0xcd,0x83,0xef,0x16,0xa5};
    for (unsigned ctrl = 0; ctrl < 16; ctrl++) {
        for (unsigned flags = 0; flags < 4; flags++) {
            uint8_t rand_r[8];
            nedap_auth_calculation_t calculation;
            nedap_xs_calculate(id, (flags & NEDAP_AUTH_CHALLENGE) ? chall : rnd,
                              (flags & NEDAP_AUTH_CARD_KEYS) ? keys : km, flags, ctrl,
                              rand_r, &calculation, test_des_encrypt, test_des_decrypt);
            assert(memcmp(rand_r, rnd, 8) == 0);
            assert(memcmp(calculation.kchall, keys, 8) == 0);
            assert(memcmp(calculation.kresp, keys + 8, 8) == 0);
            assert(memcmp(calculation.chall, chall, 8) == 0);
            assert(memcmp(calculation.expected_resp, control_responses[ctrl], 8) == 0);
            assert(calculation.expected_rand_rc[0] == ((ctrl << 4) | 7));
            for (unsigned i = 1; i < 8; i++) assert(calculation.expected_rand_rc[i] == (rnd[i] ^ id[i]));
            if (!(flags & NEDAP_AUTH_CARD_KEYS)) assert(memcmp(calculation.kd, kd, 8) == 0);
        }
    }
}

static void auth_tx_tests(void) {
    lf_nedap_auth_t request = {.count = 1, .flags = NEDAP_AUTH_CARD_KEYS | NEDAP_AUTH_CHALLENGE};
    lf_nedap_auth_response_t result = {0};
    uint16_t pulses[NEDAP_XS_TX_CYCLES + 3];
    const uint8_t id[8] = {0};
    const unsigned count = NEDAP_XS_TX_CYCLES + 2;
    for (unsigned bit = 0; bit < 64; bit++) {
        for (unsigned polarity = 0; polarity < 2; polarity++) {
            memset(request.input, polarity ? 0xff : 0, sizeof(request.input));
            request.input[0][bit / 8] ^= 1 << (bit % 8);
            memset(pulses, 0xa5, sizeof(pulses));
            nedap_prepare_auth(&request, 0, id, request.key, &result, pulses, count);
            for (unsigned i = 0; i < count; i++) {
                assert(pulses[i] == (nedap_xs_full_field(request.input[0], request.ctrl, i) ? 0 : 0xffff));
            }
            assert(pulses[count] == 0xa5a5);
        }
    }
}

static void auth_dma_tests(void) {
    const uint8_t id[16] = {0xff, 0x93, 0xf0, 0x23, 0xa1, 0x89, 0x34, 0x4b,
                            0x0c, 0x15, 0x44, 0x27, 0x12, 0x00, 0x19, 0x53
                           };
    uint8_t adc[32768], ring[NEDAP_XS_ID_SAMPLES];
    uint16_t pulses[NEDAP_XS_TX_CYCLES + 2];
    const unsigned offsets[] = {0, 63, 2035, 8100};
    lf_nedap_auth_t request = {.count = 1};
    for (unsigned len = 8; len <= 16; len += 8) {
        for (unsigned polarity = 0; polarity < 2; polarity++) {
            waveform(adc, id, len, 64, 3, polarity);
            for (unsigned extended = 0; extended < 2; extended++) {
                for (unsigned i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
                    if (offsets[i] >= len * 8 * 64) continue;
                    arm_source = adc + offsets[i];
                    arm_period = len * 8 * 64;
                    arm_abort = false;
                    arm_extra_ms = arm_field_starts = 0;
                    nedap_dma_t dma = {.adc = ring};
                    nedap_xs_identity_t identity;
                    assert(nedap_acquire_identity(&dma, &identity, extended) == PM3_SUCCESS);
                    unsigned expected_len = extended ? len : 8;
                    assert(identity.len == expected_len && memcmp(identity.id, id, expected_len) == 0);
                    assert(arm_field_starts == 1);
                    assert(dma.count >= identity.samples && dma.count < identity.samples + 512);
                    lf_nedap_auth_response_t result = {0};
                    nedap_prepare_auth(&request, 0, identity.id, request.key, &result, pulses, NEDAP_XS_TX_CYCLES + 2);
                    assert(result.flags == NEDAP_AUTH_CALCULATED && memcmp(result.id, id, 8) == 0);
                    assert(nedap_dma_count(&dma));
                    unsigned first_samples = identity.first_samples;
                    if (len == 16 && !extended) {
                        assert(nedap_acquire_identity(&dma, &identity, NEDAP_XS_ID_SECOND) == PM3_SUCCESS);
                        assert(identity.samples == first_samples + 64 * 64);
                        assert(identity.len == 16 && memcmp(identity.id, id, 16) == 0);
                        assert(dma.count < identity.samples + 16);
                        expected_len = 16;
                    }
                    assert(identity.len == expected_len && memcmp(identity.id, id, expected_len) == 0);
                    assert(arm_field_starts == 1);
                    assert(nedap_dma_count(&dma));
                    for (unsigned cycle = 0; cycle < NEDAP_XS_TX_CYCLES + 2; cycle++) {
                        assert(pulses[cycle] == (nedap_xs_full_field(result.calculation.chall, request.ctrl, cycle) ? 0 : 0xffff));
                    }
                    arm_extra_ms += 65;
                    assert(!nedap_dma_count(&dma));
                }
            }
        }
    }
    arm_source = NULL;
    arm_extra_ms = 0;
    nedap_dma_t dma = {.adc = ring};
    nedap_xs_identity_t identity;
    assert(nedap_acquire_identity(&dma, &identity, false) == PM3_ETIMEOUT);
    assert(!identity.len);
    arm_abort = true;
    dma.count = dma.previous = 0;
    assert(nedap_acquire_identity(&dma, &identity, false) == PM3_EOPABORTED);
    arm_abort = false;
    arm_running = false;
    arm_dma_fail = true;
    arm_field_starts = 0;
    assert(nedap_acquire_identity(&dma, &identity, false) == PM3_EIO);
    assert(arm_field_starts == 0 && !arm_running);
    arm_dma_fail = false;
}

static void auth_startup_tests(void) {
    const uint8_t id[16] = {0xff,0x93,0xf0,0x23,0xa1,0x89,0x34,0x4b,
                           0x0c,0x15,0x44,0x27,0x12,0x00,0x19,0x53};
    const unsigned delays[] = {0, 1000, 6250, 9000};
    uint8_t adc[49152], ring[NEDAP_XS_ID_SAMPLES], broken[16];
    memcpy(broken, id, sizeof(broken));
    broken[3] ^= 6;
    for (unsigned len = 8; len <= 16; len += 8) {
        unsigned period = len * 8 * 64;
        for (unsigned polarity = 0; polarity < 2; polarity++) {
            for (unsigned damaged = 0; damaged < 2; damaged++) {
                for (unsigned j = 0; j < sizeof(delays) / sizeof(delays[0]); j++) {
                    unsigned delay = delays[j], valid = delay + (damaged ? period : 0);
                    memset(adc, 128, sizeof(adc));
                    for (unsigned i = 0; i < delay; i++) adc[i] = (i * 73 + i / 7) % 256;
                    if (damaged) waveform(adc + delay, broken, len, 64, 1, polarity);
                    waveform(adc + valid, id, len, 64, 3, polarity);
                    for (unsigned extended = 0; extended < 2; extended++) {
                        arm_source = adc;
                        arm_period = sizeof(adc);
                        arm_extra_ms = 0;
                        nedap_dma_t dma = {.adc = ring};
                        nedap_xs_identity_t identity;
                        assert(nedap_acquire_identity(&dma, &identity, extended) == PM3_SUCCESS);
                        assert(identity.len == (extended ? len : 8));
                        assert(memcmp(identity.id, id, identity.len) == 0);
                        assert(identity.first_samples >= valid + 63 * 64);
                        assert(identity.samples < valid + 2 * period);
                    }
                }
            }
        }
    }
    memset(adc, 128, sizeof(adc));
    waveform(adc + 1000, id, 16, 64, 4, false);
    unsigned samples[2];
    for (unsigned extended = 0; extended < 2; extended++) {
        arm_source = adc;
        arm_period = sizeof(adc);
        arm_extra_ms = 0;
        nedap_dma_t dma = {.adc = ring};
        nedap_xs_identity_t identity;
        assert(nedap_acquire_identity(&dma, &identity, extended) == PM3_SUCCESS);
        samples[extended] = identity.samples;
    }
    assert(samples[1] - samples[0] == 4096);
    printf("Identity replay: first block at %u samples, full identity at %u samples\n", samples[0], samples[1]);
    FPGA_SSC_DMA_RX_Disable();
}

static void auth_relock_tests(void) {
    uint8_t original[16], next[16], broken[16], adc[49152], ring[NEDAP_XS_ID_SAMPLES];
    NedapGen(5, 0x123, 39527, true, original);
    memcpy(broken, original, sizeof(broken));
    broken[15] ^= 1;
    for (unsigned changed = 0; changed < 2; changed++) {
        NedapGen(5, 0x123 + changed, 39527 + changed, true, next);
        for (unsigned polarity = 0; polarity < 2; polarity++) {
            memset(adc, 128, sizeof(adc));
            waveform(adc, broken, 16, 64, 1, polarity);
            waveform(adc + 8192, next, 16, 64, 4, polarity);
            arm_source = adc;
            arm_period = sizeof(adc);
            arm_extra_ms = 0;
            nedap_dma_t dma = {.adc = ring};
            nedap_xs_identity_t identity;
            assert(nedap_acquire_identity(&dma, &identity, true) == PM3_SUCCESS);
            assert(identity.len == 16 && memcmp(identity.id, next, 16) == 0);
            assert(identity.first_samples >= 8192);
            FPGA_SSC_DMA_RX_Disable();
        }
    }
    // An unmodulated tail must not be accepted as an identity extension.
    memset(adc, 128, sizeof(adc));
    waveform(adc, original, 8, 64, 1, false);
    arm_source = adc;
    arm_period = sizeof(adc);
    arm_extra_ms = 0;
    nedap_dma_t dma = {.adc = ring};
    nedap_xs_identity_t identity;
    assert(nedap_acquire_identity(&dma, &identity, true) == PM3_ETIMEOUT);
    FPGA_SSC_DMA_RX_Disable();
}

static void frame_tests(void) {
    const uint8_t y[8] = {0xb3,0xfd,0x74,0x57,0x0b,0x63,0x1d,0xec};
    uint8_t frame[13] = {0}, adc[8192];
    frame[4] = 0x80;
    for (unsigned bit = 0; bit < 64; bit++) {
        frame[(33 + bit) / 8] |= ((y[bit / 8] >> (7 - bit % 8)) & 1) << (7 - (33 + bit) % 8);
    }
    for (unsigned polarity = 0; polarity < 2; polarity++) {
        for (unsigned phase = 0; phase < 32; phase++) {
            unsigned start = 139 + phase + 33 * 32;
            memset(adc, 128, sizeof(adc));
            waveform(adc + 139 + phase, frame, sizeof(frame), 32, 1, polarity);
            nedap_xs_response_t result = checked_frame(adc, sizeof(adc), start);
            assert(result.found && result.boundary_errors == 0);
            assert(memcmp(result.data, y, 8) == 0);
            assert(checked_frame(adc, start + 2176, start).found);
            assert(!checked_frame(adc, start + 2175, start).found);
        }
    }
    // A weak half-bit can remain unambiguously on its side of the threshold.
    for (unsigned polarity = 0; polarity < 2; polarity++) {
        unsigned start = 139 + 33 * 32, weak = start + 8 * 16;
        memset(adc, 128, sizeof(adc));
        waveform(adc + 139, frame, sizeof(frame), 32, 1, polarity);
        memset(adc + weak, adc[weak] > 128 ? 144 : 110, 16);
        nedap_xs_response_t result = checked_frame(adc, sizeof(adc), start);
        assert(result.found && memcmp(result.data, y, 8) == 0);
        memset(adc + weak, 127, 16);
        assert(!checked_frame(adc, sizeof(adc), start).found);
    }
    for (unsigned byte = 0; byte < sizeof(frame); byte++) {
        if (byte != 0 && byte != 4 && byte != 12) continue;
        uint8_t mask = byte == 12 ? 0x40 : 0x80;
        frame[byte] ^= mask;
        memset(adc, 128, sizeof(adc));
        waveform(adc + 139, frame, sizeof(frame), 32, 1, false);
        assert(!checked_frame(adc, sizeof(adc), 139 + 33 * 32).found);
        frame[byte] ^= mask;
    }
    memset(adc, 128, sizeof(adc));
    waveform(adc + 139, frame, sizeof(frame), 64, 1, false);
    assert(!checked_frame(adc, sizeof(adc), 139 + 33 * 32).found);
    assert(!checked_frame(adc, sizeof(adc), 1055).found);
    assert(!checked_frame(adc, 100, 200).found);
}

static nedap_xs_response_t first_frame(const uint8_t *adc, unsigned count) {
    nedap_xs_response_t frame = {.boundary_errors = 64};
    for (unsigned start = 33 * 32; start + (64 + 4) * 32 <= count; start++) {
        frame = checked_frame(adc, count, start);
        if (frame.found) break;
    }
    return frame;
}

static void capture_input(const uint8_t *adc, unsigned count, unsigned step) {
    arm_source = adc;
    arm_period = count;
    arm_step = step;
    arm_abort = arm_stall = arm_running = false;
    arm_abort_after = arm_trace_len = 0;
}

static void response_bits(uint8_t frame[13], const uint8_t data[8]) {
    memset(frame, 0, 13);
    frame[4] = 0x80;
    for (unsigned bit = 0; bit < 64; bit++) {
        frame[(33 + bit) / 8] |= ((data[bit / 8] >> (7 - bit % 8)) & 1) << (7 - (33 + bit) % 8);
    }
}

static uint32_t test_random(uint32_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static unsigned capture_check(const uint8_t *adc, unsigned count, unsigned step);

static void frame_variation_tests(void) {
    uint32_t state = 0x13271001;
    uint8_t adc[8192], bits[13], data[8];
    for (unsigned trial = 0; trial < 128; trial++) {
        for (unsigned i = 0; i < 8; i++) data[i] = test_random(&state);
        if (trial < 2) memset(data, trial ? 0xff : 0, 8);
        response_bits(bits, data);
        unsigned offset = 139 + trial % 32, start = offset + 33 * 32;
        memset(adc, 128, sizeof(adc));
        waveform(adc + offset, bits, sizeof(bits), 32, 1, trial & 1);
        for (unsigned i = offset; i < offset + sizeof(bits) * 8 * 32; i++) {
            int level = adc[i] > 128 ? 190 + trial % 40 : 20 + trial % 60;
            adc[i] = level + (int)(test_random(&state) % 17) - 8;
        }
        nedap_xs_response_t result = checked_frame(adc, start + 2176, start);
        assert(result.found && memcmp(result.data, data, 8) == 0);
        for (unsigned damaged = 0; damaged < 2; damaged++) {
            for (unsigned i = start - 16; i <= start + 16; i++) checked_frame(adc, sizeof(adc), i);
            capture_check(adc, sizeof(adc), 16);
            unsigned half = test_random(&state) % 202;
            for (unsigned i = 0; i < 16; i++) adc[offset + half * 16 + i] ^= 255;
        }
    }
}

static unsigned capture_check(const uint8_t *adc, unsigned count, unsigned step) {
    nedap_xs_response_t expected = first_frame(adc, count), frame;
    capture_input(adc, count, step);
    uint16_t samples = 0;
    assert(nedap_capture(arm_capture, &samples, &frame, NULL) == PM3_SUCCESS);
    assert(!arm_running && arm_trace_len == 0 && frame.found == expected.found);
    if (expected.found) {
        assert(frame.start == expected.start && memcmp(frame.data, expected.data, 8) == 0);
        assert(!frame.boundary_errors);
        unsigned end = frame.start + (64 + 4) * 32;
        assert(samples >= end && nedap_xs_frame_at(arm_capture, samples, frame.start).found);
        // Larger DMA bursts can put the decoder behind the incoming samples.
        if (step <= 32) assert(samples < end + step);
    } else {
        assert(samples == NEDAP_XS_CAPTURE_SAMPLES);
    }
    return samples;
}

static void auth_capture_tests(void) {
    const uint8_t data[8] = {0xb3, 0xfd, 0x74, 0x57, 0x0b, 0x63, 0x1d, 0xec};
    const uint8_t other[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t bits[13], adc[9000];
    const unsigned steps[] = {1, 16, 32, 128};
    response_bits(bits, data);
    for (unsigned polarity = 0; polarity < 2; polarity++) {
        for (unsigned phase = 0; phase < 32; phase++) {
            memset(adc, 128, sizeof(adc));
            waveform(adc + 139 + phase, bits, sizeof(bits), 32, 1, polarity);
            for (unsigned i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
                assert(capture_check(adc, 8192, steps[i]) < 8192);
            }
        }
    }
    // Broken prefix, marker, or trailer never terminates the acquisition early.
    const unsigned corrupt[] = {0, 32, 97};
    for (unsigned i = 0; i < sizeof(corrupt) / sizeof(corrupt[0]); i++) {
        unsigned bit = corrupt[i];
        bits[bit / 8] ^= 1 << (7 - bit % 8);
        memset(adc, 128, sizeof(adc));
        waveform(adc + 139, bits, sizeof(bits), 32, 1, false);
        // Emit exactly four trailer bits, without the byte's three padding bits.
        unsigned end = 139 + (33 + 64 + 4) * 32;
        memset(adc + end, 128, sizeof(adc) - end);
        assert(capture_check(adc, 8192, 16) == 8192);
        bits[bit / 8] ^= 1 << (7 - bit % 8);
    }
    memset(adc, 128, sizeof(adc));
    waveform(adc + 2230, data, 8, 32, 1, false);
    assert(capture_check(adc, 8192, 16) == 8192);
    memset(adc, 128, sizeof(adc));
    assert(capture_check(adc, 8192, 16) == 8192);
    // The first complete frame wins, independently of the expected response.
    waveform(adc + 4000, bits, sizeof(bits), 32, 1, false);
    response_bits(bits, other);
    waveform(adc, bits, sizeof(bits), 32, 1, false);
    assert(capture_check(adc, 8192, 16) < 4000);
    assert(memcmp(first_frame(arm_capture, 8192).data, other, 8) == 0);
    uint16_t samples;
    nedap_xs_response_t frame;
    // A complete late frame is accepted; a truncated one is rejected.
    memset(adc, 128, sizeof(adc));
    waveform(adc + 4960, bits, sizeof(bits), 32, 1, false);
    assert(first_frame(adc, 8192).found);
    capture_check(adc, 8192, 16);
    memset(adc, 128, sizeof(adc));
    waveform(adc + 5050, bits, sizeof(bits), 32, 1, false);
    assert(capture_check(adc, 8192, 16) == 8192);
    capture_input(adc, 8192, 16);
    arm_abort_after = 2000;
    assert(nedap_capture(arm_capture, &samples, &frame, NULL) == PM3_EOPABORTED);
    assert(samples == 2000 && arm_trace_len == 0 && !arm_running && !frame.found);
    capture_input(adc, 8192, 16);
    arm_stall = true;
    assert(nedap_capture(arm_capture, &samples, &frame, NULL) == PM3_ETIMEOUT);
    assert(samples == 0 && arm_trace_len == 0 && !arm_running && !frame.found);
    for (unsigned i = 1; i < sizeof(recorded) / sizeof(recorded[0]); i++) {
        assert(first_frame(recorded[i].data, recorded[i].count).found);
        unsigned kept = capture_check(recorded[i].data, recorded[i].count, 16);
        assert(kept < recorded[i].count);
        printf("Recorded capture %u: %u -> %u samples, frame start %u\n",
               i, recorded[i].count, kept, first_frame(arm_capture, kept).start);
    }
}


static void wire_reset(const uint8_t *adc, unsigned count) {
    arm_source = adc;
    arm_period = count;
    arm_extra_ms = arm_elapsed_samples = 0;
    arm_running = arm_stall = arm_abort = arm_dma_fail = false;
    arm_abort_after = arm_field_starts = 0;
    wire_results = NULL;
    wire_results_size = 0;
    memset(arm_bigbuf + sizeof(arm_bigbuf) - 8192, 0x7e, 8192);
    arm_step = 16;
    wire_cleanups = wire_transmissions = wire_reply_count = 0;
    wire_malloc_calls = wire_malloc_fail_at = wire_abort_round = wire_fail_round = 0;
    wire_series = false;
    arm_idle_us = 0;
    wire_ctrl = 0;
    wire_malloc_fail = false;
    wire_tx_status = PM3_SUCCESS;
    des_calls = 0;
}

static void command_tests(void) {
    const uint8_t id[16] = {0xff, 0x93, 0xf0, 0x23, 0xa1, 0x89, 0x34, 0x4b,
                            0x0c, 0x15, 0x44, 0x27, 0x12, 0x00, 0x19, 0x53
                           };
    const uint8_t km[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                            0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01
                           };
    const uint8_t keys[16] = {0x39, 0x74, 0x61, 0x8b, 0x89, 0x25, 0x53, 0x9b,
                              0x37, 0xdc, 0xba, 0xeb, 0x3c, 0xde, 0xcc, 0x2e
                             };
    const uint8_t rnd[8] = {0x48, 0xfd, 0xfa, 0x34, 0xea, 0xb1, 0x08, 0xf3};
    const uint8_t chall[8] = {0x00, 0x7e, 0x6a, 0x8a, 0x43, 0xfd, 0xe9, 0x51};
    const uint8_t resp[8] = {0x31, 0x71, 0x24, 0x66, 0xb4, 0xcb, 0x7f, 0x16};
    uint8_t adc[32768], framed[13];
    memcpy(wire_chall, chall, 8);
    response_bits(framed, resp);
    memset(wire_rx, 128, sizeof(wire_rx));
    waveform(wire_rx + 1174, framed, sizeof(framed), 32, 1, false);
    for (unsigned len = 8; len <= 16; len += 8) {
        for (unsigned polarity = 0; polarity < 2; polarity++) {
            waveform(adc, id, len, 64, 3, polarity);
            unsigned expected_len = len;
            wire_reset(adc, len * 8 * 64);
            NedapRead();
            assert(wire_command == CMD_LF_NEDAP_READ && wire_status == PM3_SUCCESS);
            assert(wire_length == sizeof(lf_nedap_read_response_t));
            lf_nedap_read_response_t identity;
            memcpy(&identity, wire_reply, sizeof(identity));
            assert(identity.id_len == expected_len && memcmp(identity.id, id, expected_len) == 0);
            assert(wire_cleanups == 1 && wire_transmissions == 0 && !arm_running);
            for (unsigned mode = 0; mode < 8; mode++) {
                for (unsigned bad = 0; bad < 2; bad++) {
                    const unsigned delays[] = {0, 32, 256, 1024, 3784, 8192, 11976, 20168, 28360, 32768};
                    for (unsigned delay = 0; delay < sizeof(delays) / sizeof(delays[0]); delay++) {
                        uint8_t answer[8];
                        memcpy(answer, resp, 8);
                        if (bad) answer[3] ^= 1;
                        response_bits(framed, answer);
                        waveform(wire_rx + 1174, framed, sizeof(framed), 32, 1, false);
                        lf_nedap_auth_t request = {.count = 1, .flags = mode};
                        request.tx_delay = delays[delay];
                        memcpy(request.key, (mode & NEDAP_AUTH_CARD_KEYS) ? keys : km, 16);
                        memcpy(request.input, (mode & NEDAP_AUTH_CHALLENGE) ? chall : rnd, 8);
                        wire_reset(adc, len * 8 * 64);
                        NedapAuth(&request);
                        assert(wire_command == CMD_LF_NEDAP_AUTH && wire_length == sizeof(lf_nedap_auth_response_t));
                        lf_nedap_auth_response_t result;
                        memcpy(&result, wire_reply, sizeof(result));
                        if (len == 8 && !(mode & NEDAP_AUTH_FIRST_ID)) {
                            assert(wire_status == PM3_ESOFT && result.flags == NEDAP_AUTH_CALCULATED);
                            assert(!wire_transmissions && !result.id_end_samples && wire_cleanups == 1);
                            continue;
                        }
                        assert(wire_status == (bad ? PM3_ESOFT : PM3_SUCCESS));
                        assert(result.flags == (bad ? 7 : 15));
                        assert(result.ctrl == 0);
                        unsigned actual_len = (mode & NEDAP_AUTH_FIRST_ID) ? 8 : 16;
                        assert(result.id_len == actual_len && memcmp(result.id, id, actual_len) == 0);
                        assert(memcmp(result.resp, answer, 8) == 0);
                        assert(result.id_end_samples == result.id_samples + ((mode & NEDAP_AUTH_FIRST_ID) ? 0 : 64 * 64) + 32);
                        assert(result.tx_samples >= result.id_end_samples + request.tx_delay);
                        if (mode & NEDAP_AUTH_FIRST_ID) {
                            // The mock deliberately spends 256 samples per DES call.
                            unsigned ready = ((result.id_samples + 15) & ~15U)
                                             + ((mode & NEDAP_AUTH_CARD_KEYS) ? 2 : 4) * 16 * arm_step;
                            unsigned target = result.id_end_samples + request.tx_delay;
                            if (target < ready) {
                                target = ready;
                            }
                            assert(result.tx_samples >= target && result.tx_samples <= target + arm_step);
                        } else {
                            assert(result.tx_samples < result.id_end_samples + request.tx_delay + arm_step);
                        }
                        assert(result.samples < 8192 && wire_transmissions == 1 && wire_cleanups == 1 && !arm_running);
                    }
                }
            }
        }
    }
    waveform(adc, id, 16, 64, 3, false);
    for (unsigned ctrl = 0; ctrl < 16; ctrl++) {
        for (unsigned mode = 0; mode < 8; mode++) {
            for (unsigned wrong_ctrl = 0; wrong_ctrl < 2; wrong_ctrl++) {
                const uint8_t *answer = control_responses[(ctrl + wrong_ctrl) % 16];
                response_bits(framed, answer);
                waveform(wire_rx + 1174, framed, sizeof(framed), 32, 1, false);
                lf_nedap_auth_t controlled = {.count = 1, .flags = mode, .ctrl = ctrl, .tx_delay = NEDAP_AUTH_DEFAULT_DELAY};
                memcpy(controlled.key, (mode & NEDAP_AUTH_CARD_KEYS) ? keys : km, 16);
                memcpy(controlled.input, (mode & NEDAP_AUTH_CHALLENGE) ? chall : rnd, 8);
                wire_reset(adc, 8192);
                wire_ctrl = ctrl;
                NedapAuth(&controlled);
                assert(wire_command == CMD_LF_NEDAP_AUTH && wire_length == sizeof(lf_nedap_auth_response_t));
                assert(wire_status == (wrong_ctrl ? PM3_ESOFT : PM3_SUCCESS));
                lf_nedap_auth_response_t result;
                memcpy(&result, wire_reply, sizeof(result));
                assert(result.ctrl == ctrl && result.flags == (wrong_ctrl ? 7 : 15));
                assert(memcmp(result.calculation.expected_resp, control_responses[ctrl], 8) == 0);
                assert(memcmp(result.resp, answer, 8) == 0);
                assert(wire_transmissions == 1 && wire_cleanups == 1 && !arm_running);
            }
        }
    }
    wire_reset(adc, 8192);
    lf_nedap_auth_t request = {.count = 1, .flags = 0x80};
    NedapAuth(&request);
    assert(wire_status == PM3_EINVARG && wire_length == 0 && wire_cleanups == 0);
    wire_reply_count = 0;
    request.flags = 0;
    request.tx_delay = NEDAP_AUTH_MAX_DELAY + 1;
    NedapAuth(&request);
    assert(wire_status == PM3_EINVARG && wire_length == 0 && wire_cleanups == 0);
    wire_reply_count = 0;
    request.tx_delay = 0;
    const uint8_t invalid_controls[] = {16, 255};
    for (unsigned i = 0; i < sizeof(invalid_controls); i++) {
        wire_reply_count = 0;
        request.ctrl = invalid_controls[i];
        NedapAuth(&request);
        assert(wire_status == PM3_EINVARG && wire_length == 0 && wire_cleanups == 0);
        assert(!arm_field_starts && !wire_transmissions);
    }
    wire_reply_count = 0;
    request.ctrl = 0;
    wire_malloc_fail = true;
    NedapAuth(&request);
    assert(wire_status == PM3_EMALLOC && wire_cleanups == 1 && !arm_field_starts);
    wire_reset(adc, 8192);
    arm_abort = true;
    NedapRead();
    assert(wire_status == PM3_EOPABORTED && wire_transmissions == 0 && wire_cleanups == 1);
    // A valid first block alone is insufficient for this 128-bit stage.
    memset(adc, 128, sizeof(adc));
    waveform(adc, id, 8, 64, 1, false);
    wire_reset(adc, sizeof(adc));
    NedapAuth(&request);
    assert(wire_status == PM3_ESOFT && wire_transmissions == 0 && wire_cleanups == 1);
    lf_nedap_auth_response_t partial;
    memcpy(&partial, wire_reply, sizeof(partial));
    assert(partial.flags == NEDAP_AUTH_CALCULATED && partial.id_len == 8 && !partial.tx_samples);
    // One complete identity followed by a flat signal needs no next header.
    memset(adc, 128, sizeof(adc));
    waveform(adc, id, 16, 64, 1, false);
    response_bits(framed, resp);
    waveform(wire_rx + 1174, framed, sizeof(framed), 32, 1, false);
    memcpy(request.key, km, 16);
    memcpy(request.input, rnd, 8);
    wire_reset(adc, sizeof(adc));
    NedapAuth(&request);
    assert(wire_status == PM3_SUCCESS && wire_transmissions == 1 && wire_cleanups == 1);
    memcpy(&partial, wire_reply, sizeof(partial));
    assert(partial.id_len == 16 && partial.flags == 15);
    assert(partial.tx_samples < partial.id_end_samples + arm_step);
    puts("Shared reader/AUTH command tests: OK");
}

static void keyless_command_tests(void) {
    const uint8_t id[16] = {0xff, 0x93, 0xf0, 0x23, 0xa1, 0x89, 0x34, 0x4b,
                            0x0c, 0x15, 0x44, 0x27, 0x12, 0x00, 0x19, 0x53};
    const uint8_t chall[8] = {0xf4, 0x25, 0xa0, 0xb6, 0x40, 0x24, 0x91, 0x20};
    const uint8_t arbitrary_resp[8] = {0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67};
    const uint8_t zero[8] = {0};
    uint8_t adc[32768], framed[13];
    waveform(adc, id, sizeof(id), 64, 3, false);
    memcpy(wire_chall, chall, sizeof(chall));
    for (unsigned first_id = 0; first_id < 2; first_id++) {
        for (unsigned ctrl = 0; ctrl < 16; ctrl++) {
            for (unsigned outcome = 0; outcome < 4; outcome++) {
                lf_nedap_auth_t request = {
                    .count = 1,
                    .flags = NEDAP_AUTH_KEYLESS | NEDAP_AUTH_CHALLENGE
                             | (first_id ? NEDAP_AUTH_FIRST_ID : 0),
                    .ctrl = ctrl, .tx_delay = NEDAP_AUTH_DEFAULT_DELAY
                };
                // Unused key bytes must have no effect on a raw exchange.
                memset(request.key, 0xa5, sizeof(request.key));
                memcpy(request.input, chall, sizeof(chall));
                const uint8_t *answer = (outcome == 1) ? zero : arbitrary_resp;
                memset(wire_rx, 128, sizeof(wire_rx));
                if (outcome < 2) {
                    response_bits(framed, answer);
                    waveform(wire_rx + 1174, framed, sizeof(framed), 32, 1, false);
                }
                wire_reset(adc, 8192);
                wire_ctrl = ctrl;
                if (outcome == 3) wire_tx_status = PM3_ETIMEOUT;
                NedapAuth(&request);
                assert(wire_command == CMD_LF_NEDAP_AUTH && wire_length == sizeof(lf_nedap_auth_response_t));
                lf_nedap_auth_response_t result;
                memcpy(&result, wire_reply, sizeof(result));
                assert(des_calls == 0 && result.crypto_us == 0);
                assert(memcmp(result.rand_r, zero, sizeof(zero)) == 0);
                nedap_auth_calculation_t expected = {0};
                memcpy(expected.chall, chall, sizeof(chall));
                assert(memcmp(&result.calculation, &expected, sizeof(expected)) == 0);
                assert(result.ctrl == ctrl && result.id_len == (first_id ? 8 : 16));
                assert(memcmp(result.id, id, result.id_len) == 0);
                assert(result.tx_samples >= result.id_end_samples + request.tx_delay);
                if (outcome < 2) {
                    assert(wire_status == PM3_SUCCESS);
                    assert(result.flags == (NEDAP_AUTH_TRANSMITTED | NEDAP_AUTH_RECEIVED));
                    assert(memcmp(result.resp, answer, sizeof(result.resp)) == 0);
                    assert(result.samples > 0 && result.samples < NEDAP_XS_CAPTURE_SAMPLES);
                } else if (outcome == 2) {
                    assert(wire_status == PM3_ESOFT && result.flags == NEDAP_AUTH_TRANSMITTED);
                    assert(result.samples == NEDAP_XS_CAPTURE_SAMPLES);
                } else {
                    assert(wire_status == PM3_ETIMEOUT && result.flags == 0 && result.samples == 0);
                }
                assert(wire_transmissions == 1 && wire_cleanups == 1 && !arm_running);
            }
        }
    }
    const uint8_t invalid_flags[] = {
        NEDAP_AUTH_KEYLESS,
        NEDAP_AUTH_KEYLESS | NEDAP_AUTH_FIRST_ID,
        NEDAP_AUTH_KEYLESS | NEDAP_AUTH_CARD_KEYS | NEDAP_AUTH_CHALLENGE
    };
    for (unsigned i = 0; i < sizeof(invalid_flags); i++) {
        lf_nedap_auth_t request = {.count = 1, .flags = invalid_flags[i]};
        wire_reset(adc, 8192);
        NedapAuth(&request);
        assert(wire_status == PM3_EINVARG && wire_length == 0);
        assert(!arm_field_starts && !wire_transmissions && !wire_cleanups && !des_calls);
    }
    puts("Keyless AUTH command tests: OK");
}

static void zero_key_command_tests(void) {
    const uint8_t id[16] = {0xff, 0x93, 0xf0, 0x23, 0xa1, 0x89, 0x34, 0x4b,
                            0x0c, 0x15, 0x44, 0x27, 0x12, 0x00, 0x19, 0x53};
    const uint8_t rnd[8] = {0x48, 0xfd, 0xfa, 0x34, 0xea, 0xb1, 0x08, 0xf3};
    // Independent PyCryptodome vectors: explicit zero Km, then zero card keys.
    const uint8_t challenges[2][8] = {
        {0x0a, 0x55, 0x7e, 0x51, 0xf8, 0xf6, 0xe9, 0x46},
        {0x53, 0x52, 0xc5, 0x78, 0x9c, 0xff, 0x52, 0x72}
    };
    const uint8_t responses[2][8] = {
        {0x45, 0x31, 0xf8, 0xf8, 0xf6, 0x2b, 0x5f, 0xce},
        {0xe1, 0x0c, 0x8a, 0x08, 0x06, 0xd4, 0xbd, 0x5b}
    };
    uint8_t adc[32768], framed[13];
    waveform(adc, id, sizeof(id), 64, 3, false);
    for (unsigned card_keys = 0; card_keys < 2; card_keys++) {
        lf_nedap_auth_t request = {
                    .count = 1,
            .flags = card_keys ? NEDAP_AUTH_CARD_KEYS : 0,
            .tx_delay = NEDAP_AUTH_DEFAULT_DELAY
        };
        memcpy(request.input, rnd, sizeof(rnd));
        memcpy(wire_chall, challenges[card_keys], sizeof(wire_chall));
        memset(wire_rx, 128, sizeof(wire_rx));
        response_bits(framed, responses[card_keys]);
        waveform(wire_rx + 1174, framed, sizeof(framed), 32, 1, false);
        wire_reset(adc, 8192);
        NedapAuth(&request);
        assert(wire_status == PM3_SUCCESS && wire_length == sizeof(lf_nedap_auth_response_t));
        lf_nedap_auth_response_t result;
        memcpy(&result, wire_reply, sizeof(result));
        assert(des_calls == (card_keys ? 2 : 4));
        assert(result.flags == (NEDAP_AUTH_CALCULATED | NEDAP_AUTH_TRANSMITTED
                                | NEDAP_AUTH_RECEIVED | NEDAP_AUTH_VERIFIED));
        assert(memcmp(result.rand_r, rnd, sizeof(rnd)) == 0);
        assert(memcmp(result.resp, responses[card_keys], sizeof(result.resp)) == 0);
    }
    puts("Explicit zero-key AUTH command tests: OK");
}

// Independent PyCryptodome vectors for 32 different reader inputs, ctrl 9.
static const struct { uint8_t rnd[8], chall[8], resp[8]; } series_vectors[4][32] = {
    {
        {{0x03,0x20,0x3d,0x5a,0x77,0x94,0xb1,0xce}, {0x05,0x24,0xa8,0xe1,0x5e,0x5c,0xc7,0x22}, {0xba,0x2f,0x5c,0xf5,0x3c,0xb0,0x1f,0xbf}},
        {{0x14,0x31,0x4e,0x6b,0x88,0xa5,0xc2,0xdf}, {0x2c,0x40,0xb3,0x2e,0x69,0xed,0xe5,0x6e}, {0x11,0xbb,0xf4,0x71,0xcc,0x83,0x30,0xa1}},
        {{0x25,0x42,0x5f,0x7c,0x99,0xb6,0xd3,0xf0}, {0xe1,0x72,0x64,0xb8,0xfd,0x5b,0xa3,0x98}, {0xca,0xc8,0x91,0x5a,0x9e,0x38,0x8f,0xc5}},
        {{0x36,0x53,0x70,0x8d,0xaa,0xc7,0xe4,0x01}, {0x72,0x19,0x25,0x6f,0xed,0x63,0x27,0xf7}, {0xbd,0xcd,0x28,0xa4,0x8a,0x64,0xc2,0x5e}},
        {{0x47,0x64,0x81,0x9e,0xbb,0xd8,0xf5,0x12}, {0xba,0xb1,0x24,0x02,0x29,0x79,0x55,0x40}, {0x8c,0xb7,0x28,0x01,0x67,0xaa,0xac,0xc0}},
        {{0x58,0x75,0x92,0xaf,0xcc,0xe9,0x06,0x23}, {0xcf,0x42,0xfd,0x78,0xa7,0x04,0x5a,0xe1}, {0xbf,0x4d,0xb6,0x73,0x58,0x26,0xfa,0x41}},
        {{0x69,0x86,0xa3,0xc0,0xdd,0xfa,0x17,0x34}, {0x59,0x17,0xac,0x27,0x90,0x37,0x30,0x1c}, {0x71,0x52,0x45,0xd3,0x7e,0x48,0x93,0x2e}},
        {{0x7a,0x97,0xb4,0xd1,0xee,0x0b,0x28,0x45}, {0x13,0x6b,0x39,0x32,0xd0,0x85,0xfc,0x7a}, {0x34,0x61,0xc8,0x90,0xaf,0x45,0x64,0xdf}},
        {{0x8b,0xa8,0xc5,0xe2,0xff,0x1c,0x39,0x56}, {0x87,0x4c,0xa4,0x72,0x8f,0x28,0x97,0x9a}, {0x67,0x89,0xf5,0x69,0x0c,0xa7,0x3c,0xef}},
        {{0x9c,0xb9,0xd6,0xf3,0x10,0x2d,0x4a,0x67}, {0xfa,0x7d,0x14,0x98,0x9f,0x0a,0x4d,0x8e}, {0x32,0x50,0x52,0x1b,0x78,0x54,0x21,0x82}},
        {{0xad,0xca,0xe7,0x04,0x21,0x3e,0x5b,0x78}, {0xe1,0x29,0x7a,0x8a,0x64,0xc7,0x72,0x97}, {0x5a,0xb9,0x14,0xb8,0x86,0x1e,0xc0,0x9f}},
        {{0xbe,0xdb,0xf8,0x15,0x32,0x4f,0x6c,0x89}, {0x6c,0x61,0x7a,0x97,0xfb,0x2f,0x9f,0x27}, {0x95,0xcc,0x1a,0x43,0x9e,0x45,0xcb,0x3b}},
        {{0xcf,0xec,0x09,0x26,0x43,0x60,0x7d,0x9a}, {0xb4,0x42,0x7a,0x80,0xb9,0x90,0x66,0x7a}, {0x82,0x65,0x54,0x16,0x50,0x1b,0x08,0x7a}},
        {{0xe0,0xfd,0x1a,0x37,0x54,0x71,0x8e,0xab}, {0x1c,0x93,0x09,0xd0,0xa7,0x61,0xad,0x6e}, {0x2d,0xc7,0xf2,0x1d,0x10,0xec,0x62,0x63}},
        {{0xf1,0x0e,0x2b,0x48,0x65,0x82,0x9f,0xbc}, {0xed,0x38,0xb5,0x2e,0x1f,0x77,0x0f,0x34}, {0x0a,0x0a,0x55,0xc5,0x73,0x92,0x87,0xc1}},
        {{0x02,0x1f,0x3c,0x59,0x76,0x93,0xb0,0xcd}, {0xf9,0xb3,0xea,0x3b,0xbc,0x44,0x02,0x44}, {0x74,0x68,0xca,0x28,0xf6,0x3d,0x55,0x2b}},
        {{0x13,0x30,0x4d,0x6a,0x87,0xa4,0xc1,0xde}, {0xd4,0x90,0x86,0x25,0xfe,0x8d,0x6f,0x7f}, {0x53,0xe3,0xc5,0x80,0x3e,0x10,0x8e,0xc1}},
        {{0x24,0x41,0x5e,0x7b,0x98,0xb5,0xd2,0xef}, {0xa2,0x25,0x56,0xd5,0x2f,0x89,0x47,0xbf}, {0xc7,0x7a,0x1c,0x97,0x10,0x3a,0x8d,0x1c}},
        {{0x35,0x52,0x6f,0x8c,0xa9,0xc6,0xe3,0x00}, {0xdf,0x92,0xe9,0xd4,0x60,0xba,0x98,0xc9}, {0x59,0x3a,0x64,0xf4,0xc1,0x87,0x8f,0xcb}},
        {{0x46,0x63,0x80,0x9d,0xba,0xd7,0xf4,0x11}, {0xf5,0x13,0xa3,0xe2,0xdb,0x78,0xcd,0x4c}, {0x7c,0x20,0x03,0x94,0x77,0x9e,0x88,0x37}},
        {{0x57,0x74,0x91,0xae,0xcb,0xe8,0x05,0x22}, {0x88,0xd1,0x65,0x86,0x88,0x08,0xe8,0x4d}, {0x33,0xea,0x8e,0x35,0x4e,0xbb,0x95,0x9b}},
        {{0x68,0x85,0xa2,0xbf,0xdc,0xf9,0x16,0x33}, {0x03,0x08,0x79,0x95,0xdf,0xe3,0x7a,0x49}, {0x11,0xb7,0x85,0xd1,0x65,0xc0,0xf9,0xb0}},
        {{0x79,0x96,0xb3,0xd0,0xed,0x0a,0x27,0x44}, {0x5d,0x40,0x86,0xce,0x2c,0xeb,0xcb,0xf8}, {0x57,0xb2,0x5e,0xf5,0x83,0xaa,0x82,0xb7}},
        {{0x8a,0xa7,0xc4,0xe1,0xfe,0x1b,0x38,0x55}, {0xa5,0xa0,0x2f,0x9b,0x3a,0x1a,0x95,0x9b}, {0x9e,0x68,0x42,0xac,0x63,0x69,0xd0,0xcd}},
        {{0x9b,0xb8,0xd5,0xf2,0x0f,0x2c,0x49,0x66}, {0x53,0xa3,0xc6,0x8c,0xb9,0xb8,0x4b,0x0f}, {0xf4,0xbd,0xa1,0x71,0xed,0x67,0xbe,0x46}},
        {{0xac,0xc9,0xe6,0x03,0x20,0x3d,0x5a,0x77}, {0xa9,0xff,0x54,0x8e,0xe9,0x75,0xb3,0x7b}, {0x17,0x93,0x5c,0x92,0x04,0x56,0x77,0x6a}},
        {{0xbd,0xda,0xf7,0x14,0x31,0x4e,0x6b,0x88}, {0xe2,0xf9,0xc9,0x24,0x15,0x99,0x72,0xf1}, {0x49,0x7a,0xb7,0x92,0xe2,0x01,0xdf,0x77}},
        {{0xce,0xeb,0x08,0x25,0x42,0x5f,0x7c,0x99}, {0xb3,0xc9,0xde,0x7c,0x99,0x4a,0xbe,0x7a}, {0x8e,0x39,0xc3,0x53,0xeb,0x7b,0x53,0x84}},
        {{0xdf,0xfc,0x19,0x36,0x53,0x70,0x8d,0xaa}, {0x4f,0xb2,0x92,0xeb,0x4f,0x82,0x2c,0x96}, {0x3d,0xd5,0xe4,0x1b,0x92,0xa2,0x02,0x0e}},
        {{0xf0,0x0d,0x2a,0x47,0x64,0x81,0x9e,0xbb}, {0xf3,0xb1,0x74,0xa4,0xd5,0xf5,0x9d,0xf6}, {0x5d,0xda,0xb1,0x17,0xe6,0x4d,0x79,0xb8}},
        {{0x01,0x1e,0x3b,0x58,0x75,0x92,0xaf,0xcc}, {0xa4,0xc5,0xf2,0x0d,0xc8,0x75,0xc7,0x1f}, {0x61,0x06,0xf0,0x94,0x05,0xb9,0x9b,0x4c}},
        {{0x12,0x2f,0x4c,0x69,0x86,0xa3,0xc0,0xdd}, {0x77,0xb2,0xec,0xbc,0x4b,0xc5,0x0b,0xbe}, {0xbf,0xf2,0xad,0xa1,0x3f,0xe8,0xc6,0xa2}},
    },
    {
        {{0x03,0x20,0x3d,0x5a,0x77,0x94,0xb1,0xce}, {0x20,0x29,0xa4,0x4e,0x9c,0x9a,0x0b,0xf0}, {0x62,0x97,0x59,0x4b,0x3e,0xdf,0xce,0x97}},
        {{0x14,0x31,0x4e,0x6b,0x88,0xa5,0xc2,0xdf}, {0xb8,0x93,0xe3,0x4c,0xc7,0x60,0x82,0x0b}, {0xe8,0x4b,0x06,0xca,0x8c,0x4e,0xcf,0x64}},
        {{0x25,0x42,0x5f,0x7c,0x99,0xb6,0xd3,0xf0}, {0x25,0x04,0x1b,0xa2,0x34,0xa8,0x79,0xdf}, {0x0b,0x1b,0xd9,0xbe,0xc8,0x21,0xa7,0x6f}},
        {{0x36,0x53,0x70,0x8d,0xaa,0xc7,0xe4,0x01}, {0x05,0x5d,0x6a,0xf3,0x68,0x8a,0xad,0x14}, {0xf1,0x5c,0x92,0x2f,0x4f,0x03,0x54,0xe7}},
        {{0x47,0x64,0x81,0x9e,0xbb,0xd8,0xf5,0x12}, {0x43,0x13,0x52,0x82,0xf6,0xad,0x2c,0xe8}, {0x56,0xd7,0x84,0x45,0x89,0xc2,0x96,0xb3}},
        {{0x58,0x75,0x92,0xaf,0xcc,0xe9,0x06,0x23}, {0x43,0x43,0xa9,0x95,0x1b,0xa4,0x82,0x5c}, {0xce,0x88,0xaa,0x2b,0x64,0x7e,0x7d,0x36}},
        {{0x69,0x86,0xa3,0xc0,0xdd,0xfa,0x17,0x34}, {0x46,0x92,0x55,0x30,0x57,0x84,0x97,0x66}, {0xc7,0xbc,0x1f,0x3a,0x1c,0x02,0x15,0x46}},
        {{0x7a,0x97,0xb4,0xd1,0xee,0x0b,0x28,0x45}, {0x47,0xde,0xa1,0xf6,0x2c,0x88,0x27,0x13}, {0x27,0xb3,0x3b,0xb7,0x0a,0x51,0x53,0x9c}},
        {{0x8b,0xa8,0xc5,0xe2,0xff,0x1c,0x39,0x56}, {0x6d,0x8c,0xf1,0x9f,0xc5,0xb2,0xb4,0xed}, {0xe0,0x23,0xa5,0x62,0x1d,0x8f,0x72,0xdb}},
        {{0x9c,0xb9,0xd6,0xf3,0x10,0x2d,0x4a,0x67}, {0x95,0xdd,0x57,0xac,0xa6,0xa3,0xf7,0xdd}, {0x7a,0x7e,0x59,0x1d,0xe6,0x1d,0xb9,0x72}},
        {{0xad,0xca,0xe7,0x04,0x21,0x3e,0x5b,0x78}, {0x2a,0xf1,0x7a,0xbb,0x70,0x9f,0xc6,0xad}, {0x9f,0xd9,0x2c,0x32,0x3f,0x4f,0x9c,0x90}},
        {{0xbe,0xdb,0xf8,0x15,0x32,0x4f,0x6c,0x89}, {0x7e,0xdd,0x7e,0x10,0x69,0x39,0xf0,0x72}, {0x0c,0xf9,0x97,0x45,0x5c,0x87,0xdb,0x97}},
        {{0xcf,0xec,0x09,0x26,0x43,0x60,0x7d,0x9a}, {0x5b,0x3c,0xe8,0xf5,0x48,0x3a,0xef,0x3f}, {0x2f,0xcc,0x31,0x5c,0x81,0x00,0x80,0x2f}},
        {{0xe0,0xfd,0x1a,0x37,0x54,0x71,0x8e,0xab}, {0x91,0xcb,0xe2,0xc5,0x3e,0xaf,0xf6,0xcf}, {0x51,0x58,0xcf,0x73,0xee,0xc5,0x8e,0x55}},
        {{0xf1,0x0e,0x2b,0x48,0x65,0x82,0x9f,0xbc}, {0x5a,0x67,0x3e,0xbc,0xea,0x08,0xe3,0x83}, {0xdd,0xdb,0x23,0xed,0xb8,0x0c,0xe5,0xc7}},
        {{0x02,0x1f,0x3c,0x59,0x76,0x93,0xb0,0xcd}, {0xdf,0x52,0x8d,0x46,0xa4,0xf4,0xfb,0xed}, {0xd2,0x12,0x24,0x36,0xad,0xce,0x0e,0x85}},
        {{0x13,0x30,0x4d,0x6a,0x87,0xa4,0xc1,0xde}, {0x0f,0xb4,0x6d,0x08,0xe4,0xe8,0xfa,0x8a}, {0x39,0xd8,0x09,0x2b,0xe2,0xf6,0x06,0xca}},
        {{0x24,0x41,0x5e,0x7b,0x98,0xb5,0xd2,0xef}, {0xa9,0x9d,0x5d,0xcb,0xc0,0xd7,0x0a,0x20}, {0x02,0xd7,0x13,0x5d,0x83,0x89,0xd4,0x9f}},
        {{0x35,0x52,0x6f,0x8c,0xa9,0xc6,0xe3,0x00}, {0x87,0x5e,0x20,0xe6,0x98,0xce,0x42,0xc3}, {0x56,0x97,0x3a,0x8d,0x9a,0x2d,0xa5,0x6d}},
        {{0x46,0x63,0x80,0x9d,0xba,0xd7,0xf4,0x11}, {0xb8,0x72,0x98,0x41,0x54,0x7d,0x8d,0x89}, {0xa1,0x86,0xbc,0xc2,0xd7,0xeb,0x45,0x59}},
        {{0x57,0x74,0x91,0xae,0xcb,0xe8,0x05,0x22}, {0x24,0x44,0xbd,0x87,0x24,0x71,0xa9,0x6a}, {0xbe,0xbe,0xd0,0x3a,0xf2,0xb0,0xaf,0x71}},
        {{0x68,0x85,0xa2,0xbf,0xdc,0xf9,0x16,0x33}, {0x97,0x3f,0x09,0x5c,0xef,0x2d,0x0f,0x26}, {0xf8,0x4d,0x2f,0x5b,0x85,0x18,0xf6,0x28}},
        {{0x79,0x96,0xb3,0xd0,0xed,0x0a,0x27,0x44}, {0x5c,0x0d,0x5d,0x3d,0xd8,0xf7,0x8b,0xd6}, {0xc3,0x3f,0x60,0xd5,0xfd,0x27,0x63,0xf1}},
        {{0x8a,0xa7,0xc4,0xe1,0xfe,0x1b,0x38,0x55}, {0xcc,0x29,0xa3,0xe7,0x02,0xb1,0xa6,0x53}, {0x60,0x58,0xce,0xb9,0xc1,0x70,0x09,0xac}},
        {{0x9b,0xb8,0xd5,0xf2,0x0f,0x2c,0x49,0x66}, {0x78,0x3f,0x4b,0xdd,0xa0,0xca,0xa4,0x40}, {0xd1,0xe6,0xc3,0xb4,0x38,0xa5,0x54,0x5e}},
        {{0xac,0xc9,0xe6,0x03,0x20,0x3d,0x5a,0x77}, {0x53,0xac,0x47,0x7c,0xe6,0x84,0x35,0x9f}, {0x28,0xfa,0x96,0x78,0x12,0xb6,0x76,0x2a}},
        {{0xbd,0xda,0xf7,0x14,0x31,0x4e,0x6b,0x88}, {0x51,0xac,0x99,0xbc,0xc7,0x59,0x94,0x5f}, {0x41,0xc3,0x72,0x9f,0x4c,0xd4,0x55,0x03}},
        {{0xce,0xeb,0x08,0x25,0x42,0x5f,0x7c,0x99}, {0x9b,0xcc,0x52,0xc3,0xb8,0x02,0x95,0x56}, {0x8e,0x21,0x32,0x44,0xa2,0x28,0x36,0xb4}},
        {{0xdf,0xfc,0x19,0x36,0x53,0x70,0x8d,0xaa}, {0x60,0xa1,0x11,0x71,0xd0,0xf9,0x25,0x32}, {0x8e,0xb9,0x8f,0x09,0xb6,0x46,0x56,0xb2}},
        {{0xf0,0x0d,0x2a,0x47,0x64,0x81,0x9e,0xbb}, {0xf5,0x3e,0x0e,0x9f,0xe4,0x61,0x2e,0x59}, {0xa8,0x41,0xaf,0xc1,0x73,0x59,0x13,0x1b}},
        {{0x01,0x1e,0x3b,0x58,0x75,0x92,0xaf,0xcc}, {0x3b,0x55,0xf7,0xa7,0xd6,0x6d,0xec,0x13}, {0xee,0x7d,0x09,0xf6,0xa6,0x48,0xea,0xb4}},
        {{0x12,0x2f,0x4c,0x69,0x86,0xa3,0xc0,0xdd}, {0xfb,0x81,0xaf,0x5a,0x2d,0xed,0x01,0xa5}, {0x7c,0x74,0xb3,0xd8,0x7a,0xb7,0xe6,0xa2}},
    },
    {
        {{0x03,0x20,0x3d,0x5a,0x77,0x94,0xb1,0xce}, {0x0d,0x03,0x7f,0x2e,0x61,0xef,0x88,0xdf}, {0x51,0xa8,0xc4,0x1e,0x4d,0xbe,0x3a,0x40}},
        {{0x14,0x31,0x4e,0x6b,0x88,0xa5,0xc2,0xdf}, {0xc2,0x64,0x66,0x4f,0x41,0xd8,0xfb,0x27}, {0x63,0x95,0x99,0xdd,0x8b,0x36,0x0d,0xa8}},
        {{0x25,0x42,0x5f,0x7c,0x99,0xb6,0xd3,0xf0}, {0x76,0xc3,0x22,0x99,0xb2,0x65,0x77,0x1a}, {0xda,0x59,0xdb,0xfe,0x01,0x70,0x04,0xf9}},
        {{0x36,0x53,0x70,0x8d,0xaa,0xc7,0xe4,0x01}, {0xe0,0x73,0x6a,0x02,0xcb,0xce,0x43,0x56}, {0x27,0xf6,0xa7,0xaf,0x37,0xc8,0x98,0xcc}},
        {{0x47,0x64,0x81,0x9e,0xbb,0xd8,0xf5,0x12}, {0x47,0x1d,0xb3,0x22,0x23,0xaa,0xe6,0x27}, {0x8c,0x48,0x9b,0xfc,0x48,0x1a,0x59,0xcb}},
        {{0x58,0x75,0x92,0xaf,0xcc,0xe9,0x06,0x23}, {0xb9,0x95,0x4f,0xe7,0x6f,0x16,0x62,0xd6}, {0xb0,0x36,0xd9,0xa3,0x20,0x7a,0x3f,0x29}},
        {{0x69,0x86,0xa3,0xc0,0xdd,0xfa,0x17,0x34}, {0xd5,0xae,0x56,0x9f,0x4e,0x0b,0x8e,0x5b}, {0x35,0xdb,0x7e,0xa0,0x4e,0x03,0x4e,0x02}},
        {{0x7a,0x97,0xb4,0xd1,0xee,0x0b,0x28,0x45}, {0xaa,0x85,0xc7,0xca,0x1b,0x25,0x34,0x7f}, {0xa8,0x15,0x6f,0x93,0x8d,0x70,0x4f,0x19}},
        {{0x8b,0xa8,0xc5,0xe2,0xff,0x1c,0x39,0x56}, {0xe0,0x99,0x57,0x67,0x84,0x31,0x21,0x5c}, {0x42,0x49,0x70,0x55,0xdb,0x84,0x0f,0x2d}},
        {{0x9c,0xb9,0xd6,0xf3,0x10,0x2d,0x4a,0x67}, {0x53,0xaf,0x06,0xc8,0x44,0x72,0xe5,0xd4}, {0xf3,0x93,0xba,0x39,0x0c,0x69,0xf5,0x8e}},
        {{0xad,0xca,0xe7,0x04,0x21,0x3e,0x5b,0x78}, {0x1a,0x0d,0xa0,0x15,0x75,0x70,0x4b,0xb9}, {0xe5,0x0b,0x56,0x63,0xda,0xbf,0x4e,0x74}},
        {{0xbe,0xdb,0xf8,0x15,0x32,0x4f,0x6c,0x89}, {0xb3,0x2b,0x3e,0xed,0x9c,0x64,0xe2,0x42}, {0xfe,0x2c,0xd7,0xa8,0x8d,0xb2,0xe6,0x37}},
        {{0xcf,0xec,0x09,0x26,0x43,0x60,0x7d,0x9a}, {0x77,0x33,0x1b,0x2e,0x80,0xe1,0xda,0x01}, {0x8e,0xd4,0xc3,0xdc,0x9b,0xd1,0xd1,0x7f}},
        {{0xe0,0xfd,0x1a,0x37,0x54,0x71,0x8e,0xab}, {0xe2,0x68,0x0e,0x8f,0xa2,0x0c,0x1f,0xcd}, {0xdf,0x94,0x24,0x6f,0x5e,0x74,0xab,0xb2}},
        {{0xf1,0x0e,0x2b,0x48,0x65,0x82,0x9f,0xbc}, {0xa9,0x69,0xcf,0x42,0x88,0x5c,0xe2,0xe7}, {0xc9,0x68,0x2d,0x73,0xb3,0xd8,0xf4,0xbe}},
        {{0x02,0x1f,0x3c,0x59,0x76,0x93,0xb0,0xcd}, {0x35,0x33,0xbf,0x4c,0xdc,0x8a,0x30,0xf5}, {0x55,0xea,0x22,0xec,0xf5,0xfd,0x82,0x84}},
        {{0x13,0x30,0x4d,0x6a,0x87,0xa4,0xc1,0xde}, {0x25,0x41,0x20,0x8c,0x89,0xff,0x40,0xbf}, {0xe9,0x3f,0x41,0x1f,0x4e,0xdd,0xbe,0x22}},
        {{0x24,0x41,0x5e,0x7b,0x98,0xb5,0xd2,0xef}, {0xae,0x80,0x84,0x2b,0x1e,0x71,0xd2,0x02}, {0x88,0x1e,0x73,0x23,0x6c,0x42,0x43,0xb6}},
        {{0x35,0x52,0x6f,0x8c,0xa9,0xc6,0xe3,0x00}, {0x85,0x49,0x26,0x9d,0x93,0xd7,0x38,0xac}, {0x21,0xf3,0xdf,0xf8,0xfd,0x1a,0xbf,0xd9}},
        {{0x46,0x63,0x80,0x9d,0xba,0xd7,0xf4,0x11}, {0x6e,0x51,0x4c,0x6f,0xea,0x7e,0x59,0x8e}, {0x20,0xb9,0x2f,0x0e,0x7a,0xcd,0x94,0x12}},
        {{0x57,0x74,0x91,0xae,0xcb,0xe8,0x05,0x22}, {0x71,0xbc,0xd0,0x36,0xae,0x24,0x21,0x3e}, {0x8d,0x53,0xd1,0x9b,0x31,0x24,0xa3,0x2f}},
        {{0x68,0x85,0xa2,0xbf,0xdc,0xf9,0x16,0x33}, {0x05,0xc9,0xe7,0xb0,0x57,0xc1,0xe4,0x60}, {0x96,0xc1,0x43,0x52,0x8c,0x2b,0x6d,0x5a}},
        {{0x79,0x96,0xb3,0xd0,0xed,0x0a,0x27,0x44}, {0x39,0xcf,0x06,0x14,0xe6,0x13,0xb7,0xdf}, {0x9e,0x2e,0x07,0x5a,0x98,0x36,0xb6,0x79}},
        {{0x8a,0xa7,0xc4,0xe1,0xfe,0x1b,0x38,0x55}, {0xc7,0xd5,0x1a,0xf4,0x8b,0x61,0x34,0x80}, {0x33,0x58,0x38,0x03,0x33,0xec,0xed,0x70}},
        {{0x9b,0xb8,0xd5,0xf2,0x0f,0x2c,0x49,0x66}, {0x07,0x03,0x80,0x96,0x82,0x41,0x33,0x40}, {0xc5,0x52,0x60,0x64,0x78,0x8b,0xe0,0x4c}},
        {{0xac,0xc9,0xe6,0x03,0x20,0x3d,0x5a,0x77}, {0x31,0x99,0xa9,0xa5,0x9d,0xa0,0x1a,0xd0}, {0x61,0x0b,0x29,0x84,0x02,0x3e,0xeb,0x60}},
        {{0xbd,0xda,0xf7,0x14,0x31,0x4e,0x6b,0x88}, {0x20,0x1f,0xa8,0x58,0xd8,0xfc,0x88,0xca}, {0x7f,0xdc,0x6a,0x68,0x8f,0xc6,0xb6,0xef}},
        {{0xce,0xeb,0x08,0x25,0x42,0x5f,0x7c,0x99}, {0xa8,0xbd,0x67,0x6d,0x99,0xdd,0xf7,0xb9}, {0x4f,0x23,0x1e,0xae,0xce,0x57,0x24,0x1e}},
        {{0xdf,0xfc,0x19,0x36,0x53,0x70,0x8d,0xaa}, {0x92,0x5c,0xf2,0xa7,0x93,0x81,0x90,0x52}, {0xb9,0x78,0xd0,0xbf,0xfb,0x86,0xf3,0x19}},
        {{0xf0,0x0d,0x2a,0x47,0x64,0x81,0x9e,0xbb}, {0x3a,0x3f,0xe0,0xd0,0xc5,0x6f,0xe6,0x21}, {0xe0,0x7d,0x67,0xbd,0xaa,0x02,0x24,0x93}},
        {{0x01,0x1e,0x3b,0x58,0x75,0x92,0xaf,0xcc}, {0xdc,0x20,0x4d,0x6e,0xd5,0x05,0x69,0xb7}, {0x9b,0x2a,0xc1,0xed,0x36,0x40,0xe7,0x61}},
        {{0x12,0x2f,0x4c,0x69,0x86,0xa3,0xc0,0xdd}, {0x09,0x47,0x85,0x47,0xbb,0x7e,0x0c,0x08}, {0x48,0x3f,0x40,0x06,0xe8,0x13,0xe4,0x3a}},
    },
    {
        {{0x03,0x20,0x3d,0x5a,0x77,0x94,0xb1,0xce}, {0x03,0x20,0x3d,0x5a,0x77,0x94,0xb1,0xce}, {0x05,0x24,0x43,0x62,0x81,0xa0,0xbf,0xde}},
        {{0x14,0x31,0x4e,0x6b,0x88,0xa5,0xc2,0xdf}, {0x14,0x31,0x4e,0x6b,0x88,0xa5,0xc2,0xdf}, {0x12,0x31,0x50,0x6f,0x8e,0xad,0xcc,0xeb}},
        {{0x25,0x42,0x5f,0x7c,0x99,0xb6,0xd3,0xf0}, {0x25,0x42,0x5f,0x7c,0x99,0xb6,0xd3,0xf0}, {0x1f,0x3e,0x5d,0x7c,0x9b,0xba,0xd9,0xf8}},
        {{0x36,0x53,0x70,0x8d,0xaa,0xc7,0xe4,0x01}, {0x36,0x53,0x70,0x8d,0xaa,0xc7,0xe4,0x01}, {0x2c,0x4b,0x6a,0x89,0xa8,0xc7,0xe6,0x05}},
        {{0x47,0x64,0x81,0x9e,0xbb,0xd8,0xf5,0x12}, {0x47,0x64,0x81,0x9e,0xbb,0xd8,0xf5,0x12}, {0x39,0x58,0x77,0x96,0xb5,0xd4,0xf3,0x12}},
        {{0x58,0x75,0x92,0xaf,0xcc,0xe9,0x06,0x23}, {0x58,0x75,0x92,0xaf,0xcc,0xe9,0x06,0x23}, {0x46,0x65,0x84,0xa3,0xc2,0xe1,0x00,0x1f}},
        {{0x69,0x86,0xa3,0xc0,0xdd,0xfa,0x17,0x34}, {0x69,0x86,0xa3,0xc0,0xdd,0xfa,0x17,0x34}, {0x53,0x72,0x91,0xb0,0xcf,0xee,0x0d,0x2c}},
        {{0x7a,0x97,0xb4,0xd1,0xee,0x0b,0x28,0x45}, {0x7a,0x97,0xb4,0xd1,0xee,0x0b,0x28,0x45}, {0x60,0x7f,0x9e,0xbd,0xdc,0xfb,0x1a,0x39}},
        {{0x8b,0xa8,0xc5,0xe2,0xff,0x1c,0x39,0x56}, {0x8b,0xa8,0xc5,0xe2,0xff,0x1c,0x39,0x56}, {0x6d,0x8c,0xab,0xca,0xe9,0x08,0x27,0x46}},
        {{0x9c,0xb9,0xd6,0xf3,0x10,0x2d,0x4a,0x67}, {0x9c,0xb9,0xd6,0xf3,0x10,0x2d,0x4a,0x67}, {0x7a,0x99,0xb8,0xd7,0xf6,0x15,0x34,0x53}},
        {{0xad,0xca,0xe7,0x04,0x21,0x3e,0x5b,0x78}, {0xad,0xca,0xe7,0x04,0x21,0x3e,0x5b,0x78}, {0x87,0xa6,0xc5,0xe4,0x03,0x22,0x41,0x60}},
        {{0xbe,0xdb,0xf8,0x15,0x32,0x4f,0x6c,0x89}, {0xbe,0xdb,0xf8,0x15,0x32,0x4f,0x6c,0x89}, {0x94,0xb3,0xd2,0xf1,0x10,0x2f,0x4e,0x6d}},
        {{0xcf,0xec,0x09,0x26,0x43,0x60,0x7d,0x9a}, {0xcf,0xec,0x09,0x26,0x43,0x60,0x7d,0x9a}, {0xa1,0xc0,0xdf,0xfe,0x1d,0x3c,0x5b,0x7a}},
        {{0xe0,0xfd,0x1a,0x37,0x54,0x71,0x8e,0xab}, {0xe0,0xfd,0x1a,0x37,0x54,0x71,0x8e,0xab}, {0xae,0xcd,0xec,0x0b,0x2a,0x49,0x68,0x87}},
        {{0xf1,0x0e,0x2b,0x48,0x65,0x82,0x9f,0xbc}, {0xf1,0x0e,0x2b,0x48,0x65,0x82,0x9f,0xbc}, {0xbb,0xda,0xf9,0x18,0x37,0x56,0x75,0x94}},
        {{0x02,0x1f,0x3c,0x59,0x76,0x93,0xb0,0xcd}, {0x02,0x1f,0x3c,0x59,0x76,0x93,0xb0,0xcd}, {0xc8,0xe7,0x06,0x25,0x44,0x63,0x82,0xa1}},
        {{0x13,0x30,0x4d,0x6a,0x87,0xa4,0xc1,0xde}, {0x13,0x30,0x4d,0x6a,0x87,0xa4,0xc1,0xde}, {0xd5,0xf4,0x13,0x32,0x51,0x70,0x8f,0xae}},
        {{0x24,0x41,0x5e,0x7b,0x98,0xb5,0xd2,0xef}, {0x24,0x41,0x5e,0x7b,0x98,0xb5,0xd2,0xef}, {0xe2,0x01,0x20,0x3f,0x5e,0x7d,0x9c,0xbb}},
        {{0x35,0x52,0x6f,0x8c,0xa9,0xc6,0xe3,0x00}, {0x35,0x52,0x6f,0x8c,0xa9,0xc6,0xe3,0x00}, {0xef,0x0e,0x2d,0x4c,0x6b,0x8a,0xa9,0xc8}},
        {{0x46,0x63,0x80,0x9d,0xba,0xd7,0xf4,0x11}, {0x46,0x63,0x80,0x9d,0xba,0xd7,0xf4,0x11}, {0xfc,0x1b,0x3a,0x59,0x78,0x97,0xb6,0xd5}},
        {{0x57,0x74,0x91,0xae,0xcb,0xe8,0x05,0x22}, {0x57,0x74,0x91,0xae,0xcb,0xe8,0x05,0x22}, {0x09,0x28,0x47,0x66,0x85,0xa4,0xc3,0xe2}},
        {{0x68,0x85,0xa2,0xbf,0xdc,0xf9,0x16,0x33}, {0x68,0x85,0xa2,0xbf,0xdc,0xf9,0x16,0x33}, {0x16,0x35,0x54,0x73,0x92,0xb1,0xd0,0xef}},
        {{0x79,0x96,0xb3,0xd0,0xed,0x0a,0x27,0x44}, {0x79,0x96,0xb3,0xd0,0xed,0x0a,0x27,0x44}, {0x23,0x42,0x61,0x80,0x9f,0xbe,0xdd,0xfc}},
        {{0x8a,0xa7,0xc4,0xe1,0xfe,0x1b,0x38,0x55}, {0x8a,0xa7,0xc4,0xe1,0xfe,0x1b,0x38,0x55}, {0x30,0x4f,0x6e,0x8d,0xac,0xcb,0xea,0x09}},
        {{0x9b,0xb8,0xd5,0xf2,0x0f,0x2c,0x49,0x66}, {0x9b,0xb8,0xd5,0xf2,0x0f,0x2c,0x49,0x66}, {0x3d,0x5c,0x7b,0x9a,0xb9,0xd8,0xf7,0x16}},
        {{0xac,0xc9,0xe6,0x03,0x20,0x3d,0x5a,0x77}, {0xac,0xc9,0xe6,0x03,0x20,0x3d,0x5a,0x77}, {0x4a,0x69,0x88,0xa7,0xc6,0xe5,0x04,0x23}},
        {{0xbd,0xda,0xf7,0x14,0x31,0x4e,0x6b,0x88}, {0xbd,0xda,0xf7,0x14,0x31,0x4e,0x6b,0x88}, {0x57,0x76,0x95,0xb4,0xd3,0xf2,0x11,0x30}},
        {{0xce,0xeb,0x08,0x25,0x42,0x5f,0x7c,0x99}, {0xce,0xeb,0x08,0x25,0x42,0x5f,0x7c,0x99}, {0x64,0x83,0xa2,0xc1,0xe0,0xff,0x1e,0x3d}},
        {{0xdf,0xfc,0x19,0x36,0x53,0x70,0x8d,0xaa}, {0xdf,0xfc,0x19,0x36,0x53,0x70,0x8d,0xaa}, {0x71,0x90,0xaf,0xce,0xed,0x0c,0x2b,0x4a}},
        {{0xf0,0x0d,0x2a,0x47,0x64,0x81,0x9e,0xbb}, {0xf0,0x0d,0x2a,0x47,0x64,0x81,0x9e,0xbb}, {0x7e,0x9d,0xbc,0xdb,0xfa,0x19,0x38,0x57}},
        {{0x01,0x1e,0x3b,0x58,0x75,0x92,0xaf,0xcc}, {0x01,0x1e,0x3b,0x58,0x75,0x92,0xaf,0xcc}, {0x8b,0xaa,0xc9,0xe8,0x07,0x26,0x45,0x64}},
        {{0x12,0x2f,0x4c,0x69,0x86,0xa3,0xc0,0xdd}, {0x12,0x2f,0x4c,0x69,0x86,0xa3,0xc0,0xdd}, {0x98,0xb7,0xd6,0xf5,0x14,0x33,0x52,0x71}},
    },
};

static void multi_command_tests(void) {
    const uint8_t id[16] = {0xff,0x93,0xf0,0x23,0xa1,0x89,0x34,0x4b,0x0c,0x15,0x44,0x27,0x12,0x00,0x19,0x53};
    const uint8_t km[16] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x01};
    const uint8_t card_keys[16] = {0x39,0x74,0x61,0x8b,0x89,0x25,0x53,0x9b,0x37,0xdc,0xba,0xeb,0x3c,0xde,0xcc,0x2e};
    const unsigned counts[] = {1, 2, 32};
    uint8_t adc[32768], framed[13], answer[8];
    waveform(adc, id, sizeof(id), 64, 3, false);
    assert(NEDAP_AUTH_MAX_COUNT == 32 && NEDAP_AUTH_REPEAT_WAIT == 388);
    for (unsigned mode = 0; mode < 5; mode++) {
        for (unsigned direct = 0; direct < 2; direct++) {
            if (mode == 4 && !direct) continue;
            for (unsigned short_id = 0; short_id < 2; short_id++) {
                for (unsigned c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
                    for (unsigned failure = 0; failure < 5; failure++) {
                        if (failure && counts[c] < 2) continue;
                        unsigned profile = mode ? mode - 1 : 0;
                        unsigned requested = counts[c];
                        unsigned completed = failure >= 2 ? 2 : requested;
                        lf_nedap_auth_t request = {.count = requested, .ctrl = 9, .tx_delay = NEDAP_AUTH_DEFAULT_DELAY};
                        if (direct) request.flags |= NEDAP_AUTH_CHALLENGE;
                        if (short_id) request.flags |= NEDAP_AUTH_FIRST_ID;
                        if (mode == 1 || mode == 3) request.flags |= NEDAP_AUTH_CARD_KEYS;
                        if (mode == 4) request.flags |= NEDAP_AUTH_KEYLESS;
                        if (mode == 0) memcpy(request.key, km, 16);
                        if (mode == 1) memcpy(request.key, card_keys, 16);
                        wire_reset(adc, 8192);
                        wire_series = true;
                        wire_ctrl = request.ctrl;
                        for (unsigned round = 0; round < requested; round++) {
                            memcpy(request.input[round], direct ? series_vectors[profile][round].chall : series_vectors[profile][round].rnd, 8);
                            memcpy(wire_series_chall[round], series_vectors[profile][round].chall, 8);
                            memcpy(answer, series_vectors[profile][round].resp, 8);
                            if (failure == 1 && round == 0) answer[3] ^= 1;
                            response_bits(framed, answer);
                            memset(wire_series_rx[round], 128, NEDAP_XS_CAPTURE_SAMPLES);
                            if (failure != 3 || round != 1) waveform(wire_series_rx[round] + 1174, framed, sizeof(framed), 32, 1, round & 1);
                        }
                        if (failure == 2) wire_abort_round = 2;
                        if (failure == 4) { wire_fail_round = 2; wire_tx_status = PM3_ETIMEOUT; }
                        NedapAuth(&request);
                        assert(wire_transmissions == completed && wire_reply_count == completed);
                        assert(wire_cleanups == 1 && !arm_running && arm_field_starts == 1);
                        assert(wire_results_size == requested * sizeof(lf_nedap_auth_response_t));
                        if (requested == 32) assert(wire_available < NEDAP_XS_CAPTURE_SAMPLES); // Retaining the ring makes this fit with EM reserved.
                        if (requested == 32 && failure != 4) {
                            assert(wire_results < arm_capture + arm_trace_len);
                            assert(memcmp(wire_results, &wire_replies[0].result, sizeof(lf_nedap_auth_response_t)) != 0);
                        }
                        assert(des_calls == (mode == 4 ? 0 : 2 * completed + ((mode == 0 || mode == 2) ? 2 : 0)));
                        for (unsigned round = 0; round < completed; round++) {
                            const lf_nedap_auth_response_t *result = &wire_replies[round].result;
                            int status = PM3_SUCCESS;
                            unsigned flags = mode == 4 ? NEDAP_AUTH_TRANSMITTED | NEDAP_AUTH_RECEIVED : 15;
                            if (failure == 1 && round == 0 && mode != 4) { status = PM3_ESOFT; flags &= ~NEDAP_AUTH_VERIFIED; }
                            if (failure >= 2 && round == 1) {
                                status = failure == 2 ? PM3_EOPABORTED : failure == 3 ? PM3_ESOFT : PM3_ETIMEOUT;
                                flags = mode == 4 ? 0 : NEDAP_AUTH_CALCULATED;
                                if (failure != 4) flags |= NEDAP_AUTH_TRANSMITTED;
                            }
                            assert(wire_replies[round].command == CMD_LF_NEDAP_AUTH && wire_replies[round].length == sizeof(*result));
                            assert(wire_replies[round].status == status && result->flags == flags);
                            assert(result->round == round + 1 && result->count == completed && result->ctrl == 9);
                            assert(result->id_len == (short_id ? 8 : 16) && memcmp(result->id, id, result->id_len) == 0);
                            assert(memcmp(result->calculation.chall, series_vectors[profile][round].chall, 8) == 0);
                            if (mode != 4) {
                                assert(memcmp(result->rand_r, series_vectors[profile][round].rnd, 8) == 0);
                                assert(memcmp(result->calculation.expected_resp, series_vectors[profile][round].resp, 8) == 0);
                            }
                            if (flags & NEDAP_AUTH_RECEIVED) {
                                memcpy(answer, series_vectors[profile][round].resp, 8);
                                if (failure == 1 && round == 0) answer[3] ^= 1;
                                assert(memcmp(result->resp, answer, 8) == 0);
                                assert(result->frame_start + 68 * 32 <= result->samples && result->samples < 8192);
                            }
                            if (round == 0) assert(result->wait_cycles == result->tx_samples - result->id_end_samples);
                            else {
                                assert(result->wait_cycles >= 388 && result->wait_cycles <= 389);
                                unsigned elapsed = wire_tx_started[round] - wire_rx_started[round - 1];
                                unsigned end = wire_replies[round - 1].result.frame_start + 68 * 32;
                                assert(elapsed >= (end + 388) * 8 && elapsed <= (end + 390) * 8);
                            }
                        }
                        const lf_nedap_auth_response_t *last = &wire_replies[completed - 1].result;
                        if (failure == 2) assert(last->samples == 2000 && arm_trace_len == 2000);
                        else if (failure == 3) assert(last->samples == 8192 && arm_trace_len == 8192);
                        else if (failure == 4) assert(last->samples == 0 && arm_trace_len == 0);
                        else {
                            nedap_xs_response_t saved = first_frame(arm_capture, arm_trace_len);
                            assert(arm_trace_len == last->samples && saved.found && memcmp(saved.data, last->resp, 8) == 0);
                        }
                    }
                }
            }
        }
    }
    for (unsigned invalid = 0; invalid < 2; invalid++) {
        lf_nedap_auth_t request = {.count = invalid ? 33 : 0};
        wire_reset(adc, 8192);
        NedapAuth(&request);
        assert(wire_reply_count == 1 && wire_status == PM3_EINVARG && wire_length == 0);
        assert(!wire_transmissions && !arm_field_starts && !wire_malloc_calls);
    }
    for (unsigned fail = 1; fail <= 2; fail++) {
        lf_nedap_auth_t request = {.count = 32};
        wire_reset(adc, 8192);
        wire_malloc_fail_at = fail;
        NedapAuth(&request);
        assert(wire_reply_count == 1 && wire_status == PM3_EMALLOC && wire_length == sizeof(lf_nedap_auth_response_t));
        assert(!wire_replies[0].result.count && !wire_replies[0].result.round);
        assert(!wire_transmissions && !arm_field_starts && wire_cleanups == 1);
    }
    puts("Continuous multi-AUTH command tests: OK");
}

static void identity_parity_tests(void) {
    uint8_t raw[8];
    for (unsigned byte = 0; byte < 8; byte++) {
        for (unsigned value = 0; value < 256; value++) {
            memset(raw, 0, sizeof(raw));
            raw[byte] = value;
            unsigned expected = 0;
            for (unsigned bit = 0; bit < 63; bit++) expected ^= (raw[bit / 8] >> (7 - bit % 8)) & 1;
            assert(nedap_identity_parity(raw) == expected);
            raw[7] ^= 1;
            assert(nedap_identity_parity(raw) == expected);
        }
    }
}

static void identity_error_tests(void) {
    uint8_t raw[16], damaged[16];
    NedapGen(5, 0xa0b, 39527, true, raw);
    assert(nedap_xs_identity_valid(raw, 8) && nedap_xs_identity_valid(raw, 16));
    assert(NedapDecode(raw, 63) == PM3_EINVARG);
    memcpy(damaged, raw, sizeof(raw));
    // These two header bits affect neither CRC nor parity.
    damaged[0] ^= 0x06;
    assert(NedapDecode(damaged, 64) == PM3_ESOFT);
    memcpy(damaged, raw, sizeof(raw));
    damaged[7] ^= 1;
    assert(NedapDecode(damaged, 64) == PM3_ESOFT);
    memcpy(damaged, raw, sizeof(raw));
    // Corrupt two CRC bits while retaining parity and decimal symbols.
    damaged[4] ^= 0x60;
    assert(NedapDecode(damaged, 64) == PM3_ESOFT);
    for (unsigned i = 0; i < 7; i++) {
        memcpy(damaged, raw, sizeof(raw));
        damaged[8 + i] ^= 0x80 >> i;
        damaged[15] ^= 1;
        assert(nedap_xs_identity_valid(damaged, 8));
        assert(!nedap_xs_identity_valid(damaged, 16));
        assert(NedapDecode(damaged, 64) == PM3_SUCCESS);
        assert(NedapDecode(damaged, 128) == PM3_ESOFT);
    }
    memcpy(damaged, raw, sizeof(raw));
    damaged[15] ^= 1;
    assert(NedapDecode(damaged, 128) == PM3_ESOFT);
    memcpy(damaged, raw, sizeof(raw));
    damaged[8] |= 0x78; // Invalid decimal digit, with valid block parity.
    damaged[15] = (damaged[15] & 0xfe) | nedap_identity_parity(damaged + 8);
    assert(NedapDecode(damaged, 128) == PM3_ESOFT);
}

int main(void) {
    for (unsigned i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        const struct vector *v = vectors + i;
        uint8_t a[16], b[16];
        for (unsigned len = 8; len <= 16; len += 8) {
            memset(a, 0xaa, 16);
            memset(b, 0xaa, 16);
            StandaloneGen(v->subtype, v->cc, v->badge, len == 16, b);
            NedapGen(v->subtype, v->cc, v->badge, len == 16, a);
            assert(memcmp(a, v->expected, len) == 0);
            assert(memcmp(b, v->expected, len) == 0);
            assert(NedapDecode(a, len * 8) == PM3_SUCCESS);
            for (unsigned j = len; j < sizeof(a); j++) assert(a[j] == 0xaa && b[j] == 0xaa);
        }
    }
    identity_parity_tests();
    identity_error_tests();
    standalone_waveform_tests();
    signal_tests();
    frame_tests();
    frame_variation_tests();
    auth_identity_tests();
    auth_crypto_tests();
    auth_tx_tests();
    auth_dma_tests();
    auth_relock_tests();
    auth_startup_tests();
    auth_capture_tests();
    command_tests();
    keyless_command_tests();
    zero_key_command_tests();
    multi_command_tests();
    client_protocol_tests();
    puts("Nedap codec and signal tests: OK");
    return 0;
}
'''


ARM_MOCK = r'''
static const uint8_t *arm_source;
static uint8_t *arm_ring;
static unsigned arm_period, arm_produced, arm_elapsed_samples, arm_extra_ms;
static bool arm_abort, arm_running, arm_dma_fail;
static unsigned arm_field_starts, arm_idle_us;
static unsigned des_calls;
static bool arm_single, arm_stall;
static unsigned arm_step = 16, arm_abort_after;
static unsigned arm_trace_len;
// Model the minimum 31 KiB BigBuf with its 8 KiB emulator area reserved.
static uint8_t arm_bigbuf[31 * 1024];
#define arm_capture arm_bigbuf
static unsigned wire_available;
static struct { unsigned SSC_SR; } arm_ssc;
static struct { unsigned PDC_PTCR, PDC_RNCR; } arm_pdc;
#define AT91C_BASE_SSC (&arm_ssc)
#define AT91C_BASE_PDC_SSC (&arm_pdc)
#define AT91C_PDC_TXTDIS 2
#define FPGA_MAJOR_MODE_LF_READER 1
#define FPGA_MAJOR_MODE_LF_ADC 2
#define FPGA_LF_ADC_READER_FIELD 4
#define WDT_HIT() ((void)0)
#define BUTTON_PRESS() false
static void gpio_fpga_mod_only_setup(void) {}
static void Gpio_SSC_DOUT_Low(void) {}
static void FpgaSetupSsc(unsigned mode) { assert(mode == FPGA_MAJOR_MODE_LF_READER); }
static void FpgaWriteConfWord(unsigned mode) {
    assert(mode == (FPGA_MAJOR_MODE_LF_ADC | FPGA_LF_ADC_READER_FIELD));
    assert(arm_running && !arm_single);
    arm_field_starts++;
}
static uint8_t *BigBuf_get_addr(void) { return arm_capture; }
static void set_tracelen(unsigned count) { arm_trace_len = count; }
static void FPGA_SSC_DMA_RX_Disable(void) { arm_running = false; }
static bool data_available(void) { return arm_abort || (arm_abort_after && arm_produced >= arm_abort_after); }
static uint32_t GetTickCount(void) {
    if (arm_running && arm_stall) arm_extra_ms++;
    return arm_elapsed_samples / 125 + arm_extra_ms;
}
static uint32_t GetCountUS(void) { if (!arm_running) arm_idle_us++; return arm_elapsed_samples * 8 + arm_idle_us; }
static bool FpgaSetupSscRxDmaRepeat(void *buffer, uint16_t len) {
    assert(len == NEDAP_XS_ID_SAMPLES);
    if (arm_dma_fail) return false;
    arm_ring = buffer;
    arm_produced = 0;
    arm_running = true;
    arm_single = false;
    return true;
}
static bool FpgaSetupSscRxDmaSingle(void *buffer, uint16_t len) {
    assert(len == NEDAP_XS_CAPTURE_SAMPLES);
    arm_ring = buffer;
    arm_produced = 0;
    arm_running = true;
    arm_single = true;
    memset(buffer, 0xde, len);
    return true;
}
static void FPGA_SSC_DMA_RX_Refresh_Repeat(void *buffer, uint16_t len) {
    assert(buffer == arm_ring && len == NEDAP_XS_ID_SAMPLES);
}
static unsigned FPGA_SSC_DMA_RX_Remaining_Count(void) {
    if (arm_running && !arm_stall) {
        for (unsigned i = 0; i < arm_step; i++) {
            if (arm_single && arm_produced == NEDAP_XS_CAPTURE_SAMPLES) {
                arm_running = false;
                break;
            }
            arm_ring[arm_produced & (NEDAP_XS_ID_SAMPLES - 1)] =
                arm_source && (!arm_single || arm_produced < arm_period) ? arm_source[arm_produced % arm_period] : 128;
            arm_produced++;
            arm_elapsed_samples++;
        }
    }
    return arm_single ? NEDAP_XS_CAPTURE_SAMPLES - arm_produced
           : NEDAP_XS_ID_SAMPLES - (arm_produced & (NEDAP_XS_ID_SAMPLES - 1));
}
static void test_des_encrypt(void *out, const void *in, const void *key);
static void test_des_decrypt(void *out, const void *in, const void *key);
#define des_encrypt test_des_encrypt
#define des_decrypt test_des_decrypt
'''



WIRE_MOCK = r"""
static uint8_t *wire_ring;
static uint8_t wire_rx[NEDAP_XS_CAPTURE_SAMPLES];
static nedap_xs_identity_t wire_identity;
static uint8_t wire_reply[sizeof(lf_nedap_auth_response_t)], wire_chall[8], wire_ctrl;
static unsigned wire_command, wire_length, wire_cleanups, wire_transmissions, wire_reply_count;
static int wire_status, wire_tx_status;
static bool wire_malloc_fail;
static unsigned wire_malloc_calls, wire_malloc_fail_at, wire_abort_round, wire_fail_round;
static struct { unsigned command, length; int status; lf_nedap_auth_response_t result; } wire_replies[NEDAP_AUTH_MAX_COUNT];
static uint8_t *wire_results;
static unsigned wire_results_size;
static bool wire_series;
static uint8_t wire_series_chall[NEDAP_AUTH_MAX_COUNT][8];
static uint8_t wire_series_rx[NEDAP_AUTH_MAX_COUNT][NEDAP_XS_CAPTURE_SAMPLES];
static uint32_t wire_rx_started[NEDAP_AUTH_MAX_COUNT], wire_tx_started[NEDAP_AUTH_MAX_COUNT];
static int wire_setup(nedap_dma_t *dma, nedap_xs_identity_t **identity) {
    arm_trace_len = 0; // nedap_setup_identity clears the previous trace.
    wire_available = sizeof(arm_bigbuf) - 8192;
    memset(arm_bigbuf + wire_available, 0x7e, 8192);
    wire_available -= NEDAP_XS_ID_SAMPLES;
    wire_ring = arm_bigbuf + wire_available;
    wire_available -= (sizeof(wire_identity) + 3) & ~3U;
    dma->adc = wire_ring;
    *identity = &wire_identity;
    return PM3_SUCCESS;
}
static void *wire_malloc(size_t length) {
    assert(!wire_cleanups);
    wire_malloc_calls++;
    if (wire_malloc_fail || wire_malloc_calls == wire_malloc_fail_at) return NULL;
    unsigned aligned = (length + 3) & ~3U;
    if (aligned > wire_available) return NULL;
    wire_available -= aligned;
    if (length == (NEDAP_XS_TX_CYCLES + 2) * sizeof(uint16_t)) return arm_bigbuf + wire_available;
    assert(length && length <= NEDAP_AUTH_MAX_COUNT * sizeof(lf_nedap_auth_response_t) && length % sizeof(lf_nedap_auth_response_t) == 0);
    wire_results = arm_bigbuf + wire_available;
    wire_results_size = length;
    memset(wire_results, 0xa5, length);
    return wire_results;
}
static void wire_cleanup(void) { FPGA_SSC_DMA_RX_Disable(); wire_cleanups++; }
static int wire_send(unsigned command, int status, const uint8_t *data, unsigned length) {
    assert(length <= sizeof(wire_reply));
    assert(!arm_running && (!length || wire_cleanups == 1));
    assert(wire_reply_count < NEDAP_AUTH_MAX_COUNT);
    for (unsigned i = sizeof(arm_bigbuf) - 8192; i < sizeof(arm_bigbuf); i++) assert(arm_bigbuf[i] == 0x7e);
    wire_command = command;
    wire_status = status;
    wire_length = length;
    memset(wire_reply, 0, sizeof(wire_reply));
    if (length) memcpy(wire_reply, data, length);
    wire_replies[wire_reply_count].command = command;
    wire_replies[wire_reply_count].status = status;
    wire_replies[wire_reply_count].length = length;
    memset(&wire_replies[wire_reply_count].result, 0, sizeof(lf_nedap_auth_response_t));
    if (length) memcpy(&wire_replies[wire_reply_count].result, data, length);
    wire_reply_count++;
    return PM3_SUCCESS;
}
static void StartCountUS(void) { arm_idle_us = 0; }
static int wire_transmit(const uint16_t *pulses, unsigned count) {
    unsigned round = wire_transmissions;
    const uint8_t *chall = wire_series ? wire_series_chall[round] : wire_chall;
    assert(!arm_running && !wire_cleanups && !wire_reply_count && arm_field_starts == 1);
    assert((wire_identity.len == 16 && wire_identity.following == 64)
           || (wire_identity.len == 8 && wire_identity.following == 0));
    assert(count == (round ? NEDAP_XS_DATA_CYCLES : NEDAP_XS_TX_CYCLES) + 2);
    unsigned data_start = round ? 0 : 2448;
    for (unsigned i = 0; i < count; i++) {
        bool full = true;
        if (!round && i < 1024) {
            full = (0x9a >> (7 - i / 128)) & 1;
        } else if (i >= data_start && i < data_start + 2304) {
            unsigned bit = (i - data_start) / 32;
            uint8_t byte = (bit < 8) ? (wire_ctrl << 2) : chall[(bit - 8) / 8];
            full = ((byte >> (7 - bit % 8)) & 1) ^ (((i - data_start) / 16) & 1);
        }
        assert(pulses[i] == (full ? 0 : 0xffff));
    }
    wire_tx_started[round] = GetCountUS();
    wire_transmissions++;
    arm_elapsed_samples += count;
    wire_rx_started[round] = GetCountUS();
    arm_source = wire_series ? wire_series_rx[round] : wire_rx;
    arm_period = sizeof(wire_rx);
    if (wire_abort_round == round + 1) arm_abort_after = 2000;
    return (!wire_fail_round || wire_fail_round == round + 1) ? wire_tx_status : PM3_SUCCESS;
}
#define nedap_setup_identity wire_setup
#define BigBuf_malloc wire_malloc
#define nedap_transmit wire_transmit
#define nedap_cleanup wire_cleanup
#define reply_ng wire_send
"""


CLIENT_MOCK = r"""
#define WARNING 0
#define HINT 0
#define PrintAndLogEx test_log
static PacketResponseNG client_packets[NEDAP_AUTH_MAX_COUNT];
static lf_nedap_auth_t client_request;
static unsigned client_packet_count, client_received, client_sent, client_cleared, client_printed, client_identity_printed;
static unsigned client_timeout_at, client_downloads, client_samples;
static int client_download_status;
static void clearCommandBuffer(void) { client_cleared++; }
static void SendCommandNG(unsigned command, const uint8_t *data, unsigned length) {
    assert(command == CMD_LF_NEDAP_AUTH && length == sizeof(client_request));
    assert(client_cleared == 1 && client_sent == 0 && memcmp(data, &client_request, length) == 0);
    client_sent++;
}
static bool WaitForResponseTimeout(unsigned command, PacketResponseNG *response, unsigned timeout) {
    assert(command == CMD_LF_NEDAP_AUTH && client_sent == 1);
    assert(timeout == (client_received ? 1500U : 6000U + client_request.count * 250U));
    if (client_received == client_timeout_at) return false;
    assert(client_received < client_packet_count);
    *response = client_packets[client_received++];
    return true;
}
static void NedapAuthPrintIdentity(const lf_nedap_auth_t *request, const lf_nedap_auth_response_t *result, bool verbose, bool verbose2) {
    (void)verbose; (void)verbose2;
    assert(request == &client_request && result->id_len != 0 && client_identity_printed++ == 0);
}
static void NedapAuthPrintRound(const lf_nedap_auth_t *request, const lf_nedap_auth_response_t *result, int status, bool verbose, bool verbose2) {
    (void)result; (void)status; (void)verbose; (void)verbose2;
    assert(request == &client_request);
    client_printed++;
}
static int getSamplesEx(unsigned start, unsigned count, bool verbose, bool silent) {
    assert(start == 0 && !verbose && silent && client_received == client_packet_count);
    client_downloads++;
    client_samples = count;
    return client_download_status;
}
"""

CLIENT_TEST = r"""
static void client_reset(unsigned requested, unsigned actual, uint8_t flags) {
    const uint8_t id[16] = {0xff,0x93,0xf0,0x23,0xa1,0x89,0x34,0x4b,0x0c,0x15,0x44,0x27,0x12,0x00,0x19,0x53};
    lf_nedap_auth_response_t result = {0};
    client_request = (lf_nedap_auth_t){.count = requested, .ctrl = 7, .flags = flags};
    for (unsigned i = 0; i < sizeof(client_request.input); i++) ((uint8_t *)client_request.input)[i] = i * 31 + 5;
    client_packet_count = actual ? actual : 1;
    client_received = client_sent = client_cleared = client_printed = client_identity_printed = 0;
    client_downloads = client_samples = 0;
    client_timeout_at = NEDAP_AUTH_MAX_COUNT;
    client_download_status = PM3_SUCCESS;
    memset(client_packets, 0, sizeof(client_packets));
    result.ctrl = client_request.ctrl;
    result.count = actual;
    if (actual) {
        result.id_len = flags & NEDAP_AUTH_FIRST_ID ? 8 : 16;
        memcpy(result.id, id, result.id_len);
        result.flags = flags & NEDAP_AUTH_KEYLESS ? NEDAP_AUTH_TRANSMITTED | NEDAP_AUTH_RECEIVED : 15;
        result.frame_start = 2230;
        result.samples = 4416;
    }
    for (unsigned i = 0; i < client_packet_count; i++) {
        if (actual) result.round = i + 1;
        client_packets[i].length = sizeof(result);
        client_packets[i].status = actual ? PM3_SUCCESS : PM3_EIO;
        memcpy(client_packets[i].data.asBytes, &result, sizeof(result));
    }
}

static void client_protocol_tests(void) {
    const unsigned counts[] = {1, 3, 32};
    const uint8_t flags[] = {0, NEDAP_AUTH_FIRST_ID, NEDAP_AUTH_CARD_KEYS,
                            NEDAP_AUTH_KEYLESS | NEDAP_AUTH_CHALLENGE,
                            NEDAP_AUTH_KEYLESS | NEDAP_AUTH_CHALLENGE | NEDAP_AUTH_FIRST_ID};
    lf_nedap_auth_response_t result;
    for (unsigned c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
        for (unsigned mode = 0; mode < sizeof(flags); mode++) {
            for (unsigned capture = 0; capture < 2; capture++) {
                client_reset(counts[c], counts[c], flags[mode]);
                assert(NedapAuthRun(&client_request, capture, true, true) == PM3_SUCCESS);
                assert(client_sent == 1 && client_cleared == 1 && client_received == counts[c]);
                assert(client_printed == counts[c] && client_identity_printed == 1 && client_downloads == capture);
                if (capture) assert(client_samples == 4416);
            }
        }
    }
    // Preserve a mismatch and consume the later valid responses before downloading.
    client_reset(3, 3, 0);
    memcpy(&result, client_packets[0].data.asBytes, sizeof(result));
    result.flags &= ~NEDAP_AUTH_VERIFIED;
    memcpy(client_packets[0].data.asBytes, &result, sizeof(result));
    client_packets[0].status = PM3_ESOFT;
    assert(NedapAuthRun(&client_request, true, false, false) == PM3_ESOFT);
    assert(client_received == 3 && client_printed == 3 && client_downloads == 1);
    // A valid partial capture remains downloadable after an RF interruption.
    client_reset(3, 2, 0);
    memcpy(&result, client_packets[1].data.asBytes, sizeof(result));
    result.flags = NEDAP_AUTH_CALCULATED | NEDAP_AUTH_TRANSMITTED;
    result.samples = 2000;
    result.frame_start = 0;
    memcpy(client_packets[1].data.asBytes, &result, sizeof(result));
    client_packets[1].status = PM3_EOPABORTED;
    assert(NedapAuthRun(&client_request, true, false, false) == PM3_EOPABORTED);
    assert(client_received == 2 && client_downloads == 1 && client_samples == 2000);
    // A short success-only sequence is not silently reported as a complete series.
    client_reset(3, 2, 0);
    assert(NedapAuthRun(&client_request, false, false, false) == PM3_ESOFT);
    assert(client_received == 2 && !client_downloads);
    for (unsigned calculated = 0; calculated < 2; calculated++) {
        client_reset(3, 0, 0);
        if (calculated) {
            memcpy(&result, client_packets[0].data.asBytes, sizeof(result));
            result.id_len = 8;
            memcpy(result.id, "\xff\x93\xf0\x23\xa1\x89\x34\x4b", 8);
            result.flags = NEDAP_AUTH_CALCULATED;
            memcpy(client_packets[0].data.asBytes, &result, sizeof(result));
        }
        assert(NedapAuthRun(&client_request, true, false, false) == PM3_EIO);
        assert(client_received == 1 && !client_downloads);
    }
    for (unsigned fault = 0; fault < 19; fault++) {
        client_reset(3, 3, 0);
        unsigned packet = fault < 3 ? 1 : 0;
        memcpy(&result, client_packets[packet].data.asBytes, sizeof(result));
        switch (fault) {
            case 0: result.round++; break;
            case 1: result.count--; break;
            case 2: result.id[2] ^= 1; break;
            case 3: result.count = 4; break;
            case 4: result.id_len = 9; break;
            case 5: result.id_len = 8; break;
            case 6: result.ctrl++; break;
            case 7: result.samples = NEDAP_XS_CAPTURE_SAMPLES + 1; break;
            case 8: result.frame_start = 33 * 32 - 1; break;
            case 9: result.frame_start = result.samples - 68 * 32 + 1; break;
            case 10: result.flags |= 0x80; break;
            case 11: result.flags &= ~NEDAP_AUTH_TRANSMITTED; break;
            case 12: result.flags &= ~NEDAP_AUTH_CALCULATED; break;
            case 13: result.flags &= ~NEDAP_AUTH_RECEIVED; break;
            case 14: result.flags &= ~NEDAP_AUTH_VERIFIED; break;
            case 15: client_request.flags = NEDAP_AUTH_KEYLESS | NEDAP_AUTH_CHALLENGE; break;
            case 16: client_packets[packet].status = PM3_ESOFT; break;
            case 17: result.round = 0; break;
            case 18: result.count = result.round = 0; break;
        }
        memcpy(client_packets[packet].data.asBytes, &result, sizeof(result));
        assert(NedapAuthRun(&client_request, true, false, false) == PM3_ESOFT);
        assert(client_received == packet + 1 && !client_downloads);
    }
    for (unsigned packet = 0; packet < 2; packet++) {
        client_reset(3, 3, 0);
        client_timeout_at = packet;
        assert(NedapAuthRun(&client_request, true, false, false) == PM3_ETIMEOUT);
        assert(client_received == packet && !client_downloads);
        client_reset(3, 3, 0);
        client_packets[packet].length--;
        assert(NedapAuthRun(&client_request, true, false, false) == PM3_ESOFT);
        assert(client_received == packet + 1 && !client_downloads);
    }
    client_reset(3, 3, 0);
    client_packets[0].length = 0;
    client_packets[0].status = PM3_EINVARG;
    assert(NedapAuthRun(&client_request, true, false, false) == PM3_EINVARG);
    assert(client_received == 1 && !client_downloads);
    client_reset(3, 3, 0);
    client_download_status = PM3_EIO;
    assert(NedapAuthRun(&client_request, true, false, false) == PM3_EIO);
    assert(client_received == 3 && client_downloads == 1);
    // Later transport errors do not hide the earlier card verification failure.
    client_reset(3, 3, 0);
    memcpy(&result, client_packets[0].data.asBytes, sizeof(result));
    result.flags &= ~NEDAP_AUTH_VERIFIED;
    memcpy(client_packets[0].data.asBytes, &result, sizeof(result));
    client_packets[0].status = PM3_ESOFT;
    client_timeout_at = 1;
    assert(NedapAuthRun(&client_request, true, false, false) == PM3_ESOFT);
    assert(client_received == 1 && !client_downloads);
    puts("AUTH client packet and capture tests: OK");
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--sanitize', action='store_true')
    parser.add_argument('--client', help='also exercise actual client decoding and auth commands')
    parser.add_argument('--capture', action='append', default=[], help='replay a signed-sample .pm3 capture through ARM RX')
    parser.add_argument('--reference-header', help='compare decoding with a previous lfnedap.h')
    args = parser.parse_args()
    client = (ROOT / 'client/src/cmdlfnedap.c').read_text()
    standalone = (ROOT / 'armsrc/Standalone/lf_nedap_sim.c').read_text()
    source = '''#include <assert.h>
#include <stdio.h>
#include "lfnedap.h"
#include "crc16.h"
#include "mbedtls/des.h"
#define FIXED_71 0x71
#define FIXED_40 0x40
#define UNKNOWN_A 0
#define UNKNOWN_B 0
'''
    source += re.search(r'static const uint8_t translateTable\[10\][^;]+;', client)[0] + '\n'
    source += function(client, 'NedapGen')
    source += re.search(r'static const uint8_t translateTable\[10\][^;]+;', standalone)[0].replace('translateTable', 'standaloneTranslateTable') + '\n'
    source += function(standalone, 'NedapGen').replace('NedapGen', 'StandaloneGen').replace('translateTable', 'standaloneTranslateTable')
    util = (ROOT / 'common/commonutil.c').read_text()
    source += function(util, 'reflect8') + function(util, 'reflect16')
    source += function(util, 'bytes_to_num') + function(util, 'num_to_bytes') + function(util, 'xor')
    source += re.search(r'static const uint8_t invTranslateTable\[16\][^;]+;', client)[0] + '\n'
    source += '''#define ERR 0
#define SUCCESS 0
#define DEBUG 0
#define _YELLOW_(s) s
#define _RED_(s) s
#define _GREEN_(s) s
static const char *sprint_hex_inrow(const uint8_t *data, size_t len) { (void)data; (void)len; return ""; }
static void test_log(int level, const char *format, ...) { (void)level; (void)format; }
#define PrintAndLogEx test_log
'''
    source += function(client, 'NedapDecode')
    source += '#undef PrintAndLogEx\n'
    if args.reference_header:
        previous = Path(args.reference_header).read_text()
        names = ('nedap_xs_mean', 'nedap_xs_decode_halves', 'nedap_xs_frame_at')
        legacy = ''.join(function(previous, name) for name in names)
        for name in names:
            legacy = legacy.replace(name + '(', 'reference_' + name + '(')
        source += '#define NEDAP_REFERENCE\n' + legacy
    arm = (ROOT / 'armsrc/nedap.c').read_text()
    source += ARM_MOCK
    source += re.search(r'typedef struct _NEDAP_TAG \{.*?\} NEDAP_TAG;', standalone, re.S)[0] + '\n'
    source += function(standalone, 'bytes_to_bytebits')
    source += function(standalone, 'biphaseSimBitInverted')
    source += function(standalone, 'NedapPrepareBigBuffer').replace('NedapGen(', 'StandaloneGen(')
    source += re.search(r'typedef struct \{\n    uint8_t \*adc;.*?\} nedap_dma_t;', arm, re.S)[0] + '\n'
    for name in ('nedap_dma_count', 'nedap_prepare_tx', 'nedap_prepare_auth', 'nedap_acquire_identity', 'nedap_capture'):
        source += function(arm, name)
    source += WIRE_MOCK
    for name in ('NedapRead', 'NedapAuth'):
        source += function(arm, name)
    source += '''#undef nedap_setup_identity
#undef BigBuf_malloc
#undef nedap_transmit
#undef nedap_cleanup
#undef reply_ng
'''
    # Cover the legacy customer-dependent offset and every six-digit subtype.
    # Six-digit customer values exercise every high nibble and low-three-bit seed.
    five_customers = sorted(set(range(0x120, 0x128)) | set(range(8))
                            | set(range(0xff0, 0xff8)) | {0xa0b, 0xb59, 0xfff})
    six_customers = sorted({high << 4 | low for high in range(16) for low in range(8)}
                           | {8, 15, 255})
    five_numbers = (0, 1, 9, 10, 1630, 9999, 10000, 39527, 54321, 99999)
    six_numbers = sorted({0, 1, 9, 10, 9999, 10000, 99999, 100000, 199999,
                          215518, 899999, 900000, 999999}
                         | {digit * 111111 for digit in range(1, 9)})
    cases = []
    for subtype in range(16):
        six_digits = 8 <= subtype <= 11
        cases.extend((subtype, cc, badge)
                     for cc in (six_customers if six_digits else five_customers)
                     for badge in (six_numbers if six_digits else five_numbers))
    assert reference(0xa0b, 39527)[:8].hex() == 'ff8b417899d3e251'
    assert reference(0xb59, 1630)[:8].hex() == 'ff8b6b20f19b84a3'
    assert reference(0, 0, 8).hex() == 'ff901a0153b024430000000712000001'
    assert reference(255, 999999, 11).hex() == 'ff97f9f9b859f8594ca6532712000001'
    # This vector has 06A9 in the unknown tail; generation retains 0000.
    assert reference(0xf1, 215518, 9).hex() == 'ff93f023a189344b0c15442712000001'
    source += 'static const struct vector { unsigned subtype, cc, badge; uint8_t expected[16]; } vectors[] = {\n'
    for subtype, cc, badge in cases:
        source += '{%d, %d, %d, {%s}},\n' % (subtype, cc, badge, ','.join(hex(b) for b in reference(cc, badge, subtype)))
    source += '};\n'
    for i, path in enumerate(args.capture):
        samples = [int(line) for line in Path(path).read_text().splitlines() if line.strip()]
        if not samples or len(samples) > 8192 or any(v < -128 or v > 127 for v in samples):
            raise ValueError('Expected at most 8192 signed ADC samples: ' + path)
        source += f'static const uint8_t recorded_{i}[] = {{' + ','.join(str(v + 128) for v in samples) + '};\n'
    source += 'static const struct capture { const uint8_t *data; unsigned count; } recorded[] = {{NULL,0},\n'
    for i in range(len(args.capture)):
        source += f'{{recorded_{i},sizeof(recorded_{i})}},\n'
    source += '};\n' + CLIENT_MOCK
    for name in ('NedapAuthResponseValid', 'NedapAuthRun'):
        source += function(client, name)
    source += CLIENT_TEST + TEST
    with tempfile.TemporaryDirectory(prefix='nedap-test-') as td:
        src, exe = Path(td) / 'test.c', Path(td) / 'test'
        src.write_text(source)
        command = shlex.split(args.cc) + ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                       '-ffunction-sections', '-fdata-sections', '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections',
                                       '-I' + str(ROOT / 'include'), '-I' + str(ROOT / 'common'),
                                       str(src), str(ROOT / 'common/crc16.c'),
                                       str(ROOT / 'common/mbedtls/des.c'),
                                       str(ROOT / 'common/mbedtls/platform_util.c'), '-o', str(exe)]
        if args.sanitize:
            command += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
        subprocess.run(command, check=True)
        subprocess.run([str(exe)], check=True)
        if args.client:
            client_tests(shlex.split(args.client), Path(td))


def client_tests(command, directory):
    def run(cmd, expected, status=0):
        result = subprocess.run(command + ['--incognito', '-c', cmd], check=False,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = re.sub(r'[ \t]+:', ':', result.stdout)
        if expected not in output or result.returncode & 255 != status & 255:
            raise AssertionError(cmd + '\n' + result.stdout)
        return output

    def trace(path, raw, clock=64, repeats=3):
        samples, level = [], False
        for _ in range(repeats):
            for byte in raw:
                for shift in range(7, -1, -1):
                    level = not level
                    samples.extend([72 if level else -73] * (clock // 2))
                    if not ((byte >> shift) & 1):
                        level = not level
                    samples.extend([72 if level else -73] * (clock // 2))
        path.write_text(''.join(str(s) + '\n' for s in samples))

    path = directory / 'identity.pm3'
    for cc in range(0x120, 0x128):
        raw = reference(cc, 39527)
        trace(path, raw)
        run(f'data load -f "{path}"; lf nedap demod', f'ID: 39527 subtype: 5 customer code: {cc}')
    for subtype in range(8, 12):
        for cc in range(0xf0, 0xf8):
            for badge in (0, 99999, 215518, 999999):
                raw = reference(cc, badge, subtype)
                trace(path, raw)
                run(f'data load -f "{path}"; lf nedap demod',
                    f'ID: {badge:06d} subtype: {subtype} customer code: {cc}')
    # Six-digit identity: both wire blocks contain 215518, customer 0xF1.
    combi = bytes.fromhex('FF93F023A189344B0C15442712001953')
    assert reference(0xf1, 215518, 9)[:8] == combi[:8]
    trace(path, combi)
    run(f'data load -f "{path}"; lf nedap demod', 'Second Card: 215518')
    for name in ('clone', 'sim'):
        help_text = run('lf nedap ' + name + ' -h', '0-999999 for subtypes 8-11', -10)
        assert '0-255 for subtypes 8-11' in help_text
        assert '--st 1 --cc 101 --id 1337 --long' in help_text
    help_text = run('lf nedap auth -h', '--delay', -10)
    for removed in ('--extid', '--gap', '--preclock', '--raw', '--decode', '--dry-run'):
        assert removed not in help_text
    for option in ('--km', '--kchall', '--kresp', '--rnd', '--chall', '--capture', '--ctrl', '--count'):
        assert option in help_text
    assert '--km FF9004082B55EAD5' in help_text
    assert '--extid' not in run('lf nedap reader -h', 'full 64/128-bit identity', -10)
    for options in ('--km 00', '--kchall 0123456789ABCDEF', '--kresp 0123456789ABCDEF',
                    '--km 0123456789ABCDEF --kchall 0123456789ABCDEF --kresp 0123456789ABCDEF',
                    '--rnd 00', '--chall 00', '--rnd 0011223344556677 --chall 0011223344556677'):
        run('lf nedap auth ' + options, 'Invalid keys, lengths or mutually exclusive arguments', -2)
    # An explicitly empty option must not turn into an omitted key or a random nonce.
    for empty, error in (('""', 'option "" requires an argument'), ('" "', 'Parameter error: Invalid HEX value')):
        for options in ('--km ' + empty,
                        '--key ' + empty + ' --chall 391533ABCE108109',
                        '--km ' + empty + ' --chall 391533ABCE108109',
                        '--kchall ' + empty + ' --kresp 495641045F42C54B',
                        '--kchall 43819115405FF2CB --kresp ' + empty,
                        '--kchall ' + empty + ' --kresp ' + empty,
                        '--km 0123456789ABCDEF --rnd ' + empty,
                        '--km 0123456789ABCDEF --chall ' + empty,
                        '--rnd ' + empty, '--chall ' + empty):
            run('lf nedap auth ' + options, error, -10)
    for delay in ('-2147483648', '-1', '32769', '2147483647'):
        run('lf nedap auth --delay ' + delay, 'Invalid TX delay', -2)
    for delay in ('0', '3784', '32768'):
        run('lf nedap auth --chall F425A0B640249120 --delay ' + delay,
            'Radio mode requires a Proxmark3 with LF support', -3)
    for ctrl in ('-1', '16', '256'):
        run('lf nedap auth --ctrl ' + ctrl, 'Invalid control', -2)
    for ctrl in ('0', '1', '15'):
        run('lf nedap auth --chall F425A0B640249120 --ctrl ' + ctrl,
            'Radio mode requires a Proxmark3 with LF support', -3)
    run('lf nedap auth --rnd 48FDFA34EAB108F3', '--rnd requires a key; use --chall without keys', -2)
    for options in ('', '--ctrl 0', '--ctrl 1 -vv'):
        output = run('lf nedap auth ' + options,
                     'Supply --km, both --kchall and --kresp, or --chall without keys', -2)
        assert '--kchall' in output and '--chall' in output and 'usage:' in output.lower()
    for options in ('--chall F425A0B640249120', '--chall 0000000000000000 --ctrl 15',
                    '--km 0000000000000000 --rnd 48FDFA34EAB108F3',
                    '--key 00000000000000000000000000000000 --chall 0000000000000000',
                    '--kchall 0000000000000000 --kresp 0000000000000000 --rnd 48FDFA34EAB108F3'):
        run('lf nedap auth ' + options, 'Radio mode requires a Proxmark3 with LF support', -3)
    for count in ('-2147483648', '-1', '0', '33', '256', '2147483647'):
        run('lf nedap auth --count ' + count, 'Invalid count', -2)
    for count in ('1', '2', '32'):
        run('lf nedap auth --chall F425A0B640249120 --count ' + count,
            'Radio mode requires a Proxmark3 with LF support', -3)
    assert not re.search(r'(?m)^\s*chain\s+', run('lf nedap help', 'auth'))
    print('Nedap client integration tests: OK')


if __name__ == '__main__':
    main()
