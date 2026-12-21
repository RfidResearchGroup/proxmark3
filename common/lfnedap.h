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

#ifndef __LFNEDAP_H
#define __LFNEDAP_H

#include "common.h"
#include "pm3_cmd.h"

typedef struct {
    const uint8_t *id;
    uint8_t id_len;
    const uint8_t *keys;
} lf_nedap_profile_t;

// XS RF profile: 125 kHz, one ADC sample per carrier cycle.
// Durations are carrier cycles unless noted otherwise.
#define NEDAP_XS_ID_BIT_CYCLES 64 // Biphase inverted, public identity.
#define NEDAP_XS_PREAMBLE_BIT_CYCLES 128 // NRZ, MSB first, command 0x9a.
#define NEDAP_XS_DATA_BIT_CYCLES 32 // Manchester TX; biphase inverted RX.
#define NEDAP_XS_PREAMBLE_CYCLES (8 * NEDAP_XS_PREAMBLE_BIT_CYCLES)
#define NEDAP_XS_GAP_CYCLES 1424 // Full field after 9A, before prefix||Chall.
#define NEDAP_XS_DATA_CYCLES (72 * NEDAP_XS_DATA_BIT_CYCLES) // 8 prefix bits + 64 challenge bits.
#define NEDAP_XS_TX_CYCLES (NEDAP_XS_PREAMBLE_CYCLES + NEDAP_XS_GAP_CYCLES + NEDAP_XS_DATA_CYCLES)
#define NEDAP_XS_TX_TAIL_CYCLES 2 // Final full-field DMA words before switching back to RX.
#define NEDAP_XS_CAPTURE_SAMPLES 8192 // RX limit: 65.536 ms; stop earlier on a complete frame.
#define NEDAP_XS_ID_SAMPLES 8192 // Power-of-two DMA ring; one 128-bit RF/64 identity.
#define NEDAP_XS_PHASE_BEFORE 6
#define NEDAP_XS_PHASE_AFTER 2

typedef struct {
    uint8_t data[8];
    unsigned start;
    bool found;
} nedap_xs_response_t;

// Writes 8 or 16 bytes; invalid parameters leave data unchanged.
bool nedap_generate(uint8_t subtype, uint16_t customer_code, uint32_t card_number, bool long_format, uint8_t *data);

uint8_t nedap_parity(const uint8_t data[8]);
// Extract five payload bytes and return the transmitted CRC.
uint16_t nedap_identity_unpack(const uint8_t data[8], uint8_t payload[5]);
uint16_t nedap_identity_unpack_ext(const uint8_t data[8], uint8_t payload[5]);
bool nedap_identity_ext_zeros(const uint8_t data[8]);
bool nedap_xs_identity_valid(const uint8_t *data, unsigned len);
// The decoded pointers borrow data; keep it alive while using the profile.
bool nedap_profile_decode(const uint8_t *data, size_t len, lf_nedap_profile_t *profile);
void nedap_profile_to_sim(const lf_nedap_profile_t *profile, lf_nedap_sim_t *request);
bool nedap_xs_marker(unsigned before, unsigned a, unsigned b, unsigned after);
nedap_xs_response_t nedap_xs_frame_at(const uint8_t *samples, unsigned count, unsigned start);
bool nedap_xs_decode_challenge(const uint8_t *capture, unsigned count, unsigned *start, uint8_t rx[9]);
bool nedap_xs_challenge_prefix(const uint8_t *capture, unsigned count, unsigned edge);

static inline uint8_t nedap_xs_prefix(uint8_t ctrl) {
    return ctrl << 2;
}

#endif
