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

#ifdef ON_DEVICE
#include "common.h"
#define NEDAP_RAMFUNC RAMFUNC
#else
#define NEDAP_RAMFUNC
#endif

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
#define NEDAP_XS_ID_SAMPLES 8192 // Power-of-two DMA ring; one 128-bit RF/64 identity.

#define NEDAP_XS_RX_SETTLE 128 // Ignore the outgoing response tail.
#define NEDAP_XS_PHASE_BEFORE 6
#define NEDAP_XS_PHASE_AFTER 2

typedef struct {
    uint8_t data[8];
    unsigned start;
    bool found;
} nedap_xs_response_t;

uint8_t nedap_identity_parity(const uint8_t data[8]);
uint16_t nedap_identity_unpack(const uint8_t data[8], uint8_t payload[5]);
uint16_t nedap_identity_unpack_ext(const uint8_t data[8], uint8_t payload[5]);
bool nedap_identity_ext_zeros(const uint8_t data[8]);
void nedap_identity_generate(uint8_t subType, uint16_t customerCode, uint32_t id, bool isLong, uint8_t *data);
bool nedap_xs_identity_valid(const uint8_t *d, unsigned len);

unsigned nedap_xs_response_begin(const uint8_t *samples, unsigned count, unsigned data_start);
bool NEDAP_RAMFUNC nedap_xs_marker(unsigned before, unsigned a, unsigned b, unsigned after);
nedap_xs_response_t NEDAP_RAMFUNC nedap_xs_frame_at(const uint8_t *samples, unsigned count, unsigned start);
bool nedap_xs_decode_challenge(const uint8_t *capture, unsigned count, unsigned *start, uint8_t rx[9], unsigned *quality);
bool nedap_xs_challenge_start(const uint8_t *capture, unsigned count, unsigned start);
bool nedap_xs_challenge_prefix(const uint8_t *capture, unsigned count, unsigned edge);

static inline uint8_t nedap_xs_prefix(uint8_t ctrl) {
    return ctrl << 2;
}

#endif
