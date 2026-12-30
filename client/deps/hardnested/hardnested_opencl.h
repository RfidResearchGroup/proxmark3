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
// GPU/OpenCL backend for the hardnested bitsliced brute force. Optional: built
// only when HARDNESTED_OPENCL is defined and an OpenCL device is available at
// runtime. Mirrors crack_states_bitsliced() and recovers the key via the same
// verify_key() + lfsr_rollback_byte() + crypto1_get_lfsr() path.
#ifndef HARDNESTED_OPENCL_H__
#define HARDNESTED_OPENCL_H__

#include <stdint.h>
#include <stdbool.h>
#include "hardnested_bruteforce.h"   // statelist_t, noncelist_t

// True if an OpenCL platform/device is present and the kernel built.
bool hardnested_opencl_available(void);

// When hardnested_opencl_available() is false, a short human-readable reason
// (or NULL) - also set when a usable device was refused (e.g. an integrated GPU).
const char *hardnested_opencl_unavailable_reason(void);

// Opt-in switch (set by the 'hf mf hardnested --gpu' flag). When off, or when no
// device is available, the CPU backend is used.
void hardnested_set_opencl(bool on);

// True if the GPU backend was requested AND is usable.
bool hardnested_opencl_enabled(void);

// Sentinel returned by crack_states_bitsliced_opencl() when the GPU backend hit
// a runtime error for this bucket - distinct from a 48-bit key and from "no key"
// ((uint64_t)-1). The caller should fall back to the CPU crack so a GPU failure
// is never mistaken for "no key in this bucket".
#define HN_OPENCL_ERR ((uint64_t) - 2)

// Same contract as crack_states_bitsliced(), but takes the full test nonces
// (bf_test_nonce + parity) rather than only their 2nd byte. Returns the found
// key, or (uint64_t)-1 if no key in this bucket. Sets *keys_found on success.
uint64_t crack_states_bitsliced_opencl(uint32_t cuid, const uint8_t *best_first_bytes, statelist_t *p,
                                       uint32_t *keys_found, uint64_t *num_keys_tested,
                                       uint32_t nonces_to_bruteforce, const uint32_t *bf_test_nonce,
                                       const uint8_t *bf_test_nonce_par, noncelist_t *nonces);

#endif
