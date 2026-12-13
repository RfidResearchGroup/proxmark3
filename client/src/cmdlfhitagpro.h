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
// Low frequency Hitag PRO support
//-----------------------------------------------------------------------------

#ifndef CMDLFHITAGPRO_H__
#define CMDLFHITAGPRO_H__

#include "common.h"
#include "hitag.h"          // lf_htpro_resp_t
#include "hitagpro_core.h"  // htpro_frame_t

// live RF transport, shared by lf hitag pro / aes / ht3: same LF modulation, `lf hitag pro config` timing
typedef struct {
    bool field_on;
    bool verbose;
    uint8_t sof;
    bool have_samples;
    lf_htpro_resp_t last;
} htpro_live_t;

int CmdLFHitagPro(const char *Cmd);
int read_htpro_uid(void);

void htpro_live_begin(htpro_live_t *l, bool verbose);
void htpro_live_end(htpro_live_t *l);   // field off
int htpro_live_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]);  // htpro_xfer_fn
void htpro_live_rand(void *ctx, uint8_t *out, size_t n);    // htpro_rand_fn

#endif //CMDLFHITAGPRO_H__
