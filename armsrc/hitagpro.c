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
// Hitag PRO raw exchange: send N bits (BPLM), sample the Manchester answer
// into half-bit samples.  Framing, CRC and AES are done by the client.
//
// RF ASSUMPTION: the physical layer is taken to be the HITAG2 one (BPLM
// reader to tag, Manchester tag to reader, 125 kHz).  Not verified on a real
// tag; every timing value comes from the client so it can be tuned.
//-----------------------------------------------------------------------------

#include "hitagpro.h"

#include "proxmark3_arm.h"
#include "cmd.h"
#include "BigBuf.h"
#include "fpga_loader.h"
#include "fpga_apis.h"
#include "ticks_apis.h"
#include "dbprint.h"
#include "util.h"
#include "string.h"
#include "lfadc.h"

#define HTPRO_SAMPLE_CAP    (HTPRO_MAX_SAMPLES - 1)   // client prepends one idle half-bit

static bool s_field_on = false;
static uint32_t s_ts = 0;   // trace time, carrier periods

static uint32_t htpro_send_frame(const uint8_t *frame, size_t nbits, const lf_htpro_timing_t *t) {
    uint32_t dur = 0;

    for (size_t i = 0; i < nbits; i++) {
        const uint8_t len = TEST_BIT_MSB(frame, i) ? t->t_1 : t->t_0;
        lf_modulation(true);
        lf_wait_periods(t->t_low);
        lf_modulation(false);
        lf_wait_periods(len - t->t_low);
        dur += len;
    }

    // EOF
    lf_modulation(true);
    lf_wait_periods(t->t_low);
    lf_modulation(false);
    lf_wait_periods(t->t_stop);
    return dur + t->t_low + t->t_stop;
}

// Same scheme as ht2_receive(), with the half-bit period as a parameter.
// One sample per half-bit; sample 0 is the first half of the first SOF bit.
static size_t htpro_receive(const lf_htpro_timing_t *t, uint8_t *s, lf_htpro_resp_t *r, uint32_t *dur) {
    const size_t hb = t->halfbit;
    size_t n = 0;
    bool inserted = false;
    bool pending = true;
    uint8_t mod = lf_get_tag_modulation();

    size_t periods = lf_count_edge_periods(t->t_rx_timeout);
    if (periods == 0) {
        return 0;
    }

    r->resp_delay = periods;
    *dur = 0;

    if (mod == 0) {
        // missed the first edge, answers open with a '1'
        s[n++] = 1;
        inserted = true;
    }

    // first edge is always a single half-bit
    s[n++] = mod;
    mod ^= 1;
    *dur += hb;

    uint32_t spins = 4 * HTPRO_MAX_SAMPLES;
    while (n < HTPRO_SAMPLE_CAP && spins--) {

        periods = lf_count_edge_periods(4 * hb);
        if (periods == 0) {
            break;
        }

        if (pending) {
            pending = false;
            // false start: the anchor was the idle line, re-anchor here
            if (periods <= (hb * 10) / 16) {
                n--;
                mod ^= 1;
                continue;
            }
        }

        if (r->nperiods < HTPRO_MAX_PERIODS) {
            r->periods[r->nperiods++] = (periods > 255) ? 255 : periods;
        }

        if (periods > (hb * 3) / 2) {
            s[n++] = mod;
            if (n < HTPRO_SAMPLE_CAP) {
                s[n++] = mod;
            }
        } else {
            s[n++] = mod;
        }
        mod ^= 1;
        *dur += periods;
    }

    // close the last pair, see ht2_receive()
    if (inserted && n && (n + 2) < HTPRO_SAMPLE_CAP) {
        const uint8_t last = s[n - 1];
        s[n++] = last ? 0 : 1;
        s[n++] = last;
    }

    if ((n % 2) && n < HTPRO_SAMPLE_CAP) {
        s[n] = s[n - 1] ? 0 : 1;
        n++;
    }

    if (n >= 2 && s[n - 1] == s[n - 2]) {
        s[n - 1] = s[n - 2] ? 0 : 1;
    }

    // normalise the head: sample 0 must be a 1
    if (n && s[0] != 1) {
        memmove(s, s + 1, n - 1);
        n--;
    }
    return n;
}

static void htpro_field_on(const lf_htpro_timing_t *t, bool ledcontrol) {
    g_logging = false;

    // full init each time, another command may have reconfigured the FPGA
    set_tracing(true);
    clear_trace();
    s_ts = 0;
    lf_init(LF_ADC_READER, LF_ADC_WAV_REVERSED, ledcontrol);

    // field off long enough to reset the tag, then power it up
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    SpinDelay(t->t_reset_ms);
    FpgaWriteConfWord(FPGA_MAJOR_MODE_LF_ADC | FPGA_LF_ADC_READER_FIELD);

    // lf_sample_mean() takes the last 32 periods
    lf_wait_periods((t->t_powerup > 32) ? t->t_powerup - 32 : 1);
    lf_sample_mean();
    s_ts += t->t_powerup;
    s_field_on = true;
}

static bool htpro_timing_ok(const lf_htpro_timing_t *t) {
    return (t->t_low > 0) && (t->t_0 > t->t_low) && (t->t_1 > t->t_0) &&
           (t->halfbit >= 4) && (t->halfbit <= 64) && (t->t_rx_timeout > 0);
}

void htpro_xchg(const lf_htpro_xchg_t *payload, bool ledcontrol) {
    lf_htpro_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    int status = PM3_SUCCESS;

    const lf_htpro_timing_t *t = &payload->t;
    if (htpro_timing_ok(t) == false || payload->tx_bits > (HTPRO_MAX_TX_BYTES * 8)) {
        reply_ng(CMD_LF_HITAGPRO_XCHG, PM3_EINVARG, NULL, 0);
        return;
    }

    if ((payload->flags & HTPRO_XF_FIELD_ON) || s_field_on == false) {
        htpro_field_on(t, ledcontrol);
    } else {
        lf_wait_periods(t->t_wait_tx);
        s_ts += t->t_wait_tx;
    }

    if (payload->tx_bits) {
        WDT_HIT();
        const uint32_t tx_start = s_ts;
        s_ts += htpro_send_frame(payload->tx, payload->tx_bits, t);
        LogTraceBits(payload->tx, payload->tx_bits, tx_start, s_ts, true);

        if (payload->flags & HTPRO_XF_LISTEN) {
            lf_wait_periods(t->t_wait_rx);
            s_ts += t->t_wait_rx;

            uint8_t s[HTPRO_MAX_SAMPLES + 2] = {0};
            uint32_t dur = 0;
            const size_t n = htpro_receive(t, s, &resp, &dur);
            resp.nsamples = n;

            if (n == 0) {
                status = PM3_ENODATA;
            } else {
                for (size_t i = 0; i < n; i++) {
                    if (s[i]) {
                        resp.samples[i / 8] |= 0x80 >> (i % 8);
                    }
                }

                // trace: first half-bit of each pair, SOF included
                uint8_t bits[HTPRO_MAX_SAMPLES / 16 + 1] = {0};
                for (size_t i = 0; i + 1 < n; i += 2) {
                    if (s[i]) {
                        bits[i / 16] |= 0x80 >> ((i / 2) % 8);
                    }
                }
                const uint32_t rx_start = s_ts + resp.resp_delay;
                LogTraceBits(bits, n / 2, rx_start, rx_start + dur, false);
                s_ts = rx_start + dur;
            }
        }
    }

    if (payload->flags & HTPRO_XF_FIELD_OFF) {
        lf_finalize(ledcontrol);
        set_tracing(false);
        s_field_on = false;
    }

    reply_ng(CMD_LF_HITAGPRO_XCHG, status, (uint8_t *)&resp, sizeof(resp));
}
