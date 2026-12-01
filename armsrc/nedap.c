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
#include <string.h>
#include "nedap.h"
#include "commonutil.h"
#include "lfnedap.h"
#include "cmd.h"
#include "dbprint.h"
#include "BigBuf.h"
#include "fpga_loader.h"
#include "fpga_apis.h"
#include "ticks_apis.h"
#include "rssi_apis.h"
#include "lfsampling.h"
#include "lfops.h"
#include "usb_read_ng.h"
#include "mbedtls/platform_util.h"
#include "util.h"

#include "proxmark3_arm.h"
#include "desfire_crypto.h"

static void nedap_xs_derive_keys(const uint8_t id_card[8], const uint8_t key[16], bool card_keys, nedap_auth_calculation_t *calculation) {
    if (card_keys) {
        memset(calculation->kd, 0, sizeof(calculation->kd));
        memcpy(calculation->kchall, key, 8);
        memcpy(calculation->kresp, key + 8, 8);
    } else {
        memcpy(calculation->kd, id_card, sizeof(calculation->kd));
        xor(calculation->kd, key, sizeof(calculation->kd));
        xor(calculation->kd, key + 8, sizeof(calculation->kd));
        des_encrypt(calculation->kchall, key, calculation->kd);
        des_encrypt(calculation->kresp, key + 8, calculation->kd);
    }
}

static void nedap_xs_calculate(const uint8_t id_card[8], const uint8_t input[8], const uint8_t key[16],
                               uint8_t flags, uint8_t ctrl, uint8_t rand_r[8],
                               nedap_auth_calculation_t *calculation) {
    nedap_xs_derive_keys(id_card, key, ((flags & NEDAP_AUTH_CARD_KEYS) != 0), calculation);
    if (flags & NEDAP_AUTH_CHALLENGE) {
        memcpy(calculation->chall, input, 8);
        des_decrypt(rand_r, input, calculation->kchall);
    } else {
        memcpy(rand_r, input, 8);
        des_encrypt(calculation->chall, rand_r, calculation->kchall);
    }
    memcpy(calculation->expected_rand_rc, rand_r, sizeof(calculation->expected_rand_rc));
    xor(calculation->expected_rand_rc, id_card, sizeof(calculation->expected_rand_rc));
    calculation->expected_rand_rc[0] = (calculation->expected_rand_rc[0] & 0x0f) | (ctrl << 4);
    des_encrypt(calculation->expected_resp, calculation->expected_rand_rc, calculation->kresp);
}

typedef enum {
    NEDAP_XS_ID_FIRST,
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
static bool nedap_xs_identity_sample(nedap_xs_identity_t *s, bool level, nedap_xs_identity_mode_t mode) {
    bool ret = false, bit;
    unsigned phase = s->samples++ & 63;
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
                    ++s->following;
                    if (s->following == 64) {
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

static bool nedap_xs_full_field(const uint8_t x[8], uint8_t ctrl, uint32_t cycle) {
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

#ifdef PM5
#define NEDAP_PM5_TIMER_HZ 24000000
#define NEDAP_PM5_CARRIER_TICKS 192
#define NEDAP_PM5_GATE_START 136
#define NEDAP_PM5_GATE_END 184
#define NEDAP_PM5_PHASE_MARGIN 16
#define NEDAP_PM5_GATE_LATE_TICKS 4
#define NEDAP_PM5_POLL_LIMIT 1024

static int nedap_pm5_timing_setup(void) {
    if ((system_core_clock < NEDAP_PM5_TIMER_HZ) || (system_core_clock % NEDAP_PM5_TIMER_HZ)) {
        return PM3_EIO;
    }
    StartCountSspClk();
    StartLoEdgeCapture();
    StopLoEdgeCapture();
    tmr_base_init(AT32_TMR_INPUT_CAPTURE, UINT16_MAX, system_core_clock / NEDAP_PM5_TIMER_HZ - 1);
    AT32_TMR_INPUT_CAPTURE->ists = 0;
    EnableLoEdgeCapture();
    return PM3_SUCCESS;
}

static int nedap_pm5_wait_frame(uint32_t *epoch, bool first) {
    unsigned budget = NEDAP_PM5_POLL_LIMIT;
    uint16_t before, after, period;
    uint32_t clock, current, elapsed;

    while (budget--) {
        if (GetLoEdgeCaptureStatus() == LO_EDGE_FALLING) {
            before = GetLoEdgeCaptureCount();
            clock = GetCountSspClk();
            after = GetLoEdgeCaptureCount();
            if (after < before) {
                continue;
            }
            // FRAME falls eight 24 MHz ticks after the RF falling edge.
            if (after >= NEDAP_PM5_GATE_START - NEDAP_PM5_PHASE_MARGIN) {
                if (first) {
                    continue;
                }
                return PM3_ETIMEOUT;
            }
            period = GetLoEdgeCaptureFalling();
            if ((period < NEDAP_PM5_CARRIER_TICKS - 1) || (period > NEDAP_PM5_CARRIER_TICKS + 1)) {
                return PM3_EIO;
            }
            current = clock - before;
            elapsed = current - *epoch;
            if (!first && ((elapsed < NEDAP_PM5_CARRIER_TICKS - NEDAP_PM5_PHASE_MARGIN) ||
                           (elapsed > NEDAP_PM5_CARRIER_TICKS + NEDAP_PM5_PHASE_MARGIN))) {
                return PM3_ETIMEOUT;
            }
            *epoch = current;
            return PM3_SUCCESS;
        }
        if (GetLoEdgeCaptureCount() > NEDAP_PM5_CARRIER_TICKS + NEDAP_PM5_PHASE_MARGIN) {
            return PM3_ETIMEOUT;
        }
    }
    return PM3_ETIMEOUT;
}

static int nedap_pm5_gate(uint32_t epoch, bool modulate) {
    unsigned budget = NEDAP_PM5_POLL_LIMIT;
    uint32_t primask;
    uint16_t phase = 0, previous = 0;
    int ret = PM3_SUCCESS;

    if (GetCountSspClk() - epoch >= NEDAP_PM5_GATE_START + NEDAP_PM5_PHASE_MARGIN) {
        return PM3_ETIMEOUT;
    }
    // Keep IRQs enabled until just before the two-microsecond gate.
    do {
        previous = phase;
        phase = GetLoEdgeCaptureCount();
    } while ((phase >= previous) && (phase < NEDAP_PM5_GATE_START - NEDAP_PM5_PHASE_MARGIN) && --budget);
    if (!budget || (phase < previous) || (phase > NEDAP_PM5_GATE_START)) {
        return PM3_ETIMEOUT;
    }

    primask = __get_PRIMASK();
    __disable_irq();
    if (GetCountSspClk() - epoch >= NEDAP_PM5_GATE_START + NEDAP_PM5_PHASE_MARGIN) {
        __set_PRIMASK(primask);
        return PM3_ETIMEOUT;
    }
    budget = NEDAP_PM5_POLL_LIMIT;
    // Direct counter reads bound the GPIO transition latency in the hot loop.
    do {
        previous = phase;
        phase = (uint16_t)AT32_TMR_INPUT_CAPTURE->cval;
    } while ((phase >= previous) && (phase < NEDAP_PM5_GATE_START) && --budget);
    if (!budget || (phase < previous) || (phase > NEDAP_PM5_GATE_START + NEDAP_PM5_GATE_LATE_TICKS)) {
        ret = PM3_ETIMEOUT;
    } else {
        if (modulate) {
            Gpio_SSC_DOUT_High();
        }
        budget = NEDAP_PM5_POLL_LIMIT;
        do {
            previous = phase;
            phase = (uint16_t)AT32_TMR_INPUT_CAPTURE->cval;
        } while ((phase >= previous) && (phase < NEDAP_PM5_GATE_END) && --budget);
        Gpio_SSC_DOUT_Low();
        if (!budget || (phase < previous) || (phase > NEDAP_PM5_GATE_END + NEDAP_PM5_GATE_LATE_TICKS)) {
            ret = PM3_ETIMEOUT;
        }
    }
    __set_PRIMASK(primask);
    return ret;
}

static int nedap_transmit(const uint16_t *pulses, unsigned count) {
    uint32_t epoch = 0;
    int ret = PM3_SUCCESS;

    // Discard pending edges from identity reception before selecting the first cycle.
    (void)GetLoEdgeCaptureStatus();
    (void)GetLoEdgeCaptureStatus();
    for (unsigned i = 0; i < count; i++) {
        if ((i & 31) == 0) {
            WDT_HIT();
            if (BUTTON_PRESS() || data_available()) {
                ret = PM3_EOPABORTED;
                break;
            }
        }
        ret = nedap_pm5_wait_frame(&epoch, i == 0);
        if (ret != PM3_SUCCESS) {
            break;
        }
        if ((pulses[i] != 0) || (i + 1 == count)) {
            ret = nedap_pm5_gate(epoch, pulses[i] != 0);
            if (ret != PM3_SUCCESS) {
                break;
            }
        }
    }
    Gpio_SSC_DOUT_Low();
    return ret;
}
#else
#define NEDAP_XS_TX_PHASE 45 // SSC start delay in 8 MHz ticks (5.625 us).

static int nedap_transmit(const uint16_t *pulses, unsigned count) {
    int ret = PM3_SUCCESS;
    uint32_t start;

    // RX uses a different SSC format/clock; this path cannot finish ID reception during TX.
    AT91C_BASE_SSC->SSC_CR = AT91C_SSC_RXDIS | AT91C_SSC_TXDIS;
    AT91C_BASE_SSC->SSC_CMR = 3; // MCK/(2*3) = 8 MHz; external TF permits MCK/6.
    AT91C_BASE_SSC->SSC_TCMR = SSC_CLOCK_MODE_START(5) | (NEDAP_XS_TX_PHASE << 16);
    AT91C_BASE_SSC->SSC_TFMR = SSC_FRAME_MODE_BITS_IN_WORD(16) | AT91C_SSC_MSBF;
    AT91C_BASE_PDC_SSC->PDC_TNCR = 0;
    AT91C_BASE_PDC_SSC->PDC_TPR = (uint32_t)pulses;
    AT91C_BASE_PDC_SSC->PDC_TCR = count;
    AT91C_BASE_PDC_SSC->PDC_PTCR = AT91C_PDC_TXTEN;
    AT91C_BASE_PIOA->PIO_PDR = GPIO_SSC_DOUT;
    AT91C_BASE_SSC->SSC_CR = AT91C_SSC_TXEN;
    start = GetTickCount();
    while ((AT91C_BASE_PDC_SSC->PDC_TCR != 0) || !FPGA_SSC_TX_Done()) {
        WDT_HIT();
        if (BUTTON_PRESS() || data_available()) {
            ret = PM3_EOPABORTED;
            break;
        }
        if (GetTickCount() - start > 200) {
            ret = PM3_ETIMEOUT;
            break;
        }
    }
    return ret;
}

#endif

static int nedap_capture_start(uint8_t *capture, uint32_t *rx_started_us) {
    int ret = PM3_SUCCESS;

#ifndef PM5
    AT91C_BASE_PDC_SSC->PDC_PTCR = AT91C_PDC_TXTDIS;
    gpio_fpga_mod_only_setup();
    Gpio_SSC_DOUT_Low();
    FpgaSetupSsc(FPGA_MAJOR_MODE_LF_READER);
    gpio_fpga_mod_only_setup();
    Gpio_SSC_DOUT_Low();
#endif
    if (FpgaSetupSscRxDmaSingle(capture, NEDAP_XS_CAPTURE_SAMPLES)) {
        *rx_started_us = GetCountUS();
    } else {
        ret = PM3_EIO;
    }
    return ret;
}

static int nedap_capture(uint8_t *capture, uint16_t *samples, nedap_xs_response_t *frame) {
    int ret = PM3_SUCCESS;
    uint32_t started;
    unsigned next = 33 * 32; // Earliest payload: 32 sync zeros + one marker bit, RF/32.
    unsigned sums[4] = {0};
    unsigned available, half, i, limit, pos;
    bool averaged = false;

    *samples = 0;
    *frame = (nedap_xs_response_t) {0};
    started = GetTickCount();
    for (;;) {
        available = NEDAP_XS_CAPTURE_SAMPLES - FPGA_SSC_DMA_RX_Remaining_Count();
        if (!averaged && (next + (64 + 4) * 32 <= available)) {
            // Central 8 samples in four 16-cycle halves around the marker.
            for (half = 0; half < 4; half++) {
                for (i = 0; i < 8; i++) {
                    sums[half] += capture[next - 44 + half * 16 + i];
                }
            }
            averaged = true;
        }
        // Each start is checked once, after all four trailer bits arrive.
        limit = next + 32;
        for (; (next < limit) && (next + (64 + 4) * 32 <= available); next++) {
            if (nedap_xs_marker(sums[0] / 8, sums[1] / 8, sums[2] / 8, sums[3] / 8)) {
                *frame = nedap_xs_frame_at(capture, available, next);
                if (frame->found) {
                    goto done;
                }
            }
            // Slide the four marker means without rereading each window.
            for (half = 0; half < 4; half++) {
                pos = next - 44 + half * 16;
                sums[half] = sums[half] - capture[pos] + capture[pos + 8];
            }
        }
        if ((available == NEDAP_XS_CAPTURE_SAMPLES) && (next + (64 + 4) * 32 > available)) {
            break;
        }
        WDT_HIT();
        if (BUTTON_PRESS() || data_available()) {
            ret = PM3_EOPABORTED;
            break;
        }
        if (GetTickCount() - started > 200) {
            ret = PM3_ETIMEOUT;
            break;
        }
    }
done:
    FPGA_SSC_DMA_RX_Disable();
    *samples = NEDAP_XS_CAPTURE_SAMPLES - FPGA_SSC_DMA_RX_Remaining_Count();
    return ret;
}

static void nedap_cleanup(void) {
    FPGA_SSC_DMA_RX_Disable();
#ifdef PM5
    StopLoEdgeCapture();
    tmr_counter_enable(AT32_TMR_COUNT_SSP_CLK, FALSE);
    AT32_TMR_INPUT_CAPTURE->ists = 0;
    crm_periph_clock_enable(AT32_CRM_TMR_PERIPH_INPUT_CAPTURE, FALSE);
    crm_periph_clock_enable(AT32_CRM_TMR_PERIPH_COUNT_SSP_CLK, FALSE);
#else
    AT91C_BASE_PDC_SSC->PDC_PTCR = AT91C_PDC_TXTDIS | AT91C_PDC_RXTDIS;
    AT91C_BASE_PDC_SSC->PDC_TCR = 0;
    AT91C_BASE_PDC_SSC->PDC_TNCR = 0;
    AT91C_BASE_PDC_SSC->PDC_RNCR = 0;
#endif
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    FpgaSetupSsc(FPGA_MAJOR_MODE_LF_READER);
    gpio_fpga_mod_only_setup();
    Gpio_SSC_DOUT_Low();
    StopTicks();
    LEDsoff();
    BigBuf_free_keep_EM();
}

typedef struct {
    uint8_t *adc;
    unsigned previous;
    uint32_t count;
    uint32_t updated;
    unsigned threshold;
    unsigned hysteresis;
    bool level;
} nedap_dma_t;

static bool nedap_dma_count(nedap_dma_t *dma) {
    uint32_t now = GetTickCount();
    unsigned pos;
    // One ring is 65.536 ms; reject an ambiguous wrap after a long stall.
    bool ret = ((now - dma->updated) < 60);
#ifdef PM5
    ret = ret && !(DMA_SSC->sts & DMA1_DTERR1_FLAG);
#endif

    if (ret) {
#ifndef PM5
        FPGA_SSC_DMA_RX_Refresh_Repeat(dma->adc, NEDAP_XS_ID_SAMPLES);
#endif
        pos = NEDAP_XS_ID_SAMPLES - FPGA_SSC_DMA_RX_Remaining_Count();
        dma->count += (pos - dma->previous) & (NEDAP_XS_ID_SAMPLES - 1);
        dma->previous = pos;
        dma->updated = now;
    }
    return ret;
}

static void nedap_prepare_tx(const uint8_t chall[8], uint8_t ctrl, uint16_t *pulses, unsigned start, unsigned cycles) {
    unsigned preamble = NEDAP_XS_PREAMBLE_CYCLES;
    unsigned data_start = preamble + NEDAP_XS_GAP_CYCLES;
    unsigned i, run;

    for (i = start; i < cycles;) {
        if (i < preamble) {
            run = NEDAP_XS_PREAMBLE_BIT_CYCLES;
        } else if (i < data_start) {
            run = NEDAP_XS_GAP_CYCLES;
        } else if (i < data_start + NEDAP_XS_DATA_CYCLES) {
            run = NEDAP_XS_DATA_BIT_CYCLES / 2;
        } else {
            run = cycles - i;
        }
        if (run > cycles - i) {
            run = cycles - i;
        }
        // Fill each constant gate interval together.
        memset(pulses + i, nedap_xs_full_field(chall, ctrl, i) ? 0 : 0xff, run * sizeof(*pulses));
        i += run;
    }
}

static void nedap_prepare_auth(const lf_nedap_auth_t *request, unsigned round, const uint8_t id[8], const uint8_t key[16], lf_nedap_auth_response_t *result, uint16_t *pulses, unsigned cycles) {
    uint32_t crypto_start;
    uint8_t flags = request->flags | ((round != 0) ? NEDAP_AUTH_CARD_KEYS : 0);

    memcpy(result->id, id, 8);
    result->id_len = 8;
    if (request->flags & NEDAP_AUTH_KEYLESS) {
        memcpy(result->calculation.chall, request->input[round], sizeof(result->calculation.chall));
    } else {
        crypto_start = GetCountUS();
        nedap_xs_calculate(result->id, request->input[round], key, flags, request->ctrl, result->rand_r, &result->calculation);
        result->crypto_us += GetCountUS() - crypto_start;
        result->flags |= NEDAP_AUTH_CALCULATED;
    }
    result->ctrl = request->ctrl;
    nedap_prepare_tx(result->calculation.chall, request->ctrl, pulses, (round == 0) ? 0 : NEDAP_XS_PREAMBLE_CYCLES + NEDAP_XS_GAP_CYCLES, cycles);
}

static int nedap_acquire_identity(nedap_dma_t *dma, nedap_xs_identity_t *identity, nedap_xs_identity_mode_t mode) {
    int ret = PM3_SUCCESS;
    uint32_t started = GetTickCount();
    const volatile uint8_t *received = dma->adc;
    unsigned timeout = (mode == NEDAP_XS_ID_SECOND) ? 150 : 3000;
    unsigned threshold, hysteresis, i, needed, lo, hi, end, j, v, sample;
    unsigned phase_delay = (mode == NEDAP_XS_ID_SECOND) ? NEDAP_XS_ID_BIT_CYCLES / 8 : 0;
    unsigned alternate_phase = 0, alternate_threshold = 0, alternate_hysteresis = 0, alternate_samples = 0, replay_oldest = 0;
    uint8_t phase_id[8];
    bool level, fine, alternate_valid = false, alternate_level = false, alternate_check = false;

    if (mode == NEDAP_XS_ID_SECOND) {
        if (!identity->locked || (identity->len != 8) || (identity->following != 0)) {
            ret = PM3_EINVARG;
        }
    } else {
        memset(identity, 0, sizeof(*identity));
        dma->count = dma->previous = 0;
        dma->threshold = 128;
        dma->hysteresis = 0;
        dma->level = false;
#ifdef PM5
        if (!FpgaSetupSscRxDmaSingle(dma->adc, NEDAP_XS_ID_SAMPLES)) {
            ret = PM3_EIO;
        } else {
            // AT32's Repeat helper rearms a single transfer; use the native ring.
            FPGA_SSC_DMA_RX_Disable();
            DMA_CHANNEL_SSC->ctrl_bit.lm = TRUE;
            FPGA_SSC_DMA_RX_Refresh_Single(dma->adc, NEDAP_XS_ID_SAMPLES);
#else
        (void)AT91C_BASE_SSC->SSC_SR;
        if (!FpgaSetupSscRxDmaRepeat(dma->adc, NEDAP_XS_ID_SAMPLES)) {
            ret = PM3_EIO;
        } else {
#endif
            dma->updated = GetTickCount();
            // Receive from field-on; CRC/parity reject incomplete startup data.
            FpgaWriteConfWord(FPGA_MAJOR_MODE_LF_ADC | FPGA_LF_ADC_READER_FIELD);
        }
    }
    if (ret == PM3_SUCCESS) {
        threshold = dma->threshold;
        hysteresis = dma->hysteresis;
        level = dma->level;
        for (i = identity->samples; ; i++) {
            // Avoid lookahead beyond the selected identity boundary.
            fine = (mode == NEDAP_XS_ID_SECOND) || ((mode == NEDAP_XS_ID_FIRST) && (i >= 512));
            needed = (i | (fine ? 15 : 511)) + 1;
            while ((dma->count < needed) && (ret == PM3_SUCCESS)) {
                WDT_HIT();
                if (BUTTON_PRESS() || data_available()) {
                    ret = PM3_EOPABORTED;
                } else if (GetTickCount() - started >= timeout) {
                    ret = PM3_ETIMEOUT;
                } else if (!nedap_dma_count(dma) || (dma->count - i >= NEDAP_XS_ID_SAMPLES)) {
                    ret = PM3_ESOFT;
                }
            }
            if (ret != PM3_SUCCESS) {
                break;
            }
            if ((i & 511) == 0) {
                WDT_HIT();
                if (BUTTON_PRESS() || data_available()) {
                    ret = PM3_EOPABORTED;
                    break;
                }
                if (GetTickCount() - started >= timeout) {
                    ret = PM3_ETIMEOUT;
                    break;
                }
                if (alternate_check) {
                    // Retain every sample read since the previous replay check.
                    if (!nedap_dma_count(dma) || (dma->count - replay_oldest >= NEDAP_XS_ID_SAMPLES)) {
                        ret = PM3_ESOFT;
                        break;
                    }
                    replay_oldest = i - 512;
                }
                lo = 255;
                hi = 0;
                end = fine ? i : needed;
                for (j = end - 512; j < end; j++) {
                    v = received[j & (NEDAP_XS_ID_SAMPLES - 1)];
                    if (v < lo) {
                        lo = v;
                    }
                    if (v > hi) {
                        hi = v;
                    }
                }
                if (hi - lo >= 8) {
                    threshold = (hi + lo) / 2;
                    hysteresis = (hi - lo) / 8;
                }
            }
            sample = received[i & (NEDAP_XS_ID_SAMPLES - 1)];
            if (sample > threshold + hysteresis) {
                level = true;
            }
            if (sample + hysteresis < threshold) {
                level = false;
            }
            // Every biphase bit boundary changes level, independent of its value.
            if (alternate_check && (((identity->samples - identity->phase) & 63) == 32) && (level == identity->levels[identity->phase & 31])) {
                ret = PM3_ESOFT;
                break;
            }
            if (phase_delay != 0) {
                // Retain a second phase only when it preserves the validated ID1.
                (void)nedap_xs_identity_sample(identity, level, NEDAP_XS_ID_FIRST);
                --phase_delay;
                num_to_bytes(identity->history[(identity->samples - 1) & 63][0], 4, phase_id);
                num_to_bytes(identity->history[(identity->samples - 1) & 63][1], 4, phase_id + 4);
                if (memcmp(phase_id, identity->id, sizeof(phase_id)) == 0) {
                    alternate_phase = (identity->samples - 1) & 63;
                    alternate_samples = identity->samples;
                    alternate_valid = true;
                    alternate_threshold = threshold;
                    alternate_hysteresis = hysteresis;
                    alternate_level = level;
                }
            } else if (nedap_xs_identity_sample(identity, level, mode)) {
                if (alternate_check && (!nedap_dma_count(dma) || (dma->count - replay_oldest >= NEDAP_XS_ID_SAMPLES))) {
                    ret = PM3_ESOFT;
                    break;
                }
                dma->threshold = threshold;
                dma->hysteresis = hysteresis;
                dma->level = level;
                break;
            }
            if ((mode == NEDAP_XS_ID_SECOND) && !identity->locked) {
                if (alternate_valid) {
                    // Keep the extension and the threshold's preceding 512 samples.
                    replay_oldest = alternate_samples - 512;
                    if (!nedap_dma_count(dma) || (dma->count - replay_oldest >= NEDAP_XS_ID_SAMPLES)) {
                        ret = PM3_ESOFT;
                        break;
                    }
                    // Replay the retained extension once; no new identity is received.
                    identity->samples = alternate_samples;
                    identity->phase = alternate_phase;
                    identity->following = 0;
                    identity->locked = true;
                    i = identity->samples - 1;
                    threshold = alternate_threshold;
                    hysteresis = alternate_hysteresis;
                    level = alternate_level;
                    alternate_valid = false;
                    alternate_check = true;
                } else {
                    ret = PM3_ESOFT;
                    break;
                }
            }
        }
    }
    return ret;
}

static int nedap_setup_identity(nedap_dma_t *dma, nedap_xs_identity_t **identity) {
    int ret = PM3_SUCCESS;

    clear_trace();
    // Configure with the field off; a bitstream load can reclaim BigBuf.
    LFSetupFPGAForADC(LF_DIVISOR_125, false);
    BigBuf_free_keep_EM();
    dma->adc = BigBuf_malloc(NEDAP_XS_ID_SAMPLES);
    *identity = (nedap_xs_identity_t *)BigBuf_malloc(sizeof(**identity));
    if ((dma->adc == NULL) || (*identity == NULL)) {
        ret = PM3_EMALLOC;
    } else {
        gpio_fpga_mod_only_setup();
        Gpio_SSC_DOUT_Low();
#ifdef PM5
        ret = nedap_pm5_timing_setup();
#endif
        LED_A_ON();
    }
    return ret;
}

void NedapAuth(const lf_nedap_auth_t *request) {
    int ret;
    int8_t status[NEDAP_AUTH_MAX_COUNT] = {0};
    bool keyless = ((request->flags & NEDAP_AUTH_KEYLESS) != 0);
    lf_nedap_auth_response_t empty = {.ctrl = request->ctrl};
    lf_nedap_auth_response_t *results = NULL, *result = &empty;
    nedap_xs_response_t frame;
    nedap_dma_t dma = {0};
    nedap_xs_identity_t *identity = NULL;
    uint8_t card_keys[16];
    uint32_t started, target, rx_us, previous_end_us = 0;
    unsigned cycles = NEDAP_XS_TX_CYCLES + NEDAP_XS_TX_TAIL_CYCLES;
    unsigned round, count = 0, offset;
    uint16_t *pulses, samples = 0;

    if (request->flags & ~(NEDAP_AUTH_CARD_KEYS | NEDAP_AUTH_CHALLENGE | NEDAP_AUTH_FIRST_ID | NEDAP_AUTH_KEYLESS)) {
        Dbprintf("Unsupported Nedap auth flags");
        reply_ng(CMD_LF_NEDAP_AUTH, PM3_EINVARG, NULL, 0);
        return;
    }
    if (keyless && (!(request->flags & NEDAP_AUTH_CHALLENGE) || (request->flags & NEDAP_AUTH_CARD_KEYS))) {
        Dbprintf("Keyless requires challenge and no card-key flag");
        reply_ng(CMD_LF_NEDAP_AUTH, PM3_EINVARG, NULL, 0);
        return;
    }
    if (request->tx_delay > NEDAP_AUTH_MAX_DELAY) {
        Dbprintf("Nedap TX delay exceeds %u cycles", (unsigned)NEDAP_AUTH_MAX_DELAY);
        reply_ng(CMD_LF_NEDAP_AUTH, PM3_EINVARG, NULL, 0);
        return;
    }
    if (request->ctrl > NEDAP_AUTH_MAX_CTRL) {
        Dbprintf("Nedap control exceeds %u", (unsigned)NEDAP_AUTH_MAX_CTRL);
        reply_ng(CMD_LF_NEDAP_AUTH, PM3_EINVARG, NULL, 0);
        return;
    }
    if ((request->count == 0) || (request->count > NEDAP_AUTH_MAX_COUNT)) {
        Dbprintf("Nedap count must be 1..%u", (unsigned)NEDAP_AUTH_MAX_COUNT);
        reply_ng(CMD_LF_NEDAP_AUTH, PM3_EINVARG, NULL, 0);
        return;
    }

    started = GetTickCount();
    ret = nedap_setup_identity(&dma, &identity);
    if (ret != PM3_SUCCESS) {
        goto cleanup;
    }
    pulses = (uint16_t *)BigBuf_malloc(cycles * sizeof(*pulses));
    results = (lf_nedap_auth_response_t *)BigBuf_malloc(request->count * sizeof(*results));
    if ((pulses == NULL) || (results == NULL)) {
        ret = PM3_EMALLOC;
        goto cleanup;
    }
    memset(results, 0, request->count * sizeof(*results));
    result = results;
    result->ctrl = request->ctrl;
    StartCountUS();
    ret = nedap_acquire_identity(&dma, identity, NEDAP_XS_ID_FIRST);
    if (ret != PM3_SUCCESS) {
        goto cleanup;
    }
    // DMA keeps receiving during CRC/DES work; derive the card keys once.
    nedap_prepare_auth(request, 0, identity->id, request->key, result, pulses, cycles);
    memcpy(card_keys, result->calculation.kchall, 8);
    memcpy(card_keys + 8, result->calculation.kresp, 8);
    result->id_samples = identity->first_samples;
    if (!(request->flags & NEDAP_AUTH_FIRST_ID)) {
        ret = nedap_acquire_identity(&dma, identity, NEDAP_XS_ID_SECOND);
        if (ret != PM3_SUCCESS) {
            goto cleanup;
        }
    }
    for (round = 0; round < request->count; round++) {
        samples = 0;
        result = &results[round];
        count = round + 1;
        result->round = count;
        result->id_len = identity->len;
        memcpy(result->id, identity->id, result->id_len);
        result->id_samples = identity->first_samples;
        result->id_end_samples = identity->first_samples + ((identity->len == 16) ? 64 * NEDAP_XS_ID_BIT_CYCLES : 0) + NEDAP_XS_ID_BIT_CYCLES / 2;
        offset = 0;
        if (round == 0) {
            // Finish bit 64 or 128; delay is relative to the selected boundary.
            target = result->id_end_samples + request->tx_delay;
            for (;;) {
                WDT_HIT();
                if (BUTTON_PRESS() || data_available()) {
                    ret = PM3_EOPABORTED;
                } else if (!nedap_dma_count(&dma) || (GetTickCount() - started > 4000)) {
                    ret = PM3_ETIMEOUT;
                }
                if ((ret != PM3_SUCCESS) || (dma.count >= target)) {
                    break;
                }
            }
            // Sample before SSC setup; later rounds have no identity DMA origin.
            result->tx_samples = dma.count;
            result->wait_cycles = (dma.count >= result->id_end_samples) ? dma.count - result->id_end_samples : 0;
            FPGA_SSC_DMA_RX_Disable();
        } else {
            offset = NEDAP_XS_PREAMBLE_CYCLES + NEDAP_XS_GAP_CYCLES;
            target = previous_end_us + NEDAP_AUTH_REPEAT_WAIT * NEDAP_XS_CARRIER_US;
            while ((int32_t)(GetCountUS() - target) < 0) {
                WDT_HIT();
                if (BUTTON_PRESS() || data_available()) {
                    ret = PM3_EOPABORTED;
                    break;
                }
            }
            result->wait_cycles = (GetCountUS() - previous_end_us) / NEDAP_XS_CARRIER_US;
        }
        if (ret == PM3_SUCCESS) {
            ret = nedap_transmit(pulses + offset, cycles - offset);
        }
        if (ret == PM3_SUCCESS) {
            result->flags |= NEDAP_AUTH_TRANSMITTED;
            ret = nedap_capture_start(dma.adc, &rx_us);
            if (ret == PM3_SUCCESS) {
                // Prepare the next exchange while DMA receives the current response.
                if (round + 1 < request->count) {
                    nedap_prepare_auth(request, round + 1, identity->id, card_keys, &results[round + 1], pulses, cycles);
                    memcpy(results[round + 1].calculation.kd, results[0].calculation.kd, sizeof(results[round + 1].calculation.kd));
                }
                ret = nedap_capture(dma.adc, &samples, &frame);
            }
            result->samples = samples;
            if (ret == PM3_SUCCESS) {
                if (frame.found) {
                    result->flags |= NEDAP_AUTH_RECEIVED;
                    result->frame_start = frame.start;
                    memcpy(result->resp, frame.data, sizeof(result->resp));
                    if (!keyless && (memcmp(result->resp, result->calculation.expected_resp, sizeof(result->resp)) == 0)) {
                        result->flags |= NEDAP_AUTH_VERIFIED;
                    }
                    // Payload plus four trailer bits; the next round sends Manchester only.
                    previous_end_us = rx_us + (frame.start + (64 + 4) * NEDAP_XS_DATA_BIT_CYCLES) * NEDAP_XS_CARRIER_US;
                } else {
                    ret = PM3_ESOFT;
                }
            }
        }
        result->elapsed_ms = GetTickCount() - started;
        status[round] = ((ret == PM3_SUCCESS) && !keyless && !(result->flags & NEDAP_AUTH_VERIFIED)) ? PM3_ESOFT : ret;
        if (ret != PM3_SUCCESS) {
            break;
        }
    }
cleanup:
    nedap_cleanup();
    if (count == 0) {
        result->elapsed_ms = GetTickCount() - started;
        reply_ng(CMD_LF_NEDAP_AUTH, ret, (uint8_t *)result, sizeof(*result));
    } else {
        // Cleanup frees BigBuf metadata only; replies copy the retained results without allocations.
        for (round = 0; round < count; round++) {
            results[round].count = count;
            WDT_HIT();
            if (reply_ng(CMD_LF_NEDAP_AUTH, status[round], (uint8_t *)&results[round], sizeof(results[round])) != PM3_SUCCESS) {
                break;
            }
        }
    }
    if (samples != 0) {
        // The ID ring becomes RX storage; publish its last capture after copying all results.
        memmove(BigBuf_get_addr(), dma.adc, samples);
        set_tracelen(samples);
    }
}

#define NEDAP_SIM_CAPTURE_SAMPLES 8192
#define NEDAP_SIM_RESPONSE_WAIT 1144 // Carrier cycles after the Manchester frame.
#define NEDAP_SIM_RESPONSE_ZEROS 40 // Leave 32 sync bits after modulation settles.
#define NEDAP_SIM_BASELINE_SAMPLES 64
#define NEDAP_SIM_IDLE_MS 24 // Resume the identity if no next command starts.
#define NEDAP_SIM_RX_TIMEOUT_MS 100
#define NEDAP_SIM_MIN_FIELD_MV 500
#define NEDAP_SIM_EDGE_TRACKER_THRESHOLD 32
#define NEDAP_SIM_FIELD_THRESHOLD 40
#define NEDAP_SIM_FIELD_LOST_SAMPLES 512 // Longer than any low part of 9A.
#define NEDAP_SIM_NO_START UINT32_MAX

static lf_nedap_sim_t nedap_sim_config;
static bool nedap_sim_config_set;

bool NedapSimGetConfig(lf_nedap_sim_t *request) {
    bool ret = ((request != NULL) && nedap_sim_config_set);

    if (ret) {
        memcpy(request, &nedap_sim_config, sizeof(*request));
    }
    return ret;
}

static bool nedap_sim_aborted(void) {
    bool ret = (BUTTON_PRESS() || ((usb_read_ng_has_buffered_data() || data_available_fast()) && data_available()));

    return ret;
}

static void nedap_sim_adc_mode(void) {
    FPGA_SSC_DMA_RX_Disable();
    Gpio_SSC_DOUT_Low();
    FpgaWriteConfWord(FPGA_MAJOR_MODE_LF_READER);
    FpgaSendCommand(FPGA_CMD_SET_DIVISOR, LF_DIVISOR_125);
    FpgaSetupSsc(FPGA_MAJOR_MODE_LF_READER);
    gpio_fpga_mod_only_setup();
    Gpio_SSC_DOUT_Low();
}

static int nedap_sim_wait_field(unsigned *baseline) {
    int ret = PM3_SUCCESS;
    unsigned count = 0, total = 0;
    uint32_t started = 0;
    bool field_on = false;

    StartTicks();
    nedap_sim_adc_mode();
    while (ret == PM3_SUCCESS) {
        WDT_HIT();
        if (BUTTON_PRESS() || data_available()) {
            ret = PM3_EOPABORTED;
        } else {
            if (AdcRssiAvgToMilliVolt(ADC_RSSI_CH_LF) < NEDAP_SIM_MIN_FIELD_MV) {
                field_on = false;
            } else if (!field_on) {
                started = GetTickCount();
                field_on = true;
            } else if ((GetTickCount() - started) >= 20) {
                break;
            }
            if (FPGA_SSC_RX_Ready()) {
                (void)FPGA_SSC_RX_Value();
            }
        }
    }
    if (ret == PM3_SUCCESS) {
        started = GetTickCount();
        while ((ret == PM3_SUCCESS) && (count < 256)) {
            WDT_HIT();
            if (BUTTON_PRESS() || data_available()) {
                ret = PM3_EOPABORTED;
            } else if ((GetTickCount() - started) >= 30) {
                ret = PM3_ETIMEOUT;
            } else if (FPGA_SSC_RX_Ready()) {
                total += FPGA_SSC_RX_Value();
                count++;
            }
        }
        if (ret == PM3_SUCCESS) {
            *baseline = total / 256;
            if (AdcRssiAvgToMilliVolt(ADC_RSSI_CH_LF) < NEDAP_SIM_MIN_FIELD_MV) {
                ret = PM3_ENODATA;
            }
        }
    }
    return ret;
}

static int nedap_sim_wave(const uint8_t *data, unsigned bits, uint8_t clock) {
    uint8_t phase = 0;
    unsigned i;
    int ret = 0;

    for (i = 0; i < bits; i++) {
        biphaseSimBit(!((data[i / 8] >> (7 - i % 8)) & 1), &ret, clock, &phase);
    }
    return ret;
}

// Monitor the reader while the identity is load-modulated.
// Valid identities return to their initial biphase level.
static int nedap_sim_identity(unsigned size) {
    uint8_t *wave = BigBuf_get_addr(), dout;
    unsigned i = 0, warmup = 0, checks, open = 0, unexpected = 0;
    uint32_t last_progress = GetTickCount();
    int ret = PM3_SUCCESS;
    bool detected = false, frame;

    FpgaWriteConfWord(FPGA_MAJOR_MODE_LF_EDGE_DETECT);
    FpgaSendCommand(FPGA_CMD_SET_EDGE_DETECT_THRESHOLD, NEDAP_SIM_EDGE_TRACKER_THRESHOLD);
    gpio_fpga_mod_feedback_setup();
    while ((ret == PM3_SUCCESS) && !detected) {
        checks = 0;
        while ((ret == PM3_SUCCESS) && !Gpio_SSC_CLK_Read()) {
            WDT_HIT();
            if ((++checks & 1023) == 0) {
                if (nedap_sim_aborted()) {
                    ret = PM3_EOPABORTED;
                } else if ((GetTickCount() - last_progress) >= 4) {
                    ret = PM3_ENODATA;
                }
            }
        }
        if (ret == PM3_SUCCESS) {
            dout = wave[i];
            if (dout) {
                Gpio_SSC_DOUT_High();
            } else {
                Gpio_SSC_DOUT_Low();
            }
            open = dout ? 0 : open + 1;
            frame = Gpio_SSC_FRAME_Read();
            unexpected = ((warmup >= 512) && (open > 12) && !frame) ? unexpected + 1 : 0;
            detected = (unexpected == 3);
            checks = 0;
            while ((ret == PM3_SUCCESS) && Gpio_SSC_CLK_Read()) {
                WDT_HIT();
                if ((++checks & 1023) == 0) {
                    if (nedap_sim_aborted()) {
                        ret = PM3_EOPABORTED;
                    } else if ((GetTickCount() - last_progress) >= 4) {
                        ret = PM3_ENODATA;
                    }
                }
            }
            i++;
            if (warmup < 512) {
                warmup++;
            }
            if (i == size) {
                i = 0;
                if (BUTTON_PRESS() || data_available()) {
                    ret = PM3_EOPABORTED;
                }
            }
            if ((i & 63) == 0) {
                last_progress = GetTickCount();
                if (nedap_sim_aborted()) {
                    ret = PM3_EOPABORTED;
                }
            }
        }
    }
    Gpio_SSC_DOUT_Low();
    return ret;
}

#define NEDAP_SIM_NRZ_MEAN 64
#define NEDAP_SIM_NRZ_PAD 4
#define NEDAP_SIM_NRZ_CONTRAST 32
#define NEDAP_SIM_NRZ_DATA_LATE_CYCLES 64

typedef struct {
    int contrast[6];
    int best_quality;
    int best_total;
    unsigned next;
    unsigned best_first;
    bool initialized;
} nedap_sim_nrz_t;

static const unsigned nedap_sim_full_edges[] = {0, 256, 512, 640, 768, 896};
static const unsigned nedap_sim_tail_edges[] = {0, 256, 384, 512, 640};

// Call once for each newly available sample.
static bool nedap_sim_nrz(const uint8_t *capture, unsigned available, bool chained, nedap_sim_nrz_t *state, unsigned *first) {
    const unsigned *edges = chained ? nedap_sim_full_edges : nedap_sim_tail_edges;
    unsigned limit = chained ? ARRAYLEN(nedap_sim_full_edges) : ARRAYLEN(nedap_sim_tail_edges);
    unsigned radius = NEDAP_SIM_NRZ_MEAN + NEDAP_SIM_NRZ_PAD;
    unsigned at, i, j;
    int direction, quality = 255 * NEDAP_SIM_NRZ_MEAN, total = 0, contrast;
    bool ret = false;

    if (state->next == 0) {
        state->next = chained ? NEDAP_XS_RX_SETTLE : radius;
    }
    if ((available <= NEDAP_SIM_CAPTURE_SAMPLES) && (available >= state->next + edges[limit - 1] + radius)) {
        direction = chained ? -1 : 1;
        for (i = 0; i < limit; i++) {
            at = state->next + edges[i];
            if (!state->initialized) {
                for (j = 0; j < NEDAP_SIM_NRZ_MEAN; j++) {
                    state->contrast[i] += (int)capture[at + NEDAP_SIM_NRZ_PAD + j] - capture[at - radius + j];
                }
            } else {
                state->contrast[i] += (int)capture[at + radius - 1] - capture[at + NEDAP_SIM_NRZ_PAD - 1] - capture[at - NEDAP_SIM_NRZ_PAD - 1] + capture[at - radius - 1];
            }
            contrast = direction * state->contrast[i];
            if (contrast < quality) {
                quality = contrast;
            }
            total += contrast;
            direction = -direction;
        }
        state->initialized = true;
        if (quality >= NEDAP_SIM_NRZ_CONTRAST * NEDAP_SIM_NRZ_MEAN) {
            if ((quality > state->best_quality) || ((quality == state->best_quality) && (total > state->best_total))) {
                state->best_quality = quality;
                state->best_total = total;
                state->best_first = state->next;
            }
        } else if (state->best_quality != 0) {
            *first = state->best_first;
            state->best_quality = 0;
            state->best_total = 0;
            ret = true;
        }
        state->next++;
    }
    return ret;
}

static int nedap_sim_receive(uint8_t *capture, unsigned baseline, bool chained, unsigned *data_start, uint8_t rx[9]) {
    const unsigned *edges = chained ? nedap_sim_full_edges : nedap_sim_tail_edges;
    unsigned edge_limit = chained ? ARRAYLEN(nedap_sim_full_edges) : ARRAYLEN(nedap_sim_tail_edges);
    unsigned available = 0, next = 0, edge_count = 0, first = 0, gate = 0, low = 0;
    unsigned value, i, quality, previous_available = 0;
    nedap_sim_nrz_t nrz = {0};
    uint32_t started = GetTickCount();
    bool level = chained, current, decoded = false, begun = false, prefix_checked = false, scan_nrz = true;
    int ret = PM3_SUCCESS;

    *data_start = NEDAP_SIM_NO_START;
    memset(rx, 0, 9);
    nedap_sim_adc_mode();
    if (!FpgaSetupSscRxDmaSingle(capture, NEDAP_SIM_CAPTURE_SAMPLES)) {
        ret = PM3_EMALLOC;
    }
    while ((ret == PM3_SUCCESS) && !decoded) {
        available = NEDAP_SIM_CAPTURE_SAMPLES - FPGA_SSC_DMA_RX_Remaining_Count();
        if ((available > NEDAP_SIM_CAPTURE_SAMPLES) || (available < previous_available)) {
            ret = PM3_ESOFT;
        }
        previous_available = available;
        while ((ret == PM3_SUCCESS) && (next < available)) {
            value = capture[next];
            low = (value < NEDAP_SIM_FIELD_THRESHOLD) ? low + 1 : 0;
            if (low >= NEDAP_SIM_FIELD_LOST_SAMPLES) {
                ret = PM3_ENODATA;
            }
            if (chained && !prefix_checked && (*data_start != NEDAP_SIM_NO_START) && (next + 1 >= *data_start + 2 * NEDAP_XS_DATA_BIT_CYCLES + NEDAP_XS_PHASE_AFTER)) {
                prefix_checked = true;
                scan_nrz = !nedap_xs_challenge_prefix(capture, next + 1, *data_start);
            }
            if (scan_nrz && (edge_count != edge_limit) && nedap_sim_nrz(capture, next + 1, chained, &nrz, &first)) {
                edge_count = edge_limit;
                gate = first + edges[edge_limit - 1] + NEDAP_XS_GAP_CYCLES - 24;
                *data_start = NEDAP_SIM_NO_START;
                begun = true;
            }
            if ((chained && (next == NEDAP_XS_RX_SETTLE)) || ((edge_count == edge_limit) && (next == gate))) {
                baseline = 0;
                for (i = next - NEDAP_SIM_BASELINE_SAMPLES; i < next; i++) {
                    baseline += capture[i];
                }
                baseline /= NEDAP_SIM_BASELINE_SAMPLES;
                level = true;
            }
            if ((ret == PM3_SUCCESS) && (edge_count == edge_limit) && (*data_start == NEDAP_SIM_NO_START) && (next > first + edges[edge_limit - 1] + NEDAP_XS_GAP_CYCLES + NEDAP_SIM_NRZ_DATA_LATE_CYCLES)) {
                ret = PM3_ETIMEOUT;
            }
            if ((ret == PM3_SUCCESS) && (!chained || (next >= NEDAP_XS_RX_SETTLE)) && ((edge_count != edge_limit) || (next >= gate))) {
                current = level;
                if (value + 32 < baseline) {
                    current = false;
                } else if (value > baseline + 32) {
                    current = true;
                }
                if (current != level) {
                    level = current;
                    if (edge_count == edge_limit) {
                        if (!level && (next >= gate) && (*data_start == NEDAP_SIM_NO_START)) {
                            *data_start = next;
                        }
                    } else {
                        if (chained && !level && (*data_start == NEDAP_SIM_NO_START)) {
                            *data_start = next;
                            begun = true;
                        }
                    }
                }
            }
            next++;
        }
        if ((ret == PM3_SUCCESS) && (*data_start != NEDAP_SIM_NO_START) && (available >= *data_start + NEDAP_XS_DATA_CYCLES + NEDAP_XS_PHASE_AFTER)) {
            ret = nedap_xs_decode_challenge(capture, available, data_start, rx, &quality) ? PM3_SUCCESS : PM3_ESOFT;
            decoded = true;
        }
        if ((ret == PM3_SUCCESS) && !decoded) {
            if (nedap_sim_aborted()) {
                ret = PM3_EOPABORTED;
            } else if ((available == NEDAP_SIM_CAPTURE_SAMPLES) || ((GetTickCount() - started) >= NEDAP_SIM_RX_TIMEOUT_MS) || (chained && !begun && ((GetTickCount() - started) >= NEDAP_SIM_IDLE_MS))) {
                ret = PM3_ETIMEOUT;
            }
        }
        WDT_HIT();
    }
    return ret;
}

int NedapSimulate(const lf_nedap_sim_t *request, bool ledcontrol) {
    lf_nedap_sim_t config = {0};
    nedap_auth_calculation_t calculation = {0};
    uint8_t card_keys[16] = {0}, rand_r[8] = {0}, rx[9], frame[14], *capture = NULL;
    unsigned baseline = 0, data_start = 0, target, exchanges = 0;
    uint32_t started;
    int ret = PM3_EINVARG, period;
    bool initialized = false, field_ready = false, chained = false;

    if (request == NULL) {
        DbpString("Missing Nedap simulation request");
    } else if (request->flags & ~(NEDAP_SIM_AUTH | NEDAP_SIM_CARD_KEYS)) {
        DbpString("Unsupported Nedap simulation flags");
    } else if ((request->flags & NEDAP_SIM_CARD_KEYS) && !(request->flags & NEDAP_SIM_AUTH)) {
        DbpString("Nedap card keys require authentication simulation");
    } else if (!nedap_xs_identity_valid(request->id, request->id_len)) {
        DbpString("Invalid Nedap simulation identity");
    } else {
        memcpy(&config, request, sizeof(config));
        memcpy(&nedap_sim_config, &config, sizeof(config));
        nedap_sim_config_set = true;
        LFSetupFPGAForADC(LF_DIVISOR_125, false);
        gpio_fpga_mod_only_setup();
        Gpio_SSC_DOUT_Low();
        initialized = true;
        BigBuf_free_keep_EM();
        clear_trace();
        ret = PM3_SUCCESS;
        if (config.flags & NEDAP_SIM_AUTH) {
            capture = BigBuf_malloc(NEDAP_SIM_CAPTURE_SAMPLES);
            if (capture == NULL) {
                ret = PM3_EMALLOC;
            }
            nedap_xs_derive_keys(config.id, config.key, ((config.flags & NEDAP_SIM_CARD_KEYS) != 0), &calculation);
            memcpy(card_keys, calculation.kchall, 8);
            memcpy(card_keys + 8, calculation.kresp, 8);
        }
        if (BigBuf_max_traceLen() < NEDAP_XS_ID_SAMPLES) {
            ret = PM3_EMALLOC;
        }
        if ((ret == PM3_SUCCESS) && !(config.flags & NEDAP_SIM_AUTH)) {
            period = nedap_sim_wave(config.id, config.id_len * 8, NEDAP_XS_ID_BIT_CYCLES);
            SimulateTagLowFrequencyEx(period, 0, ledcontrol, -1);
            ret = PM3_EOPABORTED;
        }
        while ((ret == PM3_SUCCESS) && (config.flags & NEDAP_SIM_AUTH)) {
            if (nedap_sim_aborted()) {
                ret = PM3_EOPABORTED;
            }
            if ((ret == PM3_SUCCESS) && !field_ready) {
                ret = nedap_sim_wait_field(&baseline);
                field_ready = (ret == PM3_SUCCESS);
                chained = false;
            }
            if ((ret == PM3_SUCCESS) && !chained) {
                period = nedap_sim_wave(config.id, config.id_len * 8, NEDAP_XS_ID_BIT_CYCLES);
                ret = nedap_sim_identity(period);
            }
            if (ret == PM3_SUCCESS) {
                ret = nedap_sim_receive(capture, baseline, chained, &data_start, rx);
            }
            if (ret == PM3_SUCCESS) {
                nedap_xs_calculate(config.id, rx + 1, card_keys, NEDAP_AUTH_CARD_KEYS | NEDAP_AUTH_CHALLENGE, rx[0] >> 2, rand_r, &calculation);
                memset(frame, 0, sizeof(frame));
                frame[NEDAP_SIM_RESPONSE_ZEROS / 8] = 0x80;
                concatbits(frame, NEDAP_SIM_RESPONSE_ZEROS + 1, calculation.expected_resp, 0, 64, false);
                period = nedap_sim_wave(frame, NEDAP_SIM_RESPONSE_ZEROS + 1 + 64 + 4, NEDAP_XS_DATA_BIT_CYCLES);
                target = data_start + NEDAP_XS_DATA_CYCLES + NEDAP_SIM_RESPONSE_WAIT;
                started = GetTickCount();
                if (target > NEDAP_SIM_CAPTURE_SAMPLES) {
                    ret = PM3_ESOFT;
                }
                while ((ret == PM3_SUCCESS) && ((NEDAP_SIM_CAPTURE_SAMPLES - FPGA_SSC_DMA_RX_Remaining_Count()) < target)) {
                    WDT_HIT();
                    if (nedap_sim_aborted()) {
                        ret = PM3_EOPABORTED;
                    } else if ((GetTickCount() - started) >= 30) {
                        ret = PM3_ETIMEOUT;
                    }
                }
                FPGA_SSC_DMA_RX_Disable();
                if (ret == PM3_SUCCESS) {
                    ret = SimulateTagLowFrequencyFrame(period, ledcontrol, 40);
                    Gpio_SSC_DOUT_Low();
                    if (ret == PM3_ETIMEOUT) {
                        ret = PM3_ENODATA;
                    }
                    if (ret == PM3_SUCCESS) {
                        exchanges++;
                        chained = true;
                        if (BUTTON_PRESS() || data_available()) {
                            ret = PM3_EOPABORTED;
                        }
                    }
                }
            }
            if ((ret == PM3_ETIMEOUT) || (ret == PM3_ESOFT) || (ret == PM3_ENODATA)) {
                FPGA_SSC_DMA_RX_Disable();
                field_ready = false;
                chained = false;
                ret = PM3_SUCCESS;
            }
        }
    }
    if (initialized) {
        FPGA_SSC_DMA_RX_Disable();
        Gpio_SSC_DOUT_Low();
        FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
        StopTicks();
        BigBuf_free_keep_EM();
        if (ledcontrol) {
            LEDsoff();
        }
        if (config.flags & NEDAP_SIM_AUTH) {
            Dbprintf("Nedap authentication exchanges: %u", exchanges);
        }
    }
    mbedtls_platform_zeroize(config.key, sizeof(config.key));
    mbedtls_platform_zeroize(card_keys, sizeof(card_keys));
    mbedtls_platform_zeroize(rand_r, sizeof(rand_r));
    mbedtls_platform_zeroize(&calculation, sizeof(calculation));
    return ret;
}
