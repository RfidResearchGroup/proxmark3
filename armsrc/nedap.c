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
#include "nedap.h"
#include "lfnedap.h"
#include "cmd.h"
#include "BigBuf.h"
#include "fpga_loader.h"
#include "fpga_apis.h"
#include "ticks_apis.h"
#include "lfsampling.h"
#include "util.h"

#ifndef PM5
#include "proxmark3_arm.h"
#include "desfire_crypto.h"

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

static int nedap_capture(uint8_t *capture, uint16_t *samples, nedap_xs_response_t *frame, uint32_t *rx_started_us) {
    int ret = PM3_SUCCESS;
    uint32_t started;
    unsigned next = 33 * 32; // Earliest payload: 32 sync zeros + one marker bit, RF/32.
    unsigned sums[4] = {0};
    unsigned available, half, i, limit, pos;
    bool averaged = false;

    *samples = 0;
    *frame = (nedap_xs_response_t) {.boundary_errors = 64};
    AT91C_BASE_PDC_SSC->PDC_PTCR = AT91C_PDC_TXTDIS;
    gpio_fpga_mod_only_setup();
    Gpio_SSC_DOUT_Low();
    FpgaSetupSsc(FPGA_MAJOR_MODE_LF_READER);
    gpio_fpga_mod_only_setup();
    Gpio_SSC_DOUT_Low();
    AT91C_BASE_PDC_SSC->PDC_RNCR = 0;
    FpgaSetupSscRxDmaSingle(capture, NEDAP_XS_CAPTURE_SAMPLES);
    if (rx_started_us != NULL) {
        *rx_started_us = GetCountUS();
    }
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
    AT91C_BASE_PDC_SSC->PDC_PTCR = AT91C_PDC_TXTDIS | AT91C_PDC_RXTDIS;
    AT91C_BASE_PDC_SSC->PDC_TCR = 0;
    AT91C_BASE_PDC_SSC->PDC_TNCR = 0;
    AT91C_BASE_PDC_SSC->PDC_RNCR = 0;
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

    if (ret) {
        FPGA_SSC_DMA_RX_Refresh_Repeat(dma->adc, NEDAP_XS_ID_SAMPLES);
        pos = NEDAP_XS_ID_SAMPLES - FPGA_SSC_DMA_RX_Remaining_Count();
        dma->count += (pos - dma->previous) & (NEDAP_XS_ID_SAMPLES - 1);
        dma->previous = pos;
        dma->updated = now;
    }
    return ret;
}

static void nedap_prepare_tx(const uint8_t chall[8], uint8_t ctrl, uint16_t *pulses, unsigned cycles) {
    unsigned preamble = NEDAP_XS_PREAMBLE_CYCLES;
    unsigned data_start = preamble + NEDAP_XS_GAP_CYCLES;
    unsigned i, run;

    for (i = 0; i < cycles;) {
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
        nedap_xs_calculate(result->id, request->input[round], key, flags, request->ctrl, result->rand_r, &result->calculation, des_encrypt, des_decrypt);
        result->crypto_us += GetCountUS() - crypto_start;
        result->flags |= NEDAP_AUTH_CALCULATED;
    }
    result->ctrl = request->ctrl;
    nedap_prepare_tx(result->calculation.chall, request->ctrl, pulses, cycles);
}

static int nedap_acquire_identity(nedap_dma_t *dma, nedap_xs_identity_t *identity, nedap_xs_identity_mode_t mode) {
    int ret = PM3_SUCCESS;
    uint32_t started = GetTickCount();
    const volatile uint8_t *received = dma->adc;
    unsigned timeout = (mode == NEDAP_XS_ID_SECOND) ? 150 : 3000;
    unsigned threshold, hysteresis, i, needed, lo, hi, end, j, v, sample;
    bool level, fine;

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
        (void)AT91C_BASE_SSC->SSC_SR;
        if (!FpgaSetupSscRxDmaRepeat(dma->adc, NEDAP_XS_ID_SAMPLES)) {
            ret = PM3_EIO;
        } else {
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
            if (nedap_xs_identity_sample(identity, level, mode)) {
                dma->threshold = threshold;
                dma->hysteresis = hysteresis;
                dma->level = level;
                break;
            }
            if ((mode == NEDAP_XS_ID_SECOND) && !identity->locked) {
                ret = PM3_ESOFT;
                break;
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
        LED_A_ON();
    }
    return ret;
}

#endif

void NedapRead(void) {
#ifdef PM5
    reply_ng(CMD_LF_NEDAP_READ, PM3_ENOTIMPL, NULL, 0);
#else
    uint32_t started = GetTickCount();
    lf_nedap_read_response_t result = {0};
    nedap_dma_t dma = {0};
    nedap_xs_identity_t *identity = NULL;
    int ret = nedap_setup_identity(&dma, &identity);

    if (ret == PM3_SUCCESS) {
        ret = nedap_acquire_identity(&dma, identity, NEDAP_XS_ID_FULL);
        if (ret == PM3_SUCCESS) {
            result.id_len = identity->len;
            memcpy(result.id, identity->id, result.id_len);
            result.id_samples = identity->samples;
        }
    }
    nedap_cleanup();
    result.elapsed_ms = GetTickCount() - started;
    reply_ng(CMD_LF_NEDAP_READ, ret, (uint8_t *)&result, sizeof(result));
#endif
}

void NedapAuth(const lf_nedap_auth_t *request) {
#ifdef PM5
    (void)request;
    reply_ng(CMD_LF_NEDAP_AUTH, PM3_ENOTIMPL, NULL, 0);
#else
    int ret = PM3_EINVARG;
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

    if ((request->flags & ~(NEDAP_AUTH_CARD_KEYS | NEDAP_AUTH_CHALLENGE | NEDAP_AUTH_FIRST_ID | NEDAP_AUTH_KEYLESS)) || (keyless && (!(request->flags & NEDAP_AUTH_CHALLENGE) || (request->flags & NEDAP_AUTH_CARD_KEYS))) || (request->tx_delay > NEDAP_AUTH_MAX_DELAY) || (request->ctrl > NEDAP_AUTH_MAX_CTRL) || (request->count == 0) || (request->count > NEDAP_AUTH_MAX_COUNT)) {
        reply_ng(CMD_LF_NEDAP_AUTH, ret, NULL, 0);
    } else {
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
            if (round != 0) {
                nedap_prepare_auth(request, round, identity->id, card_keys, result, pulses, cycles);
                memcpy(result->calculation.kd, results[0].calculation.kd, sizeof(result->calculation.kd));
            }
            result->round = count;
            result->id_len = identity->len;
            memcpy(result->id, identity->id, result->id_len);
            result->id_samples = identity->first_samples;
            result->id_end_samples = identity->samples + NEDAP_XS_ID_BIT_CYCLES / 2;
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
                ret = nedap_capture(dma.adc, &samples, &frame, &rx_us);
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
#endif
}
