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
// Low frequency Hitag PRO support (NCF2971/2972, PCF7939P, PCF7953P/V)
//
// Protocol (framing, CRC-8, AES-128 authentication, AES-OFB session) is in
// hitagpro_core.c and verified offline, see `lf hitag pro selftest`.
// The RF layer (CMD_LF_HITAGPRO_XCHG) is an assumption, see `lf hitag pro config`.
//-----------------------------------------------------------------------------
#include "cmdlfhitagpro.h"

#include <ctype.h>
#include <string.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>

#include "cliparser.h"
#include "cmdparser.h"      // command_t
#include "commonutil.h"    // ARRAYLEN
#include "comms.h"
#include "fileutils.h"
#include "hitag.h"
#include "hitagpro_core.h"
#include "parsers/parsebmwkey.h"
#include "parsers/parsetransit.h"      // transit_print_header
#include "pm3_cmd.h"
#include "ui.h"
#include "util.h"

static int CmdHelp(const char *Cmd);

// RF ASSUMPTION: HITAG2 physical layer values, see doc/hitagpro_notes.md
#define HTPRO_TIMING_DEFAULT { \
    .t_low = 8, .t_0 = 20, .t_1 = 28, .t_stop = 36, .halfbit = 16, .t_reset_ms = 50, \
    .t_powerup = 371, .t_wait_tx = 180, .t_wait_rx = 140, .t_rx_timeout = 1000, \
}

static const lf_htpro_timing_t htpro_timing_default = HTPRO_TIMING_DEFAULT;
static lf_htpro_timing_t s_timing = HTPRO_TIMING_DEFAULT;
static uint8_t s_sof_cfg = 0;       // 0 = auto
static uint8_t s_sof_found = 0;     // learnt from the last GET_UID CRC

// ---------------------------------------------------------------- live transport
static void htpro_print_samples(const lf_htpro_resp_t *r) {
    char s[HTPRO_MAX_SAMPLES + 1] = {0};
    for (int i = 0; i < r->nsamples && i < HTPRO_MAX_SAMPLES; i++) {
        s[i] = ((r->samples[i / 8] >> (7 - (i % 8))) & 1) ? '1' : '0';
    }
    PrintAndLogEx(INFO, "   RX " _YELLOW_("%u") " half-bits, first edge after %u T0", r->nsamples, r->resp_delay);
    PrintAndLogEx(INFO, "      %s", s);
    PrintAndLogEx(INFO, "      edge periods: %s", sprint_hex_inrow(r->periods, r->nperiods));
}

static int htpro_send(htpro_live_t *l, uint8_t flags, const htpro_frame_t *tx, PacketResponseNG *resp) {
    lf_htpro_xchg_t p;
    memset(&p, 0, sizeof(p));
    p.flags = flags | (l->field_on ? 0 : HTPRO_XF_FIELD_ON);
    if (tx) {
        p.tx_bits = tx->nbits;
        memcpy(p.tx, tx->data, sizeof(p.tx));
    }
    p.t = s_timing;

    clearCommandBuffer();
    SendCommandNG(CMD_LF_HITAGPRO_XCHG, (uint8_t *)&p, sizeof(p));
    if (WaitForResponseTimeout(CMD_LF_HITAGPRO_XCHG, resp, 2500) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        l->field_on = false;
        return PM3_ETIMEOUT;
    }
    l->field_on = ((p.flags & HTPRO_XF_FIELD_OFF) == 0);
    return PM3_SUCCESS;
}

int htpro_live_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    htpro_live_t *l = (htpro_live_t *)c;
    PacketResponseNG resp;

    if (l->verbose) {
        PrintAndLogEx(INFO, "   TX %2u bits: %s", tx->nbits, sprint_hex_inrow(tx->data, (tx->nbits + 7) / 8));
    }

    l->have_samples = false;
    if (htpro_send(l, rx_bits ? HTPRO_XF_LISTEN : 0, tx, &resp) != PM3_SUCCESS) {
        return -1;
    }
    if (rx_bits == 0) {
        return 0;
    }
    if (resp.status != PM3_SUCCESS || resp.length < sizeof(lf_htpro_resp_t)) {
        if (l->verbose) {
            PrintAndLogEx(INFO, "   RX none");
        }
        return -1;
    }

    memcpy(&l->last, resp.data.asBytes, sizeof(l->last));
    l->have_samples = true;
    if (l->verbose) {
        htpro_print_samples(&l->last);
    }

    // a bad SOF leaves raw empty, the core then reports a decode error
    htpro_samples_to_raw(l->last.samples, l->last.nsamples, l->sof, raw);
    return 0;
}

void htpro_live_rand(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    const char *pers = "lf hitag";
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const uint8_t *)pers, strlen(pers)) != 0 ||
            mbedtls_ctr_drbg_random(&drbg, out, n) != 0) {
        for (size_t i = 0; i < n; i++) {
            out[i] = rand() & 0xFF;
        }
    }
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
}

void htpro_live_begin(htpro_live_t *l, bool verbose) {
    memset(l, 0, sizeof(*l));
    l->verbose = verbose;
    l->sof = s_sof_cfg ? s_sof_cfg : (s_sof_found ? s_sof_found : HTPRO_SOF_BITS);
}

void htpro_live_end(htpro_live_t *l) {
    if (l->field_on) {
        PacketResponseNG resp;
        htpro_send(l, HTPRO_XF_FIELD_OFF, NULL, &resp);
    }
}

static void htpro_begin(htpro_ctx_t *ctx, htpro_live_t *l, bool verbose) {
    htpro_live_begin(l, verbose);
    htpro_init(ctx, htpro_live_xfer, l, htpro_live_rand, NULL);
}

// SOF auto: on a failed GET_UID, re-frame the same samples with other SOF lengths
static bool htpro_uid_resof(htpro_ctx_t *ctx, htpro_live_t *l) {
    static const uint8_t cand[] = { 5, 4, 6, 3, 7, 2, 8, 1 };
    htpro_frame_t f;
    htpro_build_get_uid(&f);

    for (size_t i = 0; i < ARRAYLEN(cand); i++) {
        if (cand[i] == l->sof) {
            continue;
        }
        uint8_t raw[HTPRO_RAW_LEN], rx[5] = {0};
        if (htpro_samples_to_raw(l->last.samples, l->last.nsamples, cand[i], raw) != HTPRO_OK) {
            continue;
        }
        if (htpro_decode_raw(raw, 40, rx) != 40) {
            continue;
        }
        if (htpro_crc8(rx, 32, htpro_crc8(f.data, f.nbits, 0)) != rx[4]) {
            continue;
        }
        memcpy(ctx->uid, rx, HTPRO_UID_LEN);
        ctx->have_uid = true;
        ctx->session = false;
        l->sof = cand[i];
        s_sof_found = cand[i];
        if (l->verbose) {
            PrintAndLogEx(INFO, "SOF auto: " _YELLOW_("%u") " bits", cand[i]);
        }
        return true;
    }
    return false;
}

// quiet, for the lf search probe
static int htpro_live_uid_quiet(htpro_ctx_t *ctx, htpro_live_t *l) {
    int res = HTPRO_ENORESP;
    for (int i = 0; i < 3; i++) {
        res = htpro_get_uid(ctx, NULL);
        if (res == HTPRO_OK) {
            if (s_sof_cfg == 0) {
                s_sof_found = l->sof;
            }
            return res;
        }
        if ((res == HTPRO_ECRC || res == HTPRO_EDECODE) && s_sof_cfg == 0 && l->have_samples && htpro_uid_resof(ctx, l)) {
            return HTPRO_OK;
        }
    }
    return res;
}

static int htpro_live_uid(htpro_ctx_t *ctx, htpro_live_t *l) {
    int res = htpro_live_uid_quiet(ctx, l);
    if (res != HTPRO_OK) {
        PrintAndLogEx(FAILED, "GET_UID failed, %s", htpro_err_str(res));
    }
    return res;
}

// the vendor retries SELECT once
static int htpro_live_select(htpro_ctx_t *ctx, uint8_t seg) {
    int res = htpro_select(ctx, seg);
    if (res != HTPRO_OK) {
        res = htpro_select(ctx, seg);
    }
    if (res != HTPRO_OK) {
        PrintAndLogEx(FAILED, "SELECT(%s%02X) failed, %s", (seg == HTPRO_SEG_CFG) ? "cfg " : "", seg, htpro_err_str(res));
    }
    return res;
}

static int htpro_live_auth(htpro_ctx_t *ctx, const uint8_t key[HTPRO_KEY_LEN], bool verbose) {
    int rc = htpro_auth(ctx, key);
    if (verbose) {
        PrintAndLogEx(INFO, "reader nonce... %s", sprint_hex_inrow(ctx->rn, 8));
        PrintAndLogEx(INFO, "tag nonce...... %s", sprint_hex_inrow(ctx->tn, 4));
        PrintAndLogEx(INFO, "P.............. %s", sprint_hex_inrow(ctx->p, 16));
        PrintAndLogEx(INFO, "C = AES(K, P).. %s", sprint_hex_inrow(ctx->c, 16));
    }
    if (rc != HTPRO_AUTH_OK) {
        PrintAndLogEx(FAILED, "AES_AUTH rc %d, %s", rc, htpro_auth_str(rc));
    }
    return rc;
}

static int htpro_res2pm3(int res) {
    switch (res) {
        case HTPRO_OK:
            return PM3_SUCCESS;
        case HTPRO_ENORESP:
            return PM3_ETIMEOUT;
        case HTPRO_EARG:
            return PM3_EINVARG;
        case HTPRO_ECRC:
            return PM3_ECRC;
        default:
            return PM3_ESOFT;
    }
}

// ---------------------------------------------------------------- arguments
// -k: the 32 hex digits as typed (Edit0..Edit3); the AES key is their byte reversal
static int htpro_get_key(CLIParserContext *ctx, int kidx, int fidx, uint8_t key[HTPRO_KEY_LEN], bool *have) {
    uint8_t typed[HTPRO_KEY_LEN] = {0};
    int klen = 0;
    *have = false;

    if (CLIParamHexToBuf(arg_get_str(ctx, kidx), typed, sizeof(typed), &klen)) {
        return PM3_EINVARG;
    }

    char fn[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, fidx), (uint8_t *)fn, FILE_PATH_SIZE, &fnlen);

    if (klen && fnlen) {
        PrintAndLogEx(WARNING, "use either -k or --kf");
        return PM3_EINVARG;
    }

    if (fnlen) {
        uint8_t *data = NULL;
        size_t dlen = 0;
        if (loadFile_safe(fn, "", (void **)&data, &dlen) != PM3_SUCCESS) {
            return PM3_EFILE;
        }
        if (dlen == HTPRO_KEY_LEN) {
            memcpy(typed, data, HTPRO_KEY_LEN);
            klen = HTPRO_KEY_LEN;
        } else {
            // text: the first 32 hex digits
            char hex[33] = {0};
            int n = 0;
            for (size_t i = 0; i < dlen && n < 32; i++) {
                if (isxdigit(data[i])) {
                    hex[n++] = data[i];
                }
            }
            if (n == 32) {
                param_gethex_to_eol(hex, 0, typed, sizeof(typed), &klen);
            }
        }
        free(data);
        if (klen != HTPRO_KEY_LEN) {
            PrintAndLogEx(WARNING, "key file must hold 16 bytes or 32 hex digits");
            return PM3_EINVARG;
        }
    }

    if (klen == 0) {
        return PM3_SUCCESS;
    }
    if (klen != HTPRO_KEY_LEN) {
        PrintAndLogEx(WARNING, "key must be 16 bytes ( 32 hex digits ), got %d", klen);
        return PM3_EINVARG;
    }
    htpro_key_from_typed(typed, key);
    *have = true;
    return PM3_SUCCESS;
}

#define HTPRO_KEY_HELP "AES key, 32 hex digits as typed in the reference tool ( Edit0..Edit3 ); used byte-reversed"

static void htpro_print_page(int page, const uint8_t *d) {
    PrintAndLogEx(SUCCESS, " %d | %s | %s", page, sprint_hex(d, HTPRO_PAGE_LEN), sprint_ascii(d, HTPRO_PAGE_LEN));
}

// ---------------------------------------------------------------- commands
static int CmdLFHitagProReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro reader",
                  "Act like a Hitag PRO reader ( GET_UID ).",
                  "lf hitag pro reader\n"
                  "lf hitag pro reader -v");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose, show raw samples"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    htpro_ctx_t hp;
    htpro_live_t l;
    htpro_begin(&hp, &l, verbose);
    int res = htpro_live_uid(&hp, &l);
    htpro_live_end(&l);
    if (res != HTPRO_OK) {
        return htpro_res2pm3(res);
    }

    PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(hp.uid, HTPRO_UID_LEN));
    PrintAndLogEx(SUCCESS, "Chip... %s ( type nibble 0x%02X )", htpro_chip_str(hp.uid[3]), hp.uid[3] & 0xF0);
    if (verbose) {
        PrintAndLogEx(INFO, "SOF.... %u bits", l.sof);
    }
    return PM3_SUCCESS;
}

int read_htpro_uid(void) {
    htpro_ctx_t hp;
    htpro_live_t l;
    htpro_begin(&hp, &l, false);
    int res = htpro_live_uid_quiet(&hp, &l);
    htpro_live_end(&l);
    if (res != HTPRO_OK) {
        return PM3_ESOFT;
    }
    PrintAndLogEx(SUCCESS, "UID....... " _GREEN_("%s"), sprint_hex_inrow(hp.uid, HTPRO_UID_LEN));
    PrintAndLogEx(SUCCESS, "TYPE...... " _GREEN_("%s") " ( type nibble 0x%02X )", htpro_chip_str(hp.uid[3]), hp.uid[3] & 0xF0);
    return PM3_SUCCESS;
}

static void htpro_print_config(const uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN]) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Configuration area") " ---------------------");
    for (int p = 0; p < HTPRO_CFG_PAGES; p++) {
        PrintAndLogEx(INFO, " cfg page %d | %s", p, sprint_hex(cfg[p], HTPRO_PAGE_LEN));
    }
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, " seg | blocks | bytes | read       | write      | PWS | PWM");
    PrintAndLogEx(INFO, " ----+--------+-------+------------+------------+-----+-----");
    int total = 0;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        const uint8_t sz = cfg[s / 4][s % 4];
        const uint8_t ac = cfg[2 + s / 4][s % 4];
        total += (sz & 0x1F) * 32;
        PrintAndLogEx(INFO, "  %d  |   %2u   | %4u  | %-10s | %-10s |  %c  |  %c",
                      s, sz & 0x1F, (sz & 0x1F) * 32,
                      htpro_access_str((ac >> 2) & 3), htpro_access_str(ac & 3),
                      (sz & 0x80) ? 'X' : '.', (ac & 0x80) ? 'X' : '.');
    }
    PrintAndLogEx(INFO, " total %d bytes", total);
    PrintAndLogEx(INFO, " PWS / PWM = bit 7 of the size / access byte, treated as a lock by the vendor tool");
}

// BMW key service data record, on a block boundary in any segment.  The record
// is at segment 7 block 0 or segment 6 block 1 on the keys seen so far, so search
// every block rather than assume a position.
static const uint8_t *htpro_find_bmw(const uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN], const uint8_t *segs, size_t len, int *seg, int *blk, size_t *reclen) {
    const size_t blklen = HTPRO_BLOCK_PAGES * HTPRO_PAGE_LEN;
    size_t off = 0;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        const size_t seglen = (cfg[s / 4][s % 4] & 0x1F) * blklen;
        if (off + seglen > len) {
            return NULL;
        }
        for (size_t b = 0; b < seglen; b += blklen) {
            if (is_valid_bmw_key(segs + off + b, seglen - b)) {
                *seg = s;
                *blk = (int)(b / blklen);
                *reclen = seglen - b;
                return segs + off + b;
            }
        }
        off += seglen;
    }
    return NULL;
}

// Find and decode the BMW key record, if present and fully read.  unread is
// non-zero for a block that was not read (denied, ciphered without a key, or
// failed); decoding zeros would print a bogus record.
static void htpro_print_bmw(const uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN], const uint8_t *segs, size_t len, const uint8_t unread[HITAGPRO_SEGMENTS][HITAGPRO_BLOCKS]) {
    int seg = -1, blk = -1;
    size_t reclen = 0;
    const uint8_t *rec = htpro_find_bmw(cfg, segs, len, &seg, &blk, &reclen);
    if (rec == NULL) {
        return;
    }

    // blocks the record spans
    const size_t blklen = HTPRO_BLOCK_PAGES * HTPRO_PAGE_LEN;
    const size_t used = (reclen < BMW_KEY_REC_LEN) ? reclen : BMW_KEY_REC_LEN;
    const int need = (int)((used + blklen - 1) / blklen);
    const int nblk = cfg[seg / 4][seg % 4] & 0x1F;
    int missing = 0;
    for (int i = 0; i < need && (blk + i) < nblk; i++) {
        missing += (unread[seg][blk + i] != 0);
    }

    if (missing > 0) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "BMW key data at segment %d block %d incomplete, %d block(s) not read", seg, blk, missing);
        return;
    }

    char title[48];
    snprintf(title, sizeof(title), "BMW key data (segment %d block %d)", seg, blk);
    transit_print_header(title);
    bmw_key_parser_parse(rec, reclen);
}

static int htpro_read_config(htpro_ctx_t *hp, uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN]) {
    int res = htpro_live_select(hp, HTPRO_SEG_CFG);
    for (int p = 0; res == HTPRO_OK && p < HTPRO_CFG_PAGES; p++) {
        res = htpro_read(hp, p, cfg[p]);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "READ cfg page %d failed, %s", p, htpro_err_str(res));
        }
    }
    return res;
}

static int CmdLFHitagProInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro info",
                  "Read UID and configuration pages 0..4, decode segment sizes and access rights.",
                  "lf hitag pro info");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose, show raw samples"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    htpro_ctx_t hp;
    htpro_live_t l;
    uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN] = {{0}};
    htpro_begin(&hp, &l, verbose);
    int res = htpro_live_uid(&hp, &l);
    if (res == HTPRO_OK) {
        res = htpro_read_config(&hp, cfg);
    }
    htpro_live_end(&l);

    if (hp.have_uid) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("Tag Information") " ---------------------------");
        PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(hp.uid, HTPRO_UID_LEN));
        PrintAndLogEx(SUCCESS, "Chip... %s ( type nibble 0x%02X )", htpro_chip_str(hp.uid[3]), hp.uid[3] & 0xF0);
    }
    if (res != HTPRO_OK) {
        return htpro_res2pm3(res);
    }
    htpro_print_config((const uint8_t (*)[HTPRO_PAGE_LEN])cfg);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

// open block s:b, plain (SELECT + CMD17) or authenticated (AES_AUTH + CMD17)
static int htpro_open_block(htpro_ctx_t *hp, htpro_live_t *l, uint8_t seg, uint8_t blk, const uint8_t *key, bool verbose) {
    int res = htpro_live_uid(hp, l);
    if (res != HTPRO_OK) {
        return res;
    }
    if (key) {
        if (htpro_live_auth(hp, key, verbose) != HTPRO_AUTH_OK) {
            return HTPRO_ESTATE;
        }
    } else {
        res = htpro_live_select(hp, seg);
        if (res != HTPRO_OK) {
            return res;
        }
    }
    res = htpro_cmd17(hp, seg, blk);
    if (res != HTPRO_OK) {
        PrintAndLogEx(FAILED, "CMD17(%u,%u) failed, %s", seg, blk, htpro_err_str(res));
    }
    return res;
}

static int CmdLFHitagProRdbl(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro rdbl",
                  "Read a 32-byte block ( 8 pages ) of a segment, plain or authenticated.\n"
                  "Key: " HTPRO_KEY_HELP ".",
                  "lf hitag pro rdbl -s 4 -b 0\n"
                  "lf hitag pro rdbl -s 0 -b 0 -k 00112233445566778899AABBCCDDEEFF   -> AES key FFEEDDCC..1100");
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s", "seg", "<0-7>", "segment"),
        arg_int1("b", "blk", "<0-31>", "block in segment"),
        arg_str0("k", "key", "<hex>", "AES key, 32 hex digits ( see above )"),
        arg_str0(NULL, "kf", "<fn>", "key file, 16 bytes or 32 hex digits, same order as -k"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int seg = arg_get_int_def(ctx, 1, -1);
    int blk = arg_get_int_def(ctx, 2, -1);
    uint8_t key[HTPRO_KEY_LEN];
    bool have_key = false;
    int res = htpro_get_key(ctx, 3, 4, key, &have_key);
    bool verbose = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (seg < 0 || seg >= HTPRO_SEGMENTS || blk < 0 || blk >= HTPRO_BLOCKS) {
        PrintAndLogEx(WARNING, "segment 0..7, block 0..31");
        return PM3_EINVARG;
    }

    htpro_ctx_t hp;
    htpro_live_t l;
    uint8_t d[HTPRO_BLOCK_PAGES][HTPRO_PAGE_LEN] = {{0}};
    int n = 0;
    htpro_begin(&hp, &l, verbose);
    res = htpro_open_block(&hp, &l, seg, blk, have_key ? key : NULL, verbose);
    for (; res == HTPRO_OK && n < HTPRO_BLOCK_PAGES; n++) {
        res = htpro_read(&hp, n, d[n]);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "READ page %d failed, %s", n, htpro_err_str(res));
            break;
        }
    }
    htpro_live_end(&l);

    if (n) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "block %d:%d ( %s )", seg, blk, have_key ? "authenticated" : "plain");
        PrintAndLogEx(INFO, " p | data        | ascii");
        PrintAndLogEx(INFO, "---+-------------+------");
        for (int p = 0; p < n; p++) {
            htpro_print_page(p, d[p]);
        }
    }
    return htpro_res2pm3(res);
}

static int CmdLFHitagProRdpg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro rdpg",
                  "Read one page, from a block ( -s -b -p ) or from the configuration area ( --cfg -p ).\n"
                  "Key: " HTPRO_KEY_HELP ".",
                  "lf hitag pro rdpg -s 4 -b 1 -p 2\n"
                  "lf hitag pro rdpg --cfg -p 4\n"
                  "lf hitag pro rdpg -s 0 -b 0 -p 1 -k 00112233445566778899AABBCCDDEEFF");
    void *argtable[] = {
        arg_param_begin,
        arg_int0("s", "seg", "<0-7>", "segment"),
        arg_int0("b", "blk", "<0-31>", "block in segment"),
        arg_int1("p", "page", "<0-7>", "page"),
        arg_lit0(NULL, "cfg", "configuration area, pages 0..4"),
        arg_str0("k", "key", "<hex>", "AES key, 32 hex digits ( see above )"),
        arg_str0(NULL, "kf", "<fn>", "key file, same order as -k"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int seg = arg_get_int_def(ctx, 1, -1);
    int blk = arg_get_int_def(ctx, 2, -1);
    int page = arg_get_int_def(ctx, 3, -1);
    bool use_cfg = arg_get_lit(ctx, 4);
    uint8_t key[HTPRO_KEY_LEN];
    bool have_key = false;
    int res = htpro_get_key(ctx, 5, 6, key, &have_key);
    bool verbose = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (use_cfg) {
        if (have_key || page < 0 || page >= HTPRO_CFG_PAGES) {
            PrintAndLogEx(WARNING, "--cfg takes page 0..4 and no key");
            return PM3_EINVARG;
        }
    } else if (seg < 0 || seg >= HTPRO_SEGMENTS || blk < 0 || blk >= HTPRO_BLOCKS || page < 0 || page >= HTPRO_BLOCK_PAGES) {
        PrintAndLogEx(WARNING, "segment 0..7, block 0..31, page 0..7");
        return PM3_EINVARG;
    }

    htpro_ctx_t hp;
    htpro_live_t l;
    uint8_t d[HTPRO_PAGE_LEN] = {0};
    htpro_begin(&hp, &l, verbose);
    if (use_cfg) {
        res = htpro_live_uid(&hp, &l);
        if (res == HTPRO_OK) {
            res = htpro_live_select(&hp, HTPRO_SEG_CFG);
        }
    } else {
        res = htpro_open_block(&hp, &l, seg, blk, have_key ? key : NULL, verbose);
    }
    if (res == HTPRO_OK) {
        res = htpro_read(&hp, page, d);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "READ page %d failed, %s", page, htpro_err_str(res));
        }
    }
    htpro_live_end(&l);

    if (res == HTPRO_OK) {
        if (use_cfg) {
            PrintAndLogEx(SUCCESS, "cfg page %d: " _GREEN_("%s"), page, sprint_hex(d, HTPRO_PAGE_LEN));
        } else {
            PrintAndLogEx(SUCCESS, "page %d:%d:%d: " _GREEN_("%s"), seg, blk, page, sprint_hex(d, HTPRO_PAGE_LEN));
        }
    }
    return htpro_res2pm3(res);
}

static int CmdLFHitagProWrpg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro wrpg",
                  "Write one page, in a block ( -s -b -p ) or in the configuration area ( --cfg -p ).\n"
                  "Writing configuration pages, or segment 0 block 0 ( key pages 1..4 ), can lock the\n"
                  "tag or change its key permanently; those need --force.\n"
                  "Key: " HTPRO_KEY_HELP ".",
                  "lf hitag pro wrpg -s 4 -b 1 -p 3 -d 11223344\n"
                  "lf hitag pro wrpg -s 3 -b 0 -p 0 -d 11223344 -k 00112233445566778899AABBCCDDEEFF");
    void *argtable[] = {
        arg_param_begin,
        arg_int0("s", "seg", "<0-7>", "segment"),
        arg_int0("b", "blk", "<0-31>", "block in segment"),
        arg_int1("p", "page", "<0-7>", "page"),
        arg_str1("d", "data", "<hex>", "4 bytes, first byte sent first"),
        arg_lit0(NULL, "cfg", "configuration area page 0..4"),
        arg_str0("k", "key", "<hex>", "AES key, 32 hex digits ( see above )"),
        arg_str0(NULL, "kf", "<fn>", "key file, same order as -k"),
        arg_lit0(NULL, "force", "confirm a write to config or key pages"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int seg = arg_get_int_def(ctx, 1, -1);
    int blk = arg_get_int_def(ctx, 2, -1);
    int page = arg_get_int_def(ctx, 3, -1);
    uint8_t data[HTPRO_PAGE_LEN] = {0};
    int dlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 4), data, sizeof(data), &dlen);
    bool use_cfg = arg_get_lit(ctx, 5);
    uint8_t key[HTPRO_KEY_LEN];
    bool have_key = false;
    if (res == 0) {
        res = htpro_get_key(ctx, 6, 7, key, &have_key);
    }
    bool force = arg_get_lit(ctx, 8);
    bool verbose = arg_get_lit(ctx, 9);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return PM3_EINVARG;
    }
    if (dlen != HTPRO_PAGE_LEN) {
        PrintAndLogEx(WARNING, "data must be 4 bytes");
        return PM3_EINVARG;
    }
    if (use_cfg) {
        if (have_key || page < 0 || page >= HTPRO_CFG_PAGES) {
            PrintAndLogEx(WARNING, "--cfg takes page 0..4 and no key");
            return PM3_EINVARG;
        }
    } else if (seg < 0 || seg >= HTPRO_SEGMENTS || blk < 0 || blk >= HTPRO_BLOCKS || page < 0 || page >= HTPRO_BLOCK_PAGES) {
        PrintAndLogEx(WARNING, "segment 0..7, block 0..31, page 0..7");
        return PM3_EINVARG;
    }

    const bool dangerous = use_cfg || (seg == 0 && blk == 0);
    if (dangerous) {
        PrintAndLogEx(WARNING, "%s", use_cfg ?
                      "Writing a configuration page changes segment sizes / access rights; bit 7 may lock them permanently" :
                      "Segment 0 block 0 holds the AES key ( pages 1..4 ); a wrong value locks you out");
        if (force == false) {
            PrintAndLogEx(WARNING, "Not written. Add " _YELLOW_("--force") " to confirm");
            return PM3_EINVARG;
        }
    }

    htpro_ctx_t hp;
    htpro_live_t l;
    htpro_begin(&hp, &l, verbose);
    if (use_cfg) {
        res = htpro_live_uid(&hp, &l);
        if (res == HTPRO_OK) {
            res = htpro_live_select(&hp, HTPRO_SEG_CFG);
        }
    } else {
        res = htpro_open_block(&hp, &l, seg, blk, have_key ? key : NULL, verbose);
    }
    if (res == HTPRO_OK) {
        res = htpro_write(&hp, page, data);
    }
    htpro_live_end(&l);

    if (res == HTPRO_OK) {
        PrintAndLogEx(SUCCESS, "write ( " _GREEN_("ok") " )");
    } else if (res == HTPRO_ENAK) {
        PrintAndLogEx(FAILED, "write ( " _RED_("NAK 0x%02X") " ), no write access?", hp.ack);
    } else {
        PrintAndLogEx(FAILED, "write ( " _RED_("fail") " ), %s", htpro_err_str(res));
    }
    return htpro_res2pm3(res);
}

static int CmdLFHitagProAuth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro auth",
                  "Test an AES key: GET_UID + AES_AUTH, nothing is read.\n"
                  "Key: " HTPRO_KEY_HELP ".\n"
                  "rc 0 = key correct, 1 = no answer to step 1, 2 = no answer to step 2,\n"
                  "3 = step 2 answer mismatch.  A wrong key gives 2 or 3 depending on the tag.",
                  "lf hitag pro auth -k 00112233445566778899AABBCCDDEEFF\n"
                  "lf hitag pro auth --kf mykey.txt -v");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "AES key, 32 hex digits ( see above )"),
        arg_str0(NULL, "kf", "<fn>", "key file, same order as -k"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    uint8_t key[HTPRO_KEY_LEN];
    bool have_key = false;
    int res = htpro_get_key(ctx, 1, 2, key, &have_key);
    bool verbose = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (have_key == false) {
        PrintAndLogEx(WARNING, "a key is required, -k or --kf");
        return PM3_EINVARG;
    }
    if (verbose) {
        PrintAndLogEx(INFO, "AES key........ %s", sprint_hex_inrow(key, HTPRO_KEY_LEN));
    }

    htpro_ctx_t hp;
    htpro_live_t l;
    htpro_begin(&hp, &l, verbose);
    res = htpro_live_uid(&hp, &l);
    int rc = -1;
    if (res == HTPRO_OK) {
        rc = htpro_live_auth(&hp, key, verbose);
    }
    htpro_live_end(&l);

    if (res != HTPRO_OK) {
        return htpro_res2pm3(res);
    }
    PrintAndLogEx(SUCCESS, "UID %s, AES_AUTH rc %d: %s", sprint_hex_inrow(hp.uid, HTPRO_UID_LEN), rc,
                  (rc == HTPRO_AUTH_OK) ? _GREEN_("OK, key correct") : _RED_("key not accepted"));
    return (rc == HTPRO_AUTH_OK) ? PM3_SUCCESS : PM3_ESOFT;
}

static uint8_t s_htpro_unread[HITAGPRO_SEGMENTS][HITAGPRO_BLOCKS];
static uint8_t s_htpro_key[HTPRO_KEY_LEN];      // as typed
static bool s_htpro_have_key = false;

static void htpro_json_callback(json_t *root) {
    hitagpro_json_extra(root, s_htpro_have_key ? s_htpro_key : NULL, sizeof(s_htpro_key), &s_htpro_unread[0][0]);
}

static int CmdLFHitagProDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro dump",
                  "Read configuration and every readable block, save to file.\n"
                  "Segments with READ = Plain or Plain+Ciph are read plain; Ciphered ones need a key.\n"
                  "Saves .bin: UID ( 4 ), config pages 0..4 ( 20 ), then each segment's blocks in order,\n"
                  "32 bytes each, as many as its size byte says.  Unread blocks are zero.\n"
                  "Saves .json: Card.UID, Card.Key ( as -k, null without a key ), config pages,\n"
                  "then segments / blocks / pages; pages of blocks not read are null.\n"
                  "Key: " HTPRO_KEY_HELP ".",
                  "lf hitag pro dump\n"
                  "lf hitag pro dump -k 00112233445566778899AABBCCDDEEFF -f mytag");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "AES key, 32 hex digits ( see above )"),
        arg_str0(NULL, "kf", "<fn>", "key file, same order as -k"),
        arg_str0("f", "file", "<fn>", "save filename"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint8_t key[HTPRO_KEY_LEN];
    bool have_key = false;
    int res = htpro_get_key(ctx, 1, 2, key, &have_key);
    char fn[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 3), (uint8_t *)fn, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }

    htpro_ctx_t hp;
    htpro_live_t l;
    uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN] = {{0}};
    htpro_begin(&hp, &l, verbose);
    res = htpro_live_uid(&hp, &l);
    if (res == HTPRO_OK) {
        res = htpro_read_config(&hp, cfg);
    }
    if (res != HTPRO_OK) {
        htpro_live_end(&l);
        return htpro_res2pm3(res);
    }
    htpro_print_config((const uint8_t (*)[HTPRO_PAGE_LEN])cfg);

    size_t total = 0;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        total += (cfg[s / 4][s % 4] & 0x1F) * 32;
    }
    uint8_t *dump = calloc(4 + sizeof(cfg) + total, sizeof(uint8_t));
    if (dump == NULL) {
        htpro_live_end(&l);
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    memcpy(dump, hp.uid, HTPRO_UID_LEN);
    memcpy(dump + 4, cfg, sizeof(cfg));

    memset(s_htpro_unread, 0, sizeof(s_htpro_unread));
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        memset(s_htpro_unread[s], 1, cfg[s / 4][s % 4] & 0x1F);
    }

    s_htpro_have_key = have_key;
    if (have_key) {
        // key is byte-reversed from what was typed, reversing again gives it back
        htpro_key_from_typed(key, s_htpro_key);
    }

    PrintAndLogEx(NORMAL, "");
    size_t off = 4 + sizeof(cfg);
    int nread = 0, nskip = 0, nfail = 0;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        const int nblk = cfg[s / 4][s % 4] & 0x1F;
        const int rd = (cfg[2 + s / 4][s % 4] >> 2) & 3;
        for (int b = 0; b < nblk; b++, off += 32) {
            const bool plain = (rd == 1 || rd == 3);
            if (rd == 0 || (plain == false && have_key == false)) {
                nskip++;
                continue;
            }
            if (kbd_enter_pressed()) {
                PrintAndLogEx(WARNING, "aborted via keyboard");
                s = HTPRO_SEGMENTS;
                break;
            }
            // fresh GET_UID (+ AES_AUTH) per block, as the vendor flows do
            int r = htpro_open_block(&hp, &l, s, b, plain ? NULL : key, verbose);
            for (int p = 0; r == HTPRO_OK && p < HTPRO_BLOCK_PAGES; p++) {
                r = htpro_read(&hp, p, dump + off + p * 4);
            }
            if (r == HTPRO_OK) {
                s_htpro_unread[s][b] = 0;
                nread++;
                PrintAndLogEx(SUCCESS, " %d:%2d | %s", s, b, sprint_hex_inrow(dump + off, 32));
            } else {
                nfail++;
                memset(dump + off, 0, 32);
                PrintAndLogEx(FAILED, " %d:%2d | %s", s, b, htpro_err_str(r));
            }
        }
    }
    htpro_live_end(&l);

    PrintAndLogEx(INFO, "blocks read %d, skipped %d ( denied or no key ), failed %d", nread, nskip, nfail);

    htpro_print_bmw((const uint8_t (*)[HTPRO_PAGE_LEN])cfg, dump + 4 + sizeof(cfg), total, s_htpro_unread);

    if (fnlen < 1) {
        char *fptr = fn;
        fptr += snprintf(fptr, sizeof(fn), "lf-htpro-");
        FillFileNameByUID(fptr, hp.uid, "-dump", HTPRO_UID_LEN);
    }
    res = pm3_save_dump_cb(fn, dump, 4 + sizeof(cfg) + total, jsfHitagPro, htpro_json_callback);
    free(dump);
    return res;
}

static int CmdLFHitagProView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro view",
                  "Print a Hitag PRO dump file ( .bin or .json ), as saved by `lf hitag pro dump`.\n"
                  "Blocks not read are shown as --------.  A .bin does not record them, there only\n"
                  "READ = Denied segments are known, and ciphered ones read without a key are zero.\n"
                  "A BMW/MINI key record in the dump is decoded; --selftest checks that decoder.",
                  "lf hitag pro view -f lf-htpro-01020304-dump.json\n"
                  "lf hitag pro view --selftest");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "selftest", "Run the BMW key parser self test and exit"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    char fn[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)fn, FILE_PATH_SIZE, &fnlen);
    bool selftest = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (selftest) {
        return bmw_key_selftest();
    }

    if (fnlen == 0) {
        PrintAndLogEx(ERR, "Specify a filename with `-f` or run `--selftest`");
        return PM3_EINVARG;
    }

    const size_t hdr = HTPRO_UID_LEN + HTPRO_CFG_PAGES * HTPRO_PAGE_LEN;
    // size byte holds up to 31 blocks per segment
    const size_t maxlen = hdr + HTPRO_SEGMENTS * 0x1F * HTPRO_BLOCK_PAGES * HTPRO_PAGE_LEN;
    uint8_t *dump = NULL;
    size_t len = 0;
    int res = pm3_load_dump(fn, (void **)&dump, &len, maxlen);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (len < hdr) {
        PrintAndLogEx(FAILED, "File size %zu, too short for UID and config", len);
        free(dump);
        return PM3_EFILE;
    }

    uint8_t cfg[HTPRO_CFG_PAGES][HTPRO_PAGE_LEN];
    memcpy(cfg, dump + HTPRO_UID_LEN, sizeof(cfg));

    size_t total = 0;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        total += (cfg[s / 4][s % 4] & 0x1F) * HTPRO_BLOCK_PAGES * HTPRO_PAGE_LEN;
    }

    if (len != hdr + total) {
        PrintAndLogEx(FAILED, "File size %zu, config says %zu", len, hdr + total);
        free(dump);
        return PM3_EFILE;
    }

    // only a hitagpro json carries the key and which blocks were read; older json is FileType raw
    char jtype[20] = {0};
    uint8_t key[HTPRO_KEY_LEN] = {0};
    size_t keylen = 0;
    uint8_t unread[HITAGPRO_SEGMENTS][HITAGPRO_BLOCKS] = {{0}};
    bool meta = false;
    if (get_filetype(fn) == JSON) {
        json_t *root = NULL;
        if (loadFileJSONroot(fn, (void **)&root, false) == PM3_SUCCESS) {
            hitagpro_json_meta(root, jtype, sizeof(jtype), key, sizeof(key), &keylen, &unread[0][0]);
            json_decref(root);
        }

        meta = (strcmp(jtype, "hitagpro") == 0);
        if (meta == false) {
            memset(unread, 0, sizeof(unread));
        }
    }

    int nblocks = 0, nread = 0;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        const bool denied = (((cfg[2 + s / 4][s % 4] >> 2) & 3) == 0);
        for (int b = 0; b < (cfg[s / 4][s % 4] & 0x1F); b++) {
            if (denied) {
                unread[s][b] = 1;
            }

            nblocks++;
            nread += (unread[s][b] == 0);
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(dump, HTPRO_UID_LEN));
    PrintAndLogEx(SUCCESS, "Chip... %s ( type nibble 0x%02X )", htpro_chip_str(dump[3]), dump[3] & 0xF0);
    if (meta == false) {
        PrintAndLogEx(SUCCESS, "Key.... not in file");
    } else if (keylen) {
        PrintAndLogEx(SUCCESS, "Key.... " _YELLOW_("%s"), sprint_hex_inrow(key, keylen));
    } else {
        PrintAndLogEx(SUCCESS, "Key.... none, plain read");
    }

    if (meta) {
        PrintAndLogEx(SUCCESS, "Read... %d of %d blocks", nread, nblocks);
    }

    htpro_print_config((const uint8_t (*)[HTPRO_PAGE_LEN])cfg);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "seg | blk | pages");
    PrintAndLogEx(INFO, "----+-----+------------------------------------------------------------------------");
    const uint8_t *p = dump + hdr;
    for (int s = 0; s < HTPRO_SEGMENTS; s++) {
        const int nblk = cfg[s / 4][s % 4] & 0x1F;
        for (int b = 0; b < nblk; b++) {
            char line[HTPRO_BLOCK_PAGES * 9 + 1] = {0};
            char *lp = line;
            for (int pg = 0; pg < HTPRO_BLOCK_PAGES; pg++, p += HTPRO_PAGE_LEN) {
                lp += snprintf(lp, sizeof(line) - (lp - line), " %s", unread[s][b] ? "--------" : sprint_hex_inrow(p, HTPRO_PAGE_LEN));
            }
            PrintAndLogEx(INFO, " %2d |  %2d |%s", s, b, line);
        }
    }

    htpro_print_bmw((const uint8_t (*)[HTPRO_PAGE_LEN])cfg, dump + hdr, total, unread);

    PrintAndLogEx(NORMAL, "");
    free(dump);
    return PM3_SUCCESS;
}

static int CmdLFHitagProConfig(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro config",
                  "Show or set the RF timing used by the Hitag PRO commands ( client session only ).\n"
                  "All values are in carrier periods T0 = 8 us unless noted.  The RF layer is an\n"
                  "assumption ( HITAG2-like BPLM / Manchester ); tune these against a real tag.",
                  "lf hitag pro config\n"
                  "lf hitag pro config --t0 22 --t1 30\n"
                  "lf hitag pro config --hb 32 --sof 3\n"
                  "lf hitag pro config --reset");
    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "tlow", "<dec>", "reader field gap ( 4..10 )"),
        arg_int0(NULL, "t0", "<dec>", "BPLM '0' bit length ( 18..22 )"),
        arg_int0(NULL, "t1", "<dec>", "BPLM '1' bit length ( 26..32 )"),
        arg_int0(NULL, "tstop", "<dec>", "field on after the EOF gap"),
        arg_int0(NULL, "hb", "<dec>", "tag half-bit: 8 / 16 / 32 ( 8, 4, 2 kbit/s )"),
        arg_int0(NULL, "treset", "<ms>", "field off before power-up, ms"),
        arg_int0(NULL, "tpow", "<dec>", "field on to first command"),
        arg_int0(NULL, "twtx", "<dec>", "quiet before each command"),
        arg_int0(NULL, "twrx", "<dec>", "reader EOF to start of sampling"),
        arg_int0(NULL, "trxto", "<dec>", "max wait for the tag's first edge"),
        arg_int0(NULL, "sof", "<dec>", "tag SOF length in bits, 0 = auto ( GET_UID CRC )"),
        arg_lit0(NULL, "reset", "restore defaults"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    const lf_htpro_timing_t *c = &s_timing;
    int v[11] = {
        arg_get_int_def(ctx, 1, c->t_low), arg_get_int_def(ctx, 2, c->t_0), arg_get_int_def(ctx, 3, c->t_1),
        arg_get_int_def(ctx, 4, c->t_stop), arg_get_int_def(ctx, 5, c->halfbit), arg_get_int_def(ctx, 6, c->t_reset_ms),
        arg_get_int_def(ctx, 7, c->t_powerup), arg_get_int_def(ctx, 8, c->t_wait_tx), arg_get_int_def(ctx, 9, c->t_wait_rx),
        arg_get_int_def(ctx, 10, c->t_rx_timeout), arg_get_int_def(ctx, 11, s_sof_cfg)
    };
    bool reset = arg_get_lit(ctx, 12);
    CLIParserFree(ctx);

    // first six are uint8_t, then four uint16_t
    for (int i = 0; i < 10; i++) {
        if (v[i] < 0 || v[i] > ((i < 6) ? 0xFF : 0xFFFF)) {
            PrintAndLogEx(WARNING, "value out of range");
            return PM3_EINVARG;
        }
    }

    lf_htpro_timing_t t = {
        .t_low = v[0], .t_0 = v[1], .t_1 = v[2], .t_stop = v[3], .halfbit = v[4], .t_reset_ms = v[5],
        .t_powerup = v[6], .t_wait_tx = v[7], .t_wait_rx = v[8], .t_rx_timeout = v[9],
    };
    int sof = v[10];

    if (reset) {
        t = htpro_timing_default;
        sof = 0;
        s_sof_found = 0;
    }
    if (t.t_low == 0 || t.t_0 <= t.t_low || t.t_1 <= t.t_0 || t.halfbit < 4 || t.halfbit > 64 ||
            t.t_rx_timeout == 0 || sof < 0 || sof > 8) {
        PrintAndLogEx(WARNING, "invalid: need 0 < tlow < t0 < t1, hb 4..64, trxto > 0, sof 0..8");
        return PM3_EINVARG;
    }
    s_timing = t;
    s_sof_cfg = sof;

    PrintAndLogEx(INFO, "--- " _CYAN_("Hitag PRO RF timing") " ( T0 = 8 us, all assumptions ) ---");
    PrintAndLogEx(INFO, " reader gap......... %3u", t.t_low);
    PrintAndLogEx(INFO, " '0' / '1' bit...... %3u / %u", t.t_0, t.t_1);
    PrintAndLogEx(INFO, " EOF stop........... %3u", t.t_stop);
    PrintAndLogEx(INFO, " tag half-bit....... %3u  ( %u bit/s )", t.halfbit, 125000 / (2 * t.halfbit));
    PrintAndLogEx(INFO, " field reset........ %3u ms", t.t_reset_ms);
    PrintAndLogEx(INFO, " power-up........... %3u", t.t_powerup);
    PrintAndLogEx(INFO, " wait before TX..... %3u", t.t_wait_tx);
    PrintAndLogEx(INFO, " EOF to sampling.... %3u", t.t_wait_rx);
    PrintAndLogEx(INFO, " first edge timeout. %3u", t.t_rx_timeout);
    if (s_sof_cfg) {
        PrintAndLogEx(INFO, " tag SOF............ %3u bits", s_sof_cfg);
    } else {
        PrintAndLogEx(INFO, " tag SOF............ auto ( last found: %u )", s_sof_found ? s_sof_found : HTPRO_SOF_BITS);
    }
    return PM3_SUCCESS;
}

// ---------------------------------------------------------------- selftest
// Reference frames for UID 4A3B2C1D, typed key 00112233 44556677 8899AABB CCDDEEFF
// and reader nonce from Borland rand() seeded 0x12345678.  Test values only.
typedef struct {
    const char *name;
    const char *dev;            // device text, frame part
    uint8_t tx_bits;
    uint8_t tx[13];
    uint8_t raw[HTPRO_RAW_LEN]; // reply as the reference device returns it
    uint8_t rx_bits;            // when raw is empty: encode rx
    uint8_t rx[8];
} htpro_vec_t;

static const htpro_vec_t htpro_vec[] = {
    { "GET_UID", "ht3 040130", 4, {0x30}, {0x55, 0x4C, 0xB3, 0x2B, 0x53, 0x4B, 0x34, 0xAA, 0xD4, 0xD3, 0x34, 0xC0}, 0, {0} },
    { "SELECT(0xFF)", "ht3 2801FF4A3B2C1D", 40, {0xFF, 0x4A, 0x3B, 0x2C, 0x1D}, {0x55, 0x4B, 0x4B, 0x20}, 0, {0} },
    { "READ cfg page 0", "ht3 080100", 8, {0x00}, {0x55, 0x4A, 0xAB, 0x2A, 0xAD, 0x2A, 0xB2, 0xAA, 0xAB, 0x35, 0x4D, 0x40}, 0, {0} },
    { "SELECT(4)", "ht3 2801044A3B2C1D", 40, {0x04, 0x4A, 0x3B, 0x2C, 0x1D}, {0x55, 0x4A, 0xAA, 0xB2, 0xCC, 0xC0}, 0, {0} },
    { "CMD17(4,1)", "ht3 1001DC01", 16, {0xDC, 0x01}, {0x55, 0x4A, 0xAA, 0xB4, 0xAA, 0xA0}, 0, {0} },
    { "READ page 2", "ht3 080102", 8, {0x02}, {0x55, 0x54, 0xD5, 0x33, 0x34, 0xD3, 0x55, 0x35, 0x35, 0x4A, 0xB5, 0x20}, 0, {0} },
    { "WRITE page 3", "ht3 30018311223344C8", 48, {0x83, 0x11, 0x22, 0x33, 0x44, 0xC8}, {0x55, 0x4A, 0xAA, 0xA0}, 0, {0} },
    { "CMD22(2,1,0x0F)", "ht3 1801AA0FB7", 24, {0xAA, 0x0F, 0xB7}, {0x55, 0x4A, 0xAA, 0xA0}, 0, {0} },
    { "AES_AUTH step 1", "ht3 6801C04A3B2C1D025909BFFC100E5E", 104, {0xC0, 0x4A, 0x3B, 0x2C, 0x1D, 0x02, 0x59, 0x09, 0xBF, 0xFC, 0x10, 0x0E, 0x5E}, {0}, 32, {0x73, 0xDD, 0x8F, 0xDB} },
    { "AES_AUTH step 2", "ht3 200126321BCC", 32, {0x26, 0x32, 0x1B, 0xCC}, {0}, 64, {0x21, 0xA4, 0x71, 0xA1, 0xAD, 0x6B, 0x71, 0x59} },
    { "AES_AUTH step 3", "ht3 080107", 8, {0x07}, {0}, 0, {0} },
    { "session CMD17(0,0)", "ht3 10018FAF", 16, {0x8F, 0xAF}, {0x55, 0x4A, 0xAB, 0x32, 0xD2, 0xC0}, 0, {0} },
    { "session READ page 1", "ht3 080121", 8, {0x21}, {0x55, 0x4C, 0xCD, 0x54, 0xD5, 0x54, 0xAC, 0xAB, 0x2C, 0xD3, 0x4B, 0x20}, 0, {0} },
};

typedef struct {
    size_t step;
    int tx_mismatch;
    int tx_ok;
    size_t corrupt_step;        // 0 = none, else 1-based vector index
    bool quiet;
} htpro_vt_t;

static int htpro_vec_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    htpro_vt_t *vt = (htpro_vt_t *)c;
    (void)rx_bits;
    if (vt->step >= ARRAYLEN(htpro_vec)) {
        return -1;
    }
    const htpro_vec_t *v = &htpro_vec[vt->step++];
    const bool corrupt = (vt->corrupt_step == vt->step);

    // device text: "ht3 " NN "01" frame bytes
    char dev[64];
    int n = snprintf(dev, sizeof(dev), "ht3 %02X01", tx->nbits);
    for (int i = 0; i < (tx->nbits + 7) / 8; i++) {
        n += snprintf(dev + n, sizeof(dev) - n, "%02X", tx->data[i]);
    }
    const bool ok = (tx->nbits == v->tx_bits) && memcmp(tx->data, v->tx, (v->tx_bits + 7) / 8) == 0 && strcmp(dev, v->dev) == 0;
    if (ok) {
        vt->tx_ok++;
    } else {
        vt->tx_mismatch++;
    }
    if (vt->quiet == false) {
        PrintAndLogEx(INFO, "  %-20s TX %-28s ( %s )", v->name, sprint_hex_inrow(tx->data, (tx->nbits + 7) / 8),
                      ok ? _GREEN_("ok") : _RED_("fail"));
    }

    bool empty = true;
    for (int i = 0; i < HTPRO_RAW_LEN; i++) {
        empty &= (v->raw[i] == 0);
    }
    if (empty && v->rx_bits == 0) {
        return -1;
    }
    if (empty) {
        htpro_encode_raw(v->rx, v->rx_bits, raw);
    } else {
        memcpy(raw, v->raw, HTPRO_RAW_LEN);
    }
    if (corrupt) {
        raw[4] ^= 0x10;     // one half-bit inside the data
    }
    return 0;
}

static void htpro_vec_rand(void *ctx, uint8_t *out, size_t n) {
    uint32_t *seed = (uint32_t *)ctx;
    for (size_t i = 0; i < n; i++) {
        out[i] = htpro_borland_rand8(seed);
    }
}

static const uint8_t htpro_test_typed[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
};

// runs the reference sequence; returns number of failed checks
static int htpro_run_vectors(const uint8_t typed[16], bool corrupt_uid, size_t corrupt_step, bool corrupt_ks, bool quiet, int *auth_rc) {
    htpro_vt_t vt = { .quiet = quiet, .corrupt_step = corrupt_step };
    uint32_t seed = 0x12345678;
    htpro_ctx_t hp;
    htpro_init(&hp, htpro_vec_xfer, &vt, htpro_vec_rand, &seed);
    int fail = 0;
    uint8_t d[4] = {0}, key[16];

#define HV(cond) do { if ((cond) == false) fail++; } while (0)

    HV(htpro_get_uid(&hp, NULL) == HTPRO_OK && memcmp(hp.uid, "\x4A\x3B\x2C\x1D", 4) == 0);
    if (corrupt_uid) {
        hp.uid[2] ^= 0x01;
        hp.have_uid = true;
    }
    HV(htpro_select(&hp, HTPRO_SEG_CFG) == HTPRO_OK);
    HV(htpro_read(&hp, 0, d) == HTPRO_OK && memcmp(d, "\x02\x06\x08\x02", 4) == 0);
    HV(htpro_select(&hp, 4) == HTPRO_OK && hp.last_xy == 0x00);
    HV(htpro_cmd17(&hp, 4, 1) == HTPRO_OK && hp.last_xy == 0x00);
    HV(htpro_read(&hp, 2, d) == HTPRO_OK && memcmp(d, "\xDE\xAD\xBE\xEF", 4) == 0);
    HV(htpro_write(&hp, 3, (const uint8_t *)"\x11\x22\x33\x44") == HTPRO_OK);
    HV(htpro_cmd22(&hp, 2, 1, 0x0F) == HTPRO_OK);

    htpro_key_from_typed(typed, key);
    *auth_rc = htpro_auth(&hp, key);
    HV(*auth_rc == HTPRO_AUTH_OK);
    HV(memcmp(hp.rn, "\x5E\x0E\x10\xFC\xBF\x09\x59\x02", 8) == 0);
    HV(memcmp(hp.p, "\x5E\x0E\x10\xFC\xBF\x09\x59\x02\x1D\x2C\x3B\x4A\xDB\x8F\xDD\x73", 16) == 0);
    HV(memcmp(hp.c, "\xD0\xE8\x25\x8E\x99\xB1\xAB\x6D\x61\xB1\x64\xE1\xCC\x1B\x32\x26", 16) == 0);
    HV(memcmp(hp.ks, "\x4F\xD7\xBB\xC6\xB1\x9B\xC3\xCB\xEC\xA9\x86\x6B\xCA\x02\xAF\x57", 16) == 0);

    if (*auth_rc != HTPRO_AUTH_OK) {
        // keep the step count aligned for the session frames
        hp.session = true;
        while (vt.step < 11) {
            vt.step++;
        }
    }
    if (corrupt_ks) {
        hp.ks[15] ^= 0x01;
    }
    HV(htpro_cmd17(&hp, 0, 0) == HTPRO_OK);
    HV(htpro_read(&hp, 1, d) == HTPRO_OK && memcmp(d, "\x00\x11\x22\x33", 4) == 0);
    if (quiet == false) {
        PrintAndLogEx(INFO, "  session READ page 1 decrypted: %s", sprint_hex_inrow(d, 4));
    }
#undef HV

    fail += vt.tx_mismatch;
    if (vt.tx_ok + vt.tx_mismatch != (int)ARRAYLEN(htpro_vec)) {
        fail++;
    }
    return fail;
}

static int CmdLFHitagProSelftest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag pro selftest",
                  "Offline self test of the Hitag PRO protocol core, no device needed:\n"
                  "AES-128 ( FIPS-197 C.1 ), CRC-8, and the reference frames bit-exact,\n"
                  "including the full AES authentication and session.  Each group has a\n"
                  "perturbed negative case that must fail.",
                  "lf hitag pro selftest");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    int fails = 0;
#define HT_CHK(cond, name) do { bool _ok = (cond); fails += !_ok; \
        PrintAndLogEx(INFO, "%-58s ( %s )", name, _ok ? _GREEN_("ok") : _RED_("fail")); } while (0)

    PrintAndLogEx(INFO, "======== " _CYAN_("Hitag PRO self test") " ==================================");

    // AES-128 FIPS-197 C.1
    uint8_t k[16], pt[16], ct[16];
    for (int i = 0; i < 16; i++) {
        k[i] = i;
        pt[i] = (i << 4) | i;
    }
    const uint8_t c1[16] = {0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A};
    htpro_aes_encrypt(k, pt, ct);
    HT_CHK(memcmp(ct, c1, 16) == 0, "AES-128 FIPS-197 C.1");
    k[0] ^= 1;
    htpro_aes_encrypt(k, pt, ct);
    HT_CHK(memcmp(ct, c1, 16) != 0, "AES-128 negative: perturbed key differs");

    // CRC-8
    HT_CHK(htpro_crc8((const uint8_t *)"123456789", 72, 0) == 0xF4, "CRC-8 check value \"123456789\" = 0xF4");
    HT_CHK(htpro_crc8((const uint8_t *)"123456780", 72, 0) != 0xF4, "CRC-8 negative: perturbed input differs");
    const uint8_t get_uid = 0x30;
    const uint8_t uid[4] = {0x4A, 0x3B, 0x2C, 0x1D};
    HT_CHK(htpro_crc8(uid, 32, htpro_crc8(&get_uid, 4, 0)) == 0xAD, "CRC-8 chained over 0011 | 4A3B2C1D = 0xAD");

    // reference frames
    int rc = -1;
    PrintAndLogEx(INFO, "-- reference frames ( UID 4A3B2C1D, test key, rand seed 0x12345678 )");
    HT_CHK(htpro_run_vectors(htpro_test_typed, false, 0, false, false, &rc) == 0 && rc == 0,
           "all TX frames bit-exact, RX decoded, AES_AUTH rc 0");

    PrintAndLogEx(INFO, "-- negative cases");
    HT_CHK(htpro_run_vectors(htpro_test_typed, true, 0, false, true, &rc) > 0, "TX negative: perturbed UID detected");
    // READ page 2 is vector 6: exactly its check must fail
    HT_CHK(htpro_run_vectors(htpro_test_typed, false, 6, false, true, &rc) == 1, "RX negative: broken half-bit in READ reply rejected");
    uint8_t badkey[16];
    memcpy(badkey, htpro_test_typed, 16);
    badkey[15] ^= 0x01;
    HT_CHK(htpro_run_vectors(badkey, false, 0, false, true, &rc) > 0 && rc == HTPRO_AUTH_MISMATCH,
           "AUTH negative: wrong key -> step 2 frame differs, rc 3");
    HT_CHK(htpro_run_vectors(htpro_test_typed, false, 0, true, true, &rc) > 0, "session negative: perturbed keystream detected");

    // vendor decoder corner cases
    uint8_t raw[HTPRO_RAW_LEN] = {0x55, 0x4B, 0x4B, 0x20}, out[1] = {0};
    HT_CHK(htpro_decode_raw(raw, 8, out) == 8 && out[0] == 0x32, "decoder: SELECT(0xFF) reply = 0x32");
    raw[0] = 0x57;
    HT_CHK(htpro_decode_raw(raw, 8, out) < 0, "decoder negative: header 0xAB rejected");
#undef HT_CHK

    PrintAndLogEx(INFO, "---------------------------------------------------------------------");
    PrintAndLogEx((fails == 0) ? SUCCESS : FAILED, "Tests ( %s )", (fails == 0) ? _GREEN_("ok") : _RED_("fail"));
    PrintAndLogEx(NORMAL, "");
    return (fails == 0) ? PM3_SUCCESS : PM3_ESOFT;
}

static command_t CommandTable[] = {
    {"help",        CmdHelp,                AlwaysAvailable, "This help"},
    {"selftest",    CmdLFHitagProSelftest,  AlwaysAvailable, "Offline protocol self test"},
    {"config",      CmdLFHitagProConfig,    AlwaysAvailable, "Show / set RF timing"},
    {"view",        CmdLFHitagProView,      AlwaysAvailable, "Display content from tag dump file"},
    {"-----------", CmdHelp,                IfPm3Hitag,      "----------- " _CYAN_("General") " -----------"},
    {"reader",      CmdLFHitagProReader,    IfPm3Hitag,      "Act like a Hitag PRO reader"},
    {"info",        CmdLFHitagProInfo,      IfPm3Hitag,      "Read and decode configuration"},
    {"auth",        CmdLFHitagProAuth,      IfPm3Hitag,      "Test an AES key"},
    {"-----------", CmdHelp,                IfPm3Hitag,      "----------- " _CYAN_("Operations") " -----------"},
    {"rdbl",        CmdLFHitagProRdbl,      IfPm3Hitag,      "Read a block ( 8 pages )"},
    {"rdpg",        CmdLFHitagProRdpg,      IfPm3Hitag,      "Read a page"},
    {"wrpg",        CmdLFHitagProWrpg,      IfPm3Hitag,      "Write a page"},
    {"dump",        CmdLFHitagProDump,      IfPm3Hitag,      "Dump to file"},
    { NULL, NULL, 0, NULL }
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFHitagPro(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
