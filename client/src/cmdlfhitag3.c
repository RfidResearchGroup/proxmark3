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
// Low frequency HITAG3 (ID52) support
//
// Cipher is in common/hitag3/hitag3_crypto.c, verified offline via selftest.
// Derived from the C2Pwn/hitag3 library (@C2Pwn).
//-----------------------------------------------------------------------------
#include "cmdlfhitag3.h"

#include <ctype.h>
#include <string.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>

#include "cliparser.h"
#include "cmdparser.h"      // command_t
#include "commonutil.h"
#include "comms.h"
#include "fileutils.h"
#include "hitag.h"
#include "hitag3/hitag3_crypto.h"
#include "hitagpro_core.h"  // htpro frame, xfer, samples_to_raw, chip_str
#include "pm3_cmd.h"
#include "ui.h"
#include "util.h"

static int CmdHelp(const char *Cmd);

#define HT3_SEGMENTS    HITAG3_SEGMENTS
#define HT3_GROUPS      HITAG3_GROUPS   // 8-word groups per segment, CMD10 selects one

// frame builders (10-bit command encoding shared with HITAG AES)
#define HT3_BIAS_SELECT_AUTH  0
#define HT3_BIAS_CMD10        8
#define HT3_BIAS_WRITE       16
#define HT3_BIAS_READ        24

#define HT3_AUTH_OK           0
#define HT3_AUTH_NOSTEP2      2
#define HT3_AUTH_MISMATCH     3

static void ht3_build_uid_frame(htpro_frame_t *f) {
    memset(f, 0, sizeof(*f));
    f->data[0] = 0xE0;
    f->nbits = 5;
}

static void ht3_build_command_frame(htpro_frame_t *f, uint8_t selector, unsigned bias) {
    memset(f, 0, sizeof(*f));
    unsigned s = (unsigned)selector + bias;
    f->data[0] = (uint8_t)(s * 8u | (~(s >> 2) & 7u));
    f->data[1] = (uint8_t)((~(unsigned)selector) << 6);
    f->nbits = 10;
}

static void ht3_build_challenge_frame(htpro_frame_t *f, const uint8_t challenge[8]) {
    memset(f, 0, sizeof(*f));
    memcpy(f->data, challenge, 8);
    f->nbits = 64;
}

static void ht3_build_token_frame(htpro_frame_t *f, const uint8_t token[2]) {
    memset(f, 0, sizeof(*f));
    f->data[0] = token[0];
    f->data[1] = token[1];
    f->nbits = 16;
}

// reuse the Hitag PRO RF timing; HITAG3 uses the same LF modulation
extern lf_htpro_timing_t s_timing;
extern uint8_t s_sof_cfg;
extern uint8_t s_sof_found;

// ---------------------------------------------------------------- live transport

typedef struct {
    bool field_on;
    bool verbose;
    uint8_t sof;
    bool have_samples;
    lf_htpro_resp_t last;
} ht3_live_t;

static int ht3_send(ht3_live_t *l, uint8_t flags, const htpro_frame_t *tx, PacketResponseNG *resp) {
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

static int ht3_live_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    ht3_live_t *l = (ht3_live_t *)c;
    PacketResponseNG resp;

    if (l->verbose) {
        PrintAndLogEx(INFO, "   TX %2u bits: %s", tx->nbits, sprint_hex_inrow(tx->data, (tx->nbits + 7) / 8));
    }

    l->have_samples = false;
    if (ht3_send(l, rx_bits ? HTPRO_XF_LISTEN : 0, tx, &resp) != PM3_SUCCESS) {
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
        char s[HTPRO_MAX_SAMPLES + 1] = {0};
        for (int i = 0; i < l->last.nsamples && i < HTPRO_MAX_SAMPLES; i++) {
            s[i] = ((l->last.samples[i / 8] >> (7 - (i % 8))) & 1) ? '1' : '0';
        }
        PrintAndLogEx(INFO, "   RX " _YELLOW_("%u") " half-bits", l->last.nsamples);
        PrintAndLogEx(INFO, "      %s", s);
    }

    htpro_samples_to_raw(l->last.samples, l->last.nsamples, l->sof, raw);
    return 0;
}

static void ht3_rand(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    const char *pers = "lf hitag ht3";
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const uint8_t *)pers, strlen(pers)) != 0 ||
            mbedtls_ctr_drbg_random(&drbg, out, n) != 0) {
        for (size_t i = 0; i < n; i++) {
            out[i] = rand() & 0xFF;
        }
    }
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
}

// ---------------------------------------------------------------- protocol context

typedef struct {
    htpro_xfer_fn xfer;
    void *xfer_ctx;
    htpro_rand_fn rnd;

    uint8_t uid[HTPRO_UID_LEN];
    bool have_uid;

    uint8_t key[HT3_KEY_LEN];
    uint8_t state[HT3_STATE_LEN];
    bool session;
} ht3_proto_t;

static void ht3_begin(ht3_proto_t *p, ht3_live_t *l, bool verbose) {
    memset(l, 0, sizeof(*l));
    l->verbose = verbose;
    l->sof = s_sof_cfg ? s_sof_cfg : (s_sof_found ? s_sof_found : HTPRO_SOF_BITS);
    memset(p, 0, sizeof(*p));
    p->xfer = ht3_live_xfer;
    p->xfer_ctx = l;
    p->rnd = ht3_rand;
}

static void ht3_end(ht3_live_t *l) {
    if (l->field_on) {
        PacketResponseNG resp;
        ht3_send(l, HTPRO_XF_FIELD_OFF, NULL, &resp);
    }
}

static int ht3_xchg(ht3_proto_t *p, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t *rx) {
    uint8_t raw[HTPRO_RAW_LEN] = {0};
    if (p->xfer(p->xfer_ctx, tx, rx_bits, raw) < 0) {
        return HTPRO_ENORESP;
    }
    if (rx_bits == 0) {
        return HTPRO_OK;
    }
    memset(rx, 0, (rx_bits + 7) / 8);
    if (htpro_decode_raw(raw, rx_bits, rx) < 0) {
        return HTPRO_EDECODE;
    }
    return HTPRO_OK;
}

static void ht3_session_xor_cmd(ht3_proto_t *p, htpro_frame_t *f) {
    uint8_t ks[8] = {0};
    ht3_generate(p->state, ks, 10);
    f->data[0] ^= ks[0];
    f->data[1] ^= ks[1];
}

// ---------------------------------------------------------------- protocol ops

static int ht3_get_uid(ht3_proto_t *p, uint8_t uid[HTPRO_UID_LEN]) {
    htpro_frame_t f;
    uint8_t rx[4];
    p->session = false;
    ht3_build_uid_frame(&f);
    int res = ht3_xchg(p, &f, 32, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    memcpy(p->uid, rx, HTPRO_UID_LEN);
    p->have_uid = true;
    if (uid) {
        memcpy(uid, rx, HTPRO_UID_LEN);
    }
    return HTPRO_OK;
}

static int ht3_do_auth(ht3_proto_t *p, const uint8_t key[HT3_KEY_LEN]) {
    if (p->have_uid == false) {
        return HTPRO_ESTATE;
    }

    memcpy(p->key, key, HT3_KEY_LEN);
    p->session = false;

    uint8_t challenge[8];
    p->rnd(NULL, challenge, 8);

    ht3_initialize(p->uid, p->key, challenge, p->state);

    htpro_frame_t f;
    uint8_t rx[6];

    // step 1: send 64-bit challenge
    ht3_build_challenge_frame(&f, challenge);
    (void)ht3_xchg(p, &f, 0, NULL);

    // step 2: generate 16-bit token, send it, receive 48-bit response
    uint8_t token[8] = {0};
    ht3_generate(p->state, token, 16);
    ht3_build_token_frame(&f, token);
    int res = ht3_xchg(p, &f, 48, rx);
    if (res != HTPRO_OK) {
        return HT3_AUTH_NOSTEP2;
    }

    // verify: absorb key[0:8] + 64 zeros, generate 48 expected bits
    ht3_absorb(p->state, p->key, 64);
    uint8_t zeros[8] = {0};
    ht3_absorb(p->state, zeros, 64);
    uint8_t expected[8] = {0};
    ht3_generate(p->state, expected, 48);

    if (memcmp(rx, expected, 6) != 0) {
        return HT3_AUTH_MISMATCH;
    }

    p->session = true;
    return HT3_AUTH_OK;
}

static int ht3_do_select(ht3_proto_t *p, uint8_t selector) {
    if (selector >= HT3_SEGMENTS) {
        return HTPRO_EARG;
    }

    htpro_frame_t f;
    uint8_t rx[2];

    if (p->session == false) {
        ht3_build_command_frame(&f, selector, HT3_BIAS_CMD10);
        f.nbits = 5;
        return ht3_xchg(p, &f, 16, rx);
    }

    ht3_build_command_frame(&f, selector, HT3_BIAS_SELECT_AUTH);
    ht3_session_xor_cmd(p, &f);
    int res = ht3_xchg(p, &f, 16, rx);
    uint8_t discard[8] = {0};
    ht3_generate(p->state, discard, 16);
    return res;
}

static int ht3_do_command10(ht3_proto_t *p, uint8_t group) {
    htpro_frame_t f;
    uint8_t rx[2];
    ht3_build_command_frame(&f, group, HT3_BIAS_CMD10);
    if (p->session) {
        ht3_session_xor_cmd(p, &f);
    }
    int res = ht3_xchg(p, &f, 10, rx);
    if (p->session) {
        // reply keystream is consumed even on error
        uint8_t discard[8] = {0};
        ht3_generate(p->state, discard, 10);
    }
    return res;
}

static int ht3_do_read(ht3_proto_t *p, uint8_t selector, uint8_t data[HTPRO_PAGE_LEN]) {
    htpro_frame_t f;
    uint8_t rx[4];
    ht3_build_command_frame(&f, selector, HT3_BIAS_READ);
    if (p->session) {
        ht3_session_xor_cmd(p, &f);
    }
    int res = ht3_xchg(p, &f, 32, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    if (p->session) {
        uint8_t ks[8] = {0};
        ht3_generate(p->state, ks, 32);
        for (unsigned i = 0; i < 4; i++) {
            rx[i] ^= ks[i];
        }
    }
    memcpy(data, rx, HTPRO_PAGE_LEN);
    return HTPRO_OK;
}

static int ht3_do_write(ht3_proto_t *p, uint8_t selector, const uint8_t data[HTPRO_PAGE_LEN]) {
    htpro_frame_t f;
    uint8_t rx[2];

    ht3_build_command_frame(&f, selector, HT3_BIAS_WRITE);
    if (p->session) {
        ht3_session_xor_cmd(p, &f);
    }
    int res = ht3_xchg(p, &f, 10, rx);
    if (res != HTPRO_OK) {
        return res;
    }

    memset(&f, 0, sizeof(f));
    if (p->session) {
        uint8_t ks_ack[8] = {0};
        ht3_generate(p->state, ks_ack, 10);
        uint8_t ks[8] = {0};
        ht3_generate(p->state, ks, 32);
        for (unsigned i = 0; i < 4; i++) {
            f.data[i] = data[i] ^ ks[i];
        }
    } else {
        memcpy(f.data, data, HTPRO_PAGE_LEN);
    }
    f.nbits = 32;
    (void)ht3_xchg(p, &f, 0, NULL);
    return HTPRO_OK;
}

// ---------------------------------------------------------------- helpers

static const char *ht3_auth_msg(int rc) {
    switch (rc) {
        case HT3_AUTH_OK:
            return "OK, key correct";
        case HT3_AUTH_NOSTEP2:
            return "no answer to step 2 (wrong key if the tag stays silent)";
        case HT3_AUTH_MISMATCH:
            return "step 2 verify mismatch (wrong key)";
        default:
            return htpro_err_str(rc);
    }
}

static int ht3_live_uid(ht3_proto_t *p) {
    int res = HTPRO_ENORESP;
    for (int i = 0; i < 3; i++) {
        res = ht3_get_uid(p, NULL);
        if (res == HTPRO_OK) {
            return res;
        }
    }
    PrintAndLogEx(FAILED, "GET_UID failed, %s", htpro_err_str(res));
    return res;
}

static int ht3_live_auth(ht3_proto_t *p, const uint8_t key[HT3_KEY_LEN], bool verbose) {
    int rc = ht3_do_auth(p, key);
    if (verbose) {
        PrintAndLogEx(INFO, "auth state..... %s", sprint_hex_inrow(p->state, HT3_STATE_LEN));
    }
    if (rc != HT3_AUTH_OK) {
        PrintAndLogEx(FAILED, "AUTH rc %d, %s", rc, ht3_auth_msg(rc));
    }
    return rc;
}

static int ht3_res2pm3(int res) {
    switch (res) {
        case HTPRO_OK:
            return PM3_SUCCESS;
        case HTPRO_ENORESP:
            return PM3_ETIMEOUT;
        case HTPRO_EARG:
            return PM3_EINVARG;
        default:
            return PM3_ESOFT;
    }
}

// ---------------------------------------------------------------- arguments

#define HT3_KEY_HELP "HITAG3 key, 24 hex digits (12 bytes)"

static int ht3_get_key(CLIParserContext *ctx, int kidx, int fidx, uint8_t key[HT3_KEY_LEN], bool *have) {
    uint8_t buf[HT3_KEY_LEN] = {0};
    int klen = 0;
    *have = false;

    if (CLIParamHexToBuf(arg_get_str(ctx, kidx), buf, sizeof(buf), &klen)) {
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
        if (dlen == HT3_KEY_LEN) {
            memcpy(buf, data, HT3_KEY_LEN);
            klen = HT3_KEY_LEN;
        } else {
            char hex[25] = {0};
            int n = 0;
            for (size_t i = 0; i < dlen && n < 24; i++) {
                if (isxdigit(data[i])) {
                    hex[n++] = data[i];
                }
            }
            if (n == 24) {
                param_gethex_to_eol(hex, 0, buf, sizeof(buf), &klen);
            }
        }
        free(data);
        if (klen != HT3_KEY_LEN) {
            PrintAndLogEx(WARNING, "key file must hold 12 bytes or 24 hex digits");
            return PM3_EINVARG;
        }
    }

    if (klen == 0) {
        return PM3_SUCCESS;
    }
    if (klen != HT3_KEY_LEN) {
        PrintAndLogEx(WARNING, "key must be 12 bytes (24 hex digits), got %d", klen);
        return PM3_EINVARG;
    }
    memcpy(key, buf, HT3_KEY_LEN);
    *have = true;
    return PM3_SUCCESS;
}

// ---------------------------------------------------------------- commands

static int CmdLFHitag3Reader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 reader",
                  "Act like a HITAG3 reader (GET_UID, 0xE0 5 bits).",
                  "lf hitag ht3 reader\n"
                  "lf hitag ht3 reader -v");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose, show raw samples"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    ht3_proto_t p;
    ht3_live_t l;
    ht3_begin(&p, &l, verbose);
    int res = ht3_live_uid(&p);
    ht3_end(&l);
    if (res != HTPRO_OK) {
        return ht3_res2pm3(res);
    }

    PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(p.uid, HTPRO_UID_LEN));
    PrintAndLogEx(SUCCESS, "Chip... %s (type nibble 0x%02X)", htpro_chip_str(p.uid[3]), p.uid[3] & 0xF0);
    return PM3_SUCCESS;
}

// lf search probe, quiet.  No CRC on GET_UID: two power-ups must agree, all 00 / FF is a square wave
int read_ht3_uid(uint8_t *uid) {
    uint8_t first[HTPRO_UID_LEN] = {0};
    for (int n = 0; n < 2; n++) {
        ht3_proto_t p;
        ht3_live_t l;
        ht3_begin(&p, &l, false);
        int res = HTPRO_ENORESP;
        for (int i = 0; i < 3 && res != HTPRO_OK; i++) {
            res = ht3_get_uid(&p, uid);
        }
        ht3_end(&l);
        if (res != HTPRO_OK) {
            return PM3_ESOFT;
        }

        if (n == 0) {
            memcpy(first, uid, HTPRO_UID_LEN);
        } else if (memcmp(first, uid, HTPRO_UID_LEN) != 0) {
            return PM3_ESOFT;
        }
    }

    const uint8_t any = uid[0] | uid[1] | uid[2] | uid[3];
    const uint8_t all = uid[0] & uid[1] & uid[2] & uid[3];
    return (any == 0x00 || all == 0xFF) ? PM3_ESOFT : PM3_SUCCESS;
}

static int CmdLFHitag3Auth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 auth",
                  "Test a key: GET_UID + AUTH, nothing is read.\n"
                  "Key: " HT3_KEY_HELP ".\n"
                  "rc 0 = key correct, 2 = no answer to step 2, 3 = step 2 mismatch.",
                  "lf hitag ht3 auth -k 001122334455667788990011\n"
                  "lf hitag ht3 auth --kf mykey.bin -v");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", HT3_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file, 12 bytes or 24 hex digits"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    uint8_t key[HT3_KEY_LEN];
    bool have_key = false;
    int res = ht3_get_key(ctx, 1, 2, key, &have_key);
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
        PrintAndLogEx(INFO, "key............ %s", sprint_hex_inrow(key, HT3_KEY_LEN));
    }

    ht3_proto_t p;
    ht3_live_t l;
    ht3_begin(&p, &l, verbose);
    res = ht3_live_uid(&p);
    int rc = -1;
    if (res == HTPRO_OK) {
        rc = ht3_live_auth(&p, key, verbose);
    }
    ht3_end(&l);

    if (res != HTPRO_OK) {
        return ht3_res2pm3(res);
    }
    PrintAndLogEx(SUCCESS, "UID %s, AUTH rc %d: %s", sprint_hex_inrow(p.uid, HTPRO_UID_LEN), rc,
                  (rc == HT3_AUTH_OK) ? _GREEN_("OK, key correct") : _RED_("key not accepted"));
    return (rc == HT3_AUTH_OK) ? PM3_SUCCESS : PM3_ESOFT;
}

static int CmdLFHitag3Rdpg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 rdpg",
                  "Read one 4-byte word: select the segment, then the group, then read the word.\n"
                  "Without a key the read is plain (select + group + read); with a key it authenticates first.\n"
                  "Key: " HT3_KEY_HELP ".",
                  "lf hitag ht3 rdpg -s 0 -w 0\n"
                  "lf hitag ht3 rdpg -s 1 -g 2 -w 3 -k 001122334455667788990011");
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s", "seg", "<0-7>", "segment"),
        arg_int0("g", "grp", "<0-14>", "group in segment, default 0"),
        arg_int1("w", "word", "<0-7>", "word in group"),
        arg_str0("k", "key", "<hex>", HT3_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int seg = arg_get_int_def(ctx, 1, -1);
    int grp = arg_get_int_def(ctx, 2, 0);
    int word = arg_get_int_def(ctx, 3, -1);
    uint8_t key[HT3_KEY_LEN];
    bool have_key = false;
    int res = ht3_get_key(ctx, 4, 5, key, &have_key);
    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (seg < 0 || seg >= HT3_SEGMENTS || grp < 0 || grp >= HT3_GROUPS || word < 0 || word > 7) {
        PrintAndLogEx(WARNING, "segment 0..7, group 0..14, word 0..7");
        return PM3_EINVARG;
    }

    ht3_proto_t p;
    ht3_live_t l;
    uint8_t d[HTPRO_PAGE_LEN] = {0};
    ht3_begin(&p, &l, verbose);
    res = ht3_live_uid(&p);
    if (res == HTPRO_OK && have_key) {
        int rc = ht3_live_auth(&p, key, verbose);
        if (rc != HT3_AUTH_OK) {
            ht3_end(&l);
            return PM3_ESOFT;
        }
    }

    if (res == HTPRO_OK) {
        res = ht3_do_select(&p, seg);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "SELECT(%d) failed, %s", seg, htpro_err_str(res));
        }
    }

    if (res == HTPRO_OK) {
        // status ignored, as in C2Pwn/hitag3
        (void)ht3_do_command10(&p, grp);
        res = ht3_do_read(&p, word, d);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "READ word %d failed, %s", word, htpro_err_str(res));
        }
    }
    ht3_end(&l);

    if (res == HTPRO_OK) {
        PrintAndLogEx(SUCCESS, "seg %d grp %d word %d: " _GREEN_("%s") " | %s",
                      seg, grp, word, sprint_hex(d, HTPRO_PAGE_LEN), sprint_ascii(d, HTPRO_PAGE_LEN));
    }
    return ht3_res2pm3(res);
}

static int CmdLFHitag3Wrpg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 wrpg",
                  "Write one 4-byte word: select the segment, then the group, then write the word.\n"
                  "Writing segment 0 (key / config) needs --force.\n"
                  "Key: " HT3_KEY_HELP ".",
                  "lf hitag ht3 wrpg -s 1 -g 2 -w 3 -d 11223344 -k 001122334455667788990011");
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s", "seg", "<0-7>", "segment"),
        arg_int0("g", "grp", "<0-14>", "group in segment, default 0"),
        arg_int1("w", "word", "<0-7>", "word in group"),
        arg_str1("d", "data", "<hex>", "4 bytes"),
        arg_str0("k", "key", "<hex>", HT3_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file"),
        arg_lit0(NULL, "force", "confirm a write to segment 0 (key / config area)"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int seg = arg_get_int_def(ctx, 1, -1);
    int grp = arg_get_int_def(ctx, 2, 0);
    int word = arg_get_int_def(ctx, 3, -1);
    uint8_t data[HTPRO_PAGE_LEN] = {0};
    int dlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 4), data, sizeof(data), &dlen);
    uint8_t key[HT3_KEY_LEN];
    bool have_key = false;
    if (res == 0) {
        res = ht3_get_key(ctx, 5, 6, key, &have_key);
    }
    bool force = arg_get_lit(ctx, 7);
    bool verbose = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return PM3_EINVARG;
    }
    if (dlen != HTPRO_PAGE_LEN) {
        PrintAndLogEx(WARNING, "data must be 4 bytes");
        return PM3_EINVARG;
    }
    if (seg < 0 || seg >= HT3_SEGMENTS || grp < 0 || grp >= HT3_GROUPS || word < 0 || word > 7) {
        PrintAndLogEx(WARNING, "segment 0..7, group 0..14, word 0..7");
        return PM3_EINVARG;
    }

    if (seg == 0) {
        PrintAndLogEx(WARNING, "Segment 0 holds the key and configuration; a wrong write can lock the tag");
        if (force == false) {
            PrintAndLogEx(WARNING, "Not written. Add " _YELLOW_("--force") " to confirm");
            return PM3_EINVARG;
        }
    }

    ht3_proto_t p;
    ht3_live_t l;
    ht3_begin(&p, &l, verbose);
    res = ht3_live_uid(&p);
    if (res == HTPRO_OK && have_key) {
        int rc = ht3_live_auth(&p, key, verbose);
        if (rc != HT3_AUTH_OK) {
            ht3_end(&l);
            return PM3_ESOFT;
        }
    }

    if (res == HTPRO_OK) {
        res = ht3_do_select(&p, seg);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "SELECT(%d) failed, %s", seg, htpro_err_str(res));
        }
    }

    if (res == HTPRO_OK) {
        // status ignored, as in C2Pwn/hitag3
        (void)ht3_do_command10(&p, grp);
        res = ht3_do_write(&p, word, data);
    }
    ht3_end(&l);

    if (res == HTPRO_OK) {
        PrintAndLogEx(SUCCESS, "write ( " _GREEN_("ok") " )");
    } else {
        PrintAndLogEx(FAILED, "write ( " _RED_("fail") " ), %s", htpro_err_str(res));
    }
    return ht3_res2pm3(res);
}

// key and unread words of the dump, parked here for the json callback
static uint8_t s_ht3_unread[HITAG3_SEGMENTS][HITAG3_GROUPS][HITAG3_GROUP_WORDS];
static int s_ht3_groups = 0;
static uint8_t s_ht3_key[HT3_KEY_LEN];
static bool s_ht3_have_key = false;

static void ht3_json_callback(json_t *root) {
    hitag3_json_extra(root, s_ht3_have_key ? s_ht3_key : NULL, sizeof(s_ht3_key), &s_ht3_unread[0][0][0], s_ht3_groups);
}

static int CmdLFHitag3Dump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 dump",
                  "Read all segments and save to file.\n"
                  "Without a key only plain-readable segments are read.\n"
                  "With a key it authenticates before each segment and reads in session.\n"
                  "Saves .bin: UID (4), then per segment its groups in order, 32 bytes each.\n"
                  "Saves .json: Card.UID, Card.Key (as -k, null without a key), then segments / groups / words;\n"
                  "words not read are null.\n"
                  "Key: " HT3_KEY_HELP ".",
                  "lf hitag ht3 dump\n"
                  "lf hitag ht3 dump -k 001122334455667788990011 -f mytag");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", HT3_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file"),
        arg_str0("f", "file", "<fn>", "save filename"),
        arg_int0(NULL, "groups", "<1-15>", "groups to read per segment, default 1"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint8_t key[HT3_KEY_LEN];
    bool have_key = false;
    int res = ht3_get_key(ctx, 1, 2, key, &have_key);
    char fn[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 3), (uint8_t *)fn, FILE_PATH_SIZE, &fnlen);
    int groups = arg_get_int_def(ctx, 4, 1);
    bool verbose = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (groups < 1 || groups > HT3_GROUPS) {
        PrintAndLogEx(WARNING, "groups 1..15");
        return PM3_EINVARG;
    }

    // 8 segments x 15 groups x 8 words x 4 bytes max
    uint8_t dump[4 + HT3_SEGMENTS * HT3_GROUPS * 8 * HTPRO_PAGE_LEN];
    memset(dump, 0, sizeof(dump));
    memset(s_ht3_unread, 1, sizeof(s_ht3_unread));
    s_ht3_groups = groups;
    s_ht3_have_key = have_key;
    if (have_key) {
        memcpy(s_ht3_key, key, sizeof(s_ht3_key));
    }

    ht3_proto_t p;
    ht3_live_t l;
    ht3_begin(&p, &l, verbose);
    res = ht3_live_uid(&p);
    if (res != HTPRO_OK) {
        ht3_end(&l);
        return ht3_res2pm3(res);
    }
    memcpy(dump, p.uid, HTPRO_UID_LEN);

    PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(p.uid, HTPRO_UID_LEN));

    if (have_key) {
        int rc = ht3_live_auth(&p, key, verbose);
        if (rc != HT3_AUTH_OK) {
            ht3_end(&l);
            return PM3_ESOFT;
        }
    }

    int nread = 0, nfail = 0;
    for (int s = 0; s < HT3_SEGMENTS; s++) {

        if (kbd_enter_pressed()) {
            PrintAndLogEx(WARNING, "aborted via keyboard");
            break;
        }

        // fresh GET_UID + AUTH per segment, as C2Pwn/hitag3 does
        if (have_key && s > 0) {
            if (ht3_live_uid(&p) != HTPRO_OK || ht3_live_auth(&p, key, verbose) != HT3_AUTH_OK) {
                nfail += 8 * groups;
                continue;
            }
        }

        res = ht3_do_select(&p, s);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, " seg %d SELECT failed, %s", s, htpro_err_str(res));
            nfail += 8 * groups;
            continue;
        }

        for (int g = 0; g < groups; g++) {
            // status ignored, as in C2Pwn/hitag3
            (void)ht3_do_command10(&p, g);
            size_t off = 4 + (s * groups + g) * 8 * HTPRO_PAGE_LEN;
            for (int w = 0; w < 8; w++) {
                res = ht3_do_read(&p, w, dump + off + w * HTPRO_PAGE_LEN);
                if (res == HTPRO_OK) {
                    s_ht3_unread[s][g][w] = 0;
                    nread++;
                } else {
                    nfail++;
                }
            }
            PrintAndLogEx(SUCCESS, " seg %d grp %2d | %s", s, g, sprint_hex_inrow(dump + off, 32));
        }
    }
    ht3_end(&l);

    PrintAndLogEx(INFO, "words read %d, failed %d", nread, nfail);

    if (fnlen < 1) {
        char *fptr = fn;
        fptr += snprintf(fptr, sizeof(fn), "lf-ht3-");
        FillFileNameByUID(fptr, p.uid, "-dump", HTPRO_UID_LEN);
    }
    res = pm3_save_dump_cb(fn, dump, 4 + HT3_SEGMENTS * groups * 8 * HTPRO_PAGE_LEN, jsfHitag3, ht3_json_callback);
    return res;
}

int hitag3_view_file(const char *fn, const char *ftype) {
    const size_t row = HITAG3_SEGMENTS * HITAG3_GROUP_WORDS * HITAG3_WORD_SIZE;
    uint8_t *dump = NULL;
    size_t len = 0;
    int res = pm3_load_dump(fn, (void **)&dump, &len, HITAG3_UID_SIZE + HITAG3_GROUPS * row);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if ((len < HITAG3_UID_SIZE + row) || ((len - HITAG3_UID_SIZE) % row)) {
        PrintAndLogEx(FAILED, "File size %zu is not UID + whole groups of 8 segments", len);
        free(dump);
        return PM3_EFILE;
    }

    const int groups = (int)((len - HITAG3_UID_SIZE) / row);

    // .bin / .eml carry no key and no record of failed reads
    char jtype[20] = {0};
    uint8_t key[16] = {0};
    size_t keylen = 0;
    uint8_t unread[HITAG3_SEGMENTS][HITAG3_GROUPS][HITAG3_GROUP_WORDS] = {{{0}}};
    bool json = (get_filetype(fn) == JSON);
    if (json) {
        json_t *root = NULL;
        if (loadFileJSONroot(fn, (void **)&root, false) == PM3_SUCCESS) {
            hitag3_json_meta(root, jtype, sizeof(jtype), key, sizeof(key), &keylen, &unread[0][0][0]);
            json_decref(root);
        }

        if (strcmp(jtype, ftype)) {
            PrintAndLogEx(WARNING, "File is a `" _YELLOW_("%s") "` dump, not `" _YELLOW_("%s") "`", jtype, ftype);
        }
    }

    int nread = 0;
    for (int s = 0; s < HITAG3_SEGMENTS; s++) {
        for (int g = 0; g < groups; g++) {
            for (int w = 0; w < HITAG3_GROUP_WORDS; w++) {
                nread += (unread[s][g][w] == 0);
            }
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "UID...... " _GREEN_("%s"), sprint_hex_inrow(dump, HITAG3_UID_SIZE));
    if (json == false) {
        PrintAndLogEx(SUCCESS, "Key...... not in file");
    } else if (keylen) {
        PrintAndLogEx(SUCCESS, "Key...... " _YELLOW_("%s"), sprint_hex_inrow(key, keylen));
    } else {
        PrintAndLogEx(SUCCESS, "Key...... none, plain read");
    }

    PrintAndLogEx(SUCCESS, "Groups... %d per segment", groups);
    if (json) {
        PrintAndLogEx(SUCCESS, "Words.... %d of %d read", nread, HITAG3_SEGMENTS * groups * HITAG3_GROUP_WORDS);
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "seg | grp | words");
    PrintAndLogEx(INFO, "----+-----+------------------------------------------------------------------------");
    const uint8_t *p = dump + HITAG3_UID_SIZE;
    for (int s = 0; s < HITAG3_SEGMENTS; s++) {
        for (int g = 0; g < groups; g++) {
            char line[HITAG3_GROUP_WORDS * 9 + 1] = {0};
            char *lp = line;
            for (int w = 0; w < HITAG3_GROUP_WORDS; w++, p += HITAG3_WORD_SIZE) {
                if (unread[s][g][w]) {
                    lp += snprintf(lp, sizeof(line) - (lp - line), " --------");
                } else {
                    lp += snprintf(lp, sizeof(line) - (lp - line), " %s", sprint_hex_inrow(p, HITAG3_WORD_SIZE));
                }
            }
            PrintAndLogEx(INFO, " %2d |  %2d |%s", s, g, line);
        }
    }

    PrintAndLogEx(NORMAL, "");
    free(dump);
    return PM3_SUCCESS;
}

static int CmdLFHitag3View(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 view",
                  "Print a HITAG3 dump file (.bin or .json), as saved by `lf hitag ht3 dump`.\n"
                  "Words the dump could not read are shown as --------, json only.",
                  "lf hitag ht3 view -f lf-ht3-01020304-dump.json");
    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    char fn[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)fn, FILE_PATH_SIZE, &fnlen);
    CLIParserFree(ctx);
    return hitag3_view_file(fn, "hitag3");
}

// ---------------------------------------------------------------- selftest

typedef struct {
    uint8_t nbits;
    uint8_t d[8];
} ht3_test_frame_t;

typedef struct {
    const ht3_test_frame_t *replies;    // one per exchange
    ht3_test_frame_t tx[12];
    int n;
} ht3_test_xfer_t;

static int ht3_test_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    ht3_test_xfer_t *t = (ht3_test_xfer_t *)c;
    if (t->n >= (int)ARRAYLEN(t->tx) || tx->nbits > 64) {
        return -1;
    }
    ht3_test_frame_t *r = &t->tx[t->n];
    memset(r, 0, sizeof(*r));
    r->nbits = tx->nbits;
    memcpy(r->d, tx->data, (tx->nbits + 7) / 8);
    if (tx->nbits % 8) {
        r->d[tx->nbits / 8] &= (uint8_t)(0xFF << (8 - tx->nbits % 8));
    }
    if (rx_bits) {
        htpro_encode_raw(t->replies[t->n].d, t->replies[t->n].nbits, raw);
    }
    t->n++;
    return 0;
}

static void ht3_test_rand(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)(i + 1);
    }
}

// GET_UID, AUTH, SELECT(1), CMD10(2), READ(3), WRITE(3), READ(3); returns failed checks
static int ht3_test_flow(const uint8_t key[HT3_KEY_LEN], int *auth_rc, uint8_t rd[2][HTPRO_PAGE_LEN], ht3_test_xfer_t *mock) {
    static const ht3_test_frame_t replies[] = {
        { 32, { 0x4A, 0x3B, 0x2C, 0x1D } },                 // UID
        {  0, { 0 } },                                      // challenge
        { 48, { 0x17, 0xE4, 0xF2, 0xF4, 0xE2, 0x5A } },     // tag verify
        { 16, { 0xAB, 0xC0 } },
        { 10, { 0x55, 0x40 } },
        { 32, { 0xDE, 0xAD, 0xBE, 0xEF } },
        { 10, { 0x12, 0x00 } },
        {  0, { 0 } },
        { 32, { 0x01, 0x02, 0x03, 0x04 } },
    };
    int fail = 0;
    ht3_proto_t p;
    memset(&p, 0, sizeof(p));
    memset(mock, 0, sizeof(*mock));
    mock->replies = replies;
    p.xfer = ht3_test_xfer;
    p.xfer_ctx = mock;
    p.rnd = ht3_test_rand;
    fail += (ht3_get_uid(&p, NULL) != HTPRO_OK);
    *auth_rc = ht3_do_auth(&p, key);
    if (*auth_rc != HT3_AUTH_OK) {
        return fail;
    }
    fail += (ht3_do_select(&p, 1) != HTPRO_OK);
    fail += (ht3_do_command10(&p, 2) != HTPRO_OK);
    fail += (ht3_do_read(&p, 3, rd[0]) != HTPRO_OK);
    fail += (ht3_do_write(&p, 3, (const uint8_t *)"\x11\x22\x33\x44") != HTPRO_OK);
    fail += (ht3_do_read(&p, 3, rd[1]) != HTPRO_OK);
    return fail;
}

// TX frames and decrypted reads from C2Pwn/hitag3, plus a wrong key
static int ht3_proto_selftest(void) {
    static const uint8_t tv_key[HT3_KEY_LEN] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };
    static const ht3_test_frame_t tv_tx[] = {
        {  5, { 0xE0 } },
        { 64, { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 } },
        { 16, { 0xB4, 0xA7 } },
        { 10, { 0x74, 0x00 } },
        { 10, { 0x0B, 0x40 } },
        { 10, { 0x7F, 0x00 } },
        { 10, { 0x6C, 0x40 } },
        { 32, { 0xD0, 0x07, 0xED, 0x03 } },
        { 10, { 0xDA, 0x40 } },
    };
    static const uint8_t tv_rd[2][HTPRO_PAGE_LEN] = { { 0xA3, 0xAB, 0x43, 0xE6 }, { 0x0B, 0x7C, 0x27, 0xAA } };
    ht3_test_xfer_t mock;
    uint8_t rd[2][HTPRO_PAGE_LEN] = {{0}};
    int rc = -1;
    int fail = ht3_test_flow(tv_key, &rc, rd, &mock);
    if (rc != HT3_AUTH_OK || mock.n != (int)ARRAYLEN(tv_tx)) {
        fail++;
    } else if (memcmp(mock.tx, tv_tx, sizeof(tv_tx)) != 0 || memcmp(rd, tv_rd, sizeof(tv_rd)) != 0) {
        fail++;
    }

    uint8_t bad_key[HT3_KEY_LEN];
    memcpy(bad_key, tv_key, sizeof(bad_key));
    bad_key[11] ^= 1;
    fail += (ht3_test_flow(bad_key, &rc, rd, &mock) != 0) || (rc != HT3_AUTH_MISMATCH);
    return fail;
}

static int CmdLFHitag3Selftest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag ht3 selftest",
                  "Offline self test of the HITAG3 (ID52) stream cipher:\n"
                  "64-bit LFSR, nonlinear filter, absorb/generate, full\n"
                  "authentication calculation, protocol frames.  No device needed.",
                  "lf hitag ht3 selftest");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    int fails = 0;

    PrintAndLogEx(INFO, "======== " _CYAN_("HITAG3 self test") " ====================================");

    int n = ht3_selftest();
    fails += (n != 0);
    PrintAndLogEx(INFO, "%-58s ( %s )", "stream cipher (calculate, init, filter, absorb, generate)",
                  (n == 0) ? _GREEN_("ok") : _RED_("fail"));

    n = ht3_proto_selftest();
    fails += (n != 0);
    PrintAndLogEx(INFO, "%-58s ( %s )", "protocol frames vs C2Pwn (auth, select, cmd10, rd, wr)",
                  (n == 0) ? _GREEN_("ok") : _RED_("fail"));

    PrintAndLogEx(INFO, "---------------------------------------------------------------------");
    PrintAndLogEx((fails == 0) ? SUCCESS : FAILED, "Tests ( %s )", (fails == 0) ? _GREEN_("ok") : _RED_("fail"));
    PrintAndLogEx(NORMAL, "");
    return (fails == 0) ? PM3_SUCCESS : PM3_ESOFT;
}

// ---------------------------------------------------------------- command table

static command_t CommandTable[] = {
    {"help",        CmdHelp,                    AlwaysAvailable, "This help"},
    {"selftest",    CmdLFHitag3Selftest,        AlwaysAvailable, "Offline stream cipher self test"},
    {"view",        CmdLFHitag3View,            AlwaysAvailable, "Display content from tag dump file"},
    {"-----------", CmdHelp,                    IfPm3Hitag,      "----------- " _CYAN_("General") " -----------"},
    {"reader",      CmdLFHitag3Reader,          IfPm3Hitag,      "Act like a HITAG3 reader"},
    {"auth",        CmdLFHitag3Auth,            IfPm3Hitag,      "Test a key"},
    {"-----------", CmdHelp,                    IfPm3Hitag,      "---------- " _CYAN_("Operations") " ----------"},
    {"rdpg",        CmdLFHitag3Rdpg,            IfPm3Hitag,      "Read a word"},
    {"wrpg",        CmdLFHitag3Wrpg,            IfPm3Hitag,      "Write a word"},
    {"dump",        CmdLFHitag3Dump,            IfPm3Hitag,      "Dump to file"},
    { NULL, NULL, 0, NULL }
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFHitag3(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
