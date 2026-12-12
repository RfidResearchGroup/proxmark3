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
// Low frequency HITAG AES (ID51) support
//
// Protocol core is in hitagaes_core.c, verified offline via `lf hitag aes selftest`.
// Derived from the C2Pwn/hitag3 library (@C2Pwn).
//-----------------------------------------------------------------------------
#include "cmdlfhitagaes.h"

#include <ctype.h>
#include <string.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>

#include "cliparser.h"
#include "cmdlfhitag3.h"    // hitag3_view_file, same layout
#include "cmdparser.h"      // command_t
#include "commonutil.h"
#include "comms.h"
#include "fileutils.h"
#include "hitag.h"
#include "hitagaes_core.h"
#include "hitagpro_core.h"  // htpro_live transport, chip_str, samples_to_raw
#include "pm3_cmd.h"
#include "ui.h"
#include "util.h"

static int CmdHelp(const char *Cmd);

// reuse the Hitag PRO RF timing; HITAG AES uses the same LF modulation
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
} htaes_live_t;

static int htaes_send(htaes_live_t *l, uint8_t flags, const htpro_frame_t *tx, PacketResponseNG *resp) {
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

static int htaes_live_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    htaes_live_t *l = (htaes_live_t *)c;
    PacketResponseNG resp;

    if (l->verbose) {
        PrintAndLogEx(INFO, "   TX %2u bits: %s", tx->nbits, sprint_hex_inrow(tx->data, (tx->nbits + 7) / 8));
    }

    l->have_samples = false;
    if (htaes_send(l, rx_bits ? HTPRO_XF_LISTEN : 0, tx, &resp) != PM3_SUCCESS) {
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

static void htaes_rand(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    const char *pers = "lf hitag aes";
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const uint8_t *)pers, strlen(pers)) != 0 ||
            mbedtls_ctr_drbg_random(&drbg, out, n) != 0) {
        for (size_t i = 0; i < n; i++) {
            out[i] = rand() & 0xFF;
        }
    }
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
}

static void htaes_begin(htaes_ctx_t *ctx, htaes_live_t *l, bool verbose) {
    memset(l, 0, sizeof(*l));
    l->verbose = verbose;
    l->sof = s_sof_cfg ? s_sof_cfg : (s_sof_found ? s_sof_found : HTPRO_SOF_BITS);
    htaes_init(ctx, htaes_live_xfer, l, htaes_rand, NULL);
}

static void htaes_end(htaes_live_t *l) {
    if (l->field_on) {
        PacketResponseNG resp;
        htaes_send(l, HTPRO_XF_FIELD_OFF, NULL, &resp);
    }
}

static int htaes_live_uid(htaes_ctx_t *ctx, htaes_live_t *l) {
    int res = HTPRO_ENORESP;
    for (int i = 0; i < 3; i++) {
        res = htaes_get_uid(ctx, NULL);
        if (res == HTPRO_OK) {
            return res;
        }
    }
    PrintAndLogEx(FAILED, "GET_UID failed, %s", htpro_err_str(res));
    return res;
}

static int htaes_live_auth(htaes_ctx_t *ctx, const uint8_t key[HTAES_KEY_LEN], bool verbose) {
    int rc = htaes_auth(ctx, key);
    if (verbose) {
        PrintAndLogEx(INFO, "auth state..... %s", sprint_hex_inrow(ctx->state, HTAES_STATE_LEN));
    }
    if (rc != HTAES_AUTH_OK) {
        PrintAndLogEx(FAILED, "AUTH rc %d, %s", rc, htaes_auth_str(rc));
    }
    return rc;
}

static int htaes_res2pm3(int res) {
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

#define HTAES_KEY_HELP "AES key, 32 hex digits"

static int htaes_get_key(CLIParserContext *ctx, int kidx, int fidx, uint8_t key[HTAES_KEY_LEN], bool *have) {
    uint8_t buf[HTAES_KEY_LEN] = {0};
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
        if (dlen == HTAES_KEY_LEN) {
            memcpy(buf, data, HTAES_KEY_LEN);
            klen = HTAES_KEY_LEN;
        } else {
            char hex[33] = {0};
            int n = 0;
            for (size_t i = 0; i < dlen && n < 32; i++) {
                if (isxdigit(data[i])) {
                    hex[n++] = data[i];
                }
            }
            if (n == 32) {
                param_gethex_to_eol(hex, 0, buf, sizeof(buf), &klen);
            }
        }
        free(data);
        if (klen != HTAES_KEY_LEN) {
            PrintAndLogEx(WARNING, "key file must hold 16 bytes or 32 hex digits");
            return PM3_EINVARG;
        }
    }

    if (klen == 0) {
        return PM3_SUCCESS;
    }
    if (klen != HTAES_KEY_LEN) {
        PrintAndLogEx(WARNING, "key must be 16 bytes (32 hex digits), got %d", klen);
        return PM3_EINVARG;
    }
    memcpy(key, buf, HTAES_KEY_LEN);
    *have = true;
    return PM3_SUCCESS;
}

// ---------------------------------------------------------------- commands

static int CmdLFHitagAesReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes reader",
                  "Act like a HITAG AES reader (GET_UID, 0xF0 5 bits).",
                  "lf hitag aes reader\n"
                  "lf hitag aes reader -v");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose, show raw samples"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    htaes_ctx_t ha;
    htaes_live_t l;
    htaes_begin(&ha, &l, verbose);
    int res = htaes_live_uid(&ha, &l);
    htaes_end(&l);
    if (res != HTPRO_OK) {
        return htaes_res2pm3(res);
    }

    PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(ha.uid, HTPRO_UID_LEN));
    PrintAndLogEx(SUCCESS, "Chip... %s (type nibble 0x%02X)", htpro_chip_str(ha.uid[3]), ha.uid[3] & 0xF0);
    return PM3_SUCCESS;
}

// lf search probe, quiet.  No CRC on GET_UID: two power-ups must agree, all 00 / FF is a square wave
int read_htaes_uid(uint8_t *uid) {
    uint8_t first[HTPRO_UID_LEN] = {0};
    for (int n = 0; n < 2; n++) {
        htaes_ctx_t ha;
        htaes_live_t l;
        htaes_begin(&ha, &l, false);
        int res = HTPRO_ENORESP;
        for (int i = 0; i < 3 && res != HTPRO_OK; i++) {
            res = htaes_get_uid(&ha, uid);
        }
        htaes_end(&l);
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

static int CmdLFHitagAesAuth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes auth",
                  "Test an AES key: GET_UID + AUTH, nothing is read.\n"
                  "Key: " HTAES_KEY_HELP ".\n"
                  "rc 0 = key correct, 2 = no answer to step 2, 3 = step 2 mismatch.",
                  "lf hitag aes auth -k 00112233445566778899AABBCCDDEEFF\n"
                  "lf hitag aes auth --kf mykey.bin -v");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", HTAES_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file, 16 bytes or 32 hex digits"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    uint8_t key[HTAES_KEY_LEN];
    bool have_key = false;
    int res = htaes_get_key(ctx, 1, 2, key, &have_key);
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
        PrintAndLogEx(INFO, "AES key........ %s", sprint_hex_inrow(key, HTAES_KEY_LEN));
    }

    htaes_ctx_t ha;
    htaes_live_t l;
    htaes_begin(&ha, &l, verbose);
    res = htaes_live_uid(&ha, &l);
    int rc = -1;
    if (res == HTPRO_OK) {
        rc = htaes_live_auth(&ha, key, verbose);
    }
    htaes_end(&l);

    if (res != HTPRO_OK) {
        return htaes_res2pm3(res);
    }
    PrintAndLogEx(SUCCESS, "UID %s, AUTH rc %d: %s", sprint_hex_inrow(ha.uid, HTPRO_UID_LEN), rc,
                  (rc == HTAES_AUTH_OK) ? _GREEN_("OK, key correct") : _RED_("key not accepted"));
    return (rc == HTAES_AUTH_OK) ? PM3_SUCCESS : PM3_ESOFT;
}

static int CmdLFHitagAesRdpg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes rdpg",
                  "Read one 4-byte word: select the segment, then the group, then read the word.\n"
                  "Without a key the read is plain (select + group + read); with a key it authenticates first.\n"
                  "Key: " HTAES_KEY_HELP ".",
                  "lf hitag aes rdpg -s 0 -w 0\n"
                  "lf hitag aes rdpg -s 1 -g 2 -w 3 -k 00112233445566778899AABBCCDDEEFF");
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s", "seg", "<0-7>", "segment"),
        arg_int0("g", "grp", "<0-14>", "group in segment, default 0"),
        arg_int1("w", "word", "<0-7>", "word in group"),
        arg_str0("k", "key", "<hex>", HTAES_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int seg = arg_get_int_def(ctx, 1, -1);
    int grp = arg_get_int_def(ctx, 2, 0);
    int word = arg_get_int_def(ctx, 3, -1);
    uint8_t key[HTAES_KEY_LEN];
    bool have_key = false;
    int res = htaes_get_key(ctx, 4, 5, key, &have_key);
    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (seg < 0 || seg >= HTAES_SEGMENTS || grp < 0 || grp >= HTAES_GROUPS || word < 0 || word > 7) {
        PrintAndLogEx(WARNING, "segment 0..7, group 0..14, word 0..7");
        return PM3_EINVARG;
    }

    htaes_ctx_t ha;
    htaes_live_t l;
    uint8_t d[HTPRO_PAGE_LEN] = {0};
    htaes_begin(&ha, &l, verbose);
    res = htaes_live_uid(&ha, &l);
    if (res == HTPRO_OK && have_key) {
        int rc = htaes_live_auth(&ha, key, verbose);
        if (rc != HTAES_AUTH_OK) {
            htaes_end(&l);
            return PM3_ESOFT;
        }
    }

    if (res == HTPRO_OK) {
        res = htaes_select(&ha, seg);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "SELECT(%d) failed, %s", seg, htpro_err_str(res));
        }
    }

    if (res == HTPRO_OK) {
        // status ignored, as in C2Pwn/hitag3
        (void)htaes_command10(&ha, grp);
        res = htaes_read(&ha, word, d);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "READ word %d failed, %s", word, htpro_err_str(res));
        }
    }
    htaes_end(&l);

    if (res == HTPRO_OK) {
        PrintAndLogEx(SUCCESS, "seg %d grp %d word %d: " _GREEN_("%s") " | %s",
                      seg, grp, word, sprint_hex(d, HTPRO_PAGE_LEN), sprint_ascii(d, HTPRO_PAGE_LEN));
    }
    return htaes_res2pm3(res);
}

static int CmdLFHitagAesWrpg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes wrpg",
                  "Write one 4-byte word: select the segment, then the group, then write the word.\n"
                  "Writing segment 0 (key / config) needs --force.\n"
                  "Key: " HTAES_KEY_HELP ".",
                  "lf hitag aes wrpg -s 1 -g 2 -w 3 -d 11223344 -k 00112233445566778899AABBCCDDEEFF");
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s", "seg", "<0-7>", "segment"),
        arg_int0("g", "grp", "<0-14>", "group in segment, default 0"),
        arg_int1("w", "word", "<0-7>", "word in group"),
        arg_str1("d", "data", "<hex>", "4 bytes"),
        arg_str0("k", "key", "<hex>", HTAES_KEY_HELP),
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
    uint8_t key[HTAES_KEY_LEN];
    bool have_key = false;
    if (res == 0) {
        res = htaes_get_key(ctx, 5, 6, key, &have_key);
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
    if (seg < 0 || seg >= HTAES_SEGMENTS || grp < 0 || grp >= HTAES_GROUPS || word < 0 || word > 7) {
        PrintAndLogEx(WARNING, "segment 0..7, group 0..14, word 0..7");
        return PM3_EINVARG;
    }

    if (seg == 0) {
        PrintAndLogEx(WARNING, "Segment 0 holds the AES key and configuration; a wrong write can lock the tag");
        if (force == false) {
            PrintAndLogEx(WARNING, "Not written. Add " _YELLOW_("--force") " to confirm");
            return PM3_EINVARG;
        }
    }

    htaes_ctx_t ha;
    htaes_live_t l;
    htaes_begin(&ha, &l, verbose);
    res = htaes_live_uid(&ha, &l);
    if (res == HTPRO_OK && have_key) {
        int rc = htaes_live_auth(&ha, key, verbose);
        if (rc != HTAES_AUTH_OK) {
            htaes_end(&l);
            return PM3_ESOFT;
        }
    }

    if (res == HTPRO_OK) {
        res = htaes_select(&ha, seg);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, "SELECT(%d) failed, %s", seg, htpro_err_str(res));
        }
    }

    if (res == HTPRO_OK) {
        // status ignored, as in C2Pwn/hitag3
        (void)htaes_command10(&ha, grp);
        res = htaes_write(&ha, word, data);
    }
    htaes_end(&l);

    if (res == HTPRO_OK) {
        PrintAndLogEx(SUCCESS, "write ( " _GREEN_("ok") " )");
    } else {
        PrintAndLogEx(FAILED, "write ( " _RED_("fail") " ), %s", htpro_err_str(res));
    }
    return htaes_res2pm3(res);
}

// key and unread words of the dump, parked here for the json callback
static uint8_t s_htaes_unread[HITAG3_SEGMENTS][HITAG3_GROUPS][HITAG3_GROUP_WORDS];
static int s_htaes_groups = 0;
static uint8_t s_htaes_key[HTAES_KEY_LEN];
static bool s_htaes_have_key = false;

static void htaes_json_callback(json_t *root) {
    hitag3_json_extra(root, s_htaes_have_key ? s_htaes_key : NULL, sizeof(s_htaes_key), &s_htaes_unread[0][0][0], s_htaes_groups);
}

static int CmdLFHitagAesDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes dump",
                  "Read all segments and save to file.\n"
                  "Without a key only plain-readable segments are read.\n"
                  "With a key it authenticates before each segment and reads in session.\n"
                  "Saves .bin: UID (4), then per segment its groups in order, 32 bytes each.\n"
                  "Saves .json: Card.UID, Card.Key (as -k, null without a key), then segments / groups / words;\n"
                  "words not read are null.\n"
                  "Key: " HTAES_KEY_HELP ".",
                  "lf hitag aes dump\n"
                  "lf hitag aes dump -k 00112233445566778899AABBCCDDEEFF -f mytag");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", HTAES_KEY_HELP),
        arg_str0(NULL, "kf", "<fn>", "key file"),
        arg_str0("f", "file", "<fn>", "save filename"),
        arg_int0(NULL, "groups", "<1-15>", "groups to read per segment, default 1"),
        arg_lit0("v", "verbose", "verbose"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint8_t key[HTAES_KEY_LEN];
    bool have_key = false;
    int res = htaes_get_key(ctx, 1, 2, key, &have_key);
    char fn[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 3), (uint8_t *)fn, FILE_PATH_SIZE, &fnlen);
    int groups = arg_get_int_def(ctx, 4, 1);
    bool verbose = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (res != PM3_SUCCESS) {
        return res;
    }
    if (groups < 1 || groups > HTAES_GROUPS) {
        PrintAndLogEx(WARNING, "groups 1..15");
        return PM3_EINVARG;
    }

    // 8 segments x 15 groups x 8 words x 4 bytes max
    uint8_t dump[4 + HTAES_SEGMENTS * HTAES_GROUPS * 8 * HTPRO_PAGE_LEN];
    memset(dump, 0, sizeof(dump));
    memset(s_htaes_unread, 1, sizeof(s_htaes_unread));
    s_htaes_groups = groups;
    s_htaes_have_key = have_key;
    if (have_key) {
        memcpy(s_htaes_key, key, sizeof(s_htaes_key));
    }

    htaes_ctx_t ha;
    htaes_live_t l;
    htaes_begin(&ha, &l, verbose);
    res = htaes_live_uid(&ha, &l);
    if (res != HTPRO_OK) {
        htaes_end(&l);
        return htaes_res2pm3(res);
    }
    memcpy(dump, ha.uid, HTPRO_UID_LEN);

    PrintAndLogEx(SUCCESS, "UID.... " _GREEN_("%s"), sprint_hex_inrow(ha.uid, HTPRO_UID_LEN));

    if (have_key) {
        int rc = htaes_live_auth(&ha, key, verbose);
        if (rc != HTAES_AUTH_OK) {
            htaes_end(&l);
            return PM3_ESOFT;
        }
    }

    int nread = 0, nfail = 0;
    for (int s = 0; s < HTAES_SEGMENTS; s++) {

        if (kbd_enter_pressed()) {
            PrintAndLogEx(WARNING, "aborted via keyboard");
            break;
        }

        // fresh GET_UID + AUTH per segment, as C2Pwn/hitag3 does
        if (have_key && s > 0) {
            if (htaes_live_uid(&ha, &l) != HTPRO_OK || htaes_live_auth(&ha, key, verbose) != HTAES_AUTH_OK) {
                nfail += 8 * groups;
                continue;
            }
        }

        res = htaes_select(&ha, s);
        if (res != HTPRO_OK) {
            PrintAndLogEx(FAILED, " seg %d SELECT failed, %s", s, htpro_err_str(res));
            nfail += 8 * groups;
            continue;
        }

        for (int g = 0; g < groups; g++) {
            // status ignored, as in C2Pwn/hitag3
            (void)htaes_command10(&ha, g);
            size_t off = 4 + (s * groups + g) * 8 * HTPRO_PAGE_LEN;
            for (int w = 0; w < 8; w++) {
                res = htaes_read(&ha, w, dump + off + w * HTPRO_PAGE_LEN);
                if (res == HTPRO_OK) {
                    s_htaes_unread[s][g][w] = 0;
                    nread++;
                } else {
                    nfail++;
                }
            }
            PrintAndLogEx(SUCCESS, " seg %d grp %2d | %s", s, g, sprint_hex_inrow(dump + off, 32));
        }
    }
    htaes_end(&l);

    PrintAndLogEx(INFO, "words read %d, failed %d", nread, nfail);

    if (fnlen < 1) {
        char *fptr = fn;
        fptr += snprintf(fptr, sizeof(fn), "lf-htaes-");
        FillFileNameByUID(fptr, ha.uid, "-dump", HTPRO_UID_LEN);
    }
    res = pm3_save_dump_cb(fn, dump, 4 + HTAES_SEGMENTS * groups * 8 * HTPRO_PAGE_LEN, jsfHitagAes, htaes_json_callback);
    return res;
}

// ---------------------------------------------------------------- selftest

static int CmdLFHitagAesSelftest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes selftest",
                  "Offline self test of the HITAG AES (ID51) protocol core:\n"
                  "reversed-byte AES-128, 10-bit command encoding, authentication\n"
                  "state machine and session XOR.  No device needed.",
                  "lf hitag aes selftest");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    int fails = 0;

    PrintAndLogEx(INFO, "======== " _CYAN_("HITAG AES self test") " ==================================");

    int n = htaes_selftest();
    fails += (n != 0);
    PrintAndLogEx(INFO, "%-58s ( %s )", "AES transform, command encoding, protocol vs C2Pwn",
                  (n == 0) ? _GREEN_("ok") : _RED_("fail"));

    PrintAndLogEx(INFO, "---------------------------------------------------------------------");
    PrintAndLogEx((fails == 0) ? SUCCESS : FAILED, "Tests ( %s )", (fails == 0) ? _GREEN_("ok") : _RED_("fail"));
    PrintAndLogEx(NORMAL, "");
    return (fails == 0) ? PM3_SUCCESS : PM3_ESOFT;
}

static int CmdLFHitagAesView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes view",
                  "Print a HITAG AES dump file (.bin or .json), as saved by `lf hitag aes dump`.\n"
                  "Words the dump could not read are shown as --------, json only.",
                  "lf hitag aes view -f lf-htaes-01020304-dump.json");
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
    return hitag3_view_file(fn, "hitagaes");
}

// ---------------------------------------------------------------- command table

static command_t CommandTable[] = {
    {"help",        CmdHelp,                    AlwaysAvailable, "This help"},
    {"selftest",    CmdLFHitagAesSelftest,      AlwaysAvailable, "Offline protocol self test"},
    {"view",        CmdLFHitagAesView,          AlwaysAvailable, "Display content from tag dump file"},
    {"-----------", CmdHelp,                    IfPm3Hitag,      "----------- " _CYAN_("General") " -----------"},
    {"reader",      CmdLFHitagAesReader,        IfPm3Hitag,      "Act like a HITAG AES reader"},
    {"auth",        CmdLFHitagAesAuth,          IfPm3Hitag,      "Test an AES key"},
    {"-----------", CmdHelp,                    IfPm3Hitag,      "---------- " _CYAN_("Operations") " ----------"},
    {"rdpg",        CmdLFHitagAesRdpg,          IfPm3Hitag,      "Read a word"},
    {"wrpg",        CmdLFHitagAesWrpg,          IfPm3Hitag,      "Write a word"},
    {"dump",        CmdLFHitagAesDump,          IfPm3Hitag,      "Dump to file"},
    { NULL, NULL, 0, NULL }
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFHitagAes(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
