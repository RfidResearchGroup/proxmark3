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
// Hitag PRO protocol core.
//
// Everything here is above the RF layer and is checked bit-exact against the
// frames a reference reader produces (`lf hitag pro selftest`).  Byte and bit
// order: air order, first byte first, MSB first.
//-----------------------------------------------------------------------------

#include "hitagpro_core.h"

#include <string.h>
#include <mbedtls/aes.h>

// tx bits, rx bits, flags (0x08 append TX CRC, 0x10 seed RX CRC)
static const htpro_desc_t htpro_desc_tab[] = {
    [HTPRO_D_GET_UID]    = {  4, 40, 0x16 },
    [HTPRO_D_AUTH1]      = {104, 32, 0x06 },
    [HTPRO_D_SELECT]     = { 40, 16, 0x16 },
    [HTPRO_D_SELECT_CFG] = { 40,  8, 0x16 },
    [HTPRO_D_AUTH3]      = {  8,  0, 0x06 },
    [HTPRO_D_CMD17]      = { 16, 16, 0x16 },
    [HTPRO_D_AUTH2]      = { 32, 64, 0x06 },
    [HTPRO_D_READ]       = {  8, 40, 0x16 },
    [HTPRO_D_WRITE]      = { 48,  8, 0x0E },
    [HTPRO_D_CMD22]      = { 24,  8, 0x0E },
};

const htpro_desc_t *htpro_desc(uint8_t idx) {
    if (idx >= sizeof(htpro_desc_tab) / sizeof(htpro_desc_tab[0]) || htpro_desc_tab[idx].tx_bits == 0) {
        return NULL;
    }
    return &htpro_desc_tab[idx];
}

static inline uint8_t get_bit(const uint8_t *d, size_t i) {
    return (d[i >> 3] >> (7 - (i & 7))) & 1;
}

static inline void set_bit(uint8_t *d, size_t i, uint8_t v) {
    if (v) {
        d[i >> 3] |= (uint8_t)(0x80 >> (i & 7));
    } else {
        d[i >> 3] &= (uint8_t)~(0x80 >> (i & 7));
    }
}

uint8_t htpro_crc8(const uint8_t *data, size_t nbits, uint8_t init) {
    uint8_t c = init;
    for (size_t i = 0; i < nbits; i++) {
        const uint8_t fb = get_bit(data, i) ^ (c >> 7);
        c <<= 1;
        if (fb) {
            c ^= 0x07;
        }
    }
    return c;
}

int htpro_aes_encrypt(const uint8_t key[HTPRO_KEY_LEN], const uint8_t in[16], uint8_t out[16]) {
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int res = mbedtls_aes_setkey_enc(&aes, key, 128);
    if (res == 0) {
        res = mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in, out);
    }
    mbedtls_aes_free(&aes);
    return res;
}

void htpro_key_from_typed(const uint8_t typed[HTPRO_KEY_LEN], uint8_t key[HTPRO_KEY_LEN]) {
    uint8_t tmp[HTPRO_KEY_LEN];
    for (int i = 0; i < HTPRO_KEY_LEN; i++) {
        tmp[i] = typed[HTPRO_KEY_LEN - 1 - i];
    }
    memcpy(key, tmp, HTPRO_KEY_LEN);
}

static void frame_set(htpro_frame_t *f, const uint8_t *bytes, uint8_t nbytes) {
    memset(f, 0, sizeof(*f));
    memcpy(f->data, bytes, nbytes);
    f->nbits = nbytes * 8;
}

static void frame_append_crc(htpro_frame_t *f) {
    f->data[f->nbits / 8] = htpro_crc8(f->data, f->nbits, 0);
    f->nbits += 8;
}

void htpro_build_get_uid(htpro_frame_t *f) {
    memset(f, 0, sizeof(*f));
    f->data[0] = 0x30;      // 0011, left aligned
    f->nbits = 4;
}

void htpro_build_select(htpro_frame_t *f, const uint8_t uid[HTPRO_UID_LEN], uint8_t seg) {
    const uint8_t b[5] = { seg, uid[0], uid[1], uid[2], uid[3] };
    frame_set(f, b, sizeof(b));
}

void htpro_build_cmd17(htpro_frame_t *f, uint8_t seg, uint8_t blk, const uint8_t *ks) {
    uint8_t b[2] = { (uint8_t)(0xD8 | (seg & 7)), (uint8_t)(blk & 0x1F) };
    if (ks) {
        b[0] ^= ks[15];
        b[1] ^= ks[14];
    }
    frame_set(f, b, sizeof(b));
}

void htpro_build_read(htpro_frame_t *f, uint8_t page, const uint8_t *ks) {
    uint8_t b = page & 7;
    if (ks) {
        b ^= ks[15];
    }
    frame_set(f, &b, 1);
}

void htpro_build_write(htpro_frame_t *f, uint8_t page, const uint8_t data[HTPRO_PAGE_LEN], const uint8_t *ks) {
    // page is not masked, as in the reference
    uint8_t b[5] = { (uint8_t)(page | 0x80), data[0], data[1], data[2], data[3] };
    if (ks) {
        b[0] ^= ks[15];
        for (int j = 0; j < 4; j++) {
            b[1 + j] ^= ks[14 - j];
        }
    }
    frame_set(f, b, sizeof(b));
    frame_append_crc(f);    // over ciphertext
}

void htpro_build_cmd22(htpro_frame_t *f, uint8_t page, uint8_t byte, uint8_t val, const uint8_t *ks) {
    uint8_t b[2] = { (uint8_t)((byte << 3) | 0xA0 | page), val };
    if (ks) {
        b[0] ^= ks[15];
        b[1] ^= ks[14];
    }
    frame_set(f, b, sizeof(b));
    frame_append_crc(f);
}

void htpro_build_auth1(htpro_frame_t *f, const uint8_t uid[HTPRO_UID_LEN], const uint8_t rn[8]) {
    uint8_t b[13] = { 0xC0, uid[0], uid[1], uid[2], uid[3] };
    for (int i = 0; i < 8; i++) {
        b[5 + i] = rn[7 - i];   // r7 first
    }
    frame_set(f, b, sizeof(b));
}

void htpro_auth_block(uint8_t p[16], const uint8_t uid[HTPRO_UID_LEN], const uint8_t rn[8], const uint8_t tn[4]) {
    // P = r0..r7 | U3 U2 U1 U0 | T3 T2 T1 T0
    memcpy(p, rn, 8);
    for (int i = 0; i < 4; i++) {
        p[8 + i] = uid[3 - i];
        p[12 + i] = tn[3 - i];
    }
}

void htpro_build_auth2(htpro_frame_t *f, const uint8_t c[16]) {
    const uint8_t b[4] = { c[15], c[14], c[13], c[12] };
    frame_set(f, b, sizeof(b));
}

void htpro_build_auth3(htpro_frame_t *f, const uint8_t s1[16]) {
    const uint8_t b = s1[15] ^ 0xCC;
    frame_set(f, &b, 1);
}

int htpro_decode_raw(const uint8_t raw[HTPRO_RAW_LEN], uint8_t rx_bits, uint8_t *out) {
    const size_t nh = HTPRO_RAW_LEN * 8;
    size_t k;

    // 0->1 sync within the first four half-bits
    for (k = 0; k < 4; k++) {
        if (get_bit(raw, k) == 0 && get_bit(raw, k + 1) == 1) {
            break;
        }
    }
    if (k == 4) {
        return HTPRO_EDECODE;
    }

    // drop "01" plus one half-bit, then 1010 1010 must follow
    size_t i = k + 3;
    for (size_t j = 0; j < 8; j++) {
        if (get_bit(raw, i + j) != ((j & 1) ? 0 : 1)) {
            return HTPRO_EDECODE;
        }
    }
    i += 8;

    // valid pairs, at most 76; data bit = first half-bit ("10" = 1)
    size_t npairs = 0;
    while (npairs < 76 && i + 1 < nh && get_bit(raw, i) != get_bit(raw, i + 1)) {
        if (npairs < rx_bits) {
            set_bit(out, npairs, get_bit(raw, i));
        }
        npairs++;
        i += 2;
    }
    if (npairs < rx_bits) {
        return HTPRO_EDECODE;
    }
    return rx_bits;
}

void htpro_encode_raw(const uint8_t *data, uint8_t nbits, uint8_t raw[HTPRO_RAW_LEN]) {
    memset(raw, 0, HTPRO_RAW_LEN);
    size_t i = 0;
    // idle, then SOF 11111
    set_bit(raw, i++, 0);
    for (int j = 0; j < HTPRO_SOF_BITS; j++) {
        set_bit(raw, i++, 1);
        set_bit(raw, i++, 0);
    }
    for (size_t j = 0; j < nbits && i + 1 < HTPRO_RAW_LEN * 8; j++) {
        const uint8_t b = get_bit(data, j);
        set_bit(raw, i++, b);
        set_bit(raw, i++, b ^ 1);
    }
}

int htpro_samples_to_raw(const uint8_t *samples, uint16_t nsamples, uint8_t sof_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    memset(raw, 0, HTPRO_RAW_LEN);
    if (sof_bits == 0 || nsamples < 2 * sof_bits) {
        return HTPRO_EDECODE;
    }

    size_t o = 0;
    set_bit(raw, o++, 0);   // idle half-bit
    for (int j = 0; j < HTPRO_SOF_BITS; j++) {
        set_bit(raw, o++, 1);
        set_bit(raw, o++, 0);
    }
    // the device SOF is checked here, the vendor header above is synthetic
    for (size_t i = 0; i < 2u * sof_bits; i++) {
        if (get_bit(samples, i) != ((i & 1) ? 0 : 1)) {
            return HTPRO_EDECODE;
        }
    }
    for (size_t i = 2u * sof_bits; i < nsamples && o < HTPRO_RAW_LEN * 8; i++) {
        set_bit(raw, o++, get_bit(samples, i));
    }
    return HTPRO_OK;
}

uint8_t htpro_borland_rand8(uint32_t *seed) {
    *seed = *seed * 0x015A4E35u + 1;
    return (uint8_t)(((*seed >> 16) & 0x7FFF) & 0xFF);
}

void htpro_init(htpro_ctx_t *ctx, htpro_xfer_fn xfer, void *xfer_ctx, htpro_rand_fn rnd, void *rnd_ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->xfer = xfer;
    ctx->xfer_ctx = xfer_ctx;
    ctx->rnd = rnd;
    ctx->rnd_ctx = rnd_ctx;
}

void htpro_reset(htpro_ctx_t *ctx) {
    ctx->session = false;
}

static void ks_next(htpro_ctx_t *ctx) {
    uint8_t t[16];
    htpro_aes_encrypt(ctx->key, ctx->ks, t);
    memcpy(ctx->ks, t, 16);
}

// exchange + decode; rx gets rx_bits bits in air order
static int xchg(htpro_ctx_t *ctx, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t *rx) {
    uint8_t raw[HTPRO_RAW_LEN] = {0};
    if (ctx->xfer(ctx->xfer_ctx, tx, rx_bits, raw) < 0) {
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

// reply = data | CRC8(request bits | data bits)
static bool crc_chained_ok(const htpro_frame_t *tx, const uint8_t *rx, uint8_t rx_bits) {
    const uint8_t seed = htpro_crc8(tx->data, tx->nbits, 0);
    const uint8_t c = htpro_crc8(rx, rx_bits - 8, seed);
    return c == rx[(rx_bits / 8) - 1];
}

int htpro_get_uid(htpro_ctx_t *ctx, uint8_t uid[HTPRO_UID_LEN]) {
    htpro_frame_t f;
    uint8_t rx[5];
    ctx->session = false;
    htpro_build_get_uid(&f);
    int res = xchg(ctx, &f, 40, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    if (crc_chained_ok(&f, rx, 40) == false) {
        return HTPRO_ECRC;
    }
    memcpy(ctx->uid, rx, HTPRO_UID_LEN);
    ctx->have_uid = true;
    if (uid) {
        memcpy(uid, rx, HTPRO_UID_LEN);
    }
    return HTPRO_OK;
}

int htpro_select(htpro_ctx_t *ctx, uint8_t seg) {
    if (ctx->have_uid == false) {
        return HTPRO_ESTATE;
    }
    if (seg != HTPRO_SEG_CFG && seg >= HTPRO_SEGMENTS) {
        return HTPRO_EARG;
    }

    // never encrypted
    htpro_frame_t f;
    uint8_t rx[2] = {0};
    const uint8_t rx_bits = (seg == HTPRO_SEG_CFG) ? 8 : 16;
    htpro_build_select(&f, ctx->uid, seg);
    int res = xchg(ctx, &f, rx_bits, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    if (crc_chained_ok(&f, rx, rx_bits) == false) {
        return HTPRO_ECRC;
    }
    if (rx_bits == 16) {
        ctx->last_xy = rx[0];
    }
    return HTPRO_OK;
}

int htpro_cmd17(htpro_ctx_t *ctx, uint8_t seg, uint8_t blk) {
    if (seg >= HTPRO_SEGMENTS || blk >= HTPRO_BLOCKS) {
        return HTPRO_EARG;
    }
    htpro_frame_t f;
    uint8_t rx[2];
    htpro_build_cmd17(&f, seg, blk, ctx->session ? ctx->ks : NULL);
    int res = xchg(ctx, &f, 16, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    if (crc_chained_ok(&f, rx, 16) == false) {
        return HTPRO_ECRC;
    }
    ctx->last_xy = rx[0];
    if (ctx->session) {
        ctx->last_xy ^= ctx->ks[13];
        ks_next(ctx);
    }
    return HTPRO_OK;
}

int htpro_read(htpro_ctx_t *ctx, uint8_t page, uint8_t data[HTPRO_PAGE_LEN]) {
    if (page >= HTPRO_BLOCK_PAGES) {
        return HTPRO_EARG;
    }
    htpro_frame_t f;
    uint8_t rx[5];
    htpro_build_read(&f, page, ctx->session ? ctx->ks : NULL);
    int res = xchg(ctx, &f, 40, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    // CRC over ciphertext, decrypt after the check
    if (crc_chained_ok(&f, rx, 40) == false) {
        return HTPRO_ECRC;
    }
    if (ctx->session) {
        for (int j = 0; j < 4; j++) {
            rx[j] ^= ctx->ks[14 - j];
        }
        ks_next(ctx);
    }
    memcpy(data, rx, HTPRO_PAGE_LEN);
    return HTPRO_OK;
}

int htpro_write(htpro_ctx_t *ctx, uint8_t page, const uint8_t data[HTPRO_PAGE_LEN]) {
    if (page > 0x7F) {
        return HTPRO_EARG;
    }
    htpro_frame_t f;
    uint8_t rx[1] = { 0xFF };
    ctx->ack = 0xFF;
    htpro_build_write(&f, page, data, ctx->session ? ctx->ks : NULL);
    int res = xchg(ctx, &f, 8, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    // ACK: no CRC, not encrypted
    ctx->ack = rx[0];
    // the vendor reader does not advance here, C2Pwn/hitag3 does
    if (ctx->session) {
        ks_next(ctx);
    }
    return (rx[0] == 0x00) ? HTPRO_OK : HTPRO_ENAK;
}

int htpro_cmd22(htpro_ctx_t *ctx, uint8_t page, uint8_t byte, uint8_t val) {
    if (page > 7 || byte > 3) {
        return HTPRO_EARG;
    }
    htpro_frame_t f;
    uint8_t rx[1] = { 0xFF };
    ctx->ack = 0xFF;
    htpro_build_cmd22(&f, page, byte, val, ctx->session ? ctx->ks : NULL);
    int res = xchg(ctx, &f, 8, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    ctx->ack = rx[0];
    if (rx[0] != 0x00) {
        return HTPRO_ENAK;
    }
    if (ctx->session) {
        ks_next(ctx);
    }
    return HTPRO_OK;
}

int htpro_auth(htpro_ctx_t *ctx, const uint8_t key[HTPRO_KEY_LEN]) {
    if (ctx->have_uid == false || ctx->rnd == NULL) {
        return HTPRO_ESTATE;
    }

    memcpy(ctx->key, key, HTPRO_KEY_LEN);
    ctx->have_key = true;
    ctx->session = false;

    htpro_frame_t f;
    uint8_t rx[8];

    // step 1: C0 | UID | r7..r0  ->  T0..T3
    ctx->rnd(ctx->rnd_ctx, ctx->rn, 8);
    htpro_build_auth1(&f, ctx->uid, ctx->rn);
    if (xchg(ctx, &f, 32, rx) != HTPRO_OK) {
        return HTPRO_AUTH_NOTAG;
    }
    memcpy(ctx->tn, rx, 4);

    htpro_auth_block(ctx->p, ctx->uid, ctx->rn, ctx->tn);
    htpro_aes_encrypt(ctx->key, ctx->p, ctx->c);

    // step 2: C15..C12  ->  C11..C4 ^ C0
    htpro_build_auth2(&f, ctx->c);
    if (xchg(ctx, &f, 64, rx) != HTPRO_OK) {
        return HTPRO_AUTH_NOSTEP2;
    }
    for (int j = 0; j < 8; j++) {
        if (rx[j] != (ctx->c[11 - j] ^ 0xC0)) {
            return HTPRO_AUTH_MISMATCH;
        }
    }

    // step 3: session start byte, answer ignored
    htpro_aes_encrypt(ctx->key, ctx->c, ctx->s1);
    htpro_build_auth3(&f, ctx->s1);
    (void)xchg(ctx, &f, 0, NULL);

    htpro_aes_encrypt(ctx->key, ctx->s1, ctx->ks);
    ctx->session = true;
    return HTPRO_AUTH_OK;
}

const char *htpro_chip_str(uint8_t uid3) {
    switch (uid3 & 0xF0) {
        case 0x10:
            return "PCF7939P";
        case 0x20:
            return "PCF7945P";
        case 0x30:
        case 0x40:
            return "PCF7953PTT";
        case 0x60:
            return "PCF7953V";
        case 0xA0:
        case 0xC0:
            return "NCF2960V";
        case 0xB0:
            return "NCF2951V / NCF2952V";
        case 0xD0:
            return "NCF2971V / NCF2972V";
        case 0xE0:
            return "NCF29A1V";
        default:
            return "unknown";
    }
}

const char *htpro_access_str(uint8_t mode) {
    static const char *s[] = { "Denied", "Plain", "Ciphered", "Plain+Ciph" };
    return s[mode & 3];
}

const char *htpro_err_str(int res) {
    switch (res) {
        case HTPRO_OK:
            return "ok";
        case HTPRO_ENORESP:
            return "no answer";
        case HTPRO_EDECODE:
            return "answer did not decode";
        case HTPRO_ECRC:
            return "CRC error";
        case HTPRO_ENAK:
            return "NAK";
        case HTPRO_EARG:
            return "invalid argument";
        case HTPRO_ESTATE:
            return "no UID or key";
        default:
            return "unknown error";
    }
}

const char *htpro_auth_str(int rc) {
    switch (rc) {
        case HTPRO_AUTH_OK:
            return "OK, key correct";
        case HTPRO_AUTH_NOTAG:
            return "no answer to step 1";
        case HTPRO_AUTH_NOSTEP2:
            return "no answer to step 2 (wrong key if the tag stays silent)";
        case HTPRO_AUTH_MISMATCH:
            return "step 2 answer mismatch (wrong key)";
        default:
            return htpro_err_str(rc);
    }
}
