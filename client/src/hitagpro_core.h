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
// Hitag PRO protocol core: frames, CRC-8, reply decoding, AES-128
// authentication and the AES-OFB session.  No device or UI dependencies,
// so it builds into the client and into the host test alike.
//-----------------------------------------------------------------------------

#ifndef HITAGPRO_CORE_H__
#define HITAGPRO_CORE_H__

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define HTPRO_UID_LEN       4
#define HTPRO_KEY_LEN       16
#define HTPRO_PAGE_LEN      4
#define HTPRO_RAW_LEN       20      // reply as 160 half-bit samples
#define HTPRO_FRAME_MAX     16
#define HTPRO_SEGMENTS      8
#define HTPRO_BLOCKS        32
#define HTPRO_BLOCK_PAGES   8
#define HTPRO_CFG_PAGES     5
#define HTPRO_SEG_CFG       0xFF    // SELECT argument for the configuration area
#define HTPRO_SOF_BITS      5       // SOF length the vendor decoder implies

// descriptor indices, as in the vendor table
#define HTPRO_D_GET_UID     0x0A
#define HTPRO_D_AUTH1       0x0B
#define HTPRO_D_SELECT      0x0C
#define HTPRO_D_SELECT_CFG  0x0D
#define HTPRO_D_AUTH3       0x10
#define HTPRO_D_CMD17       0x11
#define HTPRO_D_AUTH2       0x12
#define HTPRO_D_READ        0x13
#define HTPRO_D_WRITE       0x14
#define HTPRO_D_CMD22       0x16

// core return codes
#define HTPRO_OK            0
#define HTPRO_ENORESP       -1      // no answer
#define HTPRO_EDECODE       -2      // reply did not decode
#define HTPRO_ECRC          -3
#define HTPRO_ENAK          -4      // ACK byte != 0x00
#define HTPRO_EARG          -5
#define HTPRO_ESTATE        -6      // no UID / no key

// AES_AUTH return codes, as the vendor defines them
#define HTPRO_AUTH_OK       0
#define HTPRO_AUTH_NOTAG    1       // no or bad answer to step 1
#define HTPRO_AUTH_NOSTEP2  2       // no or bad answer to step 2
#define HTPRO_AUTH_MISMATCH 3       // step 2 answer wrong

typedef struct {
    uint8_t tx_bits;
    uint8_t rx_bits;
    uint8_t flags;
} htpro_desc_t;

typedef struct {
    uint8_t data[HTPRO_FRAME_MAX];  // air order, MSB first, zero padded
    uint8_t nbits;
} htpro_frame_t;

// One air exchange.  Fill raw with the 20-byte half-bit reply (vendor format)
// and return 0, or return < 0 for no answer.  rx_bits == 0: answer ignored.
typedef int (*htpro_xfer_fn)(void *ctx, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]);
typedef void (*htpro_rand_fn)(void *ctx, uint8_t *out, size_t n);

typedef struct {
    htpro_xfer_fn xfer;
    void *xfer_ctx;
    htpro_rand_fn rnd;
    void *rnd_ctx;

    uint8_t uid[HTPRO_UID_LEN];
    bool have_uid;
    uint8_t key[HTPRO_KEY_LEN];
    bool have_key;
    uint8_t ks[16];                 // current keystream block
    bool session;

    uint8_t last_xy;                // SELECT / CMD17 reply byte
    uint8_t ack;                    // last WRITE / CMD22 ACK byte

    // last authentication, for display and tests
    uint8_t rn[8];                  // reader nonce, rand() order r0..r7
    uint8_t tn[4];                  // tag nonce, air order
    uint8_t p[16];
    uint8_t c[16];
    uint8_t s1[16];
} htpro_ctx_t;

const htpro_desc_t *htpro_desc(uint8_t idx);

// CRC-8, poly 0x07, MSB first, no reflection, no final XOR; data bits MSB first
uint8_t htpro_crc8(const uint8_t *data, size_t nbits, uint8_t init);

// AES-128 single block, K used as-is
int htpro_aes_encrypt(const uint8_t key[HTPRO_KEY_LEN], const uint8_t in[16], uint8_t out[16]);

// 32 typed hex digits (Edit0..Edit3) to the AES key: byte reversal
void htpro_key_from_typed(const uint8_t typed[HTPRO_KEY_LEN], uint8_t key[HTPRO_KEY_LEN]);

// frame builders, ks == NULL for plain mode
void htpro_build_get_uid(htpro_frame_t *f);
void htpro_build_select(htpro_frame_t *f, const uint8_t uid[HTPRO_UID_LEN], uint8_t seg);
void htpro_build_cmd17(htpro_frame_t *f, uint8_t seg, uint8_t blk, const uint8_t *ks);
void htpro_build_read(htpro_frame_t *f, uint8_t page, const uint8_t *ks);
void htpro_build_write(htpro_frame_t *f, uint8_t page, const uint8_t data[HTPRO_PAGE_LEN], const uint8_t *ks);
void htpro_build_cmd22(htpro_frame_t *f, uint8_t page, uint8_t byte, uint8_t val, const uint8_t *ks);
void htpro_build_auth1(htpro_frame_t *f, const uint8_t uid[HTPRO_UID_LEN], const uint8_t rn[8]);
void htpro_auth_block(uint8_t p[16], const uint8_t uid[HTPRO_UID_LEN], const uint8_t rn[8], const uint8_t tn[4]);
void htpro_build_auth2(htpro_frame_t *f, const uint8_t c[16]);
void htpro_build_auth3(htpro_frame_t *f, const uint8_t s1[16]);

// vendor reply decoder: 160 half-bits -> rx_bits data bits (air order bytes).
// Returns rx_bits, or HTPRO_EDECODE.
int htpro_decode_raw(const uint8_t raw[HTPRO_RAW_LEN], uint8_t rx_bits, uint8_t *out);
// inverse, for simulators: idle half-bit, 5 SOF '1', data, zero fill
void htpro_encode_raw(const uint8_t *data, uint8_t nbits, uint8_t raw[HTPRO_RAW_LEN]);
// device half-bit samples (sample 0 = first SOF half-bit) to vendor format,
// re-framed so a sof_bits SOF looks like the vendor's five
int htpro_samples_to_raw(const uint8_t *samples, uint16_t nsamples, uint8_t sof_bits, uint8_t raw[HTPRO_RAW_LEN]);

// Borland C rand(), for reproducing the vendor's nonces in tests
uint8_t htpro_borland_rand8(uint32_t *seed);

void htpro_init(htpro_ctx_t *ctx, htpro_xfer_fn xfer, void *xfer_ctx, htpro_rand_fn rnd, void *rnd_ctx);
void htpro_reset(htpro_ctx_t *ctx);
int htpro_get_uid(htpro_ctx_t *ctx, uint8_t uid[HTPRO_UID_LEN]);
int htpro_select(htpro_ctx_t *ctx, uint8_t seg);
int htpro_cmd17(htpro_ctx_t *ctx, uint8_t seg, uint8_t blk);
int htpro_read(htpro_ctx_t *ctx, uint8_t page, uint8_t data[HTPRO_PAGE_LEN]);
int htpro_write(htpro_ctx_t *ctx, uint8_t page, const uint8_t data[HTPRO_PAGE_LEN]);
int htpro_cmd22(htpro_ctx_t *ctx, uint8_t page, uint8_t byte, uint8_t val);
int htpro_auth(htpro_ctx_t *ctx, const uint8_t key[HTPRO_KEY_LEN]);

const char *htpro_chip_str(uint8_t uid3);
const char *htpro_access_str(uint8_t mode);
const char *htpro_err_str(int res);
const char *htpro_auth_str(int rc);

#endif
