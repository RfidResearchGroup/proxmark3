//-----------------------------------------------------------------------------
// Copyright (C) Christian Herrmman, Iceman - October 2025
// Copyright (C) Aaron Tulino - December 2025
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
// Calculate CMAC AES and 3DES
//-----------------------------------------------------------------------------
#include "cmac_calc.h"

#include <string.h>
#include "commonutil.h"
#include "BigBuf.h"
#include "dbprint.h"
#include "mbedtls/aes.h"
#include "mbedtls/des.h"
#include "pm3_cmd.h"
#include "iso14443a.h"

static ulaes_key_t g_secure_session = {
    .counter = 0,
    .use_schann = false,
};

// initialise global secure session object
void init_secure_session(void) {
    g_secure_session.counter = 0;
    g_secure_session.use_schann = false;
    memset(g_secure_session.cmac_sk1, 0, sizeof(g_secure_session.cmac_sk1));
    memset(g_secure_session.cmac_sk2, 0, sizeof(g_secure_session.cmac_sk2));
    memset(g_secure_session.sessionkey, 0, sizeof(g_secure_session.sessionkey));
}

void increase_session_counter(void) {
    g_secure_session.counter++;
}

void set_session_channel(bool use_schann) {
    g_secure_session.use_schann = use_schann;
}

bool get_session_channel(void) {
    return g_secure_session.use_schann;
}

ulaes_key_t *get_secure_session_obj(void) {
    return &g_secure_session;
}

// Generate Subkeys K1 and K2 from L = ENC(0^bs), bs is 8 or 16
void cmac_subkeys(const uint8_t *L, size_t bs, uint8_t *K1, uint8_t *K2) {
    const uint8_t rb = (bs == 8) ? 0x1B : 0x87;

    // K1 = L << 1 (with conditional XOR with Rb)
    memcpy(K1, L, bs);
    lsl(K1, bs);
    if (L[0] & 0x80) {
        // If MSB is 1
        K1[bs - 1] ^= rb;
    }

    // K2 = K1 << 1 (with conditional XOR with Rb)
    memcpy(K2, K1, bs);
    lsl(K2, bs);
    if (K1[0] & 0x80) {
        K2[bs - 1] ^= rb;
    }
}

typedef void (*cmac_cipher_fn)(void *ctx, const uint8_t *in, uint8_t *out);

// CMAC over one block cipher; the subkeys are left in K1 and K2
static void cmac_calc(cmac_cipher_fn enc, void *ctx, size_t bs, const uint8_t *input, size_t ilen, uint8_t *output, uint8_t *K1, uint8_t *K2) {

    uint8_t L[16] = {0};
    uint8_t last[16] = {0};
    uint8_t X[16] = {0};

    // L = ENC(0^bs)
    enc(ctx, L, L);
    cmac_subkeys(L, bs, K1, K2);

    size_t n_blocks = (ilen + bs - 1) / bs;

    // prepare last block
    if (n_blocks == 0) {
        // if message is empty, CMAC is just MAC of padded block XOR K2
        n_blocks = 1;
        last[0] = 0x80;
        xor(last, K2, bs);
    } else if (ilen % bs == 0) {
        memcpy(last, input + bs * (n_blocks - 1), bs);
        xor(last, K1, bs);
    } else {
        // Pad the last block (adds 0x80 followed by zeros)
        memcpy(last, input + bs * (n_blocks - 1), ilen % bs);
        last[ilen % bs] = 0x80;
        xor(last, K2, bs);
    }

    // main loop
    for (size_t i = 0; i < n_blocks - 1; i++) {
        xor(X, input + bs * i, bs);
        enc(ctx, X, X);
    }

    // last block
    xor(X, last, bs);
    enc(ctx, X, output);
}

static void cmac_aes_block(void *ctx, const uint8_t *in, uint8_t *out) {
    mbedtls_aes_crypt_ecb((mbedtls_aes_context *)ctx, MBEDTLS_AES_ENCRYPT, in, out);
}

static void cmac_des3_block(void *ctx, const uint8_t *in, uint8_t *out) {
    mbedtls_des3_crypt_ecb((mbedtls_des3_context *)ctx, in, out);
}

// CMAC implementation
void ulaes_cmac(const uint8_t *key, size_t key_len, const uint8_t *input, size_t ilen, uint8_t output[16]) {

    memset(g_secure_session.cmac_sk1, 0, sizeof(g_secure_session.cmac_sk1));
    memset(g_secure_session.cmac_sk2, 0, sizeof(g_secure_session.cmac_sk2));

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);

    cmac_calc(cmac_aes_block, &ctx, 16, input, ilen, output, g_secure_session.cmac_sk1, g_secure_session.cmac_sk2);
    mbedtls_aes_free(&ctx);
}

void des3_cmac(const uint8_t *key, size_t key_len, const uint8_t *input, size_t ilen, uint8_t output[8]) {

    uint8_t K1[8] = {0};
    uint8_t K2[8] = {0};

    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    if (key_len == 16) {
        mbedtls_des3_set2key_enc(&ctx, key);
    } else if (key_len == 24) {
        mbedtls_des3_set3key_enc(&ctx, key);
    }

    cmac_calc(cmac_des3_block, &ctx, 8, input, ilen, output, K1, K2);
    mbedtls_des3_free(&ctx);
}

// convert from 16 bytes to 8 bytes
void ulaes_cmac8(uint8_t *cmac, uint8_t *mac) {
    uint8_t j = 0;
    for (int i = 1; i < 16; i += 2) {
        mac[j++] = cmac[i];
    }
}

void append_cmac(uint8_t *d, size_t n) {

    // sanity check
    if (n > PM3_CMD_DATA_SIZE) {
        return;
    }

    uint8_t mac[16] = {0};

    uint8_t cmd_mac[2 + n];
    memset(cmd_mac, 0, sizeof(cmd_mac));

    cmd_mac[0] = g_secure_session.counter & 0xFF;
    cmd_mac[1] = (g_secure_session.counter >> 8) & 0xFF;
    memcpy(cmd_mac + 2, d, n);

    // print_result("cmd mac", cmd_mac, (2 + n));

    ulaes_cmac(g_secure_session.sessionkey, sizeof(g_secure_session.sessionkey), cmd_mac, (2 + n), mac);
    // append CMAC to end of the command we are trying to send
    ulaes_cmac8(mac, d + n);

    increase_session_counter();
}

int verify_cmac(uint8_t *d, size_t n, bool verify_crc) {

    // sanity check
    if (n > PM3_CMD_DATA_SIZE) {
        return PM3_EOVFLOW;
    }

    // n = data size without cmac and without crc
    uint8_t chk_d[n + ULAES_CMAC8_SIZE + 2];
    memcpy(chk_d, d, n);
    memset(chk_d + n, 0, sizeof(chk_d) - n);

    append_cmac(chk_d, n);

    if (memcmp(chk_d + n, d + n, ULAES_CMAC8_SIZE) != 0) {
        if (g_dbglevel >= DBG_ERROR) {
            Dbprintf("CMAC response error.");
        }
        return PM3_ECRC;
    }

    if (verify_crc) {

        AddCrc14A(chk_d, n + ULAES_CMAC8_SIZE);

        if (memcmp(chk_d + n + ULAES_CMAC8_SIZE, d + n + ULAES_CMAC8_SIZE, 2) != 0) {
            if (g_dbglevel >= DBG_ERROR) {
                Dbprintf("CRC response error.");
            }
            return PM3_ECRC;
        }
    }
    return PM3_SUCCESS;
}
