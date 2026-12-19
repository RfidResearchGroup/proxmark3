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
// Host tests for firmware code, built from the armsrc/ and common/ sources
// with the firmware's defines. Known answer vectors only.
//-----------------------------------------------------------------------------
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "commonutil.h"
#include "pm3_cmd.h"
#include "dbprint.h"
#include "crc16.h"
#include "crapto1/crapto1.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "cmac_calc.h"
#include "optimized_cipher.h"

// firmware symbols the code under test links against
int g_dbglevel = DBG_NONE;
void Dbprintf(const char *fmt, ...) {
    (void)fmt;
}

static int g_tests = 0;
static int g_fails = 0;

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max) {
    size_t n = 0;
    while (hex[0] && hex[1] && n < max) {
        unsigned int b = 0;
        if (sscanf(hex, "%2x", &b) != 1) {
            break;
        }
        out[n++] = b & 0xFF;
        hex += 2;
    }
    return n;
}

static void print_hex(const uint8_t *d, size_t n) {
    for (size_t i = 0; i < n; i++) {
        printf("%02X", d[i]);
    }
}

static void check(const char *name, const uint8_t *got, const char *want_hex) {
    uint8_t want[64] = {0};
    size_t n = hex_to_bytes(want_hex, want, sizeof(want));
    g_tests++;
    if (memcmp(got, want, n) == 0) {
        printf("[+] %-44s ( ok )\n", name);
        return;
    }
    g_fails++;
    printf("[!] %-44s ( fail )\n", name);
    printf("        got  ");
    print_hex(got, n);
    printf("\n        want %s\n", want_hex);
}

static void check_true(const char *name, bool ok) {
    g_tests++;
    if (ok == false) {
        g_fails++;
    }
    printf("[%c] %-44s ( %s )\n", ok ? '+' : '!', name, ok ? "ok" : "fail");
}

// SHA-1 with the firmware's block function, SHA-256 built with MBEDTLS_SHA256_SMALLER
static void test_sha(void) {
    static const struct {
        const char *name;
        const char *msg;
        int repeat;
        const char *sha1;
        const char *sha256;
    } vectors[] = {
        // FIPS 180-2 test vectors
        { "empty", "", 1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855" },
        { "abc", "abc", 1, "A9993E364706816ABA3E25717850C26C9CD0D89D", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD" },
        { "448 bit", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1, "84983E441C3BD26EBAAE4AA1F95129E5E54670F1", "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1" },
        { "million a", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 10000, "34AA973CD4C4DAA4F61EEB2BDBAD27316534016F", "CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0" },
    };

    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        const uint8_t *msg = (const uint8_t *)vectors[i].msg;
        size_t len = strlen(vectors[i].msg);
        char name[64];
        uint8_t out[32];

        mbedtls_sha1_context sha1;
        mbedtls_sha1_init(&sha1);
        mbedtls_sha1_starts_ret(&sha1);
        for (int r = 0; r < vectors[i].repeat; r++) {
            mbedtls_sha1_update_ret(&sha1, msg, len);
        }
        mbedtls_sha1_finish_ret(&sha1, out);
        mbedtls_sha1_free(&sha1);
        snprintf(name, sizeof(name), "SHA-1 %s", vectors[i].name);
        check(name, out, vectors[i].sha1);

        mbedtls_sha256_context sha256;
        mbedtls_sha256_init(&sha256);
        mbedtls_sha256_starts_ret(&sha256, 0);
        for (int r = 0; r < vectors[i].repeat; r++) {
            mbedtls_sha256_update_ret(&sha256, msg, len);
        }
        mbedtls_sha256_finish_ret(&sha256, out);
        mbedtls_sha256_free(&sha256);
        snprintf(name, sizeof(name), "SHA-256 %s", vectors[i].name);
        check(name, out, vectors[i].sha256);
    }
}

// NIST SP 800-38B examples
static void test_cmac(void) {
    uint8_t msg[64];
    hex_to_bytes("6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51"
                 "30C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17AD2B417BE66C3710", msg, sizeof(msg));

    static const struct {
        size_t len;
        const char *aes;
        const char *tdea3;
        const char *tdea2;
    } vectors[] = {
        { 0, "BB1D6929E95937287FA37D129B756746", "B7A688E122FFAF95", "BD2EBF9A3BA00361" },
        { 8, NULL, "8E8F293136283797", "4FF2AB813C53CE83" },
        { 16, "070A16B46B4D4144F79BDD9DD04A287C", NULL, NULL },
        { 20, NULL, "743DDBE0CE2DC2ED", "62DD1B471902BD4E" },
        { 32, NULL, "33E6B1092400EAE5", "31B1E431DABC4EB8" },
        { 40, "DFA66747DE9AE63030CA32611497C827", NULL, NULL },
        { 64, "51F0BEBF7E3B9D92FC49741779363CFE", NULL, NULL },
    };

    uint8_t aes_key[16];
    uint8_t tdea3_key[24];
    uint8_t tdea2_key[16];
    hex_to_bytes("2B7E151628AED2A6ABF7158809CF4F3C", aes_key, sizeof(aes_key));
    hex_to_bytes("8AA83BF8CBDA10620BC1BF19FBB6CD58BC313D4A371CA8B5", tdea3_key, sizeof(tdea3_key));
    hex_to_bytes("4CF15134A2850DD58A3D10BA80570D38", tdea2_key, sizeof(tdea2_key));

    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        char name[64];
        uint8_t out[16];
        if (vectors[i].aes) {
            ulaes_cmac(aes_key, sizeof(aes_key), msg, vectors[i].len, out);
            snprintf(name, sizeof(name), "AES CMAC, %u byte message", (unsigned int)vectors[i].len);
            check(name, out, vectors[i].aes);
        }
        if (vectors[i].tdea3) {
            des3_cmac(tdea3_key, sizeof(tdea3_key), msg, vectors[i].len, out);
            snprintf(name, sizeof(name), "3DES CMAC 3 keys, %u byte message", (unsigned int)vectors[i].len);
            check(name, out, vectors[i].tdea3);
        }
        if (vectors[i].tdea2) {
            des3_cmac(tdea2_key, sizeof(tdea2_key), msg, vectors[i].len, out);
            snprintf(name, sizeof(name), "3DES CMAC 2 keys, %u byte message", (unsigned int)vectors[i].len);
            check(name, out, vectors[i].tdea2);
        }
    }

    // ulaes_cmac() leaves the subkeys in the session object
    const ulaes_key_t *session = get_secure_session_obj();
    check("AES CMAC subkey K1", session->cmac_sk1, "FBEED618357133667C85E08F7236A8DE");
    check("AES CMAC subkey K2", session->cmac_sk2, "F7DDAC306AE266CCF90BC11EE46D513B");
}

// MIFARE Ultralight AES secure messaging: CMAC over counter || command, odd bytes kept
static void test_ulaes_session(void) {
    init_secure_session();
    ulaes_key_t *session = get_secure_session_obj();
    hex_to_bytes("00112233445566778899AABBCCDDEEFF", session->sessionkey, sizeof(session->sessionkey));

    uint8_t frame[2 + ULAES_CMAC8_SIZE + 2] = { 0x30, 0x04 };
    append_cmac(frame, 2);
    compute_crc(CRC_14443_A, frame, 2 + ULAES_CMAC8_SIZE, frame + 10, frame + 11);
    check("ULAES append_cmac, counter 0", frame, "300447D694E80974C5696F2C");
    check_true("ULAES append_cmac counter step", session->counter == 1);

    session->counter = 0;
    check_true("ULAES verify_cmac", verify_cmac(frame, 2, true) == PM3_SUCCESS);

    session->counter = 0;
    frame[3] ^= 0x01;
    check_true("ULAES verify_cmac rejects a bad MAC", verify_cmac(frame, 2, false) == PM3_ECRC);
}

static void test_iclass(void) {
    uint8_t key[8], csn[8], cc_nr[12], div_key[8], mac[4], tmac[4];

    // CHECK in traces/hf_iclass_sniff.trace, default Kd
    hex_to_bytes("AEA684A6DAB23278", key, sizeof(key));
    hex_to_bytes("98132D00FBFF12E0", csn, sizeof(csn));
    hex_to_bytes("FFFFFFFFF7FFFFFFD9936418", cc_nr, sizeof(cc_nr));
    iclass_calc_div_key(csn, key, div_key, false);

    opt_doReaderMAC(cc_nr, div_key, mac);
    check("iCLASS reader MAC, sniffed CHECK", mac, "DD3A2429");
    opt_doTagMAC(cc_nr, div_key, mac);
    check("iCLASS tag MAC, sniffed CHECK", mac, "5047EF4A");

    // the split forms the simulator and the key checks use
    State_t state = opt_doTagMAC_1(cc_nr, div_key);
    opt_doReaderMAC_2(state, cc_nr + 8, mac, div_key);
    check("iCLASS reader MAC, from CC state", mac, "DD3A2429");
    opt_doTagMAC_2(state, cc_nr + 8, mac, div_key);
    check("iCLASS tag MAC, from CC state", mac, "5047EF4A");
    opt_doBothMAC_2(state, cc_nr + 8, mac, tmac, div_key);
    check("iCLASS both MACs, reader", mac, "DD3A2429");
    check("iCLASS both MACs, tag", tmac, "5047EF4A");

    // hf iclass lookup test in pm3_tests.sh
    hex_to_bytes("9655A400F8FF12E0", csn, sizeof(csn));
    hex_to_bytes("F0FFFFFFFFFFFFFF00000000", cc_nr, sizeof(cc_nr));
    iclass_calc_div_key(csn, key, div_key, false);
    opt_doReaderMAC(cc_nr, div_key, mac);
    check("iCLASS reader MAC, lookup vector", mac, "89CB984B");

    // "Dismantling iClass" paper
    hex_to_bytes("FEFFFFFFFFFFFFFF00000000", cc_nr, sizeof(cc_nr));
    hex_to_bytes("E033CA419AEE43F9", div_key, sizeof(div_key));
    opt_doReaderMAC(cc_nr, div_key, mac);
    check("iCLASS reader MAC, paper vector", mac, "1D49C9DA");
}

static void test_crc(void) {
    uint8_t frame[16];

    // HLTA, RATS
    hex_to_bytes("5000", frame, sizeof(frame));
    compute_crc(CRC_14443_A, frame, 2, frame + 2, frame + 3);
    check("CRC 14443-A HLTA", frame, "500057CD");
    hex_to_bytes("E080", frame, sizeof(frame));
    compute_crc(CRC_14443_A, frame, 2, frame + 2, frame + 3);
    check("CRC 14443-A RATS", frame, "E0803173");
    check_true("CRC 14443-A check", check_crc(CRC_14443_A, frame, 4));

    // REQB
    hex_to_bytes("050008", frame, sizeof(frame));
    compute_crc(CRC_14443_B, frame, 3, frame + 3, frame + 4);
    check("CRC 14443-B REQB", frame, "0500083973");
    check_true("CRC 14443-B check", check_crc(CRC_14443_B, frame, 5));

    // INVENTORY
    hex_to_bytes("260100", frame, sizeof(frame));
    compute_crc(CRC_15693, frame, 3, frame + 3, frame + 4);
    check("CRC 15693 INVENTORY", frame, "260100F60A");
    frame[4] ^= 0x01;
    check_true("CRC 15693 check rejects a bad CRC", check_crc(CRC_15693, frame, 5) == false);
}

static void test_crypto1(void) {
    // mfkey64 test in pm3_tests.sh, key FFFFFFFFFFFF
    const uint32_t uid = 0x9C599B32;
    const uint32_t nt = 0x82A4166C;
    const uint32_t nr_enc = 0xA1E458CE;
    const uint32_t ar_enc = 0x6EEA41E0;
    const uint32_t at_enc = 0x5CADF439;

    struct Crypto1State s;
    crypto1_init(&s, 0xFFFFFFFFFFFF);
    crypto1_word(&s, uid ^ nt, 0);
    crypto1_word(&s, nr_enc, 1);
    uint32_t ar = prng_successor(nt, 64) ^ crypto1_word(&s, 0, 0);
    uint32_t at = prng_successor(nt, 96) ^ crypto1_word(&s, 0, 0);
    crypto1_deinit(&s);

    check_true("Crypto1 reader answer", ar == ar_enc);
    check_true("Crypto1 tag answer", at == at_enc);
    check_true("PRNG nonce is weak", validate_prng_nonce(nt));
    check_true("PRNG nonce, flipped bit is not", validate_prng_nonce(nt ^ 1) == false);
}

int main(void) {
    test_sha();
    test_cmac();
    test_ulaes_session();
    test_iclass();
    test_crc();
    test_crypto1();

    if (g_fails) {
        printf("[!] %d of %d tests failed\n", g_fails, g_tests);
        return 1;
    }
    printf("[+] All %d tests passed\n", g_tests);
    return 0;
}
