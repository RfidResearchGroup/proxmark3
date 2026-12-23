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
// Generator commands
//-----------------------------------------------------------------------------
#include "generator.h"

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/types.h>
#include <inttypes.h>
#include <string.h>
#include "commonutil.h"   //BSWAP_16
#include "common.h"       //BSWAP_32/64

#include "pm3_cmd.h"
#include "crc16.h"        // crc16 ccitt
#include "mbedtls/sha1.h"
#include "mbedtls/md5.h"
#include "mbedtls/cmac.h"
#include "mbedtls/cipher.h"
#include "mbedtls/md.h"
#include "mbedtls/hkdf.h"

#ifndef ON_DEVICE
#include "ui.h"
#include "util.h"
# define prnt(args...) PrintAndLogEx(DEBUG, ## args );
#else
# include "dbprint.h"
# define prnt Dbprintf
#endif

#define MIFARE_KEY_SIZE         6

// Implementation tips:
// For each implementation of the algos, I recommend adding a self test for easy "simple unit" tests when Travis CI / Appveyor runs.
// See special note for MFC based algos.

//------------------------------------
// MFU/NTAG PWD/PACK generation stuff
// Italian transport system
// Amiibo
// Lego Dimension
// XYZ 3D printing
// Vinglock
//------------------------------------
static void transform_D(uint8_t *ru) {

    const uint32_t c_D[] = {
        0x6D835AFC, 0x7D15CD97, 0x0942B409, 0x32F9C923, 0xA811FB02, 0x64F121E8,
        0xD1CC8B4E, 0xE8873E6F, 0x61399BBB, 0xF1B91926, 0xAC661520, 0xA21A31C9,
        0xD424808D, 0xFE118E07, 0xD18E728D, 0xABAC9E17, 0x18066433, 0x00E18E79,
        0x65A77305, 0x5AE9E297, 0x11FC628C, 0x7BB3431F, 0x942A8308, 0xB2F8FD20,
        0x5728B869, 0x30726D5A
    };

    //Transform
    uint8_t i;
    uint8_t p = 0;
    uint32_t v1 = ((ru[3] << 24) | (ru[2] << 16) | (ru[1] << 8) | ru[0]) + c_D[p++];
    uint32_t v2 = ((ru[7] << 24) | (ru[6] << 16) | (ru[5] << 8) | ru[4]) + c_D[p++];
    for (i = 0; i < 12; i += 2) {
        uint32_t tempA = v1 ^ v2;
        uint32_t t1 = PM3_ROTL(tempA, v2 & 0x1F) + c_D[p++];
        uint32_t tempB = v2 ^ t1;
        uint32_t t2 = PM3_ROTL(tempB, t1 & 0x1F) + c_D[p++];
        tempA = t1 ^ t2;
        v1 = PM3_ROTL(tempA, t2 & 0x1F) + c_D[p++];
        tempB = t2 ^ v1;
        v2 = PM3_ROTL(tempB, v1 & 0x1F) + c_D[p++];
    }

    //Re-use ru
    ru[0] = v1 & 0xFF;
    ru[1] = (v1 >> 8) & 0xFF;
    ru[2] = (v1 >> 16) & 0xFF;
    ru[3] = (v1 >> 24) & 0xFF;
    ru[4] = v2 & 0xFF;
    ru[5] = (v2 >> 8) & 0xFF;
    ru[6] = (v2 >> 16) & 0xFF;
    ru[7] = (v2 >> 24) & 0xFF;
}

// Transport system (IT) pwd generation algo nickname A.
uint32_t ul_ev1_pwdgenA(const uint8_t *uid) {

    uint8_t pos = (uid[3] ^ uid[4] ^ uid[5] ^ uid[6]) % 32;

    uint32_t xortable[] = {
        0x4f2711c1, 0x07D7BB83, 0x9636EF07, 0xB5F4460E, 0xF271141C, 0x7D7BB038, 0x636EF871, 0x5F4468E3,
        0x271149C7, 0xD7BB0B8F, 0x36EF8F1E, 0xF446863D, 0x7114947A, 0x7BB0B0F5, 0x6EF8F9EB, 0x44686BD7,
        0x11494fAF, 0xBB0B075F, 0xEF8F96BE, 0x4686B57C, 0x1494F2F9, 0xB0B07DF3, 0xF8F963E6, 0x686B5FCC,
        0x494F2799, 0x0B07D733, 0x8F963667, 0x86B5F4CE, 0x94F2719C, 0xB07D7B38, 0xF9636E70, 0x6B5F44E0
    };

    uint8_t entry[] = {0x00, 0x00, 0x00, 0x00};
    uint8_t pwd[] = {0x00, 0x00, 0x00, 0x00};

    num_to_bytes(xortable[pos], 4, entry);

    pwd[0] = entry[0] ^ uid[1] ^ uid[2] ^ uid[3];
    pwd[1] = entry[1] ^ uid[0] ^ uid[2] ^ uid[4];
    pwd[2] = entry[2] ^ uid[0] ^ uid[1] ^ uid[5];
    pwd[3] = entry[3] ^ uid[6];

    return (uint32_t)bytes_to_num(pwd, 4);
}

// Amiibo pwd generation algo nickname B. (very simple)
uint32_t ul_ev1_pwdgenB(const uint8_t *uid) {

    uint8_t pwd[] = {0x00, 0x00, 0x00, 0x00};

    pwd[0] = uid[1] ^ uid[3] ^ 0xAA;
    pwd[1] = uid[2] ^ uid[4] ^ 0x55;
    pwd[2] = uid[3] ^ uid[5] ^ 0xAA;
    pwd[3] = uid[4] ^ uid[6] ^ 0x55;
    return (uint32_t)bytes_to_num(pwd, 4);
}

// Lego Dimension pwd generation algo nickname C.
uint32_t ul_ev1_pwdgenC(const uint8_t *uid) {
    uint32_t pwd = 0;
    uint32_t base[] = {
        0xffffffff, 0x28ffffff,
        0x43202963, 0x7279706f,
        0x74686769, 0x47454c20,
        0x3032204f, 0xaaaa3431
    };

    memcpy(base, uid, 7);

    for (int i = 0; i < 8; i++) {
        pwd = base[i] + PM3_ROTR(pwd, 25) + PM3_ROTR(pwd, 10) - pwd;
    }
    return BSWAP_32(pwd);
}

// XYZ 3d printing pwd generation algo nickname D.
uint32_t ul_ev1_pwdgenD(const uint8_t *uid) {

    uint8_t i;
    // rotation offset
    uint8_t r = (uid[1] + uid[3] + uid[5]) & 7;

    // rotated UID
    uint8_t ru[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    for (i = 0; i < 7; i++)
        ru[(i + r) & 7] = uid[i];

    transform_D(ru);

    // offset
    r = (ru[0] + ru[2] + ru[4] + ru[6]) & 3;

    // calc key
    uint32_t pwd = 0;
    for (i = 0; i < 4; i++)
        pwd = ru[i + r] + (pwd << 8);

    return BSWAP_32(pwd);
}

// AIR purifier Xiaomi
uint32_t ul_ev1_pwdgenE(const uint8_t *uid) {
    uint8_t hash[20] = {0};
    mbedtls_sha1(uid, 7, hash);
    uint32_t pwd = 0;
    pwd |= (hash[ hash[0] % 20 ]) << 24 ;
    pwd |= (hash[(hash[0] + 5) % 20 ]) << 16;
    pwd |= (hash[(hash[0] + 13) % 20 ]) << 8;
    pwd |= (hash[(hash[0] + 17) % 20 ]);
    return pwd;
}

#ifndef ON_DEVICE
// NDEF tools format password generator
uint32_t ul_ev1_pwdgenF(const uint8_t *uid) {
    uint8_t hash[16] = {0};;
    mbedtls_md5(uid, 7, hash);
    uint32_t pwd = 0;
    pwd |= hash[0] << 24;
    pwd |= hash[1] << 16;
    pwd |= hash[2] << 8;
    pwd |= hash[3];
    return pwd;
}
#endif // ON_DEVICE

// Solution from @atc1441
// https://gist.github.com/atc1441/41af75048e4c22af1f5f0d4c1d94bb56
// Philips Sonicare toothbrush NFC head
uint32_t ul_ev1_pwdgenG(const uint8_t *uid, const uint8_t *mfg) {

    init_table(CRC_PHILIPS);
    // UID
    uint32_t crc1 = crc16_philips(uid, 7);
    // MFG string
    uint32_t crc2 = crc16_fast(mfg, 10, crc1, false, false);

    return (BSWAP_16(crc2) << 16 | BSWAP_16(crc1));
}

// pack generation for algo 1-3
uint16_t ul_ev1_packgenA(const uint8_t *uid) {
    uint16_t pack = (uid[0] ^ uid[1] ^ uid[2]) << 8 | (uid[2] ^ 8);
    return pack;
}
uint16_t ul_ev1_packgenB(const uint8_t *uid) {
    return 0x8080;
}
uint16_t ul_ev1_packgenC(const uint8_t *uid) {
    return 0xaa55;
}
uint16_t ul_ev1_packgenD(const uint8_t *uid) {
    uint8_t i;
    //Rotate
    uint8_t r = (uid[2] + uid[5]) & 7; //Rotation offset
    uint8_t ru[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }; //Rotated UID
    for (i = 0; i < 7; i++)
        ru[(i + r) & 7] = uid[i];

    transform_D(ru);

    //Calc pack
    uint32_t p = 0;
    for (i = 0; i < 8; i++)
        p += ru[i] * 13;

    p ^= 0x5555;
    return BSWAP_16(p & 0xFFFF);
}
uint16_t ul_ev1_packgenE(const uint8_t *uid) {

    uint32_t pwd = ul_ev1_pwdgenE(uid);
    return (0xAD << 8 | ((pwd >> 24) & 0xFF));
}

uint16_t ul_ev1_packgenG(const uint8_t *uid, const uint8_t *mfg) {
    init_table(CRC_PHILIPS);
    // UID
    uint32_t crc1 = crc16_philips(uid, 7);
    // MFG string
    uint32_t crc2 = crc16_fast(mfg, 10, crc1, false, false);
    // PWD
    uint32_t pwd = (BSWAP_16(crc2) << 16 | BSWAP_16(crc1));

    uint8_t pb[4];
    num_to_bytes(pwd, 4, pb);
    return BSWAP_16(crc16_fast(pb, 4, crc2, false, false));
}


// default shims
uint32_t ul_ev1_pwdgen_def(const uint8_t *uid) {
    return 0xFFFFFFFF;
}
uint16_t ul_ev1_packgen_def(const uint8_t *uid) {
    return 0x0000;
}

// MIFARE ULTRALIGHT OTP generators
uint32_t ul_c_otpgenA(const uint8_t *uid) {
    return 0x534C544F;
}


//------------------------------------
// MFC key generation stuff
// Each algo implementation should offer two key generation functions.
// 1. function that returns all keys
// 2. function that returns one key, target sector | block
// Then add function to KDFTable with allowed UID sizes
//------------------------------------

//------------------------------------
// MFC keyfile generation stuff
//------------------------------------
// Vinglock
int mfc_algo_ving_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (sector > 15) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;
    *key = 0;
    return PM3_SUCCESS;
}
int mfc_algo_ving_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;
    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 16; sector++) {
            uint64_t key = 0;
            mfc_algo_ving_one(uid, sector, keytype, &key);
            num_to_bytes(key, 6, keys + (keytype * 16 * 6) + (sector * 6));
        }
    }
    return PM3_SUCCESS;
}

// Yale Doorman
int mfc_algo_yale_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (sector > 15) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;
    if (keytype > 2) return PM3_EINVARG;
    *key = 0;
    return PM3_SUCCESS;
}
int mfc_algo_yale_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;
    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 16; sector++) {
            uint64_t key = 0;
            mfc_algo_yale_one(uid, sector, keytype, &key);
            num_to_bytes(key, 6, keys + (keytype * 16 * 6) + (sector * 6));
        }
    }
    return PM3_SUCCESS;
}

// Saflok / Maid UID to key.
int mfc_algo_saflok_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (sector > 15) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;

    //
    if (keytype == 1) {
        *key = 0xFFFFFFFFFFFF;
        return PM3_SUCCESS;
    }

    if (keytype == 0 && sector == 1) {
        *key = 0x2a2c13cc242a;
        return PM3_SUCCESS;
    }

    if (((sector == 2) || (sector == 3)) && (keytype == 0)) {
        *key = 0xFFFFFFFFFFFF;
        return PM3_SUCCESS;
    }

    if (keytype == 0) {
        uint64_t lut[16] = {
            0xf057b39ee3d8ULL, 0x969d954ac157ULL, 0x8f43580d2c9dULL, 0xffcce0050c43ULL,
            0x341b15a690ccULL, 0x89585612e71bULL, 0xbb74b0953658ULL, 0xfb97f84b5b74ULL,
            0xc9d188359f92ULL, 0x8f92e97f5897ULL, 0x166ca2b09fd1ULL, 0x27dd93101c6cULL,
            0xda3e3fd649ddULL, 0x58dded078e3eULL, 0x5cd005cfd907ULL, 0x118dd00187d0ULL
        };

        uint8_t h = (NIBBLE_HIGH(uid[3]) & 0xF);
        h += (NIBBLE_HIGH(uid[2]) & 0xF);
        h += uid[0] & 0xF;

        uint64_t m = lut[h & 0xF];
        uint64_t id = (bytes_to_num(uid, 4) << 8);

        *key = (h + (id + m + ((uint64_t)h << 40ULL))) & 0xFFFFFFFFFFFFULL;
    }
    return PM3_SUCCESS;
}

int mfc_algo_saflok_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;

    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 16; sector++) {
            uint64_t key = 0;
            mfc_algo_saflok_one(uid, sector, keytype, &key);
            num_to_bytes(key, 6, keys + (keytype * 16 * 6) + (sector * 6));
        }
    }
    return PM3_SUCCESS;
}

// MIZIP algo
int mfc_algo_mizip_one(const uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (sector > 4) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;
    if (keytype > 2) return PM3_EINVARG;

    if (sector == 0) {

        if (keytype == 0) {
            *key = 0xA0A1A2A3A4A5U; // A
        } else {
            *key = 0xB4C132439eefU; // B
        }

    } else {

        uint8_t txor[MIFARE_KEY_SIZE];

        if (keytype == 0) {

            uint64_t xor_tbl_a[] = {
                0x09125a2589e5,
                0xAB75C937922F,
                0xE27241AF2C09,
                0x317AB72F4490,
            };

            num_to_bytes(xor_tbl_a[sector - 1], MIFARE_KEY_SIZE, txor);

            *key =
                (uint64_t)(uid[0] ^ txor[0]) << 40 |
                (uint64_t)(uid[1] ^ txor[1]) << 32 |
                (uint64_t)(uid[2] ^ txor[2]) << 24 |
                (uint64_t)(uid[3] ^ txor[3]) << 16 |
                (uint64_t)(uid[0] ^ txor[4]) <<  8 |
                (uint64_t)(uid[1] ^ txor[5])
                ;

        } else {
            uint64_t xor_tbl_b[] = {
                0xF12C8453D821,
                0x73E799FE3241,
                0xAA4D137656AE,
                0xB01327272DFD
            };

            // B
            num_to_bytes(xor_tbl_b[sector - 1], MIFARE_KEY_SIZE, txor);

            *key =
                (uint64_t)(uid[2] ^ txor[0]) << 40 |
                (uint64_t)(uid[3] ^ txor[1]) << 32 |
                (uint64_t)(uid[0] ^ txor[2]) << 24 |
                (uint64_t)(uid[1] ^ txor[3]) << 16 |
                (uint64_t)(uid[2] ^ txor[4]) <<  8 |
                (uint64_t)(uid[3] ^ txor[5])
                ;

        }
    }
    return PM3_SUCCESS;
}
// returns all Mifare Mini (MFM) 10 keys.
// keys must have 5*2*6 = 60bytes space
int mfc_algo_mizip_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;

    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 5; sector++) {
            uint64_t key = 0;
            mfc_algo_mizip_one(uid, sector, keytype, &key);
            num_to_bytes(key, MIFARE_KEY_SIZE, keys + (keytype * 5 * MIFARE_KEY_SIZE) + (sector * MIFARE_KEY_SIZE));
        }
    }
    return PM3_SUCCESS;
}

// Disney Infinity algo
int mfc_algo_di_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (sector > 4) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;

    uint8_t hash[64];
    uint8_t input[] = {
        0x0A, 0x14, 0xFD, 0x05, 0x07, 0xFF, 0x4B, 0xCD,
        0x02, 0x6B, 0xA8, 0x3F, 0x0A, 0x3B, 0x89, 0xA9,
        uid[0], uid[1], uid[2], uid[3], uid[4], uid[5], uid[6],
        0x28, 0x63, 0x29, 0x20, 0x44, 0x69, 0x73, 0x6E,
        0x65, 0x79, 0x20, 0x32, 0x30, 0x31, 0x33
    };

    mbedtls_sha1(input, sizeof(input), hash);

    *key = (
               (uint64_t)hash[3] << 40 |
               (uint64_t)hash[2] << 32 |
               (uint64_t)hash[1] << 24 |
               (uint64_t)hash[0] << 16 |
               (uint64_t)hash[7] << 8 |
               hash[6]
           );

    return PM3_SUCCESS;
}
int mfc_algo_di_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;
    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 5; sector++) {
            uint64_t key = 0;
            mfc_algo_di_one(uid, sector, keytype, &key);
            num_to_bytes(key, 6, keys + (keytype * 5 * 6) + (sector * 6));
        }
    }
    return PM3_SUCCESS;
}

// Skylanders
static uint64_t sky_crc64_like(uint64_t result, uint8_t sector) {
#define SKY_POLY UINT64_C(0x42f0e1eba9ea3693)
#define SKY_TOP UINT64_C(0x800000000000)
    result ^= (uint64_t)sector << 40;
    for (int i = 0; i < 8; i++) {
        result = (result & SKY_TOP) ? (result << 1) ^ SKY_POLY : result << 1;
    }
    return result;
}
int mfc_algo_sky_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {

#define SKY_KEY_MASK 0xFFFFFFFFFFFF

    if (sector > 15) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;

    if (sector == 0 && keytype == 0) {
        *key = 0x4B0B20107CCB;
        return PM3_SUCCESS;
    }
    if (keytype == 1) {
        *key = 0x000000000000;
        return PM3_SUCCESS;
    }

    // hash UID
    uint64_t hash = 0x9AE903260CC4;
    for (int i = 0; i < 4; i++) {
        hash = sky_crc64_like(hash, uid[i]);
    }

    uint64_t sectorhash = sky_crc64_like(hash, sector);
    *key = BSWAP_64(sectorhash & SKY_KEY_MASK) >> 16;
    return PM3_SUCCESS;
}
int mfc_algo_sky_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;
    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 16; sector++) {
            uint64_t key = 0;
            mfc_algo_sky_one(uid, sector, keytype, &key);
            num_to_bytes(key, 6, keys + (keytype * 16 * 6) + (sector * 6));
        }
    }
    return PM3_SUCCESS;
}


#ifndef ON_DEVICE
static const uint8_t bambu_salt[] = { 0x9a, 0x75, 0x9c, 0xf2, 0xc4, 0xf7, 0xca, 0xff, 0x22, 0x2c, 0xb9, 0x76, 0x9b, 0x41, 0xbc, 0x96 };
static const uint8_t bambu_context_a[] = "RFID-A";
static const uint8_t bambu_context_b[] = "RFID-B";

int mfc_algo_bambu_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (uid == NULL) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;

    uint8_t keys[16 * 6] = {0};

    // prepare hmac context
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (keytype == 0) {
        mbedtls_hkdf(info, bambu_salt, sizeof(bambu_salt), uid, 4, bambu_context_a, sizeof(bambu_context_a), keys, sizeof(keys));
    } else {
        mbedtls_hkdf(info, bambu_salt, sizeof(bambu_salt), uid, 4, bambu_context_b, sizeof(bambu_context_b), keys, sizeof(keys));
    }

    *key = bytes_to_num(keys + (sector * 6), 6);
    return PM3_SUCCESS;
}

int mfc_algo_bambu_all(uint8_t *uid, uint8_t *keys) {
    if (uid == NULL) return PM3_EINVARG;
    if (keys == NULL) return PM3_EINVARG;

    // prepare hmac context
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_hkdf(info, bambu_salt, sizeof(bambu_salt), uid, 4, bambu_context_a, sizeof(bambu_context_a), keys, (16 * 6));
    mbedtls_hkdf(info, bambu_salt, sizeof(bambu_salt), uid, 4, bambu_context_b, sizeof(bambu_context_b), keys + (16 * 6), (16 * 6));
    return PM3_SUCCESS;
}

const uint8_t snapmaker_salt_a[] = "Snapmaker_qwertyuiop[,.;]";
const uint8_t snapmaker_salt_b[] = "Snapmaker_qwertyuiop[,.;]_1q2w3e";

int mfc_algo_snapmaker_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (uid == NULL) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;
    if (sector >= 16) return PM3_EINVARG;

    const uint8_t *salt = (keytype == 0) ? snapmaker_salt_a : snapmaker_salt_b;
    size_t salt_len = (keytype == 0) ? sizeof(snapmaker_salt_a) - 1 : sizeof(snapmaker_salt_b) - 1;
    char key_char = (keytype == 0) ? 'a' : 'b';

    // "key_a_0", "key_b_15"
    char info[16];
    snprintf(info, sizeof(info), "key_%c_%d", key_char, sector);

    uint8_t output[6];
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_hkdf(md_info, salt, salt_len, uid, 4, (const uint8_t *)info, strlen(info), output, 6);

    *key = bytes_to_num(output, 6);
    return PM3_SUCCESS;
}

int mfc_algo_snapmaker_all(uint8_t *uid, uint8_t *keys) {
    if (uid == NULL) return PM3_EINVARG;
    if (keys == NULL) return PM3_EINVARG;

    for (int i = 0; i < 16; i++) {
        uint64_t key = 0;
        mfc_algo_snapmaker_one(uid, i, 0, &key);
        num_to_bytes(key, 6, keys + (i * 6));
    }

    for (int i = 0; i < 16; i++) {
        uint64_t key = 0;
        mfc_algo_snapmaker_one(uid, i, 1, &key);
        num_to_bytes(key, 6, keys + ((16 + i) * 6));
    }

    return PM3_SUCCESS;
}
#endif // ON_DEVICE

// Vanderbilt ACT pattern-based key generation
// Generates keys by appending block ID to "Acces" (0x4163636573)
// Pattern: 416363657300, 416363657301, ..., 4163636573FF
int mfc_algo_vanderbilt_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (key == NULL) return PM3_EINVARG;
    if (sector > 39) return PM3_EINVARG;

    // Base pattern: "Acces" in ASCII = 0x4163636573
    // For each sector, we generate keys for all 4 blocks (or 16 for sector 32+)
    // Key format: 41 63 63 65 73 XX where XX is the block number

    uint8_t first_block = (sector < 32) ? (sector * 4) : (128 + (sector - 32) * 16);
    uint8_t block_id = first_block + 3; // Use sector trailer block ID

    // Both key A and B use the same pattern with block ID
    uint8_t key_bytes[6] = {0x41, 0x63, 0x63, 0x65, 0x73, block_id};
    *key = bytes_to_num(key_bytes, 6);

    return PM3_SUCCESS;
}

int mfc_algo_vanderbilt_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;

    // Generate keys for all sectors (40 sectors for 4K card)
    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 40; sector++) {
            uint64_t key = 0;
            mfc_algo_vanderbilt_one(uid, sector, keytype, &key);
            num_to_bytes(key, 6, keys + (keytype * 40 * 6) + (sector * 6));
        }
    }

    return PM3_SUCCESS;
}


// HI! card, sectors 1..4 from the first 4 bytes of the 7 byte UID, others fixed (Flipper hi plugin)
int mfc_algo_hi_one(const uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (uid == NULL || key == NULL) return PM3_EINVARG;
    if (sector > 15) return PM3_EINVARG;
    if (keytype > 1) return PM3_EINVARG;

    static const uint64_t fixed[16][2] = {
        {0xA0A1A2A3A4A5, 0x30871CF60CF1}, {0}, {0}, {0}, {0},
        {0x42FFE4C76209, 0x7B30CFD04CBD}, {0x01ED8145BDF8, 0x92257F472FCE},
        {0x7583A07D21A6, 0x51CA6EA8EE26}, {0x1E10BF5D6A1D, 0x87B9B9BFABA6},
        {0xF9DB1B2B21BA, 0x80A781F4134C}, {0x7F5283FACB72, 0x73250009D75A},
        {0xE48E86A03078, 0xCFFBBF08A254}, {0x39AB26301F60, 0xC71A6E532C83},
        {0xAD656C6C639F, 0xFD9819CBD20A}, {0xF0E15160DB3E, 0x3F622D515ADD},
        {0x03F44E033C42, 0x61E897875F46},
    };

    if (sector == 0 || sector > 4) {
        *key = fixed[sector][keytype];
        return PM3_SUCCESS;
    }

    static const uint8_t xor_a[4][6] = {
        {0xB6, 0xE6, 0xAE, 0x72, 0x91, 0x0D},
        {0x6D, 0x38, 0x50, 0xFB, 0x42, 0x89},
        {0x1E, 0x5F, 0xC7, 0xED, 0xAA, 0x02},
        {0x7E, 0xB9, 0xCA, 0xF1, 0x9C, 0x59},
    };
    static const uint8_t xor_b[4][6] = {
        {0x1F, 0xC4, 0x4D, 0x94, 0x6A, 0x31},
        {0x12, 0xC1, 0x5C, 0x70, 0xDF, 0x31},
        {0x56, 0xF0, 0x13, 0x1B, 0x63, 0xF2},
        {0x4E, 0xFA, 0xC2, 0xF8, 0xC9, 0xCC},
    };
    // UID byte used for each key byte
    static const uint8_t order_a[6] = {0, 1, 2, 3, 0, 2};
    static const uint8_t order_b[6] = {1, 3, 3, 2, 1, 0};

    const uint8_t *tbl = (keytype == 0) ? xor_a[sector - 1] : xor_b[sector - 1];
    const uint8_t *order = (keytype == 0) ? order_a : order_b;

    *key = 0;
    for (uint8_t i = 0; i < 6; i++) {
        *key = (*key << 8) | (uint8_t)(uid[order[i]] ^ tbl[i]);
    }
    return PM3_SUCCESS;
}

// keys must have 16*2*6 = 192 bytes space
int mfc_algo_hi_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;

    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 16; sector++) {
            uint64_t key = 0;
            mfc_algo_hi_one(uid, sector, keytype, &key);
            num_to_bytes(key, MIFARE_KEY_SIZE, keys + (keytype * 16 * MIFARE_KEY_SIZE) + (sector * MIFARE_KEY_SIZE));
        }
    }
    return PM3_SUCCESS;
}

// Microel vending, sectors 0 and 1 from the UID byte sum, others FFFFFFFFFFFF (Flipper microel plugin)
int mfc_algo_microel_one(const uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (uid == NULL || key == NULL) return PM3_EINVARG;
    if (sector > 15) return PM3_EINVARG;
    if (keytype > 1) return PM3_EINVARG;

    if (sector > 1) {
        *key = 0xFFFFFFFFFFFF;
        return PM3_SUCCESS;
    }

    static const uint8_t xor_key[] = {0x01, 0x92, 0xA7, 0x75, 0x2B, 0xF9};
    uint8_t sum = (uint8_t)(uid[0] + uid[1] + uid[2] + uid[3]);
    if (sum & 1) {
        sum += 2;
    }

    uint8_t first = (uint8_t)((sum ^ xor_key[0]) >> 4);
    uint8_t mask = 0;
    if (first == 0x2 || first == 0x3 || first == 0xA || first == 0xB) {
        mask = 0x40;
    } else if (first == 0x6 || first == 0x7 || first == 0xE || first == 0xF) {
        mask = 0xC0;
    }

    *key = 0;
    for (uint8_t i = 0; i < sizeof(xor_key); i++) {
        *key = (*key << 8) | (uint8_t)(sum ^ xor_key[i] ^ mask);
    }

    // key B is key A inverted
    if (keytype == 1) {
        *key ^= 0xFFFFFFFFFFFF;
    }
    return PM3_SUCCESS;
}

// keys must have 16*2*6 = 192 bytes space
int mfc_algo_microel_all(uint8_t *uid, uint8_t *keys) {
    if (keys == NULL) return PM3_EINVARG;

    for (int keytype = 0; keytype < 2; keytype++) {
        for (int sector = 0; sector < 16; sector++) {
            uint64_t key = 0;
            mfc_algo_microel_one(uid, sector, keytype, &key);
            num_to_bytes(key, MIFARE_KEY_SIZE, keys + (keytype * 16 * MIFARE_KEY_SIZE) + (sector * MIFARE_KEY_SIZE));
        }
    }
    return PM3_SUCCESS;
}

// TREA / Washtec sector 6 key from the UID and the operator byte, key A's first byte (RogueMaster trea plugin)
int mfc_algo_trea_one(const uint8_t *uid, uint8_t vendor, uint8_t keytype, uint64_t *key) {
    if (uid == NULL || key == NULL) return PM3_EINVARG;
    if (keytype > 1) return PM3_EINVARG;

    uint8_t base = (uint8_t)((0xFF ^ vendor) + 0x09);
    uint64_t a = ((uint64_t)vendor << 40) | ((uint64_t)(uint8_t)(vendor + 0x02) << 32);
    for (uint8_t i = 0; i < 4; i++) {
        a |= (uint64_t)(uint8_t)(uid[i] - base + (i * 2)) << (24 - (i * 8));
    }

    // key B is key A rotated left by two bytes
    *key = (keytype == 0) ? a : (((a << 16) | (a >> 32)) & 0xFFFFFFFFFFFF);
    return PM3_SUCCESS;
}

static kdf_t KDFTable[] = {
    {"Saflok / Maid", 16, mfc_algo_saflok_all, 4},
    {"MIZIP", 5, mfc_algo_mizip_all, 4},
    {"Disney Infinity", 5, mfc_algo_di_all, 7},
    {"Skylanders", 16, mfc_algo_sky_all, 4},
#ifndef ON_DEVICE
    {"Bambu Lab Filament Spool", 16, mfc_algo_bambu_all, 4},
    {"Snapmaker Filament Spool", 16, mfc_algo_snapmaker_all, 4},
#endif // ON_DEVICE

    {"Vanderbilt ACT", 40, mfc_algo_vanderbilt_all, 0},
    {"HI! card", 16, mfc_algo_hi_all, 7},
    {"Microel", 16, mfc_algo_microel_all, 4},
    // {"Vinglock", 16, mfc_algo_ving_all, 4}, // not implemented
    // {"Yale Doorman", 16, mfc_algo_yale_all, 4}, // not implemented
};

const kdf_t *get_kdf_table(void) {
    return KDFTable;
}

size_t get_kdf_table_size(void) {
    return ARRAYLEN(KDFTable);
}

// LF T55x7 White gun cloner algo
uint32_t lf_t55xx_white_pwdgen(uint32_t id) {
    uint32_t r1 = rotl(id & 0x000000ec, 8);
    uint32_t r2 = rotl(id & 0x86000000, 16);
    uint32_t pwd = 0x10303;
    pwd += ((id & 0x86ee00ec) ^ r1 ^ r2);
    return pwd;
}

// Gallagher Desfire Key Diversification Input for Cardax Card Data Application
int mfdes_kdf_input_gallagher(uint8_t *uid, uint8_t uidLen, uint8_t keyNo, uint32_t aid, uint8_t *kdfInputOut, uint8_t *kdfInputLen) {
    if (uid == NULL || (uidLen != 4 && uidLen != 7) || keyNo > 2 || kdfInputOut == NULL || kdfInputLen == NULL) {
        prnt("Invalid arguments");
        return PM3_EINVARG;
    }

    int len = 0;
    // If the keyNo == 1 or the aid is 000000, then omit the UID.
    // On the other hand, if the aid is 1f81f4 (config card) always include the UID.
    if ((keyNo != 1 && aid != 0x000000) || (aid == 0x1f81f4)) {
        if (*kdfInputLen < (4 + uidLen)) {
            return PM3_EINVARG;
        }

        memcpy(kdfInputOut, uid, uidLen);
        len += uidLen;
    } else if (*kdfInputLen < 4) {
        return PM3_EINVARG;
    }

    kdfInputOut[len++] = keyNo;

    kdfInputOut[len++] = aid & 0xff;
    kdfInputOut[len++] = (aid >> 8) & 0xff;
    kdfInputOut[len++] = (aid >> 16) & 0xff;

    *kdfInputLen = len;

    return PM3_SUCCESS;
}

int mfc_generate4b_nuid(uint8_t *uid, uint8_t *nuid) {
    uint16_t crc;
    uint8_t b1 = 0, b2 = 0;

    compute_crc(CRC_14443_A, uid, 3, &b1, &b2);
    nuid[0] = (b2 & 0xE0) | 0xF;
    nuid[1] = b1;
    crc = b1;
    crc |= b2 << 8;
    crc = crc16_fast(&uid[3], 4, reflect16(crc), true, true);
    nuid[2] = (crc >> 8) & 0xFF ;
    nuid[3] = crc & 0xFF;
    return PM3_SUCCESS;
}

int mfc_algo_touch_one(uint8_t *uid, uint8_t sector, uint8_t keytype, uint64_t *key) {
    if (uid == NULL) return PM3_EINVARG;
    if (key == NULL) return PM3_EINVARG;

    *key = (
               (uint64_t)(uid[1] ^ uid[2] ^ uid[3]) << 40 |
               (uint64_t)uid[1] << 32 |
               (uint64_t)uid[2] << 24 |
               (uint64_t)(((uid[0] + uid[1] + uid[2] + uid[3]) % 0x100) ^ uid[3]) << 16 |
               (uint64_t)0  << 8 |
               (uint64_t)0
           );
    return PM3_SUCCESS;
}

//------------------------------------
// Self tests
//------------------------------------

int generator_selftest(void) {
#ifndef ON_DEVICE
#define NUM_OF_TEST     15

    PrintAndLogEx(INFO, "------- " _CYAN_("PWD / KEY generator self tests") " --------");

    uint8_t testresult = 0;

    uint8_t uid1[] = {0x04, 0x11, 0x12, 0x11, 0x12, 0x11, 0x10};
    uint32_t pwd1 = ul_ev1_pwdgenA(uid1);
    bool success = (pwd1 == 0x8432EB17);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid1, 7), pwd1, success ?  _GREEN_("ok") : "->8432EB17<-");

    uint8_t uid2[] = {0x04, 0x1f, 0x98, 0xea, 0x1e, 0x3e, 0x81};
    uint32_t pwd2 = ul_ev1_pwdgenB(uid2);
    success = (pwd2 == 0x5fd37eca);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid2, 7), pwd2, success ?  _GREEN_("ok") : "->5fd37eca<--");

    uint8_t uid3[] = {0x04, 0x62, 0xB6, 0x8A, 0xB4, 0x42, 0x80};
    uint32_t pwd3 = ul_ev1_pwdgenC(uid3);
    success = (pwd3 == 0x5a349515);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid3, 7), pwd3, success ?  _GREEN_("ok") : "->5a349515<--");

    uint8_t uid4[] = {0x04, 0xC5, 0xDF, 0x4A, 0x6D, 0x51, 0x80};
    uint32_t pwd4 = ul_ev1_pwdgenD(uid4);
    success = (pwd4 == 0x72B1EC61);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid4, 7), pwd4, success ?  _GREEN_("ok") : "->72B1EC61<--");

    uint8_t uid5[] = {0x04, 0xA0, 0x3C, 0xAA, 0x1E, 0x70, 0x80};
    uint32_t pwd5 = ul_ev1_pwdgenE(uid5);
    success = (pwd5 == 0xCD91AFCC);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid5, 7), pwd5, success ?  _GREEN_("ok") : "->CD91AFCC<--");

    uint8_t uid6[] = {0x04, 0x77, 0x42, 0xAB, 0xEF, 0x42, 0x70};
    uint32_t pwd6 = ul_ev1_pwdgenF(uid6);
    success = (pwd6 == 0xA9C4C3C0);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid6, 7), pwd6, success ?  _GREEN_("ok") : "->A9C4C3C0<--");

    uint8_t uid7[] = {0x04, 0x0D, 0x4B, 0x5A, 0xC5, 0x71, 0x81};
    uint8_t mfg[] = {0x32, 0x31, 0x30, 0x36, 0x32, 0x38, 0x20, 0x35, 0x32, 0x4D};
    uint32_t pwd7 = ul_ev1_pwdgenG(uid7, mfg);
    success = (pwd7 == 0xFBCFACC1);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %08X - %s", sprint_hex(uid7, 7), pwd7, success ?  _GREEN_("ok") : "->FBCFACC1<--");


//    uint8_t uid5[] = {0x11, 0x22, 0x33, 0x44};
//    uint64_t key1 = mfc_algo_a(uid5);
//    success = (key1 == 0xD1E2AA68E39A);
//    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s | %"PRIx64" - %s", sprint_hex(uid5, 4), key1, success ?  _GREEN_("ok") : "->D1E2AA68E39A<--");

    uint8_t uid8[] = {0x74, 0x57, 0xCA, 0xA9};
    uint64_t key8 = 0;
    mfc_algo_sky_one(uid8, 15, 0, &key8);
    success = (key8 == 0x82c7e64bc565);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIx64" - %s", sprint_hex(uid8, 4), key8, success ?  _GREEN_("ok") : "->82C7E64BC565<--");

    // MFC SAFLOK
    uint8_t uid9[] = {0x11, 0x22, 0x33, 0x44};
    uint64_t key9 = 0;
    mfc_algo_saflok_one(uid9, 0, 0, &key9);
    success = (key9 == 0xD1E2AA68E39A);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIX64" - %s", sprint_hex(uid9, 4), key9, success ? _GREEN_("ok") : _RED_(">> D1E2AA68E39A <<"));

    uint32_t lf_id = lf_t55xx_white_pwdgen(0x00000080);
    success = (lf_id == 0x00018383);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "ID  | 0x00000080            | %08"PRIx32 " - %s", lf_id, success ?  _GREEN_("ok") : ">> 00018383 <<");

    // MFC Bambu
    uint64_t key13 = 0;
    mfc_algo_bambu_one(uid9, 0, 0, &key13);
    success = (key13 == 0x0729F3B2D37A);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIX64" - %s", sprint_hex(uid9, 4), key13, success ? _GREEN_("ok") : _RED_(">> 0729F3B2D37A <<"));

    // MFC HI!
    uint64_t key14 = 0;
    mfc_algo_hi_one(uid9, 1, 0, &key14);
    success = (key14 == 0xA7C49D36803E);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIX64" - %s", sprint_hex(uid9, 4), key14, success ? _GREEN_("ok") : _RED_(">> A7C49D36803E <<"));

    mfc_algo_hi_one(uid9, 4, 1, &key14);
    success = (key14 == 0x6CBE86CBEBDD);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIX64" - %s", sprint_hex(uid9, 4), key14, success ? _GREEN_("ok") : _RED_(">> 6CBE86CBEBDD <<"));

    // MFC Microel
    uint64_t key15 = 0;
    mfc_algo_microel_one(uid9, 1, 0, &key15);
    success = (key15 == 0xEB784D9FC113);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIX64" - %s", sprint_hex(uid9, 4), key15, success ? _GREEN_("ok") : _RED_(">> EB784D9FC113 <<"));

    // MFC TREA, operator 0x10
    uint64_t key16 = 0;
    mfc_algo_trea_one(uid9, 0x10, 1, &key16);
    success = (key16 == 0x192C3F521012);
    if (success)
        testresult++;
    PrintAndLogEx(success ? SUCCESS : WARNING, "UID | %s          | %012"PRIX64" - %s", sprint_hex(uid9, 4), key16, success ? _GREEN_("ok") : _RED_(">> 192C3F521012 <<"));


    PrintAndLogEx(SUCCESS, "------------------- Selftest %s", (testresult == NUM_OF_TEST) ? _GREEN_("ok") : _RED_("fail"));

#endif
    return PM3_SUCCESS;
}

