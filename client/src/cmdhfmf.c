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
// High frequency MIFARE commands
//-----------------------------------------------------------------------------

#include "cmdhfmf.h"
#include <ctype.h>

#include "bruteforce.h"
#include "cmdparser.h"             // command_t
#include "commonutil.h"            // ARRAYLEN
#include "comms.h"                 // clearCommandBuffer
#include "fileutils.h"
#include "cmdtrace.h"
#include "mifare/mifaredefault.h"  // mifare default key array
#include "cliparser.h"             // argtable
#include "hardnested_bf_core.h"    // SetSIMDInstr
#include "hardnested_opencl.h"    // GPU/OpenCL backend (opt-in)
#include "mifare/mad.h"
#include "nfc/ndef.h"
#include "protocols.h"
#include "util_posix.h"            // msclock
#include "cmdhfmfhard.h"
#include "crapto1/crapto1.h"       // prng_successor
#include "cmdhf14a.h"              // exchange APDU
#include "crypto/libpcrypto.h"
#include "wiegand_formats.h"
#include "wiegand_formatutils.h"
#include "hidsio.h"
#include "cmdhw.h"                 // set_fpga_mode
#include "proxendian.h"
#include "preferences.h"
#include "mifare/gen4.h"
#include "parsers/parsehid.h"
#include "parsers/parsevigik.h"
#include "parsers/parsehexact.h"
#include "parsers/parseproac.h"
#include "parsers/parserkf.h"
#include "parsers/parsetransit.h"  // transit card parsers
#include "generator.h"              // keygens.
#include "fpga.h"
#include "mifare/mifarehost.h"
#include "crypto/originality.h"
#include "cmdhfmfsen.h"     // Mifare Classic Static Nonce
#include "cmdhfmfp.h"       // MIFARE Plus AES sectors
#include "cmdmad.h"

// Defines for Saflok parsing
#define SAFLOK_YEAR_OFFSET 1980
#define SAFLOK_BASIC_ACCESS_BYTE_NUM 17

typedef struct {
    uint64_t a;
    uint64_t b;
} MfClassicKeyPair;

// Structure for Saflok key levels
typedef struct {
    uint8_t level_num;
    const char *level_name;
} SaflokKeyLevel;

static int CmdHelp(const char *Cmd);

// dict_checked, true when the autopwn dictionary stage has already run on this card
// dictfile, the user -f dictionary to also try, or NULL
static int HFMFAutoPwnSEN(sector_t *e_sector, size_t sector_cnt, const char *suffix, bool no_save, bool dict_checked, const char *dictfile) {
    DropField();
    return HFMFSENRecover(false, false, false, false, 0, 0x1, dict_checked, e_sector, sector_cnt, suffix, no_save, dictfile);
}

// look for a known backdoor key which can read block 0
static bool mf_find_backdoor_key(uint8_t *key) {
    uint8_t blockdata[MFBLOCK_SIZE] = {0};
    for (uint8_t i = 0; i < ARRAYLEN(fm11_backdoor_keys); i++) {
        if (mf_read_block(0, MF_KEY_BD, fm11_backdoor_keys[i], blockdata) == PM3_SUCCESS) {
            memcpy(key, fm11_backdoor_keys[i], MIFARE_KEY_SIZE);
            return true;
        }
    }
    return false;
}

// Static array for Saflok key levels
static const SaflokKeyLevel saflok_key_levels[] = {
    {1, "Guest Key"},
    {2, "Connectors"},
    {3, "Suite"},
    {4, "Limited Use"},
    {5, "Failsafe"},
    {6, "Inhibit"},
    {7, "Pool/Meeting Master"},
    {8, "Housekeeping"},
    {9, "Floor Key"},
    {10, "Section Key"},
    {11, "Rooms Master"},
    {12, "Grand Master"},
    {13, "Emergency"},
    {14, "Electronic Lockout"},
    {15, "Secondary Programming Key (SPK)"},
    {16, "Primary Programming Key (PPK)"},
};

// Lookup table for Saflok decryption
static const uint8_t saflok_c_aDecode[256] = {
    0xEA, 0x0D, 0xD9, 0x74, 0x4E, 0x28, 0xFD, 0xBA, 0x7B, 0x98, 0x87, 0x78, 0xDD, 0x8D, 0xB5,
    0x1A, 0x0E, 0x30, 0xF3, 0x2F, 0x6A, 0x3B, 0xAC, 0x09, 0xB9, 0x20, 0x6E, 0x5B, 0x2B, 0xB6,
    0x21, 0xAA, 0x17, 0x44, 0x5A, 0x54, 0x57, 0xBE, 0x0A, 0x52, 0x67, 0xC9, 0x50, 0x35, 0xF5,
    0x41, 0xA0, 0x94, 0x60, 0xFE, 0x24, 0xA2, 0x36, 0xEF, 0x1E, 0x6B, 0xF7, 0x9C, 0x69, 0xDA,
    0x9B, 0x6F, 0xAD, 0xD8, 0xFB, 0x97, 0x62, 0x5F, 0x1F, 0x38, 0xC2, 0xD7, 0x71, 0x31, 0xF0,
    0x13, 0xEE, 0x0F, 0xA3, 0xA7, 0x1C, 0xD5, 0x11, 0x4C, 0x45, 0x2C, 0x04, 0xDB, 0xA6, 0x2E,
    0xF8, 0x64, 0x9A, 0xB8, 0x53, 0x66, 0xDC, 0x7A, 0x5D, 0x03, 0x07, 0x80, 0x37, 0xFF, 0xFC,
    0x06, 0xBC, 0x26, 0xC0, 0x95, 0x4A, 0xF1, 0x51, 0x2D, 0x22, 0x18, 0x01, 0x79, 0x5E, 0x76,
    0x1D, 0x7F, 0x14, 0xE3, 0x9E, 0x8A, 0xBB, 0x34, 0xBF, 0xF4, 0xAB, 0x48, 0x63, 0x55, 0x3E,
    0x56, 0x8C, 0xD1, 0x12, 0xED, 0xC3, 0x49, 0x8E, 0x92, 0x9D, 0xCA, 0xB1, 0xE5, 0xCE, 0x4D,
    0x3F, 0xFA, 0x73, 0x05, 0xE0, 0x4B, 0x93, 0xB2, 0xCB, 0x08, 0xE1, 0x96, 0x19, 0x3D, 0x83,
    0x39, 0x75, 0xEC, 0xD6, 0x3C, 0xD0, 0x70, 0x81, 0x16, 0x29, 0x15, 0x6C, 0xC7, 0xE7, 0xE2,
    0xF6, 0xB7, 0xE8, 0x25, 0x6D, 0x3A, 0xE6, 0xC8, 0x99, 0x46, 0xB0, 0x85, 0x02, 0x61, 0x1B,
    0x8B, 0xB3, 0x9F, 0x0B, 0x2A, 0xA8, 0x77, 0x10, 0xC1, 0x88, 0xCC, 0xA4, 0xDE, 0x43, 0x58,
    0x23, 0xB4, 0xA1, 0xA5, 0x5C, 0xAE, 0xA9, 0x7E, 0x42, 0x40, 0x90, 0xD2, 0xE9, 0x84, 0xCF,
    0xE4, 0xEB, 0x47, 0x4F, 0x82, 0xD4, 0xC5, 0x8F, 0xCD, 0xD3, 0x86, 0x00, 0x59, 0xDF, 0xF2,
    0x0C, 0x7C, 0xC6, 0xBD, 0xF9, 0x7D, 0xC4, 0x91, 0x27, 0x89, 0x32, 0x72, 0x33, 0x65, 0x68,
    0xAF
};

// Function to decrypt Saflok card data
static void DecryptSaflokCardData(
    const uint8_t strCard[SAFLOK_BASIC_ACCESS_BYTE_NUM],
    uint8_t decryptedCard[SAFLOK_BASIC_ACCESS_BYTE_NUM]
) {
    int i;
    int num;
    int num2;
    int num3;
    int num4;
    int b = 0;
    int b2 = 0;

    for (i = 0; i < SAFLOK_BASIC_ACCESS_BYTE_NUM; i++) {
        num = saflok_c_aDecode[strCard[i]] - (i + 1);
        if (num < 0) num += 256;
        decryptedCard[i] = num;
    }

    b = decryptedCard[10];
    b2 = b & 1;

    for (num2 = SAFLOK_BASIC_ACCESS_BYTE_NUM; num2 > 0; num2--) {
        b = decryptedCard[num2 - 1];
        for (num3 = 8; num3 > 0; num3--) {
            num4 = num2 + num3;
            if (num4 > SAFLOK_BASIC_ACCESS_BYTE_NUM) num4 -= SAFLOK_BASIC_ACCESS_BYTE_NUM;
            int b3 = decryptedCard[num4 - 1];
            int b4 = (b3 & 0x80) >> 7;
            b3 = ((b3 << 1) & 0xFF) | b2;
            b2 = (b & 0x80) >> 7;
            b = ((b << 1) & 0xFF) | b4;
            decryptedCard[num4 - 1] = b3;
        }
        decryptedCard[num2 - 1] = b;
    }
}

// Function to calculate Saflok checksum
static uint8_t CalculateCheckSum(uint8_t data[SAFLOK_BASIC_ACCESS_BYTE_NUM]) {
    int sum = 0;
    for (int i = 0; i < SAFLOK_BASIC_ACCESS_BYTE_NUM - 1; i++) {
        sum += data[i];
    }
    sum = 255 - (sum & 0xFF);
    return sum & 0xFF;
}

// Function to parse and print Saflok data
static void ParseAndPrintSaflokData(const sector_t *sector0_info, const sector_t *sector1_info) {
    (void)sector1_info; // Not directly used for payload parsing currently

    if (sector0_info == NULL) {
        PrintAndLogEx(WARNING, "Saflok: Sector 0 information not available for parsing");
        return;
    }

    uint8_t key_bytes_for_s0[MIFARE_KEY_SIZE];
    uint8_t key_type_for_s0; // CORRECTED: Was MifareKeyType, now uint8_t
    bool s0_key_found = false;

    // Prioritize Key A for Sector 0 if available
    if (sector0_info->foundKey[MF_KEY_A]) {
        num_to_bytes(sector0_info->Key[MF_KEY_A], MIFARE_KEY_SIZE, key_bytes_for_s0);
        key_type_for_s0 = MF_KEY_A; // MF_KEY_A is typically #define'd as 0x60
        s0_key_found = true;
        PrintAndLogEx(DEBUG, "Saflok: Using Sector 0 Key A for reading blocks");
    } else if (sector0_info->foundKey[MF_KEY_B]) { // Fallback to Key B for Sector 0
        num_to_bytes(sector0_info->Key[MF_KEY_B], MIFARE_KEY_SIZE, key_bytes_for_s0);
        key_type_for_s0 = MF_KEY_B; // MF_KEY_B is typically #define'd as 0x61
        s0_key_found = true;
        PrintAndLogEx(DEBUG, "Saflok: Using Sector 0 Key B for reading blocks");
    }

    if (s0_key_found == false) {
        PrintAndLogEx(WARNING, "Saflok: No known keys for Sector 0. Cannot read blocks 1 & 2 for parsing");
        return;
    }

    uint8_t block1_content[MFBLOCK_SIZE];
    uint8_t block2_content[MFBLOCK_SIZE];

    // Read absolute block 1 (data block within sector 0)
    if (mf_read_block(1, key_type_for_s0, key_bytes_for_s0, block1_content) != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Saflok: Failed to read card Block 1 using Sector 0 %s key", (key_type_for_s0 == MF_KEY_A) ? "A" : "B");
        return;
    }
    PrintAndLogEx(DEBUG, "Saflok: Successfully read card Block 1");

    // Read absolute block 2 (data block within sector 0)
    if (mf_read_block(2, key_type_for_s0, key_bytes_for_s0, block2_content) != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Saflok: Failed to read card Block 2 using Sector 0 %s key", (key_type_for_s0 == MF_KEY_A) ? "A" : "B");
        return;
    }
    PrintAndLogEx(DEBUG, "Saflok: Successfully read card Block 2");

    uint8_t basicAccess[SAFLOK_BASIC_ACCESS_BYTE_NUM];
    uint8_t decodedBA[SAFLOK_BASIC_ACCESS_BYTE_NUM];

    memcpy(basicAccess, block1_content, MFBLOCK_SIZE);              // 16 bytes from Block 1
    memcpy(basicAccess + MFBLOCK_SIZE, block2_content, 1);          // 1 byte from Block 2

    DecryptSaflokCardData(basicAccess, decodedBA);


    // Byte 0: Key level, LED warning bit, and subgroup functions
    uint8_t key_level = (decodedBA[0] & 0xF0) >> 4;
    uint8_t led_warning = (decodedBA[0] & 0x08) >> 3;

    // Byte 1: Key ID
    uint8_t key_id = decodedBA[1];

    // Byte 2 & 3: KeyRecord, including OpeningKey flag
    uint8_t opening_key = (decodedBA[2] & 0x80) >> 7;
    uint16_t key_record = ((decodedBA[2] & 0x3F) << 8) | decodedBA[3];

    // Byte 5 & 6: EncryptSequence + Combination
    uint16_t sequence_combination_number = ((decodedBA[5] & 0x0F) << 8) | decodedBA[6];

    // Byte 7: OverrideDeadbolt and Days
    uint8_t override_deadbolt = (decodedBA[7] & 0x80) >> 7;
    uint8_t restricted_weekday = decodedBA[7] & 0x7F;

    // Weekday names array
    static const char *weekdays[] = {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"};

    // Buffer to store the resulting string (sufficient size for all weekdays)
    char restricted_weekday_string[128] = {0};
    int restricted_count = 0;

    // Check each bit from Monday to Sunday
    for (int i = 0; i < 7; i++) {
        if (restricted_weekday & (0b01000000 >> i)) {
            // If the bit is set, append the corresponding weekday to the buffer
            if (restricted_count > 0) {
                strcat(restricted_weekday_string, ", ");
            }
            strcat(restricted_weekday_string, weekdays[i]);
            restricted_count++;
        }
    }

    // Determine if all weekdays are restricted
    if (restricted_weekday == 0b01111100) {
        strcpy(restricted_weekday_string, "weekdays");
    }
    // If there are specific restricted days
    else if (restricted_weekday == 0b00000011) {
        strcpy(restricted_weekday_string, "weekends");
    }
    // If no weekdays are restricted
    else if (restricted_weekday == 0) {
        strcpy(restricted_weekday_string, "none");
    }

    // Bytes 14-15: Property number and part of creation year
    uint8_t creation_year_high_bits = (decodedBA[14] & 0xF0);
    uint16_t property_id = ((decodedBA[14] & 0x0F) << 8) | decodedBA[15];

    // Bytes 11-13: Creation date since SAFLOK_YEAR_OFFSET Jan 1st
    uint16_t creation_year = (creation_year_high_bits | (decodedBA[11] >> 4)) + SAFLOK_YEAR_OFFSET;
    uint8_t creation_month = decodedBA[11] & 0x0F;
    uint8_t creation_day = (decodedBA[12] >> 3) & 0x1F;
    uint8_t creation_hour = ((decodedBA[12] & 0x07) << 2) | ((decodedBA[13] & 0xC0) >> 6);
    uint8_t creation_minute = decodedBA[13] & 0x3F;

    // Bytes 8-10: Expiry interval / absolute time components
    uint8_t interval_year_val = (decodedBA[8] >> 4);
    uint8_t interval_month_val = decodedBA[8] & 0x0F;
    uint8_t interval_day_val = (decodedBA[9] >> 3) & 0x1F;
    uint8_t expiry_hour = ((decodedBA[9] & 0x07) << 2) | ((decodedBA[10] & 0xC0) >> 6);
    uint8_t expiry_minute = decodedBA[10] & 0x3F;

    uint16_t expire_year = creation_year + interval_year_val;
    uint8_t expire_month = creation_month + interval_month_val;
    uint8_t expire_day = creation_day + interval_day_val;

    // Handle month rollover for expiration
    while (expire_month > 12) {
        expire_month -= 12;
        expire_year++;
    }

    // Handle day rollover for expiration
    static const uint8_t days_in_month_lookup[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}; // 1-indexed month
    if (expire_month > 0 && expire_month <= 12) {

        while (true) {

            uint8_t max_days = days_in_month_lookup[expire_month];
            if (expire_month == 2 &&
                    (expire_year % 4 == 0 &&
                     (expire_year % 100 != 0 || expire_year % 400 == 0))) {
                max_days = 29; // Leap year
            }

            if (expire_day <= max_days) {
                break;
            }

            if (max_days == 0) { // Should not happen with valid month
                PrintAndLogEx(WARNING, "Saflok: Invalid day/month for expiration rollover calculation");
                break;
            }

            expire_day -= max_days;
            expire_month++;
            if (expire_month > 12) {
                expire_month = 1;
                expire_year++;
            }
        }

    } else if (expire_month != 0) { // Allow 0 if it signifies no expiration or error
        PrintAndLogEx(WARNING, "Saflok: Invalid expiration month ( %u ) before day rollover", expire_month);
    }

    uint8_t checksum = decodedBA[16];
    uint8_t checksum_calculated = CalculateCheckSum(decodedBA);
    bool checksum_valid = (checksum_calculated == checksum);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Saflok details"));
    PrintAndLogEx(SUCCESS, "Key Level............. %u ( %s )", saflok_key_levels[key_level].level_num, saflok_key_levels[key_level].level_name);
    PrintAndLogEx(SUCCESS, "LED Warning........... %s", led_warning ? "Yes" : "No");
    PrintAndLogEx(SUCCESS, "Key ID................ %u ( 0x%02X )", key_id, key_id);
    PrintAndLogEx(SUCCESS, "Key Record............ %u ( 0x%04X )", key_record, key_record);
    PrintAndLogEx(SUCCESS, "Opening Key........... %s", opening_key ? "Yes" : "No");
    PrintAndLogEx(SUCCESS, "Sequence & Combination: %u ( 0x%02X )", sequence_combination_number, sequence_combination_number);
    PrintAndLogEx(SUCCESS, "Override Deadbolt..... %s", override_deadbolt ? "Yes" : "No");
    PrintAndLogEx(SUCCESS, "Restricted Weekdays... %s", restricted_weekday_string);
    PrintAndLogEx(SUCCESS, "Property ID........... %u ( 0x%04X )", property_id, property_id);
    PrintAndLogEx(SUCCESS, "Creation Date......... %04u-%02u-%02u %02u:%02u", creation_year, creation_month, creation_day, creation_hour, creation_minute);
    PrintAndLogEx(SUCCESS, "Expiration Date....... %04u-%02u-%02u %02u:%02u", expire_year, expire_month, expire_day, expiry_hour, expiry_minute);
    PrintAndLogEx(SUCCESS, "Checksum Valid........ ( %s )", checksum_valid ? _GREEN_("ok") : _RED_("fail"));
}

/*
static int usage_hf14_keybrute(void) {
    PrintAndLogEx(NORMAL, "J_Run's 2nd phase of multiple sector nested authentication key recovery");
    PrintAndLogEx(NORMAL, "You have a known 4 last bytes of a key recovered with mf_nonce_brute tool.");
    PrintAndLogEx(NORMAL, "First 2 bytes of key will be bruteforced");
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(NORMAL, " ---[ This attack is obsolete,  try hardnested instead ]---");
    PrintAndLogEx(NORMAL, "Options:");
    PrintAndLogEx(NORMAL, "      h               this help");
    PrintAndLogEx(NORMAL, "      <block number>  target block number");
    PrintAndLogEx(NORMAL, "      <A|B>           target key type");
    PrintAndLogEx(NORMAL, "      <key>           candidate key from mf_nonce_brute tool");
    PrintAndLogEx(NORMAL, "Examples:");
    PrintAndLogEx(NORMAL, _YELLOW_("           hf mf keybrute --blk 1 -k 000011223344"));
    return 0;
}
*/

int mfc_ev1_print_signature(uint8_t *uid, uint8_t uidlen, uint8_t *signature, int signature_len) {
    int index = originality_check_verify(uid, uidlen, signature, signature_len, PK_MFC);
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Tag Signature"));
    return originality_check_print(signature, signature_len, index);
}

int mf_read_uid(uint8_t *uid, int *uidlen, int *nxptype) {
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_NO_DISCONNECT, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_381 = 0;
    if (WaitForIso14aReply(&resp, 2500, NULL, &sel_381) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        DropField();
        return PM3_ERFTRANS;
    }

    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    uint64_t select_status = sel_381;

    // try to request ATS even if tag claims not to support it. If yes => 4
    if (select_status == 2) {
        uint8_t rats[] = { 0xE0, 0x80 }; // FSDI=8 (FSD=256), CID=0
        clearCommandBuffer();
        SendIso14aReader(ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT, rats, sizeof(rats));
        uint16_t rlen_398 = 0;
        if (WaitForIso14aReply(&resp, 2500, &rlen_398, NULL) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            return PM3_ETIMEOUT;
        }

        // Only a well formed ATS, TL plus the bytes TL counts plus CRC, means the
        // PICC entered ISO14443-4.  A 4 bit NAK to RATS is not an ATS.
        if ((rlen_398 > 3) && (resp.data.asBytes[0] == rlen_398 - 2)) {
            memcpy(card.ats, resp.data.asBytes, rlen_398);
            card.ats_len = rlen_398; // note: ats_len includes CRC Bytes
            select_status = 4;
        }
    }

    uint8_t ats_hist_pos = 0;
    if ((card.ats_len > 3) && (card.ats[0] > 1)) {
        ats_hist_pos = 2;
        ats_hist_pos += (card.ats[1] & 0x10) == 0x10;
        ats_hist_pos += (card.ats[1] & 0x20) == 0x20;
        ats_hist_pos += (card.ats[1] & 0x40) == 0x40;
    }

    version_hw_t version_hw = {0};
    // if 4b UID or NXP, try to get version
    int res = hf14a_getversion_data(&card, select_status, &version_hw);
    DropField();

    bool version_hw_available = (res == PM3_SUCCESS);

    if (nxptype) {

        *nxptype = detect_nxp_card(card.sak
                                   , ((card.atqa[1] << 8) + card.atqa[0])
                                   , select_status
                                   , card.ats_len - ats_hist_pos
                                   , card.ats + ats_hist_pos
                                   , card.ats_len
                                   , card.ats
                                   , version_hw_available
                                   , &version_hw
                                  );
    }

    memcpy(uid, card.uid, card.uidlen * sizeof(uint8_t));
    *uidlen = card.uidlen;

    return PM3_SUCCESS;
}

static char *GenerateFilenameByUID(const char *prefix, const char *suffix, const uint8_t *uid, int uidlen) {
    char *fptr = calloc(sizeof(char) * (strlen(prefix) + strlen(suffix)) + uidlen * 2 + 1,  sizeof(uint8_t));
    if (fptr == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return NULL;
    }

    strcpy(fptr, prefix);
    FillFileNameByUID(fptr, uid, suffix, uidlen);
    return fptr;
}

static char *GenerateFilename(const char *prefix, const char *suffix) {
    if (IfPm3Iso14443a() == false) {
        return NULL;
    }

    uint8_t uid[10] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    int uidlen = 0;
    int res = mf_read_uid(uid, &uidlen, NULL);
    if (res != PM3_SUCCESS || !uidlen) {
        PrintAndLogEx(WARNING, "No tag found.");
        return NULL;
    }

    return GenerateFilenameByUID(prefix, suffix, uid, uidlen);
}

// allocates `items` table entries, storing pointer to `*src`
// Each entry stores two keys (A and B), initialized to six-byte value 0xFFFFFFFFFFFF
// Each entry also stores whether the key was "found", defaults to false (0)
static int initSectorTable(sector_t **src, size_t items) {

    (*src) = calloc(items, sizeof(sector_t));
    if (*src == NULL) {
        return PM3_EMALLOC;
    }

    // empty e_sector
    for (size_t i = 0; i < items; i++) {
        for (uint8_t j = 0; j < 2; j++) {
            (*src)[i].Key[j] = 0xffffffffffff;
            // (*src)[i].foundKey[j] = 0; // calloc zero's these already
        }
    }
    return PM3_SUCCESS;
}

static void decode_print_st(uint16_t blockno, uint8_t *data) {
    if (mfIsSectorTrailer(blockno)) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "------------------------ " _CYAN_("Sector trailer decoder") " ------------------------");
        PrintAndLogEx(INFO, " Key A........ " _BRIGHT_GREEN_("%s"), sprint_hex_inrow(data, 6));
        PrintAndLogEx(INFO, " ACR.......... " _MAGENTA_("%s"), sprint_hex_inrow(data + 6, 3));
        PrintAndLogEx(INFO, " User / gpb... %02x", data[9]);
        PrintAndLogEx(INFO, " Key B........ " _GREEN_("%s"), sprint_hex_inrow(data + 10, 6));
        PrintAndLogEx(INFO, "");
        PrintAndLogEx(INFO, "  # | access rights");
        PrintAndLogEx(INFO, "----+-------------------------------------------------------------------");

        if (mfValidateAccessConditions(&data[6]) == false) {
            PrintAndLogEx(WARNING, _RED_("Invalid access conditions"));
        }

        int bln = mfFirstBlockOfSector(mfSectorNum(blockno));
        int blinc = (mfNumBlocksPerSector(mfSectorNum(blockno)) > 4) ? 5 : 1;
        for (int i = 0; i < 4; i++) {
            PrintAndLogEx(INFO, "%3d%c| " _YELLOW_("%s"), bln, ((blinc > 1) && (i < 3) ? '+' : ' '), mfGetAccessConditionsDesc(i, &data[6]));
            bln += blinc;

            if (i == 3) {
                uint8_t cond = mf_get_accesscondition(i, &data[6]);
                if (cond == 0 || cond == 1 || cond == 2) {
                    PrintAndLogEx(INFO, "");
                    PrintAndLogEx(INFO, "OBS!");
                    PrintAndLogEx(INFO, "Key B is readable, it SHALL NOT be able to authenticate on original MFC");
                }
            }
        }

        PrintAndLogEx(INFO, "------------------------------------------------------------------------");
        PrintAndLogEx(NORMAL, "");
    }
}

static uint8_t NumOfSectors(char card) {
    switch (card) {
        case '0' :
            return MIFARE_MINI_MAXSECTOR;
        case '1' :
            return MIFARE_1K_MAXSECTOR;
        case '2' :
            return MIFARE_2K_MAXSECTOR;
        case '4' :
            return MIFARE_4K_MAXSECTOR;
        default  :
            return 0;
    }
}

static char GetFormatFromSector(uint8_t sectors) {
    switch (sectors) {
        case MIFARE_MINI_MAXSECTOR:
            return '0';
        case MIFARE_1K_MAXSECTOR:
            return '1';
        case MIFARE_2K_MAXSECTOR:
            return '2';
        case MIFARE_4K_MAXSECTOR:
            return '4';
        default  :
            return ' ';
    }
}

bool mfc_value(const uint8_t *d, int32_t *val) {
    // values
    int32_t a = (int32_t)MemLeToUint4byte(d);
    uint32_t a_inv = MemLeToUint4byte(d + 4);
    uint32_t b = MemLeToUint4byte(d + 8);

    int val_checks = (
                         (a == b) && (a == ~a_inv) &&
                         (d[12] == (~d[13] & 0xFF)) &&
                         (d[14] == (~d[15] & 0xFF))
                     );

    if (val) {
        *val = a;
    }
    return val_checks;
}

void mf_print_block_one(uint8_t blockno, uint8_t *d, bool verbose) {

    if (blockno == 0) {
        char ascii[24] = {0};
        ascii_to_buffer((uint8_t *)ascii, d, MFBLOCK_SIZE, sizeof(ascii) - 1, 1);
        PrintAndLogEx(INFO, "%3d | " _RED_("%s") "| " _RED_("%s"),
                      blockno,
                      sprint_hex(d, MFBLOCK_SIZE),
                      ascii
                     );
    } else if (mfIsSectorTrailer(blockno)) {

        char keya[26] = {0};
        hex_to_buffer((uint8_t *)keya, d, MIFARE_KEY_SIZE, sizeof(keya) - 1, 0, 1, true);

        char acl[20] = {0};
        hex_to_buffer((uint8_t *)acl, d + MIFARE_KEY_SIZE, 3, sizeof(acl) - 1, 0, 1, true);

        char keyb[26] = {0};
        hex_to_buffer((uint8_t *)keyb, d + 10, MIFARE_KEY_SIZE, sizeof(keyb) - 1, 0, 1, true);

        char ascii[24] = {0};
        ascii_to_buffer((uint8_t *)ascii, d, MFBLOCK_SIZE, sizeof(ascii) - 1, 1);

        PrintAndLogEx(INFO, "%3d | " _BRIGHT_GREEN_("%s") _MAGENTA_("%s") "%02X " _GREEN_("%s") "| " _YELLOW_("%s"),
                      blockno,
                      keya,
                      acl,
                      d[9],
                      keyb,
                      ascii
                     );

    } else {
        int32_t value = 0;
        if (verbose && mfc_value(d, &value)) {
            PrintAndLogEx(INFO, "%3d | " _CYAN_("%s") " %"PRIi32, blockno, sprint_hex_ascii(d, MFBLOCK_SIZE), value);
        } else {
            PrintAndLogEx(INFO, "%3d | %s ", blockno, sprint_hex_ascii(d, MFBLOCK_SIZE));
        }
    }
}

static void mf_print_block(uint16_t maxblocks, uint8_t blockno, uint8_t *d, bool verbose) {
    uint8_t sectorno = mfSectorNum(blockno);

    char secstr[6] = "     ";
    if (mfFirstBlockOfSector(sectorno) == blockno) {
        sprintf(secstr, " %3d ", sectorno);
    }

    if (blockno == 0) {
        char ascii[24] = {0};
        ascii_to_buffer((uint8_t *)ascii, d, MFBLOCK_SIZE, sizeof(ascii) - 1, 1);
        PrintAndLogEx(INFO, "%s| %3d | " _RED_("%s") "| " _RED_("%s"),
                      secstr,
                      blockno,
                      sprint_hex(d, MFBLOCK_SIZE),
                      ascii
                     );

    } else if (mfIsSectorTrailer(blockno)) {

        char keya[26] = {0};
        hex_to_buffer((uint8_t *)keya, d, MIFARE_KEY_SIZE, sizeof(keya) - 1, 0, 1, true);

        char acl[20] = {0};
        hex_to_buffer((uint8_t *)acl, d + MIFARE_KEY_SIZE, 3, sizeof(acl) - 1, 0, 1, true);

        char keyb[26] = {0};
        hex_to_buffer((uint8_t *)keyb, d + 10, MIFARE_KEY_SIZE, sizeof(keyb) - 1, 0, 1, true);

        char ascii[24] = {0};
        ascii_to_buffer((uint8_t *)ascii, d, MFBLOCK_SIZE, sizeof(ascii) - 1, 1);

        if (maxblocks < 18 && blockno >= MIFARE_1K_MAXBLOCK) {
            PrintAndLogEx(INFO,
                          _BACK_BLUE_("%s| %3d | " _YELLOW_("%s"))
                          _BACK_BLUE_(_MAGENTA_("%s"))
                          _BACK_BLUE_("%02X ")
                          _BACK_BLUE_(_YELLOW_("%s"))
                          _BACK_BLUE_("| " _YELLOW_("%s"))
                          ,
                          secstr,
                          blockno,
                          keya,
                          acl,
                          d[9],
                          keyb,
                          ascii
                         );
        } else {
            PrintAndLogEx(INFO, "%s| %3d | " _YELLOW_("%s") _MAGENTA_("%s") "%02X " _YELLOW_("%s") "| " _YELLOW_("%s"),
                          secstr,
                          blockno,
                          keya,
                          acl,
                          d[9],
                          keyb,
                          ascii
                         );
        }
    } else {

        if (maxblocks < 18 && blockno >= MIFARE_1K_MAXBLOCK) {
            // MFC Ev1 signature blocks.
            PrintAndLogEx(INFO, _BACK_BLUE_("%s| %3d | %s"), secstr, blockno, sprint_hex_ascii(d, MFBLOCK_SIZE));
        } else  {
            int32_t value = 0;
            if (verbose && mfc_value(d, &value)) {
                PrintAndLogEx(INFO, "%s| %3d | " _CYAN_("%s") " %"PRIi32, secstr, blockno, sprint_hex_ascii(d, MFBLOCK_SIZE), value);
            } else {
                PrintAndLogEx(INFO, "%s| %3d | %s", secstr, blockno, sprint_hex_ascii(d, MFBLOCK_SIZE));
            }
        }
    }
}

void mf_print_blocks(uint16_t n, uint8_t *d, bool verbose) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "-----+-----+-------------------------------------------------+-----------------");
    PrintAndLogEx(INFO, " sec | blk | data                                            | ascii");
    PrintAndLogEx(INFO, "-----+-----+-------------------------------------------------+-----------------");

    for (uint16_t i = 0; i < n; i++) {
        mf_print_block(n, i, d + (i * MFBLOCK_SIZE), verbose);
    }
    PrintAndLogEx(INFO, "-----+-----+-------------------------------------------------+-----------------");

    if (verbose) {
        PrintAndLogEx(HINT, _CYAN_("cyan") " = value block with decoded value");
        PrintAndLogEx(HINT, _CYAN_("background blue") " = MFC Ev1 signature blocks");
    }

    // MAD detection
    if (n * MFBLOCK_SIZE >= sizeof(mad1_sector_t) && HasMADKey((const mad1_sector_t *)d)) {
        PrintAndLogEx(HINT, "Hint: MAD key detected. Try `" _YELLOW_("hf mf mad") "` for more details");
    }
    PrintAndLogEx(NORMAL, "");
}

// assumes n is in number of blocks 0..255
int mf_print_keys(uint16_t n, uint8_t *d) {
    uint8_t sectors = 0;
    switch (n) {
        case MIFARE_MINI_MAXBLOCK:
            sectors = MIFARE_MINI_MAXSECTOR;
            break;
        case MIFARE_2K_MAXBLOCK:
            sectors = MIFARE_2K_MAXSECTOR;
            break;
        case MIFARE_4K_MAXBLOCK:
            sectors = MIFARE_4K_MAXSECTOR;
            break;
        case MIFARE_1K_EV1_MAXBLOCK:
            sectors = MIFARE_1K_EV1_MAXSECTOR;
            break;
        case MIFARE_1K_MAXBLOCK:
            sectors = MIFARE_1K_MAXSECTOR;
            break;
        default:
            sectors = MIFARE_1K_MAXSECTOR;
            n = MIN(n, MIFARE_1K_MAXBLOCK);
            break;
    }

    sector_t *e_sector = calloc(sectors, sizeof(sector_t));
    if (e_sector == NULL) {
        return PM3_EMALLOC;
    }

    for (uint16_t i = 0; i < n; i++) {
        if (mfIsSectorTrailer(i) == false) {
            continue;
        }
        // zero based index...
        uint8_t lookup = mfSectorNum(i);
        uint8_t sec = MIN(sectors - 1, lookup);
        e_sector[sec].foundKey[0] = 1;
        e_sector[sec].Key[0] = bytes_to_num(d + (i * MFBLOCK_SIZE), MIFARE_KEY_SIZE);
        e_sector[sec].foundKey[1] = 1;
        e_sector[sec].Key[1] = bytes_to_num(d + (i * MFBLOCK_SIZE) + 10, MIFARE_KEY_SIZE);
    }
    printKeyTable(sectors, e_sector);
    free(e_sector);
    return PM3_SUCCESS;
}

// MFC dump ,  extract and save the keys to key file
// assumes n is in number of blocks 0..255
static int mf_save_keys_from_arr(uint16_t n, uint8_t *d) {
    // UID for the file name is in block 0
    if (n == 0) {
        PrintAndLogEx(WARNING, "No blocks to extract keys from");
        return PM3_EINVARG;
    }

    uint8_t sectors = 0;
    switch (n) {
        case MIFARE_MINI_MAXBLOCK:
            sectors = MIFARE_MINI_MAXSECTOR;
            break;
        case MIFARE_2K_MAXBLOCK:
            sectors = MIFARE_2K_MAXSECTOR;
            break;
        case MIFARE_4K_MAXBLOCK:
            sectors = MIFARE_4K_MAXSECTOR;
            break;
        case MIFARE_1K_EV1_MAXBLOCK:
            sectors = MIFARE_1K_EV1_MAXSECTOR;
            break;
        case MIFARE_1K_MAXBLOCK:
        default:
            sectors = MIFARE_1K_MAXSECTOR;
            n = MIN(n, MIFARE_1K_MAXBLOCK);
            break;
    }

    uint16_t keysize = 2 * MIFARE_KEY_SIZE * sectors;

    uint8_t *keys = calloc(keysize, sizeof(uint8_t));
    if (keys == NULL) {
        return PM3_EMALLOC;
    }

    uint8_t sector = 0;
    for (uint16_t i = 0; i < n; i++) {
        if (mfIsSectorTrailer(i)) {
            // key A offset in ST block
            memcpy(keys + (MIFARE_KEY_SIZE * sector), d + (i * MFBLOCK_SIZE), MIFARE_KEY_SIZE);

            // key B offset in ST block
            memcpy(keys + (MIFARE_KEY_SIZE * sectors) + (MIFARE_KEY_SIZE * sector), d + (i * MFBLOCK_SIZE) + 10, MIFARE_KEY_SIZE);

            sector++;
        }
    }

    char fn[FILE_PATH_SIZE] = {0};
    snprintf(fn, sizeof(fn), "hf-mf-%s-key", sprint_hex_inrow(d, 4));
    saveFileEx(fn, ".bin", keys, keysize, spDump);
    free(keys);
    return PM3_SUCCESS;
}

/*
static void mf_print_values(uint16_t n, uint8_t *d) {

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "Looking for value blocks...");
    PrintAndLogEx(NORMAL, "");
    uint8_t cnt = 0;
    int32_t value = 0;
    for (uint16_t i = 0; i < n; i++) {

        if (mfc_value(d + (i * MFBLOCK_SIZE), &value))  {
            PrintAndLogEx(INFO, "%03d | " _YELLOW_("%" PRIi32) " " _YELLOW_("0x%" PRIX32), i, value, value);
            ++cnt;
        }
    }

    if (cnt) {
        PrintAndLogEx(INFO, "Found %u value blocks in file", cnt);
        PrintAndLogEx(NORMAL, "");
    }
}
*/

void mf_print_sector_hdr(uint8_t sector) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "  # | sector " _GREEN_("%02d") " / " _GREEN_("0x%02X") "                                | ascii", sector, sector);
    PrintAndLogEx(INFO, "----+-------------------------------------------------+-----------------");
}


// assumes n is in number of blocks 0..255
static void mf_analyse_acl(uint16_t n, uint8_t *d) {

    for (uint16_t b = 3; b < n; b++) {
        if (mfIsSectorTrailer(b) == false) {
            continue;
        }

        uint8_t block[MFBLOCK_SIZE] = {0x00};
        memcpy(block, d + (b * MFBLOCK_SIZE), MFBLOCK_SIZE);

        // ensure access right isn't messed up.
        if (mfValidateAccessConditions(&block[6]) == false) {
            PrintAndLogEx(WARNING, "Invalid Access Conditions on sector " _YELLOW_("%u"), mfSectorNum(b));
        }

        // Warn if ACL is strict read-only
        uint8_t bar = mfNumBlocksPerSector(mfSectorNum(b));
        for (uint8_t foo = 0; foo < bar; foo++) {
            if (mfReadOnlyAccessConditions(foo, &block[6])) {
                PrintAndLogEx(WARNING, _YELLOW_("s%u / b%u") " - Strict ReadOnly Access Conditions detected", mfSectorNum(b), b - bar + 1 + foo);
            }
        }
    }
}

// Everything `hf mf view` shows once the block data is in hand. Shared so a dump
// read straight off the card gets the same treatment as one loaded from a file -
// the key extraction and the VIGIK decode used to be reachable only via a file.
static int mf_view_dump(uint8_t *dump, size_t bytes_read, uint16_t block_cnt, bool verbose, bool save_keys) {

    mf_print_blocks(block_cnt, dump, verbose);

    if (verbose) {
        mf_print_keys(block_cnt, dump);
        mf_analyse_acl(block_cnt, dump);
    }

    if (save_keys) {
        mf_save_keys_from_arr(block_cnt, dump);
    }

    if (is_valid_hid_card(dump, bytes_read)) {
        (void)hid_parser_parse(dump, bytes_read);
    }

    if (is_valid_vigik_card(dump, bytes_read)) {
        (void)vigik_parser_parse(dump, bytes_read);
    }

    if (is_valid_hexact_card(dump, bytes_read)) {
        (void)hexact_parser_parse(dump, bytes_read);
    }

    if (is_valid_proac_card(dump, bytes_read)) {
        (void)proac_parser_parse(dump, bytes_read);
    }

    if (is_valid_rkf_card(dump, bytes_read)) {
        (void)rkf_parser_parse(dump, bytes_read);
    }

    (void)transit_mfc_parse(dump, bytes_read);

    return PM3_SUCCESS;
}

/*
 Sector trailer sanity checks.
 Warn if ACL is strict read-only,  or invalid ACL.
*/
static int mf_analyse_st_block(uint8_t blockno, uint8_t *block, bool force) {

    if (mfIsSectorTrailer(blockno) == false) {
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "Sector trailer ( ST ) write detected");

    // ensure access right isn't messed up.
    if (mfValidateAccessConditions(&block[6]) == false) {
        PrintAndLogEx(WARNING, "Invalid Access Conditions detected, replacing with default values");
        memcpy(block + 6, "\xFF\x07\x80\x69", 4);
    }

    bool ro_detected = false;
    //uint8_t bar = mfNumBlocksPerSector(mfSectorNum(blockno));
    uint8_t bar = 4;
    for (uint8_t foo = 0; foo < bar; foo++) {
        if (mfReadOnlyAccessConditions(foo, &block[6])) {
            // WARNING: Sectors 33+ assume ACLs apply to groups of 4 blocks, not 1 block.
            // The code as-is is bugged and actually wastes iterations. If you have 16 blocks, it'll run all 16 but only error out like it's a 4-block sector.
            if (blockno < 128)
                PrintAndLogEx(WARNING, "Strict ReadOnly Access Conditions on block " _YELLOW_("%u") " detected", blockno - bar + 1 + foo);
            else
                PrintAndLogEx(WARNING, "Strict ReadOnly Access Conditions on blocks " _YELLOW_("%u-%u") " detected", blockno - bar * 4 + 1 + foo * 5, blockno - bar * 4 + 1 + foo * 5 + 4);
            ro_detected = true;
        }
    }
    if (ro_detected) {
        if (force) {
            PrintAndLogEx(WARNING, " --force override, continuing...");
        } else {
            PrintAndLogEx(INFO, "Exiting, please run `" _YELLOW_("hf mf acl -d %s") "` to understand", sprint_hex_inrow(&block[6], 3));
            PrintAndLogEx(INFO, "Use `" _YELLOW_("--force") "` to override and write this data");
            return PM3_EINVARG;
        }
    } else {
        PrintAndLogEx(SUCCESS, "ST checks ( " _GREEN_("ok") " )");
    }

    return PM3_SUCCESS;
}

// key file keys into a read sector trailer, key B only where the card hides it
static void mfc_dump_trailer_keys(uint8_t *data, const uint8_t *keya, const uint8_t *keyb) {
    memcpy(data, keya, MIFARE_KEY_SIZE);
    uint8_t trailer_acl = mf_get_accesscondition(3, &data[6]);
    if (trailer_acl != 0 && trailer_acl != 1 && trailer_acl != 2) {
        memcpy(data + 10, keyb, MIFARE_KEY_SIZE);
    }
}

// whole card read on the device, same rules as the loop in mfc_read_tag
static int mfc_read_tag_device(uint8_t *carddata, uint8_t numSectors, uint8_t *keyA, uint8_t *keyB) {

    mf_dump_t payload = {
        .sectorcnt = numSectors,
        .retries = MIFARE_SECTOR_RETRY,
    };
    memcpy(payload.keya, keyA, numSectors * MIFARE_KEY_SIZE);
    memcpy(payload.keyb, keyB, numSectors * MIFARE_KEY_SIZE);

    PrintAndLogEx(INFO, "Dumping all blocks from card...");

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_DUMP, (uint8_t *)&payload, sizeof(payload));

    // the device sends WTX while it works
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_DUMP, &resp, 2500) == false) {
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        return resp.status;
    }

    const mf_dump_resp_t *r = (const mf_dump_resp_t *)resp.data.asBytes;
    uint16_t blocks = mfFirstBlockOfSector(numSectors - 1) + mfNumBlocksPerSector(numSectors - 1);
    if ((resp.length != sizeof(mf_dump_resp_t)) || (r->blocks != blocks)) {
        return PM3_ESOFT;
    }

    uint8_t *data = calloc(blocks * MFBLOCK_SIZE, sizeof(uint8_t));
    if (data == NULL) {
        return PM3_EMALLOC;
    }

    if (GetFromDevice(BIG_BUF, data, blocks * MFBLOCK_SIZE, r->startidx, NULL, 0, NULL, 2500, false) == false) {
        free(data);
        return PM3_ETIMEOUT;
    }

    for (uint8_t sectorNo = 0; sectorNo < numSectors; sectorNo++) {

        if (r->sector_status[sectorNo] & MFDUMP_SECTOR_ACL_FAILED) {
            PrintAndLogEx(FAILED, "Failed to read access rights for sector %2d  ( fallback to default )", sectorNo);
        }

        // as the client side loop, a failing key A is not put into the trailer
        if (r->sector_status[sectorNo] & MFDUMP_SECTOR_KEYA_FAILED) {
            memset(keyA + (sectorNo * MIFARE_KEY_SIZE), 0x00, MIFARE_KEY_SIZE);
        }

        for (uint8_t blockNo = 0; blockNo < mfNumBlocksPerSector(sectorNo); blockNo++) {

            uint16_t b = mfFirstBlockOfSector(sectorNo) + blockNo;
            uint8_t *bd = data + (b * MFBLOCK_SIZE);

            if (r->block_status[b] & MFDUMP_BLOCK_DENIED) {
                PrintAndLogEx(WARNING, "Access rights prevent reading sector... " _YELLOW_("%2d") " block... " _YELLOW_("%3d") " ( skip )", sectorNo, blockNo);
                continue;
            }

            if ((r->block_status[b] & MFDUMP_BLOCK_OK) == 0) {
                PrintAndLogEx(FAILED, "Sector... %2d Block... %2d ( " _RED_("fail") " )", sectorNo, blockNo);
                continue;
            }

            if (mfIsSectorTrailerBasedOnBlocks(sectorNo, blockNo)) {
                mfc_dump_trailer_keys(bd, keyA + (sectorNo * MIFARE_KEY_SIZE), keyB + (sectorNo * MIFARE_KEY_SIZE));
            }

            memcpy(carddata + (b * MFBLOCK_SIZE), bd, MFBLOCK_SIZE);
        }
    }

    free(data);
    PrintAndLogEx(SUCCESS, "Succeeded in dumping all blocks");
    return PM3_SUCCESS;
}

/* Reads data from tag
 * @param card: (output) card info
 * @param carddata: (output) card data
 * @param numSectors: size of the card
 * @param keyFileName: filename containing keys or NULL.
 * @param legacy: read block by block from the client
*/
static int mfc_read_tag(iso14a_card_select_t *card, uint8_t *carddata, uint8_t numSectors, char *keyfn, bool legacy) {

    // Select card to get UID/UIDLEN/ATQA/SAK information
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_921 = 0;
    if (WaitForIso14aReply(&resp, 1500, NULL, &sel_921) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        return PM3_ETIMEOUT;
    }

    uint64_t select_status = sel_921;
    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return PM3_ESOFT;
    }

    // store card info
    memcpy(card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    char *fptr = NULL;
    if (keyfn == NULL || keyfn[0] == '\0') {
        fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (fptr == NULL) {
            return PM3_ESOFT;
        }

        keyfn = fptr ;
    }

    size_t alen = 0, blen = 0;
    uint8_t *keyA = NULL, *keyB = NULL;
    if (loadFileBinaryKey(keyfn, "", (void **)&keyA, (void **)&keyB, &alen, &blen, true) != PM3_SUCCESS) {
        free(fptr);
        return PM3_ESOFT;
    }
    free(fptr);

    if ((alen < (numSectors * MIFARE_KEY_SIZE)) || (blen < (numSectors * MIFARE_KEY_SIZE))) {
        PrintAndLogEx(WARNING, "Key file is too small for selected card type");
        free(keyA);
        free(keyB);
        return PM3_ELENGTH;
    }

    if (legacy == false) {
        int res = mfc_read_tag_device(carddata, numSectors, keyA, keyB);
        if (res == PM3_EOPABORTED) {
            PrintAndLogEx(WARNING, "Button pressed. Aborted\n");
        }

        if ((res == PM3_SUCCESS) || (res == PM3_EOPABORTED)) {
            free(keyA);
            free(keyB);
            return res;
        }
        PrintAndLogEx(INFO, "Device side dump failed ( %d ), reading block by block", res);
    }

    PrintAndLogEx(INFO, "Reading sector access bits...");
    PrintAndLogEx(INFO, "." NOLF);

    uint8_t rights[40][4] = {0};

    mf_readblock_t payload;
    uint8_t current_key;

    for (uint8_t sectorNo = 0; sectorNo < numSectors; sectorNo++) {

        current_key = MF_KEY_A;

        for (uint8_t tries = 0; tries < MIFARE_SECTOR_RETRY; tries++) {
            PrintAndLogEx(NORMAL, "." NOLF);
            fflush(stdout);

            if (kbd_enter_pressed()) {
                PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
                free(keyA);
                free(keyB);
                return PM3_EOPABORTED;
            }

            payload.blockno = mfFirstBlockOfSector(sectorNo) + mfNumBlocksPerSector(sectorNo) - 1;
            payload.keytype = current_key;

            memcpy(payload.key, (current_key == MF_KEY_A) ? keyA + (sectorNo * MIFARE_KEY_SIZE) : keyB + (sectorNo * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);

            clearCommandBuffer();
            SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));

            if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500)) {

                uint8_t *data = resp.data.asBytes;
                if (resp.status == PM3_SUCCESS) {
                    rights[sectorNo][0] = ((data[7] & 0x10) >> 2) | ((data[8] & 0x1) << 1) | ((data[8] & 0x10) >> 4); // C1C2C3 for data area 0
                    rights[sectorNo][1] = ((data[7] & 0x20) >> 3) | ((data[8] & 0x2) << 0) | ((data[8] & 0x20) >> 5); // C1C2C3 for data area 1
                    rights[sectorNo][2] = ((data[7] & 0x40) >> 4) | ((data[8] & 0x4) >> 1) | ((data[8] & 0x40) >> 6); // C1C2C3 for data area 2
                    rights[sectorNo][3] = ((data[7] & 0x80) >> 5) | ((data[8] & 0x8) >> 2) | ((data[8] & 0x80) >> 7); // C1C2C3 for sector trailer
                    break;
                } else if (tries == (MIFARE_SECTOR_RETRY / 2)) { // after half unsuccessful tries, give key B a go
                    PrintAndLogEx(WARNING, "\nTrying with " _YELLOW_("key B") " instead...");
                    current_key = MF_KEY_B;
                    PrintAndLogEx(INFO, "." NOLF);
                } else if (tries == (MIFARE_SECTOR_RETRY - 1)) { // on last try set defaults
                    PrintAndLogEx(FAILED, "\nFailed to read access rights for sector %2d  ( fallback to default )", sectorNo);
                    rights[sectorNo][0] = rights[sectorNo][1] = rights[sectorNo][2] = 0x00;
                    rights[sectorNo][3] = 0x01;
                }
            } else {
                PrintAndLogEx(FAILED, "\nTimeout reading access rights for sector... %2d  ( fallback to default )", sectorNo);
                rights[sectorNo][0] = rights[sectorNo][1] = rights[sectorNo][2] = 0x00;
                rights[sectorNo][3] = 0x01;
            }
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Finished reading sector access bits");
    PrintAndLogEx(INFO, "Dumping all blocks from card...");

    for (uint8_t sectorNo = 0; sectorNo < numSectors; sectorNo++) {

        for (uint8_t blockNo = 0; blockNo < mfNumBlocksPerSector(sectorNo); blockNo++) {

            bool received = false;
            current_key = MF_KEY_A;
            uint8_t data_area = (sectorNo < 32) ? blockNo : blockNo / 5;
            if (!mfIsSectorTrailerBasedOnBlocks(sectorNo, blockNo) && rights[sectorNo][data_area] == 0x07) {                                     // no key would work
                PrintAndLogEx(WARNING, "Access rights prevent reading sector... " _YELLOW_("%2d") " block... " _YELLOW_("%3d") " ( skip )", sectorNo, blockNo);
                continue;
            }

            for (uint8_t tries = 0; tries < MIFARE_SECTOR_RETRY; tries++) {

                if (mfIsSectorTrailerBasedOnBlocks(sectorNo, blockNo)) {

                    // sector trailer. At least the Access Conditions can always be read with key A.
                    payload.blockno = mfFirstBlockOfSector(sectorNo) + blockNo;
                    payload.keytype = current_key;
                    memcpy(payload.key, (current_key == MF_KEY_A) ? keyA + (sectorNo * MIFARE_KEY_SIZE) : keyB + (sectorNo * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);

                    clearCommandBuffer();
                    SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));
                    received = WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500);

                } else {
                    // data block. Check if it can be read with key A or key B
                    if ((rights[sectorNo][data_area] == 0x03) || (rights[sectorNo][data_area] == 0x05)) {
                        // only key B would work
                        payload.blockno = mfFirstBlockOfSector(sectorNo) + blockNo;
                        payload.keytype = MF_KEY_B;
                        memcpy(payload.key, keyB + (sectorNo * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);

                        clearCommandBuffer();
                        SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));
                        received = WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500);

                    } else {
                        // key A would work
                        payload.blockno = mfFirstBlockOfSector(sectorNo) + blockNo;
                        payload.keytype = current_key;
                        memcpy(payload.key, (current_key == MF_KEY_A) ? keyA + (sectorNo * MIFARE_KEY_SIZE) : keyB + (sectorNo * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);

                        clearCommandBuffer();
                        SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));
                        received = WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500);
                    }
                }

                if (received) {
                    if (resp.status == PM3_SUCCESS) {
                        // break the re-try loop
                        break;
                    }
                    if ((current_key == MF_KEY_A) && (tries == (MIFARE_SECTOR_RETRY / 2))) {
                        // Half the tries failed with key A. Swap for key B
                        current_key = MF_KEY_B;

                        // clear out keyA since it failed.
                        memset(keyA + (sectorNo * MIFARE_KEY_SIZE), 0x00, MIFARE_KEY_SIZE);
                    }
                }
            }

            if (received) {

                if (resp.status == PM3_SUCCESS) {

                    uint8_t *data  = resp.data.asBytes;

                    if (mfIsSectorTrailerBasedOnBlocks(sectorNo, blockNo)) {
                        // sector trailer. Key A is never readable; preserve Key B when ACL allows it.
                        mfc_dump_trailer_keys(data, keyA + (sectorNo * MIFARE_KEY_SIZE), keyB + (sectorNo * MIFARE_KEY_SIZE));
                    }

                    memcpy(carddata + (MFBLOCK_SIZE * (mfFirstBlockOfSector(sectorNo) + blockNo)), data, MFBLOCK_SIZE);
                    PrintAndLogEx(INPLACE, "Sector... " _YELLOW_("%2d") " block..." _YELLOW_("%2d") " ( " _GREEN_("ok") " )", sectorNo, blockNo);
                } else {
                    PrintAndLogEx(FAILED, "\nSector... %2d Block... %2d ( " _RED_("fail") " )", sectorNo, blockNo);
                }
            } else {
                PrintAndLogEx(WARNING, "Timeout reading sector... %2d  block... %2d", sectorNo, blockNo);
            }
        }
    }


    free(keyA);
    free(keyB);

    PrintAndLogEx(SUCCESS, "\nSucceeded in dumping all blocks");
    return PM3_SUCCESS ;
}

static int mf_load_keys(uint8_t **pkeyBlock, uint32_t *pkeycnt, uint8_t *userkey, int userkeylen, const char *filename, int fnlen, bool load_default, bool verbose) {
    // Handle Keys
    *pkeycnt = 0;
    *pkeyBlock = NULL;
    uint8_t *p;
    // Handle user supplied key
    // (it considers *pkeycnt and *pkeyBlock as possibly non-null so logic can be easily reordered)
    if (userkeylen >= MIFARE_KEY_SIZE) {
        int numKeys = userkeylen / MIFARE_KEY_SIZE;
        p = realloc(*pkeyBlock, numKeys * MIFARE_KEY_SIZE);
        if (p == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            free(*pkeyBlock);
            return PM3_EMALLOC;
        }
        *pkeyBlock = p;

        memcpy(*pkeyBlock, userkey, numKeys * MIFARE_KEY_SIZE);

        for (int i = 0; i < numKeys; i++) {
            PrintAndLogEx(DEBUG, _YELLOW_("%2d") " - %s", i, sprint_hex(*pkeyBlock + i * MIFARE_KEY_SIZE, MIFARE_KEY_SIZE));
        }
        *pkeycnt += numKeys;
        if (verbose) {
            PrintAndLogEx(SUCCESS, "loaded " _GREEN_("%d") " user keys", numKeys);
        }
    }

    if (load_default) {
        // Handle default keys
        p = realloc(*pkeyBlock, (*pkeycnt + ARRAYLEN(g_mifare_default_keys)) * MIFARE_KEY_SIZE);
        if (p == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            free(*pkeyBlock);
            return PM3_EMALLOC;
        }
        *pkeyBlock = p;
        // Copy default keys to list
        for (uint32_t i = 0; i < ARRAYLEN(g_mifare_default_keys); i++) {
            num_to_bytes(g_mifare_default_keys[i], MIFARE_KEY_SIZE, (uint8_t *)(*pkeyBlock + (*pkeycnt + i) * MIFARE_KEY_SIZE));
            PrintAndLogEx(DEBUG, _YELLOW_("%2u") " - %s", *pkeycnt + i, sprint_hex(*pkeyBlock + (*pkeycnt + i) * MIFARE_KEY_SIZE, MIFARE_KEY_SIZE));
        }
        *pkeycnt += ARRAYLEN(g_mifare_default_keys);
        if (verbose) {
            PrintAndLogEx(SUCCESS, "loaded " _GREEN_("%zu") " hardcoded keys", ARRAYLEN(g_mifare_default_keys));
        }
    }

    // Handle user supplied dictionary file
    if (fnlen > 0) {
        uint32_t loaded_numKeys = 0;
        uint8_t *keyBlock_tmp = NULL;
        int res = loadFileDICTIONARY_safe(filename, (void **) &keyBlock_tmp, MIFARE_KEY_SIZE, &loaded_numKeys);
        if (res != PM3_SUCCESS || loaded_numKeys == 0 || keyBlock_tmp == NULL) {
            PrintAndLogEx(FAILED, "An error occurred while loading the dictionary!");
            free(keyBlock_tmp);
            free(*pkeyBlock);
            return PM3_EFILE;
        } else {
            p = realloc(*pkeyBlock, (*pkeycnt + loaded_numKeys) * MIFARE_KEY_SIZE);
            if (p == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                free(keyBlock_tmp);
                free(*pkeyBlock);
                return PM3_EMALLOC;
            }
            *pkeyBlock = p;
            memcpy(*pkeyBlock + *pkeycnt * MIFARE_KEY_SIZE, keyBlock_tmp, loaded_numKeys * MIFARE_KEY_SIZE);
            *pkeycnt += loaded_numKeys;
            free(keyBlock_tmp);
        }
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfAcl(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf acl",
                  "Print decoded MIFARE access rights ( ACL ), \n"
                  "  A = key A\n"
                  "  B = key B\n"
                  "  AB = both key A and B\n"
                  "  ACCESS = access bytes inside sector trailer block\n"
                  "  Increment, decrement, transfer, restore is for value blocks",
                  "hf mf acl\n"
                  "hf mf acl -d FF0780\n");

    void *argtable[] = {
        arg_param_begin,
        arg_str1("d", "data", "<hex>", "ACL bytes specified as 3 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int acllen = 0;
    uint8_t acl[3] = {0};
    CLIGetHexWithReturn(ctx, 1, acl, &acllen);
    CLIParserFree(ctx);

    if (acllen && acllen != 3) {
        PrintAndLogEx(FAILED, "ACL length must be 3 bytes. Got %d", acllen);
        return PM3_EINVARG;
    }
    PrintAndLogEx(NORMAL, "");

    // look up common default ACL bytes and print a fingerprint line about it.
    if (memcmp(acl, "\xFF\x07\x80", 3) == 0) {
        PrintAndLogEx(INFO, "ACL... " _GREEN_("%s") " ( transport configuration )", sprint_hex(acl, sizeof(acl)));
    } else if (memcmp(acl, "\x7F\x07\x88", 3) == 0) {
        PrintAndLogEx(INFO, "ACL... " _GREEN_("%s") " ( key B enabler configuration )", sprint_hex(acl, sizeof(acl)));
    } else if (memcmp(acl, "\x78\x77\x88", 3) == 0) {
        PrintAndLogEx(INFO, "ACL... " _GREEN_("%s") " ( no value-commands configuration )", sprint_hex(acl, sizeof(acl)));
    } else {
        PrintAndLogEx(INFO, "ACL... " _GREEN_("%s"), sprint_hex(acl, sizeof(acl)));
    }
    if (mfValidateAccessConditions(acl) == false) {
        PrintAndLogEx(ERR, _RED_("Invalid Access Conditions, NEVER write these on a card!"));
    }
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "  # | Access rights");
    PrintAndLogEx(INFO, "----+-----------------------------------------------------------------");
    for (int i = 0; i < 4; i++) {
        PrintAndLogEx(INFO, "%3d | " _YELLOW_("%s"), i, mfGetAccessConditionsDesc(i, acl));
    }
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

// block / sector number from the command line, 4K is the largest card
static bool mfc_valid_blockno(int64_t b) {
    if ((b < 0) || (b >= MIFARE_4K_MAXBLOCK)) {
        PrintAndLogEx(WARNING, "Block number must be 0 - %d, got %" PRId64, MIFARE_4K_MAXBLOCK - 1, b);
        return false;
    }
    return true;
}

static bool mfc_valid_sectorno(int64_t s) {
    if ((s < 0) || (s >= MIFARE_4K_MAXSECTOR)) {
        PrintAndLogEx(WARNING, "Sector number must be 0 - %d, got %" PRId64, MIFARE_4K_MAXSECTOR - 1, s);
        return false;
    }
    return true;
}

// single key option, a wrong length is dropped as if not given
static void mfc_check_cli_key(const char *name, uint8_t *key, int *keylen) {
    if ((*keylen != 0) && (*keylen != MIFARE_KEY_SIZE)) {
        PrintAndLogEx(WARNING, "%s invalid length, skipping...", name);
        memset(key, 0x00, MIFARE_KEY_SIZE);
        *keylen = 0;
    }
}

static int CmdHF14AMfDarkside(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf darkside",
                  "Darkside attack",
                  "hf mf darkside\n"
                  "hf mf darkside --blk 16\n"
                  "hf mf darkside --blk 16 -b\n");

    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "blk", "<dec> ", "Target block"),
        arg_lit0("b", NULL, "Target key B instead of default key A"),
        arg_int0("c", NULL, "<dec>", "Target key type is key A + offset"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int blk = arg_get_int_def(ctx, 1, 0);
    if (mfc_valid_blockno(blk) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t blockno = blk;
    uint8_t key_type = MF_KEY_A;

    if (arg_get_lit(ctx, 2)) {
        PrintAndLogEx(INFO, "Targeting key B");
        key_type = MF_KEY_B;
    }

    uint8_t prev_keytype = key_type;
    key_type = arg_get_int_def(ctx, 3, key_type);
    if (arg_get_lit(ctx, 2) && (key_type != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single target key type");
        return PM3_EINVARG;
    }
    // mf_dark_side expects the full command byte 0x6x
    key_type += MIFARE_AUTH_KEYA;

    CLIParserFree(ctx);

    uint64_t key = 0;
    uint64_t t1 = msclock();
    int res = mf_dark_side(blockno, key_type, &key);
    t1 = msclock() - t1;

    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(SUCCESS, "Found valid key [ "_GREEN_("%012" PRIX64) " ]", key);
    PrintAndLogEx(SUCCESS, "Time in darkside " _YELLOW_("%s") "\n", sprint_duration(t1));
    return PM3_SUCCESS;
}

static int CmdHF14AMfWrBl(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf wrbl",
                  "Write MIFARE Classic block with 16 hex bytes of data\n"
                  " \n"
                  "Sector 0 / Block 0 - Manufacturer block\n"
                  "When writing to block 0 you must use a VALID block 0 data ( UID, BCC, SAK, ATQA )\n"
                  "Writing an invalid block 0 means rendering your Magic GEN2 card undetectable. \n"
                  "Look in the magic_cards_notes.md file for help to resolve it.\n"
                  " \n"
                  "`--force` param is used to override warnings like bad ACL and BLOCK 0 writes.\n"
                  "          if not specified, it will exit if detected",
                  "hf mf wrbl --blk 1 -d 000102030405060708090a0b0c0d0e0f\n"
                  "hf mf wrbl --blk 1 -k A0A1A2A3A4A5 -d 000102030405060708090a0b0c0d0e0f\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1(NULL, "blk", "<dec>", "block number"),
        arg_lit0("a", NULL, "input key type is key A ( def )"),
        arg_lit0("b", NULL, "input key type is key B"),
        arg_int0("c", NULL, "<dec>", "input key type is key A + offset"),
        arg_lit0(NULL, "force", "override warnings"),
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes"),
        arg_str0("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int b = arg_get_int_def(ctx, 1, 1);

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 2) && arg_get_lit(ctx, 3)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 3)) {
        keytype = MF_KEY_B;
    }
    uint8_t prev_keytype = keytype;
    keytype = arg_get_int_def(ctx, 4, keytype);
    if ((arg_get_lit(ctx, 2) || arg_get_lit(ctx, 3)) && (keytype != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    }
    bool force = arg_get_lit(ctx, 5);

    int keylen = 0;
    uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CLIGetHexWithReturn(ctx, 6, key, &keylen);

    uint8_t block[MFBLOCK_SIZE] = {0x00};
    int blen = 0;
    CLIGetHexWithReturn(ctx, 7, block, &blen);
    CLIParserFree(ctx);

    if (keylen && keylen != 6) {
        PrintAndLogEx(WARNING, "Key must be 12 hex digits. Got %d", keylen);
        return PM3_EINVARG;
    }

    if (blen != MFBLOCK_SIZE) {
        PrintAndLogEx(WARNING, "block data must include 16 HEX bytes. Got %i", blen);
        return PM3_EINVARG;
    }

    if (mfc_valid_blockno(b) == false) {
        return PM3_EINVARG;
    }

    // BLOCK 0 detection
    if (b == 0 && force == false) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "Targeting Sector 0 / Block 0 - Manufacturer block");
        PrintAndLogEx(INFO, "Read the helptext for details before writing to this block");
        PrintAndLogEx(INFO, "You must use param `" _YELLOW_("--force") "` to write to this block");
        PrintAndLogEx(NORMAL, "");
        return PM3_EINVARG;
    }

    uint8_t blockno = (uint8_t)b;

    if (mf_analyse_st_block(blockno, block, force) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    if (keytype < 2) {
        PrintAndLogEx(INFO, "Writing block no %d, key type:%c - %s", blockno, (keytype == MF_KEY_B) ? 'B' : 'A', sprint_hex_inrow(key, sizeof(key)));
    } else {
        PrintAndLogEx(INFO, "Writing block no %d, key type:%02x - %s", blockno, MIFARE_AUTH_KEYA + keytype, sprint_hex_inrow(key, sizeof(key)));
    }

    PrintAndLogEx(INFO, "data: %s", sprint_hex(block, sizeof(block)));

    uint8_t data[26];
    memcpy(data, key, sizeof(key));
    memcpy(data + 10, block, sizeof(block));
    clearCommandBuffer();
    mf_writeblock_ex_t payload = {
        .wakeup = MF_WAKE_WUPA,
        .auth_cmd = MIFARE_AUTH_KEYA + (keytype & 0xF),
        .write_cmd = ISO14443A_CMD_WRITEBLOCK,
        .block_no = blockno,
    };
    memcpy(payload.key, data, MIFARE_KEY_SIZE);
    memcpy(payload.block_data, data + 10, MFBLOCK_SIZE);

    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "command execution time out");
        return PM3_ETIMEOUT;
    }

    int status = resp.status;
    if (status == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Write ( " _GREEN_("ok") " )");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf rdbl") "` to verify");
    } else if (status == PM3_ETEAROFF) {
        return status;
    } else {
        PrintAndLogEx(FAILED, "Write ( " _RED_("fail") " )");
        // suggest the opposite keytype than what was used.
        PrintAndLogEx(HINT, "Hint: Maybe access rights? Try specify keytype `" _YELLOW_("hf mf wrbl -%c ...") "` instead", (keytype == MF_KEY_A) ? 'b' : 'a');
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfRdBl(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf rdbl",
                  "Read MIFARE Classic block",
                  "hf mf rdbl --blk 0\n"
                  "hf mf rdbl --blk 0 -k A0A1A2A3A4A5\n"
                  "hf mf rdbl --blk 3 -v   -> get block 3, decode sector trailer\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1(NULL, "blk", "<dec>", "block number"),
        arg_lit0("a", NULL, "input key type is key A ( def )"),
        arg_lit0("b", NULL, "input key type is key B"),
        arg_int0("c", NULL, "<dec>", "input key type is key A + offset"),
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int b = arg_get_int_def(ctx, 1, 0);

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 2) && arg_get_lit(ctx, 3)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 3)) {
        keytype = MF_KEY_B;
    }
    uint8_t prev_keytype = keytype;
    keytype = arg_get_int_def(ctx, 4, keytype);
    if ((arg_get_lit(ctx, 2) || arg_get_lit(ctx, 3)) && (keytype != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    }

    int keylen = 0;
    uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CLIGetHexWithReturn(ctx, 5, key, &keylen);
    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (keylen && keylen != 6) {
        PrintAndLogEx(WARNING, "Key must be 12 hex digits. Got %d", keylen);
        return PM3_EINVARG;
    }

    if (mfc_valid_blockno(b) == false) {
        return PM3_EINVARG;
    }
    uint8_t blockno = (uint8_t)b;

    uint8_t data[16] = {0};
    int res =  mf_read_block(blockno, keytype, key, data);
    if (res == PM3_SUCCESS) {

        uint8_t sector = mfSectorNum(blockno);
        mf_print_sector_hdr(sector);
        mf_print_block_one(blockno, data, verbose);
        if (verbose) {
            decode_print_st(blockno, data);
        }
    }
    PrintAndLogEx(NORMAL, "");
    return res;
}

static int CmdHF14AMfRdSc(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf rdsc",
                  "Read MIFARE Classic sector",
                  "hf mf rdsc -s 0\n"
                  "hf mf rdsc -s 0 -k A0A1A2A3A4A5\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", NULL, "input key specified is A key ( def )"),
        arg_lit0("b", NULL, "input key specified is B key"),
        arg_int0("c", NULL, "<dec>", "input key type is key A + offset"),
        arg_str0("k", "key", "<hex>", "key specified as 6 hex bytes"),
        arg_int1("s", "sec", "<dec>", "sector number"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 1) && arg_get_lit(ctx, 2)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 2)) {
        keytype = MF_KEY_B;
    }
    uint8_t prev_keytype = keytype;
    keytype = arg_get_int_def(ctx, 3, keytype);
    if ((arg_get_lit(ctx, 1) || arg_get_lit(ctx, 2)) && (keytype != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    }

    int keylen = 0;
    uint8_t key[MIFARE_KEY_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CLIGetHexWithReturn(ctx, 4, key, &keylen);

    int s = arg_get_int_def(ctx, 5, 0);
    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (keylen && keylen != 6) {
        PrintAndLogEx(WARNING, "Key must be 12 hex digits. Got %d", keylen);
        return PM3_EINVARG;
    }

    if (mfc_valid_sectorno(s) == false) {
        return PM3_EINVARG;
    }

    uint8_t sector = (uint8_t)s;
    uint16_t sc_size = mfNumBlocksPerSector(sector) * MFBLOCK_SIZE;

    uint8_t *data = calloc(sc_size, sizeof(uint8_t));
    if (data == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    int res =  mf_read_sector(sector, keytype, key, data);
    if (res == PM3_SUCCESS) {

        uint8_t blocks = mfNumBlocksPerSector(sector);
        uint8_t start = mfFirstBlockOfSector(sector);

        // since this was a successful read, add our known key to the output
        if (keytype == MF_KEY_A) {
            memcpy(data + ((blocks - 1) * MFBLOCK_SIZE), key, MIFARE_KEY_SIZE);
        } else {
            memcpy(data + ((blocks - 1) * MFBLOCK_SIZE) + 10, key, MIFARE_KEY_SIZE);
        }

        mf_print_sector_hdr(sector);
        for (int i = 0; i < blocks; i++) {
            mf_print_block_one(start + i, data + (i * MFBLOCK_SIZE), verbose);
        }

        if (verbose) {
            decode_print_st(start + blocks - 1, data + ((blocks - 1) * MFBLOCK_SIZE));
        }
    }
    free(data);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static bool mf_sector_in_mask(const uint8_t *mask, uint8_t sector) {
    return (mask != NULL) && (sector < 40) && ((mask[sector / 8] >> (sector % 8)) & 1);
}

static void printKeyTableAes(size_t sectorscnt, sector_t *e_sector, const uint8_t *aes_sectors);

// one line per sector the emulator fill left blocks out of, AES only sectors are not counted.
// true when every counted block was loaded
static bool mf_print_ecfill_result(const mfc_eload_resp_t *r, uint8_t numsectors, const uint8_t *aes_sectors) {

    uint16_t total = 0;
    uint16_t got = 0;
    for (uint8_t s = 0; s < numsectors; s++) {
        if (mf_sector_in_mask(aes_sectors, s)) {
            continue;
        }
        for (uint8_t b = 0; b < mfNumBlocksPerSector(s); b++) {
            uint8_t blk = mfFirstBlockOfSector(s) + b;
            total++;
            got += (r->loaded[blk / 8] >> (blk % 8)) & 1;
        }
    }

    if (got == total) {
        PrintAndLogEx(SUCCESS, "Dumped %u / %u blocks ( " _GREEN_("ok") " )", got, total);
        return true;
    }

    PrintAndLogEx(WARNING, "Dumped %u / %u blocks", got, total);

    for (uint8_t s = 0; s < numsectors; s++) {

        if (mf_sector_in_mask(aes_sectors, s)) {
            continue;
        }

        char denied[100] = {0};
        char failed[100] = {0};
        uint8_t n_loaded = 0;
        uint8_t n_denied = 0;
        uint8_t n_failed = 0;

        for (uint8_t b = 0; b < mfNumBlocksPerSector(s); b++) {
            uint8_t blk = mfFirstBlockOfSector(s) + b;
            char *dst = NULL;
            if ((r->loaded[blk / 8] >> (blk % 8)) & 1) {
                n_loaded++;
            } else if ((r->denied[blk / 8] >> (blk % 8)) & 1) {
                n_denied++;
                dst = denied;
            } else {
                n_failed++;
                dst = failed;
            }

            if (dst) {
                size_t len = strlen(dst);
                snprintf(dst + len, 100 - len, " %u", blk);
            }
        }

        if (n_denied == 0 && n_failed == 0) {
            continue;
        }

        if (n_loaded == 0 && n_denied == 0) {
            PrintAndLogEx(FAILED, "Sector %2u... no working key", s);
            continue;
        }

        if (n_denied) {
            PrintAndLogEx(FAILED, "Sector %2u... block%s" _YELLOW_("%s") " denied by access bits", s, (n_denied > 1) ? "s" : "", denied);
        }

        if (n_failed) {
            PrintAndLogEx(FAILED, "Sector %2u... block%s" _RED_("%s") " read failed", s, (n_failed > 1) ? "s" : "", failed);
        }
    }
    return false;
}

// aes_sectors: optional sector bit mask, left out of the summary
static int FastDumpWithEcFill(uint8_t numsectors, const uint8_t *aes_sectors) {

    mfc_eload_t payload = {
        .sectorcnt = numsectors,
        .keytype = MF_KEY_A,
    };

    // the device picks key A or B per block from the access bits
    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_EML_LOAD, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_EML_LOAD, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }

    int res = resp.status;
    if (resp.length >= sizeof(mfc_eload_resp_t)) {
        if (mf_print_ecfill_result((const mfc_eload_resp_t *)resp.data.asBytes, numsectors, aes_sectors)) {
            res = PM3_SUCCESS;
        } else if (res == PM3_SUCCESS) {
            res = PM3_EPARTIAL;
        }
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Dump file is " _RED_("PARTIAL") " complete");
    }
    return res;
}

// a Crypto1 auth on an AES only sector of a MIFARE Plus in SL1 gets no nonce back.
// Probe each sector twice, a missed nonce from a weak field is no AES sector
uint8_t mfp_find_aes_sectors(uint8_t sector_cnt, uint8_t *aes_sectors) {

    uint8_t cnt = 0;
    for (uint8_t s = 0; s < MIN(sector_cnt, 40); s++) {

        bool nonce = false;
        for (uint8_t tries = 0; tries < 2 && nonce == false; tries++) {

            clearCommandBuffer();
            SendIso14aReader(ISO14A_CONNECT | ISO14A_NO_DISCONNECT, NULL, 0);
            PacketResponseNG resp;
            uint8_t sel = 0;
            if (WaitForIso14aReply(&resp, 1500, NULL, &sel) == false || sel == 0) {
                // no select, no verdict on this sector
                nonce = true;
                break;
            }

            uint8_t cmd[] = { MIFARE_AUTH_KEYA, mfFirstBlockOfSector(s) };
            clearCommandBuffer();
            SendIso14aReader(ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT, cmd, sizeof(cmd));
            uint16_t len = 0;
            if (WaitForIso14aReply(&resp, 1500, &len, NULL) && len == 4) {
                nonce = true;
            }
        }

        if (nonce == false) {
            aes_sectors[s / 8] |= (1 << (s % 8));
            cnt++;
        }
    }
    DropField();
    return cnt;
}

static int CmdHF14AMfDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf dump",
                  "Dump MIFARE Classic tag to file ( bin/json )\n"
                  "If no <name> given, UID will be used as filename",
                  "hf mf dump --mini                        --> MIFARE Mini\n"
                  "hf mf dump --1k                          --> MIFARE Classic 1k\n"
                  "hf mf dump --2k                          --> MIFARE 2k\n"
                  "hf mf dump --4k                          --> MIFARE 4k\n"
                  "hf mf dump --keys hf-mf-066C8B78-key.bin --> MIFARE 1k with keys from specified file\n"
                  "hf mf dump --legacy                      --> MIFARE 1k, read block by block from the client\n");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_str0("k", "keys", "<fn>", "filename of keys"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "ns", "no save to file"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "sk", "Save extracted keys to binary file"),
        arg_lit0(NULL, "legacy", "read block by block from the client ( slower )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int datafnlen = 0;
    char dataFilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)dataFilename, FILE_PATH_SIZE, &datafnlen);

    int keyfnlen = 0;
    char keyFilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 2), (uint8_t *)keyFilename, FILE_PATH_SIZE, &keyfnlen);

    bool m0 = arg_get_lit(ctx, 3);
    bool m1 = arg_get_lit(ctx, 4);
    bool m2 = arg_get_lit(ctx, 5);
    bool m4 = arg_get_lit(ctx, 6);
    bool nosave = arg_get_lit(ctx, 7);
    bool verbose = arg_get_lit(ctx, 8);
    bool save_keys = arg_get_lit(ctx, 9);
    bool legacy = arg_get_lit(ctx, 10);
    CLIParserFree(ctx);

    uint64_t t1 = msclock();

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t numSectors = MIFARE_1K_MAXSECTOR;
    uint16_t bytes = MIFARE_1K_MAX_BYTES;
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;

    if (m0) {
        numSectors = MIFARE_MINI_MAXSECTOR;
        bytes = MIFARE_MINI_MAX_BYTES;
        block_cnt = MIFARE_MINI_MAXBLOCK;
    } else if (m1) {
        numSectors = MIFARE_1K_MAXSECTOR;
        bytes = MIFARE_1K_MAX_BYTES;
        block_cnt = MIFARE_1K_MAXBLOCK;
    } else if (m2) {
        numSectors = MIFARE_2K_MAXSECTOR;
        bytes = MIFARE_2K_MAX_BYTES;
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (m4) {
        numSectors = MIFARE_4K_MAXSECTOR;
        bytes = MIFARE_4K_MAX_BYTES;
        block_cnt = MIFARE_4K_MAXBLOCK;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    // read card
    iso14a_card_select_t card ;
    uint8_t *mem = calloc(MIFARE_4K_MAX_BYTES, sizeof(uint8_t));
    if (mem == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    int res = mfc_read_tag(&card, mem, numSectors, keyFilename, legacy);
    if (res != PM3_SUCCESS) {
        free(mem);
        return res;
    }

    PrintAndLogEx(SUCCESS, "time: %s\n", sprint_duration(msclock() - t1));

    mf_view_dump(mem, bytes, block_cnt, verbose, save_keys);

    // Skip saving card data to file
    if (nosave) {
        PrintAndLogEx(INFO, "Called with no save option");
        free(mem);
        return PM3_SUCCESS;
    }

    // Save to file
    if (strlen(dataFilename) < 1) {
        char *fptr = GenerateFilename("hf-mf-", "-dump");
        if (fptr == NULL) {
            free(mem);
            return PM3_ESOFT;
        }

        strcpy(dataFilename, fptr);
        free(fptr);
    }

    pm3_save_mf_dump(dataFilename, mem, bytes, jsfCardMemory);
    free(mem);
    return PM3_SUCCESS;
}

static int CmdHF14AMfRestore(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf restore",
                  "Restore MIFARE Classic dump file to tag.\n"
                  "\n"
                  "The key file and dump file will program the card sector trailers.\n"
                  "By default we authenticate to card with key 0xFFFFFFFFFFFF.\n"
                  "If access rights in dump file is all zeros,  it will be replaced with default values\n"
                  "\n"
                  "`--uid` param is used for filename templates `hf-mf-<uid>-dump.bin` and `hf-mf-<uid>-key.bin.\n"
                  "          if not specified, it will read the card uid instead.\n"
                  " `--ka` param you can indicate that the key file should be used for authentication instead.\n"
                  "          if so we also try both B/A keys\n"
                  "`--force` param is used to override warnings and allow bad ACL block writes.\n"
                  "          if not specified, it will skip blocks with bad ACL.\n",
                  "hf mf restore\n"
                  "hf mf restore --1k --uid 04010203\n"
                  "hf mf restore --1k --uid 04010203 -k hf-mf-AABBCCDD-key.bin\n"
                  "hf mf restore --4k"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("u", "uid",  "<hex>", "uid, ( 4|7|10 hex bytes )"),
        arg_str0("f", "file", "<fn>", "specify a filename for dump file"),
        arg_str0("k", "kfn",  "<fn>", "key filename"),
        arg_lit0(NULL, "ka",  "use specified keyfile to authenticate"),
        arg_lit0(NULL, "force", "override warnings"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);

    int uidlen = 0;
    char uid[21] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 5), (uint8_t *)uid, sizeof(uid), &uidlen);

    int datafnlen = 0;
    char datafilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 6), (uint8_t *)datafilename, FILE_PATH_SIZE, &datafnlen);

    int keyfnlen = 0;
    char keyfilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 7), (uint8_t *)keyfilename, FILE_PATH_SIZE, &keyfnlen);

    bool use_keyfile_for_auth = arg_get_lit(ctx, 8);
    bool force = arg_get_lit(ctx, 9);

    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t sectors = MIFARE_1K_MAXSECTOR;

    if (m0) {
        sectors = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        sectors = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        sectors = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        sectors = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    // if user specified UID,  use it in file templates
    if (uidlen) {

        if (keyfnlen == 0) {
            snprintf(keyfilename, FILE_PATH_SIZE, "hf-mf-%s-key.bin", uid);
            keyfnlen = strlen(keyfilename);
        }

        if (datafnlen == 0) {
            snprintf(datafilename, FILE_PATH_SIZE, "hf-mf-%s-dump.bin", uid);
            datafnlen = strlen(datafilename);
        }
    }

    // try reading card uid and create filename
    if (keyfnlen == 0) {
        char *fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (fptr == NULL)
            return PM3_ESOFT;

        strncpy(keyfilename, fptr, sizeof(keyfilename) - 1);
        free(fptr);
    }

    //
    size_t alen = 0, blen = 0;
    uint8_t *keyA, *keyB;
    if (loadFileBinaryKey(keyfilename, "", (void **)&keyA, (void **)&keyB, &alen, &blen, true) != PM3_SUCCESS) {
        return PM3_ESOFT;
    }

    if ((alen < (sectors * MIFARE_KEY_SIZE)) || (blen < (sectors * MIFARE_KEY_SIZE))) {
        PrintAndLogEx(WARNING, "Key file is too small for selected card type");
        free(keyA);
        free(keyB);
        return PM3_ELENGTH;
    }

    // try reading card uid and create filename
    if (datafnlen == 0) {
        char *fptr = GenerateFilename("hf-mf-", "-dump.bin");
        if (fptr == NULL) {
            if (keyA) {
                free(keyA);
            }
            if (keyB) {
                free(keyB);
            }
            return PM3_ESOFT;
        }
        strcpy(datafilename, fptr);
        free(fptr);
    }

    // read dump file
    uint8_t *dump = NULL;
    size_t bytes_read = 0;
    int res = pm3_load_dump(datafilename, (void **)&dump, &bytes_read, (MFBLOCK_SIZE * MIFARE_4K_MAXBLOCK));
    if (res != PM3_SUCCESS) {
        free(keyA);
        free(keyB);
        return res;
    }

    // default authentication key
    uint8_t default_key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, " blk | data                                            | status");
    PrintAndLogEx(INFO, "-----+-------------------------------------------------+----------------");

    // main loop for restoring.
    // a bit more complicated than needed
    // this is because of two things.
    // 1. we are setting keys from a key file or using the existing ones in the dump
    // 2. we need to authenticate against a card which might not have default keys.
    uint8_t *ref_dump = dump;
    for (uint8_t s = 0; s < sectors; s++) {
        for (uint8_t b = 0; b < mfNumBlocksPerSector(s); b++) {

            if (bytes_read < MFBLOCK_SIZE) {
                PrintAndLogEx(WARNING, "Dump file ends before block " _YELLOW_("%u"), mfFirstBlockOfSector(s) + b);
                goto out;
            }

            uint8_t bldata[MFBLOCK_SIZE] = {0x00};
            memcpy(bldata, dump, MFBLOCK_SIZE);

            bool skip = false;
            // if sector trailer
            if (mfIsSectorTrailerBasedOnBlocks(s, b)) {
                // keep the current keys on the card
                if (use_keyfile_for_auth == false) {
                    // replace KEY A
                    memcpy(bldata, keyA + (s * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);

                    // replace KEY B
                    memcpy(bldata + 10, keyB + (s * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
                }

                // ensure access right isn't messed up.
                if (mfValidateAccessConditions(&bldata[6]) == false) {
                    PrintAndLogEx(WARNING, "Invalid Access Conditions on sector %i, replacing with default values", s);
                    memcpy(bldata + 6, "\xFF\x07\x80\x69", 4);
                }

                // Warn if ACL is strict read-only
                for (uint8_t foo = 0; foo < mfNumBlocksPerSector(s); foo++) {
                    if (mfReadOnlyAccessConditions(foo, &bldata[6])) {
                        PrintAndLogEx(WARNING, "Strict ReadOnly Access Conditions on block " _YELLOW_("%u") " detected", foo);

                        // if --force isn't used, skip writing this block
                        if (force == false) {
                            PrintAndLogEx(INFO, "Skipping,  use `" _YELLOW_("--force") "` to override and write this data");
                            skip = true;
                        }
                    }
                }
            }

            if (bytes_read) {
                dump += MFBLOCK_SIZE;
                bytes_read -= MFBLOCK_SIZE;
            }
            if (skip) {
                continue;
            }

            uint8_t wdata[26];
            memcpy(wdata + 10, bldata, sizeof(bldata));

            for (int8_t kt = MF_KEY_B; kt > -1; kt--) {
                if (use_keyfile_for_auth) {

                    if (kt == MF_KEY_A) {
                        memcpy(wdata, keyA + (s * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
                    } else {
                        memcpy(wdata, keyB + (s * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
                    }

                } else {
                    // use default key to authenticate for the write command
                    memcpy(wdata, default_key, MIFARE_KEY_SIZE);
                }

                uint16_t blockno = (mfFirstBlockOfSector(s) + b);

                clearCommandBuffer();
                mf_writeblock_ex_t payload = {
                    .wakeup = MF_WAKE_WUPA,
                    .auth_cmd = MIFARE_AUTH_KEYA + (kt & 0xF),
                    .write_cmd = ISO14443A_CMD_WRITEBLOCK,
                    .block_no = blockno,
                };
                memcpy(payload.key, wdata, MIFARE_KEY_SIZE);
                memcpy(payload.block_data, wdata + 10, MFBLOCK_SIZE);

                SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));
                PacketResponseNG resp;
                if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
                    PrintAndLogEx(WARNING, "command execution time out");
                    continue;
                }

                int isOK = resp.status;
                if (isOK == PM3_SUCCESS) {
                    // if success,  skip to next block
                    PrintAndLogEx(INFO, " %3d | %s| ( " _GREEN_("ok") " )", blockno, sprint_hex(bldata, sizeof(bldata)));
                    break;
                }
                // write somehow failed.  Lets determine why.
                if (isOK == PM3_ETEAROFF) {
                    PrintAndLogEx(INFO, "Tear off triggered. Recommendation is not to use tear-off with restore command");
                    goto out;
                }

                PrintAndLogEx(INFO, " %3d | %s| ( " _RED_("fail") " ) key " _YELLOW_("%c"),
                              blockno,
                              sprint_hex(bldata, sizeof(bldata)),
                              (kt == MF_KEY_A) ? 'A' : 'B'
                             );
            } // end loop key types
        } // end loop B
    } // end loop S

out:
    free(ref_dump);
    free(keyA);
    free(keyB);
    PrintAndLogEx(INFO, "-----+-------------------------------------------------+----------------");
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf dump --ns") "` to verify");
    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

static int CmdHF14AMfNested(const char *Cmd) { //TODO: single mode broken? can't find keys...
    CLIParserContext *ctx;
    // the result of an emulator memory transfer the command was asked for
    int eml_res = PM3_SUCCESS;
    CLIParserInit(&ctx, "hf mf nested",
                  "Execute Nested attack against MIFARE Classic card for key recovery",
                  "hf mf nested --blk 0 -a -k FFFFFFFFFFFF --tblk 4 --ta           --> Use block 0 Key A to find block 4 Key A ( single sector key recovery )\n"
                  "hf mf nested --mini --blk 0 -a -k FFFFFFFFFFFF                  --> Key recovery against MIFARE Mini\n"
                  "hf mf nested --1k --blk 0 -a -k FFFFFFFFFFFF                    --> Key recovery against MIFARE Classic 1k\n"
                  "hf mf nested --2k --blk 0 -a -k FFFFFFFFFFFF                    --> Key recovery against MIFARE 2k\n"
                  "hf mf nested --4k --blk 0 -a -k FFFFFFFFFFFF                    --> Key recovery against MIFARE 4k");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "Key specified as 12 hex symbols"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_int0(NULL, "blk", "<dec>", "Input block number"),
        arg_lit0("a", NULL, "Input key specified is A key ( default )"),
        arg_lit0("b", NULL, "Input key specified is B key"),
        arg_int0("c", NULL, "<dec>", "input key type is key A + offset"),
        arg_int0(NULL, "tblk", "<dec>", "Target block number"),
        arg_lit0(NULL, "ta", "Target A key ( default )"),
        arg_lit0(NULL, "tb", "Target B key"),
        arg_int0(NULL, "tc", "<dec>", "Nested input key type is key A + offset ( you must specify a single block as well! )"),
        arg_lit0(NULL, "emu", "Fill simulator keys from found keys"),
        arg_lit0(NULL, "dump", "Dump found keys to file"),
        arg_lit0(NULL, "mem", "Use dictionary from flashmemory"),
        arg_lit0("i", NULL, "Ignore static encrypted nonces"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int keylen = 0;
    uint8_t key[MIFARE_KEY_SIZE] = {0};
    CLIGetHexWithReturn(ctx, 1, key, &keylen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);

    int blk = arg_get_int_def(ctx, 6, 0);
    if (mfc_valid_blockno(blk) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t blockNo = blk;

    uint8_t keyType = MF_KEY_A;

    if (arg_get_lit(ctx, 7) && arg_get_lit(ctx, 8)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 8)) {
        keyType = MF_KEY_B;
    }

    uint8_t prev_keytype = keyType;
    keyType = arg_get_int_def(ctx, 9, keyType);
    if ((arg_get_lit(ctx, 7) || arg_get_lit(ctx, 8)) && (keyType != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    }

    int trgBlockNo = arg_get_int_def(ctx, 10, -1);
    if ((trgBlockNo != -1) && (mfc_valid_blockno(trgBlockNo) == false)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t trgKeyType = MF_KEY_A;

    if (arg_get_lit(ctx, 11) && arg_get_lit(ctx, 12)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single target key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 12)) {
        trgKeyType = MF_KEY_B;
    }

    uint8_t prev_trgkeytype = trgKeyType;
    trgKeyType = arg_get_int_def(ctx, 13, trgKeyType);

    if ((arg_get_lit(ctx, 11) || arg_get_lit(ctx, 12)) && (trgKeyType != prev_trgkeytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single target key type");
        return PM3_EINVARG;
    }

    bool transferToEml = arg_get_lit(ctx, 14);
    bool createDumpFile = arg_get_lit(ctx, 15);
    bool singleSector = trgBlockNo > -1;
    bool use_flashmemory = arg_get_lit(ctx, 16);
    bool ignore_static_encrypted = arg_get_lit(ctx, 17);

    CLIParserFree(ctx);

    //validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    uint8_t SectorsCnt = 1;
    if (m0) {
        SectorsCnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        SectorsCnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        SectorsCnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        SectorsCnt = MIFARE_4K_MAXSECTOR;
    }

    if (singleSector) {
        uint8_t MinSectorsCnt = 0;
        // find a MIFARE type that can accommodate the provided block number
        uint8_t s = MAX(mfSectorNum(trgBlockNo), mfSectorNum(blockNo));
        if (s < MIFARE_MINI_MAXSECTOR) {
            MinSectorsCnt = MIFARE_MINI_MAXSECTOR;
        } else if (s < MIFARE_1K_MAXSECTOR) {
            MinSectorsCnt = MIFARE_1K_MAXSECTOR;
        } else if (s < MIFARE_2K_MAXSECTOR) {
            MinSectorsCnt = MIFARE_2K_MAXSECTOR;
        } else if (s < MIFARE_4K_MAXSECTOR) {
            MinSectorsCnt = MIFARE_4K_MAXSECTOR;
        } else {
            PrintAndLogEx(WARNING, "Provided block out of possible MIFARE Type memory map");
            return PM3_EINVARG;
        }
        if (SectorsCnt == 1) {
            SectorsCnt = MinSectorsCnt;
        } else if (SectorsCnt < MinSectorsCnt) {
            PrintAndLogEx(WARNING, "Provided block out of provided MIFARE Type memory map");
            return PM3_EINVARG;
        }
    }

    if (SectorsCnt == 1) {
        SectorsCnt = MIFARE_1K_MAXSECTOR;
    }

    if (keylen != MIFARE_KEY_SIZE) {
        PrintAndLogEx(WARNING, "Input key must include 6 HEX bytes, got %u", keylen);
        return PM3_EINVARG;
    }

    uint8_t keyBlock[(ARRAYLEN(g_mifare_default_keys) + 1) * 6];
    uint64_t key64 = 0;

    // check if tag doesn't have static nonce
    if (detect_classic_static_nonce() == NONCE_STATIC) {
        PrintAndLogEx(WARNING, "Static nonce detected. Quitting...");
        PrintAndLogEx(INFO, "\t Try use " _YELLOW_("`hf mf staticnested`"));
        return PM3_EOPABORTED;
    }

    // check if we can authenticate to sector
    if (mf_check_keys(blockNo, keyType, true, 1, key, &key64) != PM3_SUCCESS) {
        if (keyType < 2) {
            PrintAndLogEx(WARNING, "Wrong key. Can't authenticate to block %3d key type %c", blockNo, keyType ? 'B' : 'A');
        } else {
            PrintAndLogEx(WARNING, "Wrong key. Can't authenticate to block %3d key type %02x", blockNo, MIFARE_AUTH_KEYA + keyType);
        }
        return PM3_EOPABORTED;
    }

    if (singleSector) {

        uint8_t foundkey[MIFARE_KEY_SIZE] = {0};
        int16_t isOK = mf_nested(blockNo, keyType, key, trgBlockNo, trgKeyType, foundkey, !ignore_static_encrypted);
        // a run that picked a wrong nonce finds no key, try again as autopwn does
        for (int retries = 1; isOK == PM3_ESOFT && retries <= MIFARE_SECTOR_RETRY; retries++) {
            PrintAndLogEx(FAILED, "Nested attack failed, trying again ( %i/%i )", retries, MIFARE_SECTOR_RETRY);
            isOK = mf_nested(blockNo, keyType, key, trgBlockNo, trgKeyType, foundkey, false);
        }
        switch (isOK) {
            case PM3_ETIMEOUT:
                PrintAndLogEx(ERR, "command execution time out\n");
                break;
            case PM3_EOPABORTED:
                PrintAndLogEx(WARNING, "Button pressed. Aborted\n");
                break;
            case PM3_EFAILED:
                PrintAndLogEx(FAILED, "Tag isn't vulnerable to Nested Attack ( PRNG is not predictable ).\n");
                break;
            case PM3_EWRONGANSWER:
                PrintAndLogEx(FAILED, "Tag refused the nested authentication for block " _YELLOW_("%u") "\n", trgBlockNo);
                break;
            case PM3_ESOFT:
                PrintAndLogEx(FAILED, "No valid key found");
                break;
            case PM3_ESTATIC_NONCE:
                PrintAndLogEx(ERR, "Static encrypted nonce detected. Aborted\n");
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf sen") "`");
                break;
            case PM3_SUCCESS: {

                // transfer key to the emulator
                if (transferToEml) {
                    uint8_t sectortrailer;

                    if (trgBlockNo < 32 * 4) {  // 4 block sector
                        sectortrailer = trgBlockNo | 0x03;
                    } else {                    // 16 block sector
                        sectortrailer = trgBlockNo | 0x0f;
                    }

                    uint8_t block[MFBLOCK_SIZE] = {0};
                    mf_eml_get_mem(block, sectortrailer, 1);

                    if (trgKeyType == MF_KEY_A) {
                        memcpy(block, foundkey, MIFARE_KEY_SIZE);
                    } else {
                        memcpy(block + 10, foundkey, MIFARE_KEY_SIZE);
                    }

                    eml_res = mf_elm_set_mem(block, sectortrailer, 1);
                    if (eml_res == PM3_SUCCESS) {
                        PrintAndLogEx(SUCCESS, "Key transferred to emulator memory");
                    } else {
                        PrintAndLogEx(FAILED, "Key not transferred to emulator memory");
                    }
                }
                return eml_res;
            }
            default : {
                PrintAndLogEx(ERR, "Unknown error\n");
            }
        }
        return isOK;

    } else { // ------------------------------------  multiple sectors working

        uint64_t t2;

        sector_t *e_sector = NULL;
        if (initSectorTable(&e_sector, SectorsCnt) != PM3_SUCCESS) {
            return PM3_EMALLOC;
        }

        // add our known key
        e_sector[mfSectorNum(blockNo)].foundKey[keyType] = 1;
        e_sector[mfSectorNum(blockNo)].Key[keyType] = key64;

        PrintAndLogEx(SUCCESS,  "--- " _CYAN_("Enter dictionary recovery mode") " ---------------");
        PrintAndLogEx(SUCCESS, "Sector count "_YELLOW_("%d"), SectorsCnt);

        //test current key and additional standard keys first
        // add parameter key
        memcpy(keyBlock + (ARRAYLEN(g_mifare_default_keys) * 6), key, 6);

        for (int cnt = 0; cnt < ARRAYLEN(g_mifare_default_keys); cnt++) {
            num_to_bytes(g_mifare_default_keys[cnt], 6, (uint8_t *)(keyBlock + cnt * 6));
        }

        uint64_t t1 = msclock();

        PrintAndLogEx(SUCCESS, "Testing known keys. Sector count "_YELLOW_("%d"), SectorsCnt);
        int res = mf_check_keys_fast(SectorsCnt, true, true, 1, ARRAYLEN(g_mifare_default_keys) + 1, keyBlock, e_sector, use_flashmemory, false);
        if (res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Fast check found all keys");
            goto jumptoend;
        }

        t2 = msclock() - t1;
        PrintAndLogEx(SUCCESS, "Time in check keys " _YELLOW_("%s") "\n", sprint_duration(t2));
        PrintAndLogEx(SUCCESS, "--- " _CYAN_("Enter nested key recovery mode") " ---------------");

        // nested sectors
        bool calibrate = !ignore_static_encrypted;

        for (trgKeyType = MF_KEY_A; trgKeyType <= MF_KEY_B; ++trgKeyType) {
            for (uint8_t sectorNo = 0; sectorNo < SectorsCnt; ++sectorNo) {
                for (int i = 0; i < MIFARE_SECTOR_RETRY; i++) {

                    while (kbd_enter_pressed()) {
                        PrintAndLogEx(WARNING, "\naborted via keyboard!");
                        return PM3_EOPABORTED;
                    }

                    if (e_sector[sectorNo].foundKey[trgKeyType]) {
                        continue;
                    }

                    int16_t isOK = mf_nested(blockNo, keyType, key, mfFirstBlockOfSector(sectorNo), trgKeyType, keyBlock, calibrate);
                    switch (isOK) {
                        case PM3_ETIMEOUT:
                            PrintAndLogEx(ERR, "command execution time out\n");
                            break;
                        case PM3_EOPABORTED:
                            PrintAndLogEx(WARNING, "button pressed. Aborted\n");
                            break;
                        case PM3_EFAILED :
                            PrintAndLogEx(FAILED, "Tag isn't vulnerable to Nested Attack ( PRNG is not predictable )\n");
                            break;
                        case PM3_EWRONGANSWER:
                            // tag refused this block,  nothing to gain by retrying it
                            PrintAndLogEx(FAILED, "Tag refused the nested authentication for sector " _YELLOW_("%u") "\n", sectorNo);
                            calibrate = false;
                            continue;
                        case PM3_ESOFT:
                            //key not found
                            calibrate = false;
                            continue;
                        case PM3_ESTATIC_NONCE:
                            PrintAndLogEx(ERR, "Static encrypted nonce detected. Aborted\n");
                            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf sen") "`");
                            break;
                        case PM3_SUCCESS:
                            calibrate = false;
                            e_sector[sectorNo].foundKey[trgKeyType] = 1;
                            e_sector[sectorNo].Key[trgKeyType] = bytes_to_num(keyBlock, MIFARE_KEY_SIZE);

                            mf_check_keys_fast(SectorsCnt, true, true, 2, 1, keyBlock, e_sector, false, false);
                            continue;
                        default :
                            PrintAndLogEx(ERR, "Unknown error\n");
                    }
                    free(e_sector);
                    return PM3_ESOFT;
                }
            }
        }

        t1 = msclock() - t1;
        PrintAndLogEx(SUCCESS, "Time in nested " _YELLOW_("%s") "\n", sprint_duration(t1));


        // 20160116 If Sector A is found, but not Sector B,  try just reading it of the tag?
        PrintAndLogEx(INFO, "Trying to read key B...");
        for (int i = 0; i < SectorsCnt; i++) {
            // KEY A but not KEY B
            if (e_sector[i].foundKey[0] && !e_sector[i].foundKey[1]) {

                uint8_t sectrail = (mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1);

                PrintAndLogEx(SUCCESS, "Reading block " _YELLOW_("%d"), sectrail);

                mf_readblock_t payload;
                payload.blockno = sectrail;
                payload.keytype = MF_KEY_A;

                num_to_bytes(e_sector[i].Key[0], MIFARE_KEY_SIZE, payload.key); // KEY A

                clearCommandBuffer();
                SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));

                PacketResponseNG resp;
                if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500) == false) {
                    continue;
                }

                if (resp.status != PM3_SUCCESS) {
                    continue;
                }

                uint8_t *data = resp.data.asBytes;
                key64 = bytes_to_num(data + 10, MIFARE_KEY_SIZE);
                if (key64) {
                    PrintAndLogEx(SUCCESS, "data: %s", sprint_hex(data + 10, MIFARE_KEY_SIZE));
                    e_sector[i].foundKey[1] = true;
                    e_sector[i].Key[1] = key64;
                }
            }
        }

jumptoend:

        printKeyTable(SectorsCnt, e_sector);

        // transfer them to the emulator
        if (transferToEml) {
            // fast push mode
            g_conn.block_after_ACK = true;
            for (int i = 0; i < SectorsCnt; i++) {
                mf_eml_get_mem(keyBlock, mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1, 1);

                if (e_sector[i].foundKey[0])
                    num_to_bytes(e_sector[i].Key[0], MIFARE_KEY_SIZE, keyBlock);

                if (e_sector[i].foundKey[1])
                    num_to_bytes(e_sector[i].Key[1], MIFARE_KEY_SIZE, &keyBlock[10]);

                if (i == SectorsCnt - 1) {
                    // Disable fast mode on last packet
                    g_conn.block_after_ACK = false;
                }
                eml_res = mf_elm_set_mem(keyBlock, mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1, 1);
                if (eml_res != PM3_SUCCESS) {
                    g_conn.block_after_ACK = false;
                    break;
                }
            }
            if (eml_res == PM3_SUCCESS) {
                PrintAndLogEx(SUCCESS, "keys transferred to emulator memory.");
            } else {
                PrintAndLogEx(FAILED, "keys not transferred to emulator memory");
            }
        }

        // Create dump file
        if (createDumpFile) {
            char *fptr = GenerateFilename("hf-mf-", "-key.bin");
            if (createMfcKeyDump(fptr, SectorsCnt, e_sector) != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Failed to save keys to file");
                free(e_sector);
                free(fptr);
                return PM3_EFILE;
            }
            free(fptr);
        }
        free(e_sector);
    }

    PrintAndLogEx(INFO, "Done!");
    PrintAndLogEx(NORMAL, "");
    return eml_res;
}

static int CmdHF14AMfNestedStatic(const char *Cmd) {
    CLIParserContext *ctx;
    // the result of an emulator memory transfer the command was asked for
    int eml_res = PM3_SUCCESS;
    CLIParserInit(&ctx, "hf mf staticnested",
                  "Execute static nested attack against MIFARE Classic card with static nonce for key recovery.\n"
                  "Supply a known key from one block to recover all keys",
                  "hf mf staticnested --mini --blk 0 -a -k FFFFFFFFFFFF\n"
                  "hf mf staticnested --1k --blk 0 -a -k FFFFFFFFFFFF\n"
                  "hf mf staticnested --2k --blk 0 -a -k FFFFFFFFFFFF\n"
                  "hf mf staticnested --4k --blk 0 -a -k FFFFFFFFFFFF\n");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "Known key ( 12 hex symbols )"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_int0(NULL, "blk", "<dec>", "Input block number"),
        arg_lit0("a", NULL, "Input key specified is keyA ( def )"),
        arg_lit0("b", NULL, "Input key specified is keyB"),
        arg_lit0("e", "emukeys", "Fill simulator keys from found keys"),
        arg_lit0(NULL, "dumpkeys", "Dump found keys to file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 1, key, &keylen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);

    int blk = arg_get_int_def(ctx, 6, 0);
    if (mfc_valid_blockno(blk) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t blockNo = blk;

    uint8_t keyType = MF_KEY_A;

    if (arg_get_lit(ctx, 7) && arg_get_lit(ctx, 8)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 8)) {
        keyType = MF_KEY_B;
    }

    bool transferToEml = arg_get_lit(ctx, 9);
    bool createDumpFile = arg_get_lit(ctx, 10);
    CLIParserFree(ctx);

    //validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    uint8_t SectorsCnt = 1;
    if (m0) {
        SectorsCnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        SectorsCnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        SectorsCnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        SectorsCnt = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    if (keylen != 6) {
        PrintAndLogEx(WARNING, "Input key must include 12 HEX symbols");
        return PM3_EINVARG;
    }

    sector_t *e_sector = NULL;

    uint8_t trgKeyType = MF_KEY_A;

    uint8_t keyBlock[(ARRAYLEN(g_mifare_default_keys) + 1) * 6];
    uint64_t key64 = 0;

    // check if tag have static nonce
    if (detect_classic_static_nonce() != NONCE_STATIC) {
        PrintAndLogEx(WARNING, "Normal nonce detected, or failed read of card. Quitting...");
        PrintAndLogEx(INFO, "\t Try use " _YELLOW_("`hf mf nested`"));
        return PM3_EOPABORTED;
    }

    // check if we can authenticate to sector
    if (mf_check_keys(blockNo, keyType, true, 1, key, &key64) != PM3_SUCCESS) {
        if (keyType < 2) {
            PrintAndLogEx(WARNING, "Wrong key. Can't authenticate to block:%3d key type:%c", blockNo, keyType ? 'B' : 'A');
        } else {
            PrintAndLogEx(WARNING, "Wrong key. Can't authenticate to block:%3d key type:%02x", blockNo, MIFARE_AUTH_KEYA + keyType);
        }
        return PM3_EOPABORTED;
    }

    if (IfPm3Flash()) {
        PrintAndLogEx(INFO, "RDV4 with flashmemory supported detected.");
    }

    uint64_t t1 = msclock();

    e_sector = calloc(SectorsCnt, sizeof(sector_t));
    if (e_sector == NULL)
        return PM3_EMALLOC;

    // add our known key
    e_sector[mfSectorNum(blockNo)].foundKey[keyType] = 1;
    e_sector[mfSectorNum(blockNo)].Key[keyType] = key64;

    //test current key and additional standard keys first
    // add parameter key
    memcpy(keyBlock + (ARRAYLEN(g_mifare_default_keys) * 6), key, 6);

    for (int cnt = 0; cnt < ARRAYLEN(g_mifare_default_keys); cnt++) {
        num_to_bytes(g_mifare_default_keys[cnt], 6, (uint8_t *)(keyBlock + cnt * 6));
    }

    PrintAndLogEx(SUCCESS, "Testing known keys. Sector count "_YELLOW_("%d"), SectorsCnt);
    int res = mf_check_keys_fast(SectorsCnt, true, true, 1, ARRAYLEN(g_mifare_default_keys) + 1, keyBlock, e_sector, false, false);
    if (res == PM3_SUCCESS) {
        // all keys found
        PrintAndLogEx(SUCCESS, "Fast check found all keys");
        goto jumptoend;
    }

    uint64_t t2 = msclock() - t1;
    PrintAndLogEx(SUCCESS, "Time in check keys " _YELLOW_("%s") "\n", sprint_duration(t2));
    PrintAndLogEx(SUCCESS, "--- " _CYAN_("Enter static nested key recovery") " --------------");

    // Decryption backup logic for special card 0x009080A2(keyB NT1 dist is 160 & 320, not 161 & 321).
    bool forceDetectDist;

    // nested sectors
    for (trgKeyType = MF_KEY_A; trgKeyType <= MF_KEY_B; ++trgKeyType) {
        for (uint8_t sectorNo = 0; sectorNo < SectorsCnt; ++sectorNo) {

            forceDetectDist = 0; // Fist decrypt, auto detect dist for NT2_1 & NT2_2.

            for (int i = 0; i < 2; i++) {

                if (e_sector[sectorNo].foundKey[trgKeyType]) continue;

                int16_t isOK = mf_static_nested(blockNo, keyType, key, mfFirstBlockOfSector(sectorNo), trgKeyType, keyBlock, forceDetectDist);
                switch (isOK) {
                    case PM3_ETIMEOUT :
                        PrintAndLogEx(ERR, "command execution time out");
                        break;
                    case PM3_EOPABORTED :
                        PrintAndLogEx(WARNING, "aborted via keyboard.");
                        break;
                    case PM3_ECARDEXCHANGE :
                        PrintAndLogEx(FAILED, "Card stopped answering");
                        break;
                    case PM3_ESOFT :
                        // No any key found?
                        // Try to force decryption using measured nonce instead of automatic detection (some card types may misjudge)
                        forceDetectDist = 1;
                        PrintAndLogEx(WARNING, "No key found, next try...");
                        continue;
                    case PM3_SUCCESS :
                        e_sector[sectorNo].foundKey[trgKeyType] = 1;
                        e_sector[sectorNo].Key[trgKeyType] = bytes_to_num(keyBlock, 6);
                        i = 2; // Key found, no next retry.
                        // mf_check_keys_fast(SectorsCnt, true, true, 2, 1, keyBlock, e_sector, false, false);
                        continue;
                    default :
                        PrintAndLogEx(ERR, "unknown error.\n");
                }
                free(e_sector);
                return PM3_ESOFT;
            }
        }
    }

    t1 = msclock() - t1;
    PrintAndLogEx(SUCCESS, "time in static nested " _YELLOW_("%s") "\n", sprint_duration(t1));


    // 20160116 If Sector A is found, but not Sector B,  try just reading it of the tag?
    PrintAndLogEx(INFO, "Trying to read key B...");
    for (int i = 0; i < SectorsCnt; i++) {
        // KEY A but not KEY B
        if (e_sector[i].foundKey[0] && !e_sector[i].foundKey[1]) {

            uint8_t sectrail = (mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1);

            PrintAndLogEx(SUCCESS, "reading block %d", sectrail);

            mf_readblock_t payload;
            payload.blockno = sectrail;
            payload.keytype = MF_KEY_A;

            num_to_bytes(e_sector[i].Key[0], 6, payload.key); // KEY A

            clearCommandBuffer();
            SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));

            PacketResponseNG resp;
            if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500) == false) {
                continue;
            }

            if (resp.status != PM3_SUCCESS) continue;

            uint8_t *data = resp.data.asBytes;
            key64 = bytes_to_num(data + 10, 6);
            if (key64) {
                PrintAndLogEx(SUCCESS, "data: %s", sprint_hex(data + 10, 6));
                e_sector[i].foundKey[1] = true;
                e_sector[i].Key[1] = key64;
            }
        }
    }

jumptoend:

    //print them
    printKeyTable(SectorsCnt, e_sector);

    // transfer them to the emulator
    if (transferToEml) {
        // fast push mode
        g_conn.block_after_ACK = true;
        for (int i = 0; i < SectorsCnt; i++) {
            mf_eml_get_mem(keyBlock, mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1, 1);

            if (e_sector[i].foundKey[0])
                num_to_bytes(e_sector[i].Key[0], 6, keyBlock);

            if (e_sector[i].foundKey[1])
                num_to_bytes(e_sector[i].Key[1], 6, &keyBlock[10]);

            if (i == SectorsCnt - 1) {
                // Disable fast mode on last packet
                g_conn.block_after_ACK = false;
            }
            eml_res = mf_elm_set_mem(keyBlock, mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1, 1);
            if (eml_res != PM3_SUCCESS) {
                g_conn.block_after_ACK = false;
                break;
            }
        }
        if (eml_res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "keys transferred to emulator memory.");
        } else {
            PrintAndLogEx(FAILED, "keys not transferred to emulator memory");
        }
    }

    // Create dump file
    if (createDumpFile) {
        char *fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (createMfcKeyDump(fptr, SectorsCnt, e_sector) != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to save keys to file");
            free(e_sector);
            free(fptr);
            return PM3_EFILE;
        }
        free(fptr);
    }
    free(e_sector);

    return eml_res;
}

// SIMD options are declared on every build, the help text must not depend on the compiler
static int mf_set_simd(bool in, bool im, bool is, bool ia, bool i2, bool i5, bool ie) {
#if !defined(COMPILER_HAS_SIMD_X86)
    if (im || is || ia || i2) {
        PrintAndLogEx(WARNING, "MMX / SSE2 / AVX / AVX2 not supported by this client build");
        return PM3_ENOTIMPL;
    }
#endif

#if !defined(COMPILER_HAS_SIMD_AVX512)
    if (i5) {
        PrintAndLogEx(WARNING, "AVX512 not supported by this client build");
        return PM3_ENOTIMPL;
    }
#endif

#if !defined(COMPILER_HAS_SIMD_NEON)
    if (ie) {
        PrintAndLogEx(WARNING, "NEON not supported by this client build");
        return PM3_ENOTIMPL;
    }
#endif

    SetSIMDInstr(SIMD_AUTO);

#if defined(COMPILER_HAS_SIMD_AVX512)
    if (i5)
        SetSIMDInstr(SIMD_AVX512);
#endif

#if defined(COMPILER_HAS_SIMD_X86)
    if (i2)
        SetSIMDInstr(SIMD_AVX2);
    if (ia)
        SetSIMDInstr(SIMD_AVX);
    if (is)
        SetSIMDInstr(SIMD_SSE2);
    if (im)
        SetSIMDInstr(SIMD_MMX);
#endif

#if defined(COMPILER_HAS_SIMD_NEON)
    if (ie)
        SetSIMDInstr(SIMD_NEON);
#endif

    if (in) {
        SetSIMDInstr(SIMD_NONE);
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfNestedHard(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf hardnested",
                  "Nested attack for hardened MIFARE Classic cards.\n"
                  "if card is EV1, command can detect and use known key see example below\n"
                  " \n"
                  "`--i<X>`  set type of SIMD instructions. Without this flag programs autodetect it.\n"
                  " or \n"
                  "    hf mf hardnested -r --tk [known target key]\n"
                  "Add the known target key to check if it is present in the remaining key space\n"
                  "    hf mf hardnested --blk 0 -a -k A0A1A2A3A4A5 --tblk 4 --ta --tk FFFFFFFFFFFF\n"
                  ,
                  "hf mf hardnested --tblk 4 --ta     --> works for MFC EV1\n"
                  "hf mf hardnested --blk 0 -a -k FFFFFFFFFFFF --tblk 4 --ta\n"
                  "hf mf hardnested --blk 0 -a -k FFFFFFFFFFFF --tblk 4 --ta -w\n"
                  "hf mf hardnested --blk 0 -a -k FFFFFFFFFFFF --tblk 4 --ta -f nonces.bin -w -s\n"
                  "hf mf hardnested -r\n"
                  "hf mf hardnested -r --tk a0a1a2a3a4a5\n"
                  "hf mf hardnested -t --tk a0a1a2a3a4a5\n"
                  "hf mf hardnested --blk 0 -a -k a0a1a2a3a4a5 --tblk 4 --ta --tk FFFFFFFFFFFF\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k",  "key",   "<hex>", "Key, 12 hex bytes"),      // 1
        arg_int0(NULL, "blk",   "<dec>", "Input block number"),     // 2
        arg_lit0("a",   NULL,            "Input key A ( def )"),      // 3
        arg_lit0("b",   NULL,            "Input key B"),
        arg_int0(NULL, "tblk",  "<dec>", "Target block number"),
        arg_lit0(NULL, "ta",             "Target key A"),
        arg_lit0(NULL, "tb",             "Target key B"),
        arg_str0(NULL, "tk",    "<hex>", "Target key, 12 hex bytes"), // 8
        arg_str0("u",  "uid",   "<hex>", "R/W `hf-mf-<UID>-nonces.bin` instead of default name"),
        arg_str0("f",  "file",  "<fn>",  "R/W <name> instead of default name"),
        arg_lit0("r",  "read",           "Read `hf-mf-<UID>-nonces.bin` if tag present, otherwise `nonces.bin`, and start attack"),
        arg_lit0("s",  "slow",           "Slower acquisition ( required by some non standard cards )"),
        arg_lit0("t",  "tests",          "Run tests"),
        arg_lit0("w",  "wr",             "Acquire nonces and UID, and write them to file `hf-mf-<UID>-nonces.bin`"),

        arg_lit0(NULL, "in", "None ( use CPU regular instruction set )"),
        arg_lit0(NULL, "im", "MMX"),
        arg_lit0(NULL, "is", "SSE2"),
        arg_lit0(NULL, "ia", "AVX"),
        arg_lit0(NULL, "i2", "AVX2"),
        arg_lit0(NULL, "i5", "AVX512"),
        arg_lit0(NULL, "ie", "NEON"),
        arg_lit0(NULL, "gpu", "Use the GPU/OpenCL backend (only if built with HARDNESTED_OPENCL)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 1, key, &keylen);
    mfc_check_cli_key("Key", key, &keylen);

    int blk = arg_get_int_def(ctx, 2, 0);
    if (mfc_valid_blockno(blk) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t blockno = blk;

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 3) && arg_get_lit(ctx, 4)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 4)) {
        keytype = MF_KEY_B;
    }

    int trg_blk = arg_get_int_def(ctx, 5, 0);
    if (mfc_valid_blockno(trg_blk) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t trg_blockno = trg_blk;

    uint8_t trg_keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 6) && arg_get_lit(ctx, 7)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single target key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 7)) {
        trg_keytype = MF_KEY_B;
    }

    int trg_keylen = 0;
    uint8_t trg_key[6] = {0};
    CLIGetHexWithReturn(ctx, 8, trg_key, &trg_keylen);
    mfc_check_cli_key("Target key", trg_key, &trg_keylen);

    int uidlen = 0;
    char uid[15] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 9), (uint8_t *)uid, sizeof(uid), &uidlen);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 10), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool nonce_file_read = arg_get_lit(ctx, 11);
    bool slow = arg_get_lit(ctx, 12);
    bool tests = arg_get_lit(ctx, 13);
    bool nonce_file_write = arg_get_lit(ctx, 14);

    bool in = arg_get_lit(ctx, 15);
    bool im = arg_get_lit(ctx, 16);
    bool is = arg_get_lit(ctx, 17);
    bool ia = arg_get_lit(ctx, 18);
    bool i2 = arg_get_lit(ctx, 19);
    bool i5 = arg_get_lit(ctx, 20);
    bool ie = arg_get_lit(ctx, 21);
    bool gpu = arg_get_lit(ctx, 22);
    CLIParserFree(ctx);

    // set SIM instructions
    if (mf_set_simd(in, im, is, ia, i2, i5, ie) != PM3_SUCCESS) {
        return PM3_ENOTIMPL;
    }

    // select GPU/OpenCL backend if requested (opt-in build)
    if (gpu) {
        if (hardnested_opencl_available() == false) {
            const char *why = hardnested_opencl_unavailable_reason();
            PrintAndLogEx(WARNING, "GPU/OpenCL backend not available: %s", why ? why : "build with HARDNESTED_OPENCL and ensure an OpenCL device");
            return PM3_ENOTIMPL;
        }
        hardnested_set_opencl(true);
        PrintAndLogEx(INFO, "Using GPU/OpenCL backend for brute force");
    } else {
        hardnested_set_opencl(false);
    }

    // santiy checks
    if ((g_session.pm3_present == false) && (tests == false)) {
        PrintAndLogEx(INFO, "No device connected");
        return PM3_EFAILED;
    }

    bool known_target_key = (trg_keylen);

    // -f wins over -u, -u over the name made from the tag
    if ((fnlen == 0) && uidlen) {
        snprintf(filename, FILE_PATH_SIZE, "hf-mf-%s-nonces.bin", uid);
    } else if ((fnlen == 0) && nonce_file_read) {
        char *fptr = GenerateFilename("hf-mf-", "-nonces.bin");
        if (fptr == NULL)
            strncpy(filename, "nonces.bin", FILE_PATH_SIZE - 1);
        else
            strncpy(filename, fptr, FILE_PATH_SIZE - 1);
        free(fptr);
    } else if ((fnlen == 0) && nonce_file_write) {
        char *fptr = GenerateFilename("hf-mf-", "-nonces.bin");
        if (fptr == NULL) {
            return PM3_EFILE;
        }
        strncpy(filename, fptr, FILE_PATH_SIZE - 1);
        free(fptr);
    }

    if (g_session.pm3_present && !tests) {
        // detect MFC EV1 Signature
        if (detect_mfc_ev1_signature() && keylen == 0) {
            PrintAndLogEx(INFO, "MIFARE Classic EV1 card detected");
            blockno = 69;
            keytype = MF_KEY_B;
            memcpy(key, g_mifare_signature_key_b, sizeof(g_mifare_signature_key_b));
        }

        if (known_target_key == false && nonce_file_read == false) {
            // check if tag doesn't have static nonce
            if (detect_classic_static_nonce() == NONCE_STATIC) {
                PrintAndLogEx(WARNING, "Static nonce detected. Quitting...");
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf staticnested") "`");
                return PM3_EOPABORTED;
            }

            uint64_t key64 = 0;
            // check if we can authenticate to sector
            if (mf_check_keys(blockno, keytype, true, 1, key, &key64) != PM3_SUCCESS) {
                if (keytype < 2) {
                    PrintAndLogEx(WARNING, "Wrong key. Can't authenticate to block:%3d key type:%c", blockno, keytype ? 'B' : 'A');
                } else {
                    PrintAndLogEx(WARNING, "Wrong key. Can't authenticate to block:%3d key type:%02x", blockno, MIFARE_AUTH_KEYA + keytype);
                }
                return PM3_EWRONGANSWER;
            }
        }
    }

    PrintAndLogEx(INFO, "Target block no " _YELLOW_("%3d") " target key type: " _YELLOW_("%c") " known target key: " _YELLOW_("%02x%02x%02x%02x%02x%02x%s"),
                  trg_blockno,
                  (trg_keytype == MF_KEY_B) ? 'B' : 'A',
                  trg_key[0], trg_key[1], trg_key[2], trg_key[3], trg_key[4], trg_key[5],
                  known_target_key ? "" : " ( not set )"
                 );
    PrintAndLogEx(INFO, "File action: " _YELLOW_("%s") " Slow: " _YELLOW_("%s") " Tests: " _YELLOW_("%d"),
                  nonce_file_write ? "write" : nonce_file_read ? "read" : "none",
                  slow ? "Yes" : "No",
                  tests);

    // built-in keys and the default dictionary, tried on the first nonces
    uint8_t *dict_keys = NULL;
    uint32_t dict_cnt = 0;
    if ((tests == 0) && (nonce_file_write == false) && (known_target_key == false)) {
        if (mf_load_keys(&dict_keys, &dict_cnt, NULL, 0, "mfc_default_keys", strlen("mfc_default_keys"), true, true) != PM3_SUCCESS) {
            mf_load_keys(&dict_keys, &dict_cnt, NULL, 0, NULL, 0, true, true);
        }
    }

    uint64_t foundkey = 0;
    int16_t isOK = mfnestedhard(blockno, keytype, key, trg_blockno, trg_keytype, known_target_key ? trg_key : NULL, nonce_file_read, nonce_file_write, slow, tests, &foundkey, filename, dict_keys, dict_cnt);
    free(dict_keys);
    switch (isOK) {
        case PM3_ETIMEOUT :
            PrintAndLogEx(ERR, "Error: No response from Proxmark3\n");
            break;
        case PM3_EOPABORTED:
            PrintAndLogEx(WARNING, "Button pressed. Aborted\n");
            break;
        case PM3_ESTATIC_NONCE:
            PrintAndLogEx(ERR, "Static encrypted nonce detected. Aborted\n");
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf sen") "`");
            break;
        case PM3_EFAILED: {
            PrintAndLogEx(FAILED, "\nFailed to recover a key...");
            break;
        }
        default :
            break;
    }

    if ((tests == 0) && IfPm3Iso14443a()) {
        DropField();
    }
    return isOK;
}

// how many keys are in hand right now.  a sector that can't be cracked should
// not cost the ones that already came out
static uint8_t mfc_found_key_count(const sector_t *e_sector, uint8_t sector_cnt) {
    uint8_t n = 0;
    for (uint8_t i = 0; i < sector_cnt; i++) {
        for (uint8_t j = MF_KEY_A; j <= MF_KEY_B; j++) {
            if (e_sector[i].foundKey[j]) {
                n++;
            }
        }
    }
    return n;
}

// s1: per key chunk, what strategy 1 reported. Returns the chunks strategy 2 still needs.
// Older firmware reports nothing, but a single chunk that found a key was tried on every sector
static uint32_t mfc_chk_strategy2_chunks(uint8_t *s1, uint32_t chunk_cnt, bool found_new) {
    if ((chunk_cnt == 1) && (s1[0] == MFC_CHKKEYS_FAST_S1_UNKNOWN) && found_new) {
        s1[0] = MFC_CHKKEYS_FAST_S1_ALL;
    }

    uint32_t n = 0;
    for (uint32_t c = 0; c < chunk_cnt; c++) {
        if (s1[c] != MFC_CHKKEYS_FAST_S1_ALL) {
            n++;
        }
    }
    return n;
}

// Nested dictionary check: per open slot a few nested nonces from the known key, the dictionary
// is tried on them offline. out gets every key that fits a slot, once. PM3_SUCCESS: every open slot checked
static int mfc_nested_dict(uint8_t sector_cnt, const sector_t *e_sector, const uint8_t *aes_sectors, uint8_t blk, uint8_t keytype,
                           uint8_t *key, const uint8_t *keys, uint32_t key_cnt, uint8_t *out, uint32_t *out_cnt, bool verbose) {

    uint64_t t1 = msclock();
    *out_cnt = 0;

    // 10 nonces, a wrong key fits one with 1/16
    const uint8_t pairs = 5;
    uint32_t nt_enc[10] = {0};
    uint8_t par_enc[10] = {0};
    uint16_t num = 0;
    uint32_t cuid = 0;

    uint8_t *fit = calloc(MAX(key_cnt, 1), MIFARE_KEY_SIZE);
    if (fit == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    // the known key must fit its own slot, else this card's nested auth isn't usable
    int res = mf_acquire_nested_nonces(blk, keytype, key, blk, keytype, pairs, true, false, &cuid, nt_enc, par_enc, &num);
    if ((res != PM3_SUCCESS) || (mf_nested_dict_filter(cuid, nt_enc, par_enc, num, key, 1, fit, 1) != 1)) {
        DropField();
        free(fit);
        PrintAndLogEx(INFO, "Nested dictionary check not usable on this card");
        return PM3_ESOFT;
    }

    int ret = PM3_SUCCESS;
    for (uint8_t s = 0; s < sector_cnt; s++) {

        if (mf_sector_in_mask(aes_sectors, s)) {
            continue;
        }

        for (uint8_t j = MF_KEY_A; j <= MF_KEY_B; j++) {

            if (e_sector[s].foundKey[j]) {
                continue;
            }

            if (kbd_enter_pressed()) {
                PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
                ret = PM3_EOPABORTED;
                goto out;
            }

            res = mf_acquire_nested_nonces(blk, keytype, key, mfFirstBlockOfSector(s), j, pairs, false, false, &cuid, nt_enc, par_enc, &num);

            // the card NAKs the nested auth, no key opens it
            if (res == PM3_EWRONGANSWER) {
                if (verbose) {
                    PrintAndLogEx(INFO, "Sector %2u key %c... no nested auth", s, j ? 'B' : 'A');
                }
                continue;
            }

            if (res != PM3_SUCCESS) {
                PrintAndLogEx(INFO, "Sector %2u key %c... no nested nonces", s, j ? 'B' : 'A');
                ret = PM3_ESOFT;
                goto out;
            }

            uint32_t n = mf_nested_dict_filter(cuid, nt_enc, par_enc, num, keys, key_cnt, fit, key_cnt);
            for (uint32_t i = 0; i < n; i++) {
                bool dup = false;
                for (uint32_t k = 0; k < *out_cnt && dup == false; k++) {
                    dup = (memcmp(out + (k * MIFARE_KEY_SIZE), fit + (i * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE) == 0);
                }

                if (dup == false) {
                    memcpy(out + (*out_cnt * MIFARE_KEY_SIZE), fit + (i * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
                    (*out_cnt)++;
                }
            }

            if (verbose) {
                PrintAndLogEx(INFO, "Sector %2u key %c... %u fit", s, j ? 'B' : 'A', n);
            }
        }
    }

out:
    DropField();
    free(fit);
    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "Nested dictionary check, " _GREEN_("%u") " of %u keys fit ( %s )", *out_cnt, key_cnt, sprint_duration(msclock() - t1));
    }
    return ret;
}

// first found key in the table, as block / key type / key
static bool mfc_first_found_key(uint8_t sector_cnt, const sector_t *e_sector, uint8_t *blk, uint8_t *keytype, uint8_t *key) {
    for (uint8_t s = 0; s < sector_cnt; s++) {
        for (uint8_t j = MF_KEY_A; j <= MF_KEY_B; j++) {
            if (e_sector[s].foundKey[j]) {
                *blk = mfFirstBlockOfSector(s);
                *keytype = j;
                num_to_bytes(e_sector[s].Key[j], MIFARE_KEY_SIZE, key);
                return true;
            }
        }
    }
    return false;
}

// skip_sectors for one strategy 2 chunk: base plus the sector strategy 1 tried it on
static void mfc_chk_strategy2_skip(uint8_t s1, const uint8_t *base, uint8_t *skip_sectors) {
    memset(skip_sectors, 0, 5);
    if (base) {
        memcpy(skip_sectors, base, 5);
    }

    if (s1 < 40) {
        skip_sectors[s1 / 8] |= (1 << (s1 % 8));
    }
}

// keys from a repeatable -k, each a multiple of 6 bytes, others are skipped
static int mfc_get_cli_keys(CLIParserContext *ctx, int paramnum, uint8_t *keys, int maxlen, int *keyslen) {
    *keyslen = 0;
    const struct arg_str *key_args = arg_get_str(ctx, paramnum);
    for (int i = 0; i < key_args->count; i++) {

        uint8_t k[100 * MIFARE_KEY_SIZE] = {0};
        int klen = 0;
        int res = param_gethex_to_eol(key_args->sval[i], 0, k, sizeof(k), &klen);
        if (res == 1) {
            PrintAndLogEx(WARNING, "Key %d `%s` is not hex, skipping...", i + 1, key_args->sval[i]);
            continue;
        }

        if (res || (klen == 0) || (klen % MIFARE_KEY_SIZE)) {
            PrintAndLogEx(WARNING, "Key %d `%s` invalid length, skipping...", i + 1, key_args->sval[i]);
            continue;
        }

        if ((*keyslen + klen) > maxlen) {
            PrintAndLogEx(ERR, "Too many keys");
            return PM3_EINVARG;
        }

        memcpy(keys + *keyslen, k, klen);
        *keyslen += klen;
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfAutoPWN(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf autopwn",
                  "This command automates the key recovery process on MIFARE Classic cards.\n"
                  "It uses the fchk, chk, darkside, nested, hardnested and staticnested to recover keys.\n"
                  "If all keys are found, it try dumping card content both to file and emulator memory.\n"
                  "Without a card size option, the size is taken from the card's SAK.\n"
                  "On a MIFARE Plus in SL1, AES only sectors get an AES key check and AES read instead.\n"
                  "\n"
                  "default file name template is `hf-mf-<uid>-<dump|key>.`\n"
                  "using suffix the template becomes `hf-mf-<uid>-<dump|key>-<suffix>.` \n",
                  "hf mf autopwn\n"
                  "hf mf autopwn -s 0 -a -k FFFFFFFFFFFF     --> target MFC 1K card, Sector 0 with known key A 'FFFFFFFFFFFF'\n"
                  "hf mf autopwn --1k -f mfc_default_keys    --> target MFC 1K card, default dictionary\n"
                  "hf mf autopwn --1k -s 0 -a -k FFFFFFFFFFFF -f mfc_default_keys  --> combo of the two above samples\n"
                  "hf mf autopwn --1k -s 0 -a -k FFFFFFFFFFFF -k a0a1a2a3a4a5      --> multiple user supplied keys\n"
                  "hf mf autopwn -k 000102030405060708090A0B0C0D0E0F                --> MIFARE Plus, AES key for the AES only sectors"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_strx0("k", "key",    "<hex>",  "Known key, 6 hex bytes, or 16 for a MIFARE Plus AES sector"),
        arg_int0("s",  "sector", "<dec>",  "Input sector number"),
        arg_lit0("a",   NULL,              "Input key A ( def )"),
        arg_lit0("b",   NULL,              "Input key B"),
        arg_str0("f",  "file",    "<fn>",  "filename of dictionary"),
        arg_str0(NULL, "suffix",  "<txt>", "Add this suffix to generated files"),
        arg_lit0(NULL, "slow",             "Slower acquisition ( required by some non standard cards )"),
        arg_lit0("l",  "legacy",           "legacy mode ( use the slow `hf mf chk` )"),
        arg_lit0("v",  "verbose",          "verbose output"),
        arg_lit0(NULL, "mem", "Use dictionary from flashmemory"),

        arg_lit0(NULL, "ns", "No save to file"),

        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( default when SAK says no other size )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),

        arg_lit0(NULL, "in", "None ( use CPU regular instruction set )"),
        arg_lit0(NULL, "im", "MMX"),
        arg_lit0(NULL, "is", "SSE2"),
        arg_lit0(NULL, "ia", "AVX"),
        arg_lit0(NULL, "i2", "AVX2"),
        arg_lit0(NULL, "i5", "AVX512"),
        arg_lit0(NULL, "ie", "NEON"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int in_keys_len = 0;
    // 100 user keys, then the 12 keys added once the card is known
    uint8_t in_keys[(100 + 12) * MIFARE_KEY_SIZE] = {0};

    // 16 byte keys are AES keys for the AES only sectors of a MIFARE Plus
    int aes_in_len = 0;
    uint8_t aes_in_keys[10 * AES_KEY_LEN] = {0};

    struct arg_str *key_args = arg_get_str(ctx, 1);
    for (int i = 0; i < key_args->count; i++) {

        uint8_t k[100 * MIFARE_KEY_SIZE] = {0};
        int klen = 0;
        int res = param_gethex_to_eol(key_args->sval[i], 0, k, sizeof(k), &klen);
        if (res == 1) {
            PrintAndLogEx(WARNING, "Key %d `%s` is not hex, skipping...", i + 1, key_args->sval[i]);
            continue;
        }

        if (res) {
            PrintAndLogEx(WARNING, "Key %d `%s` invalid length, skipping...", i + 1, key_args->sval[i]);
            continue;
        }

        if ((klen % AES_KEY_LEN) == 0 && (klen % MIFARE_KEY_SIZE) != 0) {
            if (aes_in_len + klen > (int)sizeof(aes_in_keys)) {
                PrintAndLogEx(ERR, "Too many AES keys");
                CLIParserFree(ctx);
                return PM3_EINVARG;
            }
            memcpy(aes_in_keys + aes_in_len, k, klen);
            aes_in_len += klen;
        } else if (klen && (klen % MIFARE_KEY_SIZE) == 0) {
            if (in_keys_len + klen > 100 * MIFARE_KEY_SIZE) {
                PrintAndLogEx(ERR, "Too many keys");
                CLIParserFree(ctx);
                return PM3_EINVARG;
            }
            memcpy(in_keys + in_keys_len, k, klen);
            in_keys_len += klen;
        } else {
            PrintAndLogEx(WARNING, "Key %d `%s` invalid length, skipping...", i + 1, key_args->sval[i]);
        }
    }

    int sec = arg_get_int_def(ctx, 2, 0);
    if (mfc_valid_sectorno(sec) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t sectorno = sec;

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 3) && arg_get_lit(ctx, 4)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 4)) {
        keytype = MF_KEY_B;
    }

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 5), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    int outfnlen = 0;
    char outfilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 6), (uint8_t *)outfilename, FILE_PATH_SIZE, &outfnlen);

    bool slow = arg_get_lit(ctx, 7);
    bool legacy_mfchk = arg_get_lit(ctx, 8);
    bool verbose = arg_get_lit(ctx, 9);
    bool use_flashmemory = arg_get_lit(ctx, 10);

    bool no_save = arg_get_lit(ctx, 11);

    bool m0 = arg_get_lit(ctx, 12);
    bool m1 = arg_get_lit(ctx, 13);
    bool m2 = arg_get_lit(ctx, 14);
    bool m4 = arg_get_lit(ctx, 15);

    bool in = arg_get_lit(ctx, 16);
    bool im = arg_get_lit(ctx, 17);
    bool is = arg_get_lit(ctx, 18);
    bool ia = arg_get_lit(ctx, 19);
    bool i2 = arg_get_lit(ctx, 20);
    bool i5 = arg_get_lit(ctx, 21);
    bool ie = arg_get_lit(ctx, 22);

    CLIParserFree(ctx);

    //validations
    bool size_given = ((m0 + m1 + m2 + m4) > 0);
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if (size_given == false) {
        m1 = true;
    }

    uint8_t sector_cnt = MIFARE_1K_MAXSECTOR;
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;

    if (m0) {
        sector_cnt = MIFARE_MINI_MAXSECTOR;
        block_cnt = MIFARE_MINI_MAXBLOCK;
    } else if (m1) {
        sector_cnt = MIFARE_1K_MAXSECTOR;
        block_cnt = MIFARE_1K_MAXBLOCK;
    } else if (m2) {
        sector_cnt = MIFARE_2K_MAXSECTOR;
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (m4) {
        sector_cnt = MIFARE_4K_MAXSECTOR;
        block_cnt = MIFARE_4K_MAXBLOCK;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }


    // set SIM instructions
    if (mf_set_simd(in, im, is, ia, i2, i5, ie) != PM3_SUCCESS) {
        return PM3_ENOTIMPL;
    }

    // Nested and Hardnested parameter
    uint64_t key64 = 0;
    bool calibrate = true;

    // staticNested parameter
    bool force_detect_dist;
    int static_nested_retry_i = 0;

    // Attack key storage variables
    uint8_t *keyBlock = NULL;
    uint32_t key_cnt = 0;
    uint8_t tmp_key[MIFARE_KEY_SIZE] = {0};

    // Nested and Hardnested returned status
    uint64_t foundkey = 0;
    int current_sector_i = 0, current_key_type_i = 0;

    // Dumping and transfere to simulater memory
    uint8_t block[MFBLOCK_SIZE] = {0x00};
    int bytes;

    // Settings
    int prng_type = PM3_EUNDEF;
    int isOK = 0;

    PrintAndLogEx(NORMAL, "");

    uint64_t tagT = GetHF14AMfU_Type();
    if (tagT != MFU_TT_UL_ERROR) {
        PrintAndLogEx(ERR, "Detected a MIFARE Ultralight/C/NTAG Compatible card.");
        PrintAndLogEx(ERR, "This command targets " _YELLOW_("MIFARE Classic"));
        return PM3_ESOFT;
    }

    // Select card to get UID/UIDLEN/ATQA/SAK information
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_NO_DISCONNECT, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_3096 = 0;
    if (WaitForIso14aReply(&resp, 1500, NULL, &sel_3096) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        DropField();
        return PM3_ETIMEOUT;
    }

    uint64_t select_status = sel_3096;
    if (select_status == 0) {
        // iso14443a card select failed
        PrintAndLogEx(FAILED, "No tag detected or other tag communication error");
        PrintAndLogEx(HINT, "Hint: Try some distance or position of the card");
        return PM3_ECARDEXCHANGE;
    }

    // store card info
    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    // try to request ATS even if tag claims not to support it. If yes => 4
    if (select_status == 2) {
        uint8_t rats[] = { 0xE0, 0x80 }; // FSDI=8 (FSD=256), CID=0
        clearCommandBuffer();
        SendIso14aReader(ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT, rats, sizeof(rats));
        uint16_t rlen_3120 = 0;
        if (WaitForIso14aReply(&resp, 2500, &rlen_3120, NULL) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            return PM3_ETIMEOUT;
        }

        // Only a well formed ATS, TL plus the bytes TL counts plus CRC, means the
        // PICC entered ISO14443-4.  A 4 bit NAK to RATS is not an ATS.
        if ((rlen_3120 > 3) && (resp.data.asBytes[0] == rlen_3120 - 2)) {
            memcpy(card.ats, resp.data.asBytes, rlen_3120);
            card.ats_len = rlen_3120; // note: ats_len includes CRC Bytes
            select_status = 4;
        }
    }

    uint8_t ats_hist_pos = 0;
    if ((card.ats_len > 3) && (card.ats[0] > 1)) {
        ats_hist_pos = 2;
        ats_hist_pos += (card.ats[1] & 0x10) == 0x10;
        ats_hist_pos += (card.ats[1] & 0x20) == 0x20;
        ats_hist_pos += (card.ats[1] & 0x40) == 0x40;
    }

    version_hw_t version_hw = {0};
    // if 4b UID or NXP, try to get version
    int res = hf14a_getversion_data(&card, select_status, &version_hw);
    DropField();

    bool version_hw_available = (res == PM3_SUCCESS);

    int nxptype = detect_nxp_card(card.sak
                                  , ((card.atqa[1] << 8) + card.atqa[0])
                                  , select_status
                                  , card.ats_len - ats_hist_pos
                                  , card.ats + ats_hist_pos
                                  , card.ats_len
                                  , card.ats
                                  , version_hw_available
                                  , &version_hw
                                 );

    if ((nxptype & MTDESFIRE) == MTDESFIRE) {
        PrintAndLogEx(WARNING, "MIFARE DESFire card detected. Quitting...");
        return PM3_ESOFT;
    }

    bool isMifareMini = ((nxptype & MTMINI) == MTMINI);
    bool isMifarePlus = ((nxptype & MTPLUS) == MTPLUS);

    if (isMifarePlus) {
        PrintAndLogEx(INFO, "MIFARE Plus card detected");
    }

    // no size given, a MIFARE Plus has it in GetVersion, its SAK can say 1K for a 2K
    if (size_given == false && isMifarePlus && version_hw_available &&
            (version_hw.storage_size == 0x16 || version_hw.storage_size == 0x18)) {
        if (version_hw.storage_size == 0x16) {
            sector_cnt = MIFARE_2K_MAXSECTOR;
            block_cnt = MIFARE_2K_MAXBLOCK;
        } else {
            sector_cnt = MIFARE_4K_MAXSECTOR;
            block_cnt = MIFARE_4K_MAXBLOCK;
        }
        PrintAndLogEx(INFO, "MIFARE Plus %s, using %u sectors", (version_hw.storage_size == 0x16) ? "2K" : "4K", sector_cnt);
    } else if (size_given == false && ((card.sak & 0x1A) == 0x18)) {
        // no size given, SAK b2=0 b4=1 b5=1 is 2K with b1 set, else 4K (same tree as detect_nxp_card)
        if ((card.sak & 0x01) == 0x01) {
            sector_cnt = MIFARE_2K_MAXSECTOR;
            block_cnt = MIFARE_2K_MAXBLOCK;
        } else {
            sector_cnt = MIFARE_4K_MAXSECTOR;
            block_cnt = MIFARE_4K_MAXBLOCK;
        }
        PrintAndLogEx(INFO, "SAK %02X, using %u sectors", card.sak, sector_cnt);
    }

    if (!isMifarePlus && isMifareMini && sector_cnt != MIFARE_MINI_MAXSECTOR) {
        PrintAndLogEx(WARNING, "MIFARE Mini S20 card detected. Changing sector count to %u", MIFARE_MINI_MAXSECTOR);
        sector_cnt = MIFARE_MINI_MAXSECTOR;
        block_cnt = MIFARE_MINI_MAXBLOCK;
    }

    // a MIFARE Plus in SL1 can have AES only sectors, the Crypto1 attacks leave them out
    uint8_t aes_sectors[5] = {0};
    uint8_t aes_cnt = 0;
    if (isMifarePlus) {
        aes_cnt = mfp_find_aes_sectors(sector_cnt, aes_sectors);
        if (aes_cnt) {
            char list[130] = {0};
            for (uint8_t s = 0; s < sector_cnt; s++) {
                if (mf_sector_in_mask(aes_sectors, s)) {
                    size_t len = strlen(list);
                    snprintf(list + len, sizeof(list) - len, "%s%u", (len) ? ", " : "", s);
                }
            }
            PrintAndLogEx(INFO, "AES only sectors... " _YELLOW_("%s"), list);
        }

        // -s / -b on an AES sector meant the AES key, Crypto1 looks up sector 0
        if (mf_sector_in_mask(aes_sectors, sectorno)) {
            sectorno = 0;
            keytype = MF_KEY_A;
        }
    }

    if (aes_in_len && aes_cnt == 0) {
        PrintAndLogEx(WARNING, "No AES only sectors, the AES key%s not used", (aes_in_len > AES_KEY_LEN) ? "s are" : " is");
    }

    bool known_key = (in_keys_len > 5);
    uint8_t key[MIFARE_KEY_SIZE] = {0};
    if (known_key) {
        memcpy(key, in_keys, sizeof(key));
    }

    // Add KDF keys...
    uint16_t key1_offset = in_keys_len - (in_keys_len % MIFARE_KEY_SIZE);
    uint64_t key1 = 0;

    // sector 0 key A of the KDFs; ving/yale are stubs, TREA needs the operator byte
    uint8_t keyn = 0;

    mfc_algo_mizip_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_di_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_sky_one(card.uid, 15, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    // one key
    mfc_algo_saflok_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_touch_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_microel_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_bambu_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_snapmaker_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    mfc_algo_vanderbilt_one(card.uid, 0, MF_KEY_A, &key1);
    num_to_bytes(key1, MIFARE_KEY_SIZE, in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE));

    memcpy(in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE), g_mifare_default_key, MIFARE_KEY_SIZE);
    memcpy(in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE), g_mifare_mad_key, MIFARE_KEY_SIZE);
    memcpy(in_keys + key1_offset + (keyn++ * MIFARE_KEY_SIZE), g_mifare_mad_key_b, MIFARE_KEY_SIZE);

    in_keys_len = key1_offset + (MIFARE_KEY_SIZE * keyn);

    // detect MFC EV1 Signature
    bool is_ev1 = detect_mfc_ev1_signature();
    bool is_ql88 = (is_ev1 == false) && (sector_cnt == MIFARE_1K_MAXSECTOR) &&
                   (mf_check_keys(68, MF_KEY_B, false, 1, (uint8_t *)g_mifare_ql88_signature_key_b, &key64) == PM3_SUCCESS);
    if (is_ev1 || is_ql88) {
        // include the signature sectors
        sector_cnt += 2;

        // bandaid fix
        block_cnt += 8;
    }

    // check if we can authenticate to sector
    uint8_t loopupblk = mfFirstBlockOfSector(sectorno);
    if (mf_check_keys(loopupblk, keytype, true, (in_keys_len / MIFARE_KEY_SIZE), in_keys, &key64) != PM3_SUCCESS) {
        if (keytype < 2) {
            PrintAndLogEx(WARNING, "Known key failed. Can't authenticate to block %3d key type %c", loopupblk, keytype ? 'B' : 'A');
        } else {
            PrintAndLogEx(WARNING, "Known key failed. Can't authenticate to block %3d key type %02x", loopupblk, MIFARE_AUTH_KEYA + keytype);
        }
        known_key = false;
    } else {
        num_to_bytes(key64, MIFARE_KEY_SIZE, key);
        known_key = true;
    }

    // create/initialize key storage structure
    sector_t *e_sector = NULL;
    size_t e_sector_cnt = (sector_cnt > sectorno) ? sector_cnt : sectorno + 1;
    if (initSectorTable(&e_sector, e_sector_cnt) != PM3_SUCCESS) {
        return PM3_EMALLOC;
    }

    if (is_ql88 && sector_cnt > 17) {
        e_sector[17].Key[MF_KEY_B] = bytes_to_num(g_mifare_ql88_signature_key_b, MIFARE_KEY_SIZE);
        e_sector[17].foundKey[MF_KEY_B] = 1;
    }

    if (is_ev1 || is_ql88) {
        PrintAndLogEx(INFO, "%s card detected", is_ev1 ? "MIFARE Classic EV1" : "QL88");

        // use found key if not supplied
        if (known_key == false) {
            known_key = true;
            sectorno = 17;
            keytype = MF_KEY_B;
            memcpy(key, is_ev1 ? g_mifare_signature_key_b : g_mifare_ql88_signature_key_b, sizeof(key));
            loopupblk = mfFirstBlockOfSector(sectorno);
        }
    }

    // read uid to generate a filename for the key file
    char suffix[FILE_PATH_SIZE + strlen(outfilename)];
    if (outfnlen) {
        snprintf(suffix, sizeof(suffix) - strlen(outfilename), "-key-%s.bin", outfilename);
    } else {
        snprintf(suffix, sizeof(suffix), "-key.bin");
    }
    char *fptr = GenerateFilenameByUID("hf-mf-", suffix, card.uid, card.uidlen);

    // check if tag doesn't have static nonce
    int has_staticnonce = detect_classic_static_nonce();

    // card prng type (weak=1 / hard=0 / select/card comm error = negative value)
    if ((has_staticnonce == NONCE_NORMAL) || (has_staticnonce == NONCE_FAIL)) {

        prng_type = detect_classic_prng();

        if (prng_type < 0) {
            PrintAndLogEx(FAILED, "\nNo tag detected or other tag communication error ( %i )", prng_type);
            free(e_sector);
            free(fptr);
            return PM3_ESOFT;
        }

        if (known_key) {
            has_staticnonce = detect_classic_static_encrypted_nonce(loopupblk, keytype, key);
        } else {
            uint8_t bdkey[MIFARE_KEY_SIZE] = {0};
            if (mf_find_backdoor_key(bdkey)) {
                has_staticnonce = detect_classic_static_encrypted_nonce(0, MF_KEY_BD, bdkey);
            } else {
                has_staticnonce = detect_classic_static_encrypted_nonce(0, MF_KEY_A, g_mifare_default_key);
            }
        }
    }

    if (has_staticnonce == NONCE_STATIC_ENC) {
        // no dictionary check done yet, let the SEN recovery do it, with the -f dictionary if any
        int sen_res = HFMFAutoPwnSEN(e_sector, sector_cnt, outfnlen ? outfilename : NULL, no_save, false, fnlen ? filename : NULL);
        free(e_sector);
        free(fptr);
        return sen_res;
    }

    // print parameters
    if (verbose) {
        PrintAndLogEx(INFO, "---- " _CYAN_("Command settings") " ------------------------------------------");
        PrintAndLogEx(INFO, "Card sectors... " _YELLOW_("%d"), sector_cnt);
        PrintAndLogEx(INFO, "Key supplied... " _YELLOW_("%s"), known_key ? "yes" : "no");
        PrintAndLogEx(INFO, "Known sector... " _YELLOW_("%d"), sectorno);
        PrintAndLogEx(INFO, "Key type....... " _YELLOW_("%c"), (keytype == MF_KEY_B) ? 'B' : 'A');
        PrintAndLogEx(INFO, "Known key...... " _YELLOW_("%s"), sprint_hex_inrow(key, sizeof(key)));

        switch (has_staticnonce) {
            case NONCE_STATIC: {
                PrintAndLogEx(INFO, "Card PRNG ..... " _YELLOW_("STATIC"));
                break;
            }
            case NONCE_STATIC_ENC: {
                PrintAndLogEx(INFO, "Card PRNG ..... " _RED_("STATIC ENCRYPTED"));
                break;
            }
            case NONCE_NORMAL: {
                PrintAndLogEx(INFO, "Card PRNG ..... %s", (prng_type) ? "weak" : "hard");
                break;
            }
            default: {
                PrintAndLogEx(INFO, "Card PRNG ..... " _YELLOW_("Could not determine PRNG") " ( " _RED_("read failed") " ) %i", has_staticnonce);
                break;
            }
        }

        PrintAndLogEx(INFO, "Dictionary .... " _YELLOW_("%s"), strlen(filename) ? filename : "n/a");
        PrintAndLogEx(INFO, "Legacy mode ... %s", (legacy_mfchk) ? _YELLOW_("yes") : "no");

        PrintAndLogEx(INFO, "----------------------------------------------------------------");
    }

    // check the user supplied key
    if (known_key == false) {
        PrintAndLogEx(WARNING, "No known key was supplied, key recovery might fail");
    }

    // Start the timer
    uint64_t t1 = msclock();
    int autopwn_res = PM3_SUCCESS;
    uint8_t *dump = NULL;

    // If we use the dictionary in flash memory, we don't want to load keys
    // from hard drive dictionary as it could exceed BigBuf capacity
    if (use_flashmemory) {
        fnlen = 0;
    }

    int ret = mf_load_keys(&keyBlock, &key_cnt, in_keys, in_keys_len, filename, fnlen, true, true);
    if (ret != PM3_SUCCESS) {
        free(e_sector);
        free(fptr);
        return ret;
    }

    res = PM3_SUCCESS;

    // Use the dictionary to find sector keys on the card
    if (verbose) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Enter dictionary recovery mode") " -----------------------------");
    }

    // with a known key, the nested dictionary check leaves only the keys that fit for the card
    if ((legacy_mfchk == false) && (use_flashmemory == false) && known_key && (keytype < 2) && key_cnt) {
        uint8_t *nd_keys = calloc(key_cnt, MIFARE_KEY_SIZE);
        uint32_t nd_cnt = 0;
        int nd_res = (nd_keys) ? mfc_nested_dict(sector_cnt, e_sector, aes_sectors, loopupblk, keytype, key, keyBlock, key_cnt, nd_keys, &nd_cnt, verbose) : PM3_EMALLOC;
        if ((nd_res == PM3_SUCCESS) || (nd_res == PM3_EOPABORTED)) {
            free(keyBlock);
            keyBlock = nd_keys;
            key_cnt = nd_cnt;
        } else {
            free(nd_keys);
        }
    }

    if (legacy_mfchk) {
        PrintAndLogEx(INFO, "." NOLF);
        // Check all the sectors
        for (int i = 0; i < sector_cnt; i++) {
            if (mf_sector_in_mask(aes_sectors, i)) {
                continue;
            }
            for (int j = MF_KEY_A; j <= MF_KEY_B; j++) {
                // Check if the key is known
                if (e_sector[i].foundKey[j] == 0) {
                    for (uint32_t k = 0; k < key_cnt; k++) {
                        PrintAndLogEx(NORMAL, "." NOLF);
                        fflush(stdout);

                        if (mf_check_keys(mfFirstBlockOfSector(i), j, true, 1, (keyBlock + (MIFARE_KEY_SIZE * k)), &key64) == PM3_SUCCESS) {
                            e_sector[i].Key[j] = bytes_to_num((keyBlock + (MIFARE_KEY_SIZE * k)), MIFARE_KEY_SIZE);
                            e_sector[i].foundKey[j] = 'D';
                            break;
                        }
                    }
                }
            }
        }
        PrintAndLogEx(NORMAL, "");
    } else {

        if (use_flashmemory) {
            PrintAndLogEx(SUCCESS, "Using dictionary in flash memory");
            res = mf_check_keys_fast(sector_cnt, true, true, 1, key_cnt, keyBlock, e_sector, use_flashmemory, verbose);
        } else {

            uint32_t maxkeys = (g_conn.max_cmd_data_size - sizeof(mf_chkkeys_fast_t)) / 6;
            if (maxkeys > 255) {
                maxkeys = 255;
            }
            uint32_t chunksize = key_cnt > maxkeys ? maxkeys : key_cnt;
            bool firstChunk = true, lastChunk = false;
            uint8_t found_before = mfc_found_key_count(e_sector, sector_cnt);
            uint8_t skip_sectors[5];
            memcpy(skip_sectors, aes_sectors, sizeof(skip_sectors));

            uint32_t chunk_cnt = (chunksize) ? (key_cnt + chunksize - 1) / chunksize : 0;
            uint32_t s2_left = 0;
            uint8_t *s1 = calloc(MAX(chunk_cnt, 1), sizeof(uint8_t));
            if (s1 == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                free(keyBlock);
                free(e_sector);
                free(fptr);
                return PM3_EMALLOC;
            }
            memset(s1, MFC_CHKKEYS_FAST_S1_UNKNOWN, MAX(chunk_cnt, 1));

            for (uint8_t strategy = 1; strategy < 3; strategy++) {

                if (strategy == 2) {
                    s2_left = mfc_chk_strategy2_chunks(s1, chunk_cnt, mfc_found_key_count(e_sector, sector_cnt) > found_before);
                    if (s2_left == 0) {
                        break;
                    }
                    // same device session, it keeps what strategy 1 found
                    firstChunk = false;
                }

                PrintAndLogEx(INFO, "Running strategy %u", strategy);
                // main keychunk loop
                for (uint32_t i = 0; i < key_cnt; i += chunksize) {

                    uint32_t c = i / chunksize;
                    if ((strategy == 2) && (s1[c] == MFC_CHKKEYS_FAST_S1_ALL)) {
                        continue;
                    }

                    if (kbd_enter_pressed()) {
                        PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
                        i = key_cnt;
                        strategy = 3;
                        break; // Exit the loop
                    }

                    uint32_t size = ((key_cnt - i)  > chunksize) ? chunksize : key_cnt - i;
                    // last chunk?
                    if (strategy == 1) {
                        lastChunk = (size == key_cnt - i);
                        res = mf_check_keys_fast_skip(sector_cnt, firstChunk, lastChunk, strategy, size, keyBlock + (i * MIFARE_KEY_SIZE), e_sector, verbose, skip_sectors, &s1[c]);
                    } else {
                        lastChunk = (--s2_left == 0);
                        mfc_chk_strategy2_skip(s1[c], aes_sectors, skip_sectors);
                        res = mf_check_keys_fast_skip(sector_cnt, firstChunk, lastChunk, strategy, size, keyBlock + (i * MIFARE_KEY_SIZE), e_sector, verbose, skip_sectors, NULL);
                    }
                    if (firstChunk) {
                        firstChunk = false;
                    }
                    // all keys,  aborted
                    if ((res == PM3_SUCCESS) || (res == PM3_EOPABORTED) || (res == PM3_ETIMEOUT)) {
                        i = key_cnt;
                        strategy = 3;
                        break; // Exit the loop
                    }
                } // end chunks of keys
                firstChunk = true;
                lastChunk = false;
            } // end strategy
            free(s1);
        }
    }

    // Analyse the dictionary attack
    uint8_t num_found_keys = 0;
    bool nested_attack_key_from_dictionary = false;
    for (int i = 0; i < sector_cnt; i++) {
        for (int j = MF_KEY_A; j <= MF_KEY_B; j++) {

            if (e_sector[i].foundKey[j] != 1) {
                continue;
            }

            ++num_found_keys;

            e_sector[i].foundKey[j] = 'D';
            num_to_bytes(e_sector[i].Key[j], MIFARE_KEY_SIZE, tmp_key);

            // Store valid credentials for the nested / hardnested attack if none exist
            if (known_key == false) {
                num_to_bytes(e_sector[i].Key[j], MIFARE_KEY_SIZE, key);
                known_key = true;
                sectorno = i;
                keytype = j;
                nested_attack_key_from_dictionary = true;
            }
        }
    }

    if (num_found_keys == (sector_cnt - aes_cnt) * 2) {
        free(keyBlock);
        goto all_found;
    }

    if (known_key && ((has_staticnonce == NONCE_NORMAL) || (has_staticnonce == NONCE_FAIL))) {
        has_staticnonce = detect_classic_static_encrypted_nonce(mfFirstBlockOfSector(sectorno), keytype, key);
        if (has_staticnonce == NONCE_STATIC_ENC) {
            int sen_res = HFMFAutoPwnSEN(e_sector, sector_cnt, outfnlen ? outfilename : NULL, no_save, true, NULL);
            free(keyBlock);
            free(e_sector);
            free(fptr);
            return sen_res;
        }
    }

    for (int i = 0; i < sector_cnt; i++) {
        for (int j = MF_KEY_A; j <= MF_KEY_B; j++) {
            if (e_sector[i].foundKey[j] != 'D') {
                continue;
            }

            num_to_bytes(e_sector[i].Key[j], MIFARE_KEY_SIZE, tmp_key);
            PrintAndLogEx(SUCCESS, "Target sector " _GREEN_("%3u") " key type " _GREEN_("%c") " -- found valid key [ " _GREEN_("%s") " ]%s",
                          i,
                          (j == MF_KEY_B) ? 'B' : 'A',
                          sprint_hex_inrow(tmp_key, sizeof(tmp_key)),
                          (nested_attack_key_from_dictionary && i == sectorno && j == keytype) ? " ( used for nested / hardnested attack )" : ""
                         );
        }
    }

    // Check if at least one sector key was found
    if (known_key == false) {

        // Check if the darkside attack can be used
        if (prng_type && has_staticnonce != NONCE_STATIC) {
            if (verbose) {
                PrintAndLogEx(INFO, "--- " _CYAN_("Enter darkside key recovery mode") " ---------------------------------");
            }

            PrintAndLogEx(NORMAL, "");

            isOK = mf_dark_side(mfFirstBlockOfSector(sectorno), MIFARE_AUTH_KEYA + keytype, &key64);

            if (isOK != PM3_SUCCESS) {
                goto noValidKeyFound;
            }

            PrintAndLogEx(SUCCESS, "Found valid key [ " _GREEN_("%012" PRIX64) " ]\n", key64);

            // Store the keys
            num_to_bytes(key64, MIFARE_KEY_SIZE, key);
            e_sector[sectorno].Key[keytype] = key64;
            e_sector[sectorno].foundKey[keytype] = 'S';
            PrintAndLogEx(SUCCESS, "Target sector " _GREEN_("%3u") " key type "_GREEN_("%c") " -- found valid key [ " _GREEN_("%012" PRIX64) " ] ( used for nested / hardnested attack )",
                          sectorno,
                          (keytype == MF_KEY_B) ? 'B' : 'A',
                          key64
                         );
        } else {

noValidKeyFound:
            PrintAndLogEx(FAILED, "No usable key was found!");
            if (use_flashmemory == false && fnlen == 0) {
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf autopwn -f mfc_default_keys")"`  i.e. the Randy special");
            }

            if (has_staticnonce == NONCE_STATIC_ENC) {
                PrintAndLogEx(ERR, "Static encrypted nonce detected. Aborted\n");
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf sen") "`");
            }

            DropField();
            free(keyBlock);
            free(e_sector);
            free(fptr);
            return PM3_ESOFT;
        }
    }

    if (known_key && has_staticnonce == NONCE_NORMAL) {
        has_staticnonce = detect_classic_static_encrypted_nonce(mfFirstBlockOfSector(sectorno), keytype, key);
        if (has_staticnonce == NONCE_STATIC_ENC) {
            int sen_res = HFMFAutoPwnSEN(e_sector, sector_cnt, outfnlen ? outfilename : NULL, no_save, true, NULL);
            free(keyBlock);
            free(e_sector);
            free(fptr);
            return sen_res;
        }
    }

    free(keyBlock);
    // Clear the needed variables
    num_to_bytes(0, MIFARE_KEY_SIZE, tmp_key);
    bool nested_failed = false;

    // a refused sector prints a single line,  so it should not be wrapped in the
    // blank line that separates the multi line output of a real attack
    bool skipped_last = false;

    // Iterate over each sector and key(A/B)
    for (current_sector_i = 0; current_sector_i < sector_cnt; current_sector_i++) {

        skipped_last = false;

        // no Crypto1 on an AES only sector
        if (mf_sector_in_mask(aes_sectors, current_sector_i)) {
            continue;
        }

        for (current_key_type_i = MF_KEY_A; current_key_type_i <= MF_KEY_B; current_key_type_i++) {

            // If the key is already known, just skip it
            if (e_sector[current_sector_i].foundKey[current_key_type_i] == 0) {

                if (has_staticnonce == NONCE_STATIC) {
                    goto tryStaticnested;
                }

                // Try the found keys are reused
                if (bytes_to_num(tmp_key, MIFARE_KEY_SIZE) != 0) {
                    // <!> The fast check --> mf_check_keys_fast(sector_cnt, true, true, 2, 1, tmp_key, e_sector, false, verbose);
                    // <!> Returns false keys, so we just stick to the slower mfchk.
                    for (int i = 0; i < sector_cnt; i++) {
                        for (int j = MF_KEY_A; j <= MF_KEY_B; j++) {
                            // Check if the sector key is already broken
                            if (e_sector[i].foundKey[j] || mf_sector_in_mask(aes_sectors, i)) {
                                continue;
                            }

                            // Check if the key works
                            if (mf_check_keys(mfFirstBlockOfSector(i), j, true, 1, tmp_key, &key64) == PM3_SUCCESS) {
                                e_sector[i].Key[j] = bytes_to_num(tmp_key, MIFARE_KEY_SIZE);
                                e_sector[i].foundKey[j] = 'R';
                                PrintAndLogEx(SUCCESS, "Target sector " _GREEN_("%3u") " key type " _GREEN_("%c") " -- found valid key [ " _GREEN_("%s") " ]",
                                              i,
                                              (j == MF_KEY_B) ? 'B' : 'A',
                                              sprint_hex_inrow(tmp_key, sizeof(tmp_key))
                                             );
                            }
                        }
                    }
                }
                // Clear the last found key
                num_to_bytes(0, MIFARE_KEY_SIZE, tmp_key);

                if (current_key_type_i == MF_KEY_B) {
                    if (e_sector[current_sector_i].foundKey[0] && !e_sector[current_sector_i].foundKey[1]) {
                        if (verbose) {
                            PrintAndLogEx(INFO, "--- " _CYAN_("Enter read B key recovery mode") " -----------------------");
                            PrintAndLogEx(INFO, "reading B key of sector %3d with key type %c",
                                          current_sector_i,
                                          (current_key_type_i == MF_KEY_B) ? 'B' : 'A');
                        }
                        uint8_t sectrail = (mfFirstBlockOfSector(current_sector_i) + mfNumBlocksPerSector(current_sector_i) - 1);

                        mf_readblock_t payload;
                        payload.blockno = sectrail;
                        payload.keytype = MF_KEY_A;

                        num_to_bytes(e_sector[current_sector_i].Key[0], MIFARE_KEY_SIZE, payload.key); // KEY A

                        clearCommandBuffer();
                        SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));

                        if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500) == false) {
                            goto skipReadBKey;
                        }

                        if (resp.status != PM3_SUCCESS) {
                            goto skipReadBKey;
                        }

                        uint8_t *data = resp.data.asBytes;
                        key64 = bytes_to_num(data + 10, MIFARE_KEY_SIZE);

                        if (key64) {
                            e_sector[current_sector_i].foundKey[current_key_type_i] = 'A';
                            e_sector[current_sector_i].Key[current_key_type_i] = key64;
                            num_to_bytes(key64, MIFARE_KEY_SIZE, tmp_key);
                            PrintAndLogEx(SUCCESS, "Target sector " _GREEN_("%3u") " key type " _GREEN_("%c") " -- found valid key [ " _GREEN_("%s") " ]",
                                          current_sector_i,
                                          (current_key_type_i == MF_KEY_B) ? 'B' : 'A',
                                          sprint_hex_inrow(tmp_key, sizeof(tmp_key))
                                         );
                        } else {
                            if (verbose) {
                                PrintAndLogEx(WARNING, "Unknown B key: sector %3d key type %c",
                                              current_sector_i,
                                              (current_key_type_i == MF_KEY_B) ? 'B' : 'A'
                                             );
                                PrintAndLogEx(INFO, " -- reading the B key was not possible, maybe due to access rights?");

                            }

                        }
                    }
                }

                // Use the nested / hardnested attack
skipReadBKey:
                if (e_sector[current_sector_i].foundKey[current_key_type_i] == 0) {

                    if (has_staticnonce == NONCE_STATIC) {
                        goto tryStaticnested;
                    }

                    if (prng_type && (nested_failed == false)) {
                        uint8_t retries = 0;

                        if (skipped_last == false) {
                            PrintAndLogEx(NORMAL, "");
                        }

                        if (verbose) {
                            PrintAndLogEx(INFO, "--- " _CYAN_("Enter nested key recovery mode") " -----------------------------");
                            PrintAndLogEx(INFO, "Sector " _YELLOW_("%3d") " key type " _YELLOW_("%c"),
                                          current_sector_i,
                                          (current_key_type_i == MF_KEY_B) ? 'B' : 'A');
                        }
tryNested:
                        isOK = mf_nested(mfFirstBlockOfSector(sectorno), keytype, key, mfFirstBlockOfSector(current_sector_i), current_key_type_i, tmp_key, calibrate);

                        switch (isOK) {
                            case PM3_ETIMEOUT: {
                                PrintAndLogEx(ERR, "\nError: No response from Proxmark3.");
                                autopwn_res = isOK;
                                goto attack_failed;
                            }
                            case PM3_EWRONGANSWER: {
                                // the tag NAKed the nested auth for this block.  it is a
                                // refusal, so move on rather than grind the same sector
                                PrintAndLogEx(FAILED, "Tag refused the nested authentication, skipping sector " _YELLOW_("%3d") " key type " _YELLOW_("%c"),
                                              current_sector_i,
                                              (current_key_type_i == MF_KEY_B) ? 'B' : 'A'
                                             );
                                skipped_last = true;
                                continue;
                            }
                            case PM3_EOPABORTED: {
                                PrintAndLogEx(WARNING, "\nButton pressed. Aborted.");
                                free(e_sector);
                                free(fptr);
                                return isOK;
                            }
                            case PM3_EFAILED: {
                                PrintAndLogEx(FAILED, "Tag isn't vulnerable to Nested Attack ( PRNG is probably not predictable ).");
                                PrintAndLogEx(FAILED, "Nested attack failed --> try hardnested");
                                goto tryHardnested;
                            }
                            case PM3_ESOFT: {
                                // key not found
                                calibrate = false;
                                // this can happen on some old cards, it's worth trying some more before switching to slower hardnested
                                if (retries++ < MIFARE_SECTOR_RETRY) {
                                    PrintAndLogEx(FAILED, "Nested attack failed, trying again ( %i/%i )", retries, MIFARE_SECTOR_RETRY);
                                    goto tryNested;
                                } else {
                                    PrintAndLogEx(FAILED, "Nested attack failed, moving to hardnested");
                                    nested_failed = true;
                                    goto tryHardnested;
                                }
                                break;
                            }
                            case PM3_ESTATIC_NONCE: {
                                e_sector[current_sector_i].Key[current_key_type_i] = 0xffffffffffff;
                                e_sector[current_sector_i].foundKey[current_key_type_i] = false;
                                int sen_res = HFMFAutoPwnSEN(e_sector, sector_cnt, outfnlen ? outfilename : NULL, no_save, true, NULL);
                                free(e_sector);
                                free(fptr);
                                return sen_res;
                            }
                            case PM3_SUCCESS: {
                                calibrate = false;
                                e_sector[current_sector_i].Key[current_key_type_i] = bytes_to_num(tmp_key, MIFARE_KEY_SIZE);
                                e_sector[current_sector_i].foundKey[current_key_type_i] = 'N';
                                break;
                            }
                            default: {
                                PrintAndLogEx(ERR, "Unknown error\n");
                                autopwn_res = isOK;
                                goto attack_failed;
                            }
                        }

                    } else {
tryHardnested: // If the nested attack fails then we try the hardnested attack

                        PrintAndLogEx(NORMAL, "");
                        if (verbose) {
                            PrintAndLogEx(INFO, "--- " _CYAN_("Enter hardnested key recovery mode") " -------------------------");
                            PrintAndLogEx(INFO, "Sector " _YELLOW_("%3d") " key type " _YELLOW_("%c") ", slow " _YELLOW_("%s"),
                                          current_sector_i,
                                          (current_key_type_i == MF_KEY_B) ? 'B' : 'A',
                                          slow ? "Yes" : "No");
                        }

                        foundkey = 0;
                        isOK = mfnestedhard(mfFirstBlockOfSector(sectorno), keytype, key, mfFirstBlockOfSector(current_sector_i), current_key_type_i, NULL, false, false, slow, 0, &foundkey, NULL, NULL, 0);
                        DropField();
                        if (isOK != PM3_SUCCESS) {
                            switch (isOK) {
                                case PM3_ETIMEOUT: {
                                    PrintAndLogEx(ERR, "\nError: No response from Proxmark3");
                                    break;
                                }
                                case PM3_EOPABORTED: {
                                    PrintAndLogEx(NORMAL, "\nButton pressed, user aborted");
                                    free(e_sector);
                                    free(fptr);
                                    return isOK;
                                }
                                case PM3_ESTATIC_NONCE: {
                                    e_sector[current_sector_i].Key[current_key_type_i] = 0xffffffffffff;
                                    e_sector[current_sector_i].foundKey[current_key_type_i] = false;
                                    int sen_res = HFMFAutoPwnSEN(e_sector, sector_cnt, outfnlen ? outfilename : NULL, no_save, true, NULL);
                                    free(e_sector);
                                    free(fptr);
                                    return sen_res;
                                }
                                case PM3_EFAILED: {
                                    PrintAndLogEx(FAILED, "\nFailed to recover a key...");
                                    continue;
                                }
                                default: {
                                    break;
                                }
                            }
                            autopwn_res = isOK;
                            goto attack_failed;
                        }

                        // Copy the found key to the tmp_key variale (for the following print statement, and the mfCheckKeys above)
                        num_to_bytes(foundkey, MIFARE_KEY_SIZE, tmp_key);
                        e_sector[current_sector_i].Key[current_key_type_i] = foundkey;
                        e_sector[current_sector_i].foundKey[current_key_type_i] = 'H';
                    }

                    if (has_staticnonce == NONCE_STATIC) {
tryStaticnested:
                        PrintAndLogEx(NORMAL, "");
                        if (verbose) {
                            PrintAndLogEx(INFO, "--- " _CYAN_("Enter static nested key recovery mode") " -----------------------");
                            PrintAndLogEx(INFO, "Sector " _YELLOW_("%3d") ", key type " _YELLOW_("%c"),
                                          current_sector_i,
                                          (current_key_type_i == MF_KEY_B) ? 'B' : 'A');
                        }

                        force_detect_dist = 0; // First time to decrypt staticnested tag, we can auto detect dist by tag type.
                        for (static_nested_retry_i = 0; static_nested_retry_i < 2; static_nested_retry_i++) {
                            isOK = mf_static_nested(mfFirstBlockOfSector(sectorno), keytype, key, mfFirstBlockOfSector(current_sector_i), current_key_type_i, tmp_key, force_detect_dist);
                            DropField();
                            switch (isOK) {
                                case PM3_ETIMEOUT: {
                                    PrintAndLogEx(ERR, "\nError: No response from Proxmark3");
                                    autopwn_res = isOK;
                                    goto attack_failed;
                                }
                                case PM3_EOPABORTED: {
                                    PrintAndLogEx(WARNING, "\nButton pressed, user aborted");
                                    free(e_sector);
                                    free(fptr);
                                    return isOK;
                                }
                                case PM3_ECARDEXCHANGE: {
                                    PrintAndLogEx(FAILED, "\nCard stopped answering");
                                    autopwn_res = isOK;
                                    goto attack_failed;
                                }
                                case PM3_ESOFT: {
                                    PrintAndLogEx(WARNING, "No key found, next try...");
                                    force_detect_dist = 1;
                                    continue;
                                }
                                case PM3_SUCCESS: {
                                    e_sector[current_sector_i].Key[current_key_type_i] = bytes_to_num(tmp_key, MIFARE_KEY_SIZE);
                                    e_sector[current_sector_i].foundKey[current_key_type_i] = 'C';
                                    static_nested_retry_i = 2; // Key found, no next retry.
                                    break;
                                }
                                default: {
                                    break;
                                }
                            }
                        }
                    }

                    // Check if the key was found
                    if (e_sector[current_sector_i].foundKey[current_key_type_i]) {
                        PrintAndLogEx(SUCCESS, "Target sector " _GREEN_("%3u") " key type " _GREEN_("%c") " -- found valid key [ " _GREEN_("%s") " ]",
                                      current_sector_i,
                                      (current_key_type_i == MF_KEY_B) ? 'B' : 'A',
                                      sprint_hex_inrow(tmp_key, sizeof(tmp_key))
                                     );
                    }
                }
            }
        }
    }

    goto all_found;

attack_failed:
    // a failed attack keeps the keys recovered so far
    num_found_keys = mfc_found_key_count(e_sector, sector_cnt);
    if (num_found_keys == 0) {
        free(e_sector);
        free(fptr);
        return autopwn_res;
    }
    PrintAndLogEx(INFO, "Keeping the " _YELLOW_("%u") " key%s recovered so far",
                  num_found_keys,
                  (num_found_keys == 1) ? "" : "s"
                 );

all_found:

    // Show the results to the user
    printKeyTableAes(sector_cnt, e_sector, aes_sectors);

    if (no_save == false) {

        // Dump the keys
        PrintAndLogEx(NORMAL, "");
        res = createMfcKeyDump(fptr, sector_cnt, e_sector);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to save keys to file");
            autopwn_res = res;
        }
    }

    // AES only sectors, their keys are checked over ISO14443-4
    uint8_t aes_keys[2][64][AES_KEY_LEN + 1];
    memset(aes_keys, 0, sizeof(aes_keys));
    if (aes_cnt) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("AES only sectors") " ----------------------------------");
        mfp_check_aes_keys(card.uid, aes_in_keys, aes_in_len, aes_sectors, sector_cnt, aes_keys);

        bool aes_found = false;
        PrintAndLogEx(INFO, "-----+----------------------------------+----------------------------------");
        PrintAndLogEx(INFO, " Sec | AES key A                        | AES key B");
        PrintAndLogEx(INFO, "-----+----------------------------------+----------------------------------");
        for (uint8_t s = 0; s < sector_cnt; s++) {
            if (mf_sector_in_mask(aes_sectors, s) == false) {
                continue;
            }

            char str[2][46 + 1] = {{0}};
            for (uint8_t kt = MF_KEY_A; kt <= MF_KEY_B; kt++) {
                if (aes_keys[kt][s][0]) {
                    snprintf(str[kt], sizeof(str[kt]), _GREEN_("%s"), sprint_hex_inrow(&aes_keys[kt][s][1], AES_KEY_LEN));
                    aes_found = true;
                } else {
                    snprintf(str[kt], sizeof(str[kt]), _RED_("%s"), "--------------------------------");
                }
            }
            PrintAndLogEx(INFO, " " _YELLOW_("%03u") " | %s | %s", s, str[MF_KEY_A], str[MF_KEY_B]);
        }
        PrintAndLogEx(INFO, "-----+----------------------------------+----------------------------------");

        if (aes_found && (no_save == false)) {
            if (mfp_save_aes_keys(&card, aes_keys) != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Failed to save AES keys to file");
            }
        }
    }

    // clear emulator mem
    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_EML_MEMCLR, NULL, 0);
    // the dump below goes through emulator memory
    res = WaitForEmulatorWrite(CMD_HF_MIFARE_EML_MEMCLR);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Dump to emulator memory skipped");
        free(fptr);
        autopwn_res = res;
        goto out;
    }

    PrintAndLogEx(INFO, "Transferring keys to simulator memory " NOLF);

    for (current_sector_i = 0; current_sector_i < sector_cnt; current_sector_i++) {

        // the sector trailer, the keys go in there
        res = mf_eml_get_mem(block, mfFirstBlockOfSector(current_sector_i) + mfNumBlocksPerSector(current_sector_i) - 1, 1);
        if (res != PM3_SUCCESS) {
            break;
        }

        if (e_sector[current_sector_i].foundKey[0]) {
            num_to_bytes(e_sector[current_sector_i].Key[0], MIFARE_KEY_SIZE, block);
        }

        if (e_sector[current_sector_i].foundKey[1]) {
            num_to_bytes(e_sector[current_sector_i].Key[1], MIFARE_KEY_SIZE, block + 10);
        }

        res = mf_elm_set_mem(block, mfFirstBlockOfSector(current_sector_i) + mfNumBlocksPerSector(current_sector_i) - 1, 1);
        if (res != PM3_SUCCESS) {
            break;
        }
    }
    PrintAndLogEx(NORMAL, "( %s )", (res == PM3_SUCCESS) ? _GREEN_("ok") : _RED_("fail"));

    // the dump reads the card with the keys just transferred
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Dump to emulator memory skipped");
        free(fptr);
        autopwn_res = res;
        goto out;
    }

    PrintAndLogEx(INFO, "Dumping card content to emulator memory ( Cmd Error: 04 can occur )");

    // use ecfill trick
    res = FastDumpWithEcFill(sector_cnt, aes_sectors);
    if (res != PM3_SUCCESS) {
        autopwn_res = res;
    }

    if (no_save) {
        PrintAndLogEx(INFO, "Called with no save option");
        PrintAndLogEx(NORMAL, "");
        free(fptr);
        goto out;
    }

    bytes = block_cnt * MFBLOCK_SIZE;
    dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(e_sector);
        free(fptr);
        return PM3_EMALLOC;
    }

    PrintAndLogEx(INFO, "downloading card content from emulator memory");
    if (GetFromDevice(BIG_BUF_EML, dump, bytes, 0, NULL, 0, NULL, 2500, false) == false) {
        PrintAndLogEx(ERR, "Fail, transfer from device time-out");
        free(e_sector);
        free(dump);
        free(fptr);
        return PM3_ETIMEOUT;
    }

    free(fptr);

    // AES only sectors are read with their AES key, whole sector like hf mfp dump
    for (uint8_t s = 0; s < sector_cnt; s++) {

        if (mf_sector_in_mask(aes_sectors, s) == false) {
            continue;
        }

        if ((aes_keys[MF_KEY_A][s][0] == 0) && (aes_keys[MF_KEY_B][s][0] == 0)) {
            PrintAndLogEx(FAILED, "Sector %2u... AES key unknown", s);
            autopwn_res = PM3_EPARTIAL;
            continue;
        }

        // trailer first, its access bits pick key A or B per block
        uint8_t sdata[16 * MFBLOCK_SIZE] = {0};
        uint16_t loaded = 0;
        int rres = mfpReadSectorKeys(s,
                                     (aes_keys[MF_KEY_A][s][0]) ? &aes_keys[MF_KEY_A][s][1] : NULL,
                                     (aes_keys[MF_KEY_B][s][0]) ? &aes_keys[MF_KEY_B][s][1] : NULL,
                                     sdata, &loaded, false);

        uint8_t nblk = mfNumBlocksPerSector(s);
        uint8_t got = 0;
        for (uint8_t b = 0; b < nblk; b++) {
            if ((loaded >> b) & 1) {
                memcpy(dump + ((mfFirstBlockOfSector(s) + b) * MFBLOCK_SIZE), sdata + (b * MFBLOCK_SIZE), MFBLOCK_SIZE);
                got++;
            }
        }

        if (rres == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Sector %2u... read with AES ( " _GREEN_("ok") " )", s);
        } else {
            PrintAndLogEx(FAILED, "Sector %2u... read with AES ( " _RED_("%u / %u blocks") " )", s, got, nblk);
            autopwn_res = PM3_EPARTIAL;
        }
    }

    if (outfnlen) {
        snprintf(suffix, sizeof(suffix), "-dump-%s", outfilename);
    } else {
        snprintf(suffix, sizeof(suffix), "-dump");
    }

    // a MIFARE Plus dump is named like the one from hf mfp dump
    fptr = GenerateFilenameByUID(isMifarePlus ? "hf-mfp-" : "hf-mf-", suffix, card.uid, card.uidlen);
    if (fptr == NULL) {
        free(dump);
        free(e_sector);
        free(fptr);
        return PM3_ESOFT;
    }

    strncpy(outfilename, fptr, sizeof(outfilename) - 1);
    free(fptr);

    res = pm3_save_mf_dump(outfilename, dump, bytes, jsfCardMemory);
    if (res != PM3_SUCCESS) {
        autopwn_res = res;
    }

out:
    // Generate and show statistics
    t1 = msclock() - t1;
    PrintAndLogEx(INFO, "Autopwn execution time: " _YELLOW_("%s"), sprint_duration(t1));

    if (dump != NULL) {
        (void)transit_mfc_parse(dump, bytes);
        free(dump);
    }

    DropField();
    free(e_sector);
    return autopwn_res;
}

// Writes the found keys into the sector trailers in emulator memory
static int mf_keys_to_eml(const sector_t *e_sector, size_t sectors_cnt) {
    int res = PM3_SUCCESS;

    // fast push mode
    g_conn.block_after_ACK = true;
    uint8_t block[MFBLOCK_SIZE] = {0x00};
    for (size_t i = 0; i < sectors_cnt; ++i) {
        uint8_t b = mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1;
        res = mf_eml_get_mem(block, b, 1);
        if (res != PM3_SUCCESS) {
            g_conn.block_after_ACK = false;
            break;
        }

        if (e_sector[i].foundKey[0])
            num_to_bytes(e_sector[i].Key[0], MIFARE_KEY_SIZE, block);

        if (e_sector[i].foundKey[1])
            num_to_bytes(e_sector[i].Key[1], MIFARE_KEY_SIZE, block + 10);

        if (i == sectors_cnt - 1) {
            // Disable fast mode on last packet
            g_conn.block_after_ACK = false;
        }
        res = mf_elm_set_mem(block, b, 1);
        if (res != PM3_SUCCESS) {
            g_conn.block_after_ACK = false;
            break;
        }
    }

    if (res == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Found keys have been transferred to the emulator memory");
    } else {
        PrintAndLogEx(FAILED, "Found keys have not been transferred to the emulator memory");
    }
    return res;
}

// key free auth to sector a or b gets a nonce. A failed select counts as yes
static bool mfc_card_has_sector(uint8_t a, uint8_t b) {
    return (detect_classic_auth_block(mfFirstBlockOfSector(a), MF_KEY_A) != 0) ||
           (detect_classic_auth_block(mfFirstBlockOfSector(b), MF_KEY_A) != 0);
}

static int CmdHF14AMfChk_fast(const char *Cmd) {
    CLIParserContext *ctx;
    // the result of an emulator memory transfer the command was asked for
    int eml_res = PM3_SUCCESS;
    CLIParserInit(&ctx, "hf mf fchk",
                  "This is a improved checkkeys method speedwise. It checks MIFARE Classic tags sector keys against a dictionary file with keys",
                  "hf mf fchk --mini -k FFFFFFFFFFFF              --> Key recovery against MIFARE Mini\n"
                  "hf mf fchk --1k -k FFFFFFFFFFFF                --> Key recovery against MIFARE Classic 1k\n"
                  "hf mf fchk --2k -k FFFFFFFFFFFF                --> Key recovery against MIFARE 2k\n"
                  "hf mf fchk --4k -k FFFFFFFFFFFF                --> Key recovery against MIFARE 4k\n"
                  "hf mf fchk --1k -f mfc_default_keys.dic        --> Target 1K using default dictionary file\n"
                  "hf mf fchk --1k --emu                          --> Target 1K, write keys to emulator memory\n"
                  "hf mf fchk --1k --dump                         --> Target 1K, write keys to file\n"
                  "hf mf fchk --1k --mem                          --> Target 1K, use dictionary from flash memory");

    void *argtable[] = {
        arg_param_begin,
        arg_strx0("k", "key", "<hex>", "Key specified as 12 hex symbols"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( default )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "emu", "Fill simulator keys from found keys"),
        arg_lit0(NULL, "dump", "Dump found keys to binary file"),
        arg_lit0(NULL, "mem", "Use dictionary from flashmemory"),
        arg_str0("f", "file", "<fn>", "filename of dictionary"),
        arg_int0(NULL, "blk", "<dec>", "block number ( single block recovery mode )"),
        arg_lit0("a", NULL, "single block recovery key A"),
        arg_lit0("b", NULL, "single block recovery key B"),
        arg_lit0(NULL, "no-default", "Skip check default keys"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int keylen = 0;
    uint8_t key[100 * MIFARE_KEY_SIZE] = {0};
    if (mfc_get_cli_keys(ctx, 1, key, sizeof(key), &keylen) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);

    bool transferToEml = arg_get_lit(ctx, 6);
    bool createDumpFile = arg_get_lit(ctx, 7);
    bool use_flashmemory = arg_get_lit(ctx, 8);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 9), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    int blockn = arg_get_int_def(ctx, 10, -1);
    if ((blockn != -1) && (mfc_valid_blockno(blockn) == false)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 11) && arg_get_lit(ctx, 12)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 12)) {
        keytype = MF_KEY_B;
    }
    bool load_default = ! arg_get_lit(ctx, 13);

    CLIParserFree(ctx);

    //validations

    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t sectorsCnt = MIFARE_1K_MAXSECTOR;
    if (m0) {
        sectorsCnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        sectorsCnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        sectorsCnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        sectorsCnt = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    // 2K / 4K asked, the card gets no nonce for blocks it doesn't have. EV1 1K answers in sectors 16-17
    uint8_t sectors_asked = sectorsCnt;
    if ((sectorsCnt == MIFARE_4K_MAXSECTOR) && (mfc_card_has_sector(32, 39) == false)) {
        sectorsCnt = MIFARE_2K_MAXSECTOR;
    }

    if ((sectorsCnt == MIFARE_2K_MAXSECTOR) && (mfc_card_has_sector(18, 31) == false)) {
        sectorsCnt = MIFARE_1K_MAXSECTOR;
    }

    if (sectorsCnt != sectors_asked) {
        PrintAndLogEx(WARNING, "Card is smaller than %u sectors, using " _YELLOW_("%u") " sectors", sectors_asked, sectorsCnt);
    }

    uint8_t *keyBlock = NULL;
    uint32_t keycnt = 0;
    // If we use the dictionary in flash memory, we don't want to load keys
    // from hard drive dictionary as it could exceed BigBuf capacity
    if (use_flashmemory) {
        fnlen = 0;
    }
    int ret = mf_load_keys(&keyBlock, &keycnt, key, keylen, filename, fnlen, load_default, true);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    // create/initialize key storage structure
    sector_t *e_sector = NULL;
    if (initSectorTable(&e_sector, sectorsCnt) != PM3_SUCCESS) {
        free(keyBlock);
        return PM3_EMALLOC;
    }

    // the key file is named from the card that is here now
    char *fptr = NULL;
    if (createDumpFile) {
        fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (fptr == NULL) {
            free(keyBlock);
            free(e_sector);
            return PM3_ESOFT;
        }
    }

    uint32_t maxkeys = (g_conn.max_cmd_data_size - sizeof(mf_chkkeys_fast_t)) / 6;
    if (maxkeys > 255) {
        maxkeys = 255;
    }
    uint32_t chunksize = (keycnt > maxkeys) ? maxkeys : keycnt;
    bool firstChunk = true, lastChunk = false;

    int i = 0;

    // per key chunk, what strategy 1 reported
    uint32_t chunk_cnt = (chunksize) ? (keycnt + chunksize - 1) / chunksize : 0;
    uint32_t s2_left = 0;
    uint8_t *s1 = calloc(MAX(chunk_cnt, 1), sizeof(uint8_t));
    if (s1 == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(fptr);
        free(keyBlock);
        free(e_sector);
        return PM3_EMALLOC;
    }
    memset(s1, MFC_CHKKEYS_FAST_S1_UNKNOWN, MAX(chunk_cnt, 1));

    // time
    uint64_t t1 = msclock();

    uint16_t singleSectorParams = 0;
    if (blockn != -1) {
        singleSectorParams = (blockn & 0xFF) | (keytype << MFC_CHKKEYS_FAST_KEYTYPE_SHIFT) | MFC_CHKKEYS_FAST_SINGLE_SECTOR;
    }
    if (use_flashmemory) {
        PrintAndLogEx(SUCCESS, "Using dictionary in flash memory");
        mf_check_keys_fast_ex(sectorsCnt, true, true, 1, keycnt, keyBlock, e_sector, use_flashmemory, false, false, singleSectorParams);
    } else {

        uint8_t found_before = mfc_found_key_count(e_sector, sectorsCnt);
        uint8_t skip_sectors[5] = {0};

        // more chunks: once a key is known, the nested dictionary check cuts the list
        bool nested_try = (keycnt > chunksize) && (blockn == -1);

nested_restart:
        // strategies. 1= deep first on sector 0 AB,  2= width first on all sectors
        for (uint8_t strategy = 1; strategy < 3; strategy++) {

            if (strategy == 2) {
                s2_left = mfc_chk_strategy2_chunks(s1, chunk_cnt, mfc_found_key_count(e_sector, sectorsCnt) > found_before);
                if (s2_left == 0) {
                    break;
                }
                // same device session, it keeps what strategy 1 found
                firstChunk = false;
            }

            PrintAndLogEx(INFO, "Running strategy " _YELLOW_("%u"), strategy);

            // main keychunk loop
            for (i = 0; i < keycnt; i += chunksize) {

                uint32_t c = i / chunksize;
                if ((strategy == 2) && (s1[c] == MFC_CHKKEYS_FAST_S1_ALL)) {
                    continue;
                }

                if (kbd_enter_pressed()) {
                    clearCommandBuffer();
                    SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
                    SendCommandNG(CMD_FPGA_MAJOR_MODE_OFF, NULL, 0);   // field is still ON if not on last chunk
                    PrintAndLogEx(NORMAL, "");
                    PrintAndLogEx(WARNING, "\naborted via keyboard!");
                    goto out;
                }

                uint32_t size = ((keycnt - i)  > chunksize) ? chunksize : keycnt - i;

                // last chunk?
                int res;
                if (strategy == 1) {
                    lastChunk = (size == keycnt - i);
                    if (blockn != -1) {
                        res = mf_check_keys_fast_ex(sectorsCnt, firstChunk, lastChunk, strategy, size, keyBlock + (i * MIFARE_KEY_SIZE), e_sector, false, false, false, singleSectorParams);
                    } else {
                        res = mf_check_keys_fast_skip(sectorsCnt, firstChunk, lastChunk, strategy, size, keyBlock + (i * MIFARE_KEY_SIZE), e_sector, false, NULL, &s1[c]);
                    }
                } else {
                    lastChunk = (--s2_left == 0);
                    mfc_chk_strategy2_skip(s1[c], NULL, skip_sectors);
                    res = mf_check_keys_fast_skip(sectorsCnt, firstChunk, lastChunk, strategy, size, keyBlock + (i * MIFARE_KEY_SIZE), e_sector, false, skip_sectors, NULL);
                }
                if (firstChunk)
                    firstChunk = false;

                // all keys
                if (res == PM3_SUCCESS) {
                    PrintAndLogEx(NORMAL, "");
                    goto out;
                }

                // aborted or no answer,  the field is still ON if not on last chunk
                if ((res == PM3_EOPABORTED) || (res == PM3_ETIMEOUT)) {
                    clearCommandBuffer();
                    SendCommandNG(CMD_FPGA_MAJOR_MODE_OFF, NULL, 0);
                    if (res == PM3_ETIMEOUT) {
                        ret = res;
                    }
                    goto out;
                }

                uint8_t nd_blk = 0, nd_type = 0, nd_key[MIFARE_KEY_SIZE] = {0};
                if (nested_try && (strategy == 1) && mfc_first_found_key(sectorsCnt, e_sector, &nd_blk, &nd_type, nd_key)) {
                    nested_try = false;
                    PrintAndLogEx(NORMAL, "");

                    uint8_t *nd_keys = calloc(keycnt, MIFARE_KEY_SIZE);
                    uint32_t nd_cnt = 0;
                    int nd_res = (nd_keys) ? mfc_nested_dict(sectorsCnt, e_sector, NULL, nd_blk, nd_type, nd_key, keyBlock, keycnt, nd_keys, &nd_cnt, false) : PM3_EMALLOC;
                    if (nd_res == PM3_EOPABORTED) {
                        free(nd_keys);
                        goto out;
                    }

                    if (nd_res == PM3_SUCCESS) {
                        free(keyBlock);
                        keyBlock = nd_keys;
                        keycnt = nd_cnt;
                        if (keycnt == 0) {
                            goto out;
                        }

                        // the device keeps what it found
                        chunksize = MIN(keycnt, maxkeys);
                        chunk_cnt = (keycnt + chunksize - 1) / chunksize;
                        memset(s1, MFC_CHKKEYS_FAST_S1_UNKNOWN, chunk_cnt);
                        goto nested_restart;
                    }
                    free(nd_keys);
                }

                PrintAndLogEx(INPLACE, "Testing %5i/%5i ( " _YELLOW_("%02.1f") "%% )", i, keycnt, (float)i * 100 / keycnt);
            } // end chunks of keys

            PrintAndLogEx(INPLACE, "Testing %5i/%5i ( " _YELLOW_("100") "%% )  ", keycnt, keycnt);
            PrintAndLogEx(NORMAL, "");

            // reset chunks when swapping strategies
            firstChunk = true;
            lastChunk = false;

            if (blockn != -1) {
                break;
            }
        } // end strategy
    }
out:
    t1 = msclock() - t1;
    PrintAndLogEx(INFO, "Time in checkkeys ( fast ) " _YELLOW_("%s") "\n", sprint_duration(t1));

    if ((blockn != -1) && (transferToEml == false) && (createDumpFile == false)) {
        goto out2;
    }

    // check..
    uint8_t found_keys = 0;
    for (i = 0; i < sectorsCnt; ++i) {

        if (e_sector[i].foundKey[0])
            found_keys++;

        if (e_sector[i].foundKey[1])
            found_keys++;
    }

    if (found_keys == 0) {
        PrintAndLogEx(WARNING, "No keys found");
    } else {

        printKeyTable(sectorsCnt, e_sector);

        if (use_flashmemory && found_keys == (sectorsCnt << 1)) {
            PrintAndLogEx(SUCCESS, "Card dumped as well. run " _YELLOW_("`%s %c`"),
                          "hf mf esave",
                          GetFormatFromSector(sectorsCnt)
                         );
        }

        if (transferToEml) {
            eml_res = mf_keys_to_eml(e_sector, sectorsCnt);
            if ((eml_res == PM3_SUCCESS) && (found_keys == (sectorsCnt << 1))) {
                eml_res = FastDumpWithEcFill(sectorsCnt, NULL);
            }
        }

        if (createDumpFile) {

            int dump_res = createMfcKeyDump(fptr, sectorsCnt, e_sector);
            if (dump_res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Failed to save keys to file");
                ret = dump_res;
            }
        }
    }
out2:
    free(s1);
    free(fptr);
    free(keyBlock);
    free(e_sector);
    PrintAndLogEx(NORMAL, "");
    return (eml_res != PM3_SUCCESS) ? eml_res : ret;
}

static int CmdHF14AMfSmartBrute(const char *Cmd) {
    CLIParserContext *ctx;
    // the result of an emulator memory transfer the command was asked for
    int eml_res = PM3_SUCCESS;
    CLIParserInit(&ctx, "hf mf brute",
                  "This is a smart bruteforce, exploiting common patterns, bugs and bad designs in key generators.",
                  "hf mf brute --mini           --> Key recovery against MIFARE Mini\n"
                  "hf mf brute --1k               --> Key recovery against MIFARE Classic 1k\n"
                  "hf mf brute --2k                --> Key recovery against MIFARE 2k\n"
                  "hf mf brute --4k                --> Key recovery against MIFARE 4k\n"
                  "hf mf brute --1k --emu                          --> Target 1K, write keys to emulator memory\n"
                  "hf mf brute --1k --dump                         --> Target 1K, write keys to file\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( default )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "emu", "Fill simulator keys from found keys"),
        arg_lit0(NULL, "dump", "Dump found keys to binary file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);


    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);

    bool transferToEml = arg_get_lit(ctx, 5);
    bool createDumpFile = arg_get_lit(ctx, 6);

    CLIParserFree(ctx);

    //validations

    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t sectorsCnt = MIFARE_1K_MAXSECTOR;
    if (m0) {
        sectorsCnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        sectorsCnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        sectorsCnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        sectorsCnt = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    uint32_t chunksize = 100 > MFC_CHKKEYS_FAST_MAX_KEYS ? MFC_CHKKEYS_FAST_MAX_KEYS : 100;
    uint8_t *keyBlock = calloc(MIFARE_KEY_SIZE, chunksize);

    if (keyBlock == NULL)
        return PM3_EMALLOC;

    // create/initialize key storage structure
    sector_t *e_sector = NULL;
    if (initSectorTable(&e_sector, sectorsCnt) != PM3_SUCCESS) {
        free(keyBlock);
        return PM3_EMALLOC;
    }

    // the key file is named from the card that is here now
    char *fptr = NULL;
    if (createDumpFile) {
        fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (fptr == NULL) {
            free(keyBlock);
            free(e_sector);
            return PM3_ESOFT;
        }
    }

    // initialize bruteforce engine
    generator_context_t bctx;
    bf_generator_init(&bctx, BF_MODE_SMART, BF_KEY_SIZE_48);

    int i = 0, ret;
    // a chunk without answer or a key file not saved
    int brute_res = PM3_SUCCESS;
    int smart_mode_stage = -1;
    uint64_t generator_key;

    // time
    uint64_t t0 = msclock();
    uint64_t t1 = msclock();
    uint64_t keys_checked = 0;
    uint64_t total_keys_checked = 0;

    uint32_t keycnt = 0;
    bool firstChunk = true, lastChunk = false;

    while (!lastChunk) {

        if (kbd_enter_pressed()) {
            clearCommandBuffer();
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            SendCommandNG(CMD_FPGA_MAJOR_MODE_OFF, NULL, 0);   // field is still ON if not on last chunk
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(WARNING, "\naborted via keyboard!");
            goto out;
        }

        keycnt = 0;

        // generate block of keys from generator
        memset(keyBlock, 0, MIFARE_KEY_SIZE * chunksize);

        for (i = 0; i < chunksize; i++) {

            ret = bf_generate(&bctx);

            if (ret == BF_GENERATOR_ERROR) {
                PrintAndLogEx(ERR, "Internal bruteforce generator error");
                free(fptr);
                free(keyBlock);
                free(e_sector);
                return PM3_EFAILED;

            } else if (ret == BF_GENERATOR_END) {

                lastChunk = true;
                break;

            } else if (ret == BF_GENERATOR_NEXT) {

                generator_key = bf_get_key48(&bctx);
                num_to_bytes(generator_key, MIFARE_KEY_SIZE, keyBlock + (i * MIFARE_KEY_SIZE));
                keycnt++;

                if (smart_mode_stage != bctx.smart_mode_stage) {

                    smart_mode_stage = bctx.smart_mode_stage;
                    PrintAndLogEx(INFO, "Running bruteforce stage %d", smart_mode_stage);

                    // keys per whole second,  a stage can take less
                    if (keys_checked && ((msclock() - t1) >= 1000)) {

                        PrintAndLogEx(INFO, "Current cracking speed ( keys/s ): %" PRIu64,
                                      keys_checked / ((msclock() - t1) / 1000)
                                     );

                        t1 = msclock();
                        keys_checked = 0;
                    }
                }
            }
        }

        int strategy = 2; // width first on all sectors
        ret = mf_check_keys_fast(sectorsCnt, firstChunk, lastChunk, strategy, keycnt, keyBlock, e_sector, false, false);

        keys_checked += keycnt;
        total_keys_checked += keycnt;

        if (firstChunk)
            firstChunk = false;

        // all keys
        if (ret == PM3_SUCCESS)
            goto out;

        // aborted or no answer,  the field is still ON if not on last chunk
        if ((ret == PM3_EOPABORTED) || (ret == PM3_ETIMEOUT)) {
            clearCommandBuffer();
            SendCommandNG(CMD_FPGA_MAJOR_MODE_OFF, NULL, 0);
            if (ret == PM3_ETIMEOUT) {
                brute_res = ret;
            }
            goto out;
        }

    }

out:
    PrintAndLogEx(INFO, "Time in brute mode: " _YELLOW_("%s") "\n", sprint_duration(msclock() - t0));
    PrintAndLogEx(INFO, "Total keys checked: " _YELLOW_("%" PRIu64) "\n", total_keys_checked);
    // check..
    uint8_t found_keys = 0;
    for (i = 0; i < sectorsCnt; ++i) {

        if (e_sector[i].foundKey[0]) {
            found_keys++;
        }

        if (e_sector[i].foundKey[1]) {
            found_keys++;
        }
    }

    if (found_keys == 0) {
        PrintAndLogEx(WARNING, "No keys found");
    } else {

        printKeyTable(sectorsCnt, e_sector);

        if (transferToEml) {
            eml_res = mf_keys_to_eml(e_sector, sectorsCnt);
            if ((eml_res == PM3_SUCCESS) && (found_keys == (sectorsCnt << 1))) {
                eml_res = FastDumpWithEcFill(sectorsCnt, NULL);
            }
        }

        if (createDumpFile) {

            int dump_res = createMfcKeyDump(fptr, sectorsCnt, e_sector);
            if (dump_res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Failed to save keys to file");
                brute_res = dump_res;
            }

        }
    }

    free(fptr);
    free(keyBlock);
    free(e_sector);
    PrintAndLogEx(NORMAL, "");
    return (eml_res != PM3_SUCCESS) ? eml_res : brute_res;
}

static int CmdHF14AMfChk(const char *Cmd) {
    CLIParserContext *ctx;
    // the result of an emulator memory transfer the command was asked for
    int eml_res = PM3_SUCCESS;
    CLIParserInit(&ctx, "hf mf chk",
                  "Check keys on MIFARE Classic card",
                  "hf mf chk --mini -k FFFFFFFFFFFF              --> Check all sectors, all keys against MIFARE Mini\n"
                  "hf mf chk --1k -k FFFFFFFFFFFF                --> Check all sectors, all keys against MIFARE Classic 1k\n"
                  "hf mf chk --2k -k FFFFFFFFFFFF                --> Check all sectors, all keys against MIFARE 2k\n"
                  "hf mf chk --4k -k FFFFFFFFFFFF                --> Check all sectors, all keys against MIFARE 4k\n"
                  "hf mf chk --1k --emu                          --> Check all sectors, all keys, 1K, and write to emulator memory\n"
                  "hf mf chk --1k --dump                         --> Check all sectors, all keys, 1K, and write to file\n"
                  "hf mf chk -a --tblk 0 -f mfc_default_keys.dic --> Check dictionary against block 0, key A");

    void *argtable[] = {
        arg_param_begin,
        arg_strx0("k", "key", "<hex>", "Key specified as 12 hex symbols"),
        arg_int0(NULL, "tblk", "<dec>", "Target block number"),
        arg_lit0("a", NULL, "Target Key A"),
        arg_lit0("b", NULL, "Target Key B"),
        arg_lit0("*", "all", "Target both key A & B ( default )"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( default )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "emu", "Fill simulator keys from found keys"),
        arg_lit0(NULL, "dump", "Dump found keys to binary file"),
        arg_str0("f", "file", "<fn>", "Filename of dictionary"),
        arg_lit0(NULL, "no-default", "Skip check default keys"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int keylen = 0;
    uint8_t key[100 * MIFARE_KEY_SIZE] = {0};
    if (mfc_get_cli_keys(ctx, 1, key, sizeof(key), &keylen) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int blockNo = arg_get_int_def(ctx, 2, -1);
    if ((blockNo != -1) && (mfc_valid_blockno(blockNo) == false)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t keyType = 2;

    if ((arg_get_lit(ctx, 3) && arg_get_lit(ctx, 4)) || arg_get_lit(ctx, 5)) {
        keyType = 2;
    } else if (arg_get_lit(ctx, 3)) {
        keyType = MF_KEY_A;
    } else if (arg_get_lit(ctx, 4)) {
        keyType = MF_KEY_B;
    }

    bool m0 = arg_get_lit(ctx, 6);
    bool m1 = arg_get_lit(ctx, 7);
    bool m2 = arg_get_lit(ctx, 8);
    bool m4 = arg_get_lit(ctx, 9);

    bool transferToEml = arg_get_lit(ctx, 10);
    bool createDumpFile = arg_get_lit(ctx, 11);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 12), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool load_default = ! arg_get_lit(ctx, 13);

    CLIParserFree(ctx);

    bool singleSector = (blockNo > -1);
    if (singleSector == false) {
        // start from first trailer block
        blockNo = 3;
    }

    //validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    size_t sectors_cnt = 1;
    if (m0) {
        sectors_cnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        sectors_cnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        sectors_cnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        sectors_cnt = MIFARE_4K_MAXSECTOR;
    }

    if (singleSector) {

        // find a MIFARE type that can accommodate the provided block number
        size_t min_sectors_cnt = 0;
        uint8_t s =  mfSectorNum(blockNo);

        if (s < MIFARE_MINI_MAXSECTOR) {
            min_sectors_cnt = MIFARE_MINI_MAXSECTOR;
        } else if (s < MIFARE_1K_MAXSECTOR) {
            min_sectors_cnt = MIFARE_1K_MAXSECTOR;
        } else if (s < MIFARE_2K_MAXSECTOR) {
            min_sectors_cnt = MIFARE_2K_MAXSECTOR;
        } else if (s < MIFARE_4K_MAXSECTOR) {
            min_sectors_cnt = MIFARE_4K_MAXSECTOR;
        } else {
            PrintAndLogEx(WARNING, "Provided block out of possible MIFARE Type memory map");
            return PM3_EINVARG;
        }

        if (sectors_cnt == 1) {
            sectors_cnt = min_sectors_cnt;
        } else if (sectors_cnt < min_sectors_cnt) {
            PrintAndLogEx(WARNING, "Provided block out of provided MIFARE Type memory map");
            return PM3_EINVARG;
        }
    }

    if (sectors_cnt == 1) {
        sectors_cnt = MIFARE_1K_MAXSECTOR;
    }

    uint8_t *keyBlock = NULL;
    uint32_t keycnt = 0;
    int res = mf_load_keys(&keyBlock, &keycnt, key, keylen, filename, fnlen, load_default, true);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint64_t key64 = 0;

    // create/initialize key storage structure
    sector_t *e_sector = NULL;
    if (initSectorTable(&e_sector, sectors_cnt) != PM3_SUCCESS) {
        free(keyBlock);
        return PM3_EMALLOC;
    }

    uint8_t trgKeyType = MF_KEY_A;

    // keys per CHKKEYS frame, bounded by this device's frame size
    uint32_t kib = (g_conn.max_cmd_data_size - 5) / MIFARE_KEY_SIZE;
    if (kib > KEYS_IN_BLOCK) {
        kib = KEYS_IN_BLOCK;
    }
    uint16_t max_keys = keycnt > kib ? kib : keycnt;

    PrintAndLogEx(INFO, "Start check for keys...");
    PrintAndLogEx(INFO, "." NOLF);

    // fast push mode
    g_conn.block_after_ACK = true;

    // clear trace log by first check keys call only
    bool clearLog = true;

    // time
    uint64_t t1 = msclock();

    // check keys.
    for (trgKeyType = (keyType == 2) ? 0 : keyType; trgKeyType < 2; (keyType == 2) ? (++trgKeyType) : (trgKeyType = 2)) {

        // loop sectors but block is used as to keep track of from which blocks to test
        int b = blockNo;
        for (int i = mfSectorNum(b); i < sectors_cnt; ++i) {

            // skip already found keys.
            if (e_sector[i].foundKey[trgKeyType]) continue;

            for (uint32_t c = 0; c < keycnt; c += max_keys) {

                PrintAndLogEx(NORMAL, "." NOLF);
                fflush(stdout);

                if (kbd_enter_pressed()) {
                    PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
                    goto out;
                }

                uint32_t size = keycnt - c > max_keys ? max_keys : keycnt - c;

                res = mf_check_keys(b, trgKeyType, clearLog, size, &keyBlock[MIFARE_KEY_SIZE * c], &key64);
                if (res == PM3_SUCCESS) {
                    e_sector[i].Key[trgKeyType] = key64;
                    e_sector[i].foundKey[trgKeyType] = true;
                    clearLog = false;
                    break;
                }
                clearLog = false;
            }

            if (singleSector) {
                break;
            }

            b < 127 ? (b += 4) : (b += 16);
        }
    }

    t1 = msclock() - t1;
    PrintAndLogEx(INFO, "\nTime in checkkeys " _YELLOW_("%s") "\n", sprint_duration(t1));

    // 20160116 If Sector A is found, but not Sector B,  try just reading it of the tag?
    if (keyType != MF_KEY_B) {
        PrintAndLogEx(INFO, "Testing to read key B...");

        // loop sectors but block is used as to keep track of from which blocks to test
        int b = blockNo;
        for (int i = mfSectorNum(b); i < sectors_cnt; i++) {

            // KEY A but not KEY B
            if (e_sector[i].foundKey[0] && !e_sector[i].foundKey[1]) {

                uint8_t sectrail = mfSectorTrailerOfSector(i);
                PrintAndLogEx(INFO, "Sector: %u, First block: %u, Last block: %u, Num of blocks: %u", i, mfFirstBlockOfSector(i), sectrail, mfNumBlocksPerSector(i));
                PrintAndLogEx(INFO, "Reading sector trailer");

                mf_readblock_t payload;
                payload.blockno = sectrail;
                payload.keytype = MF_KEY_A;

                // Use key A
                num_to_bytes(e_sector[i].Key[0], MIFARE_KEY_SIZE, payload.key);

                clearCommandBuffer();
                SendCommandNG(CMD_HF_MIFARE_READBL, (uint8_t *)&payload, sizeof(mf_readblock_t));

                PacketResponseNG resp;
                if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL, &resp, 1500) == false) {
                    continue;
                }

                if (resp.status != PM3_SUCCESS) {
                    continue;
                }

                uint8_t *data = resp.data.asBytes;
                key64 = bytes_to_num(data + 10, MIFARE_KEY_SIZE);
                if (key64) {
                    PrintAndLogEx(NORMAL, "Data:%s", sprint_hex(data + 10, MIFARE_KEY_SIZE));
                    e_sector[i].foundKey[1] = 1;
                    e_sector[i].Key[1] = key64;
                }
            }
            if (singleSector)
                break;
            b < 127 ? (b += 4) : (b += 16);
        }
    }

out:
    //print keys
//    if (singleSector)
//        printKeyTableEx(1, e_sector, mfSectorNum(blockNo));
//    else
    printKeyTable(sectors_cnt, e_sector);

    // with no key found there is nothing to transfer
    uint8_t found_keys = 0;
    for (int i = 0; i < sectors_cnt; ++i) {
        if (e_sector[i].foundKey[0]) {
            found_keys++;
        }
        if (e_sector[i].foundKey[1]) {
            found_keys++;
        }
    }

    if (transferToEml && found_keys == 0) {
        PrintAndLogEx(WARNING, "No keys found");
    } else if (transferToEml) {
        eml_res = mf_keys_to_eml(e_sector, sectors_cnt);
    }

    if (createDumpFile) {
        char *fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (createMfcKeyDump(fptr, sectors_cnt, e_sector) != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to save keys to file");
        }
        free(fptr);
    }

    free(keyBlock);
    free(e_sector);

    // Disable fast mode and send a dummy command to make it effective
    g_conn.block_after_ACK = false;
    SendCommandNG(CMD_PING, NULL, 0);
    if (WaitForResponseTimeout(CMD_PING, NULL, 1000) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }

    PrintAndLogEx(NORMAL, "");
    return eml_res;
}

void showSectorTable(sector_t *k_sector, size_t k_sectors_cnt) {
    if (k_sector != NULL) {
        printKeyTable(k_sectors_cnt, k_sector);
        free(k_sector);
    }
}

void readerAttack(sector_t *k_sector, size_t k_sectors_cnt, nonces_t data, bool setEmulatorMem, bool verbose) {

    // init if needed
    if (k_sector == NULL) {
        if (initSectorTable(&k_sector, k_sectors_cnt) != PM3_SUCCESS) {
            return;
        }
    }

    uint64_t key = 0;
    bool found = false;
    if ((nonce_state)data.state == SECOND) {
        found = mfkey32_moebius(&data, &key);
    } else if ((nonce_state)data.state == NESTED) {
        found = mfkey32_nested(&data, &key);
    }
    if (found) {
        uint8_t sector = data.sector;
        uint8_t keytype = data.keytype;

        PrintAndLogEx(INFO, "Reader is trying authenticate with: Key %s, sector %02d: [%012" PRIx64 "]"
                      , (keytype == MF_KEY_B) ? "B" : "A"
                      , sector
                      , key
                     );

        k_sector[sector].Key[keytype] = key;
        k_sector[sector].foundKey[keytype] = true;

        //set emulator memory for keys
        if (setEmulatorMem) {
            uint8_t memBlock[16];
            mf_eml_get_mem(memBlock, (sector * 4) + 3, 1);
            if ((memBlock[6] == 0) && (memBlock[7] == 0) && (memBlock[8] == 0)) {
                // ACL not yet set?
                memBlock[6] = 0xFF;
                memBlock[7] = 0x07;
                memBlock[8] = 0x80;
            }
            num_to_bytes(k_sector[sector].Key[keytype], 6, memBlock + ((keytype == MF_KEY_B) ? 10 : 0));
            //iceman,  guessing this will not work so well for 4K tags.
            PrintAndLogEx(INFO, "Setting Emulator Memory Block %02d: [%s]"
                          , (sector * 4) + 3
                          , sprint_hex(memBlock, sizeof(memBlock))
                         );
            mf_elm_set_mem(memBlock, (sector * 4) + 3, 1);
        }
    }

    free(k_sector);
}

static int CmdHF14AMfSim(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf sim",
                  "Simulate MIFARE Classic family type based upon\n"
                  "ISO/IEC 14443 type A tag with 4,7 or 10 byte UID\n"
                  "from emulator memory.  See `hf mf eload` first.\n"
                  "The UID from emulator memory will be used if not specified.",
                  "hf mf sim --mini                    --> MIFARE Mini\n"
                  "hf mf sim --1k                      --> MIFARE Classic 1k ( default )\n"
                  "hf mf sim --1k -u 0a0a0a0a          --> MIFARE Classic 1k with 4b UID\n"
                  "hf mf sim --1k -u 11223344556677    --> MIFARE Classic 1k with 7b UID\n"
                  "hf mf sim --1k -u 11223344 -i -x    --> Perform reader attack in interactive mode\n"
                  "hf mf sim --2k                      --> MIFARE 2k\n"
                  "hf mf sim --4k                      --> MIFARE 4k\n"
                  "hf mf sim --1k -x -e                --> Keep simulation running and populate with found reader keys\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("u", "uid", "<hex>", "<4|7|10> hex bytes UID"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0(NULL, "atqa", "<hex>", "Provide explicit ATQA ( 2 bytes )"),
        arg_str0(NULL, "sak", "<hex>", "Provide explicit SAK ( 1 bytes )"),
        arg_int0("n", "num", "<dec> ", "Automatically exit simulation after <numreads> blocks have been read by reader. 0 = infinite"),
        arg_lit0("i", "interactive", "Console will not be returned until simulation finishes or is aborted"),
        arg_lit0("x", NULL, "Performs the 'reader attack', nr/ar attack against a reader."),
        arg_lit0("y", NULL, "Performs the nested 'reader attack'. This requires preloading nt & nt_enc in emulator memory. Implies -x."),
        arg_lit0("e", "emukeys", "Fill simulator keys from found keys. Requires -x or -y. Implies -i. Simulation will restart automatically."),
        // If access bits show that key B is Readable, any subsequent memory access should be refused.
        arg_lit0(NULL, "allowkeyb", "Allow key B even if readable"),
        arg_lit0(NULL, "allowover", "Allow auth attempts out of range for selected MIFARE Classic type"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_lit0(NULL, "cve", "Trigger CVE 2021_0430"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint16_t flags = 0;

    int uidlen = 0;
    uint8_t uid[10] = {0};
    CLIGetHexWithReturn(ctx, 1, uid, &uidlen);

    if (uidlen > 0) {
        FLAG_SET_UID_IN_DATA(flags, uidlen);
        if (IS_FLAG_UID_IN_EMUL(flags)) {
            PrintAndLogEx(WARNING, "Invalid parameter for UID");
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
    }

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);

    int atqalen = 0;
    uint8_t atqa[2] = {0};
    CLIGetHexWithReturn(ctx, 6, atqa, &atqalen);

    int saklen = 0;
    uint8_t sak[1] = {0};
    CLIGetHexWithReturn(ctx, 7, sak, &saklen);

    uint8_t exitAfterNReads = arg_get_int_def(ctx, 8, 0);

    if (arg_get_lit(ctx, 9)) {
        flags |= FLAG_INTERACTIVE;
    }

    if (arg_get_lit(ctx, 10)) {
        flags |= FLAG_NR_AR_ATTACK;
    }

    if (arg_get_lit(ctx, 11)) {
        flags |= FLAG_NESTED_AUTH_ATTACK;
    }

    bool setEmulatorMem = arg_get_lit(ctx, 12);

    if (arg_get_lit(ctx, 13)) {
        flags |= FLAG_MF_USE_READ_KEYB;
    }

    if (arg_get_lit(ctx, 14)) {
        flags |= FLAG_MF_ALLOW_OOB_AUTH;
    }

    bool verbose = arg_get_lit(ctx, 15);

    if (arg_get_lit(ctx, 16)) {
        flags |= FLAG_CVE21_0430;
    }
    CLIParserFree(ctx);

    //Validations
    if (atqalen > 0) {
        if (atqalen != 2) {
            PrintAndLogEx(WARNING, "Wrong ATQA length");
            return PM3_EINVARG;
        }
        flags |= FLAG_ATQA_IN_DATA;
    }

    if (saklen > 0) {
        if (saklen != 1) {
            PrintAndLogEx(WARNING, "Wrong SAK length");
            return PM3_EINVARG;
        }
        flags |= FLAG_SAK_IN_DATA;
    }

    size_t k_sectors_cnt = MIFARE_4K_MAXSECTOR;
    char csize[13] = { 0 };

    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    if (m0) {
        FLAG_SET_MF_SIZE(flags, MIFARE_MINI_MAX_BYTES);
        snprintf(csize, sizeof(csize), "MINI");
        k_sectors_cnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        FLAG_SET_MF_SIZE(flags, MIFARE_1K_MAX_BYTES);
        snprintf(csize, sizeof(csize), "1K");
        k_sectors_cnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        FLAG_SET_MF_SIZE(flags, MIFARE_2K_MAX_BYTES);
        snprintf(csize, sizeof(csize), "2K with RATS");
        k_sectors_cnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        FLAG_SET_MF_SIZE(flags, MIFARE_4K_MAX_BYTES);
        snprintf(csize, sizeof(csize), "4K");
        k_sectors_cnt = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    if ((flags & FLAG_NESTED_AUTH_ATTACK) == FLAG_NESTED_AUTH_ATTACK) {
        if ((flags & FLAG_NR_AR_ATTACK) != FLAG_NR_AR_ATTACK) {
            PrintAndLogEx(INFO, "Note: option -y implies -x");
            flags |= FLAG_NR_AR_ATTACK;
        }
    }

    if (setEmulatorMem) {
        if ((flags & FLAG_INTERACTIVE) != FLAG_INTERACTIVE) {
            PrintAndLogEx(INFO, "Note: option -e implies -i");
            flags |= FLAG_INTERACTIVE;
        }

        if ((flags & FLAG_NR_AR_ATTACK) != FLAG_NR_AR_ATTACK) {
            PrintAndLogEx(WARNING, "Option -e requires -x or -y");
            return PM3_EINVARG;
        }
    }

    PrintAndLogEx(INFO, _YELLOW_("MIFARE %s") " | %i bytes UID  " _YELLOW_("%s") ""
                  , csize
                  , uidlen
                  , (uidlen == 0) ? "n/a" : sprint_hex(uid, uidlen)
                 );

    PrintAndLogEx(INFO, "Options [ numreads: %d, flags: %d ( 0x%04x ) ]"
                  , exitAfterNReads
                  , flags
                  , flags);

    mf_sim_t payload;

    payload.flags = flags;
    payload.exitAfter = exitAfterNReads;

    memcpy(payload.uid, uid, uidlen);

    payload.atqa = (atqa[1] << 8) | atqa[0];
    payload.sak = sak[0];

    clearCommandBuffer();

    if ((flags & FLAG_INTERACTIVE) == FLAG_INTERACTIVE) {
        PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or a key to abort simulation");
    } else {
        PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or send another cmd to abort simulation");
    }

    bool cont;
    do {

        cont = false;
        SendCommandNG(CMD_HF_MIFARE_SIMULATE, (uint8_t *)&payload, sizeof(payload));

        if ((flags & FLAG_INTERACTIVE) == FLAG_INTERACTIVE) {
            PacketResponseNG resp;
            sector_t *k_sector = NULL;

            bool keypress = kbd_enter_pressed();
            while (keypress == false) {

                if (WaitForResponseTimeout(CMD_HF_MIFARE_SIMULATE, &resp, 1500) == false) {
                    keypress = kbd_enter_pressed();
                    continue;
                }

                // the simulation did not start
                if (resp.status == PM3_EINIT) {
                    return PM3_EINIT;
                }

                if (resp.status != PM3_SUCCESS) {
                    break;
                }

                if ((flags & FLAG_NR_AR_ATTACK) != FLAG_NR_AR_ATTACK) {
                    break;
                }

                const nonces_t *data = (nonces_t *)resp.data.asBytes;
                readerAttack(k_sector, k_sectors_cnt, data[0], setEmulatorMem, verbose);

                if (setEmulatorMem) {
                    cont = true;
                }

                break;
            }

            if (keypress) {
                if ((flags & FLAG_NR_AR_ATTACK) == FLAG_NR_AR_ATTACK) {
                    // inform device to break the sim loop since client has exited
                    PrintAndLogEx(INFO, "Key pressed, please wait a few seconds for the pm3 to stop...");
                    SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
                }
            }
        }

    } while (cont);
    return PM3_SUCCESS;
}

/*
static int CmdHF14AMfKeyBrute(const char *Cmd) {

    uint8_t blockNo = 0, keytype = MF_KEY_A;
    uint8_t key[6] = {0, 0, 0, 0, 0, 0};
    uint64_t foundkey = 0;

    char cmdp = tolower(param_getchar(Cmd, 0));
    if (cmdp == 'h') return usage_hf14_keybrute();

    // block number
    blockNo = param_get8(Cmd, 0);

    // keytype
    cmdp = tolower(param_getchar(Cmd, 1));
    if (cmdp == 'b') keytype = MF_KEY_B;

    // key
    int keylen = 0;
    if (param_gethex_ex(Cmd, 2, key, &keylen) && (keylen != 12)) {
        return usage_hf14_keybrute();
    }

    uint64_t t1 = msclock();

    if (mfKeyBrute(blockNo, keytype, key, &foundkey))
        PrintAndLogEx(SUCCESS, "Found valid key [ %012" PRIX64 " ]\n", foundkey);
    else
        PrintAndLogEx(FAILED, "key not found");

    t1 = msclock() - t1;
    PrintAndLogEx(SUCCESS, "\ntime in keybrute " _YELLOW_("%s") "\n", sprint_duration(t1));
    return PM3_SUCCESS;
}
*/

void printKeyTable(size_t sectorscnt, sector_t *e_sector) {
    printKeyTableEx(sectorscnt, e_sector, 0);
}

// aes_sectors: optional bit per sector, AES only sectors of a MIFARE Plus show res P
static void print_key_table(size_t sectorscnt, sector_t *e_sector, uint8_t start_sector, const uint8_t *aes_sectors) {
    char strA[26 + 1] = {0};
    char strB[26 + 1] = {0};
    char resA[20 + 1] = {0};
    char resB[20 + 1] = {0};

    uint64_t ndef_key = 0xD3F7D3F7D3F7;
    bool has_ndef_key = false;
    bool extended_legend = false;
    bool has_aes = false;

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "-----+-----+--------------+---+--------------+----");
    PrintAndLogEx(SUCCESS, " Sec | Blk | key A        |res| key B        |res");
    PrintAndLogEx(SUCCESS, "-----+-----+--------------+---+--------------+----");

    for (size_t i = 0; i < sectorscnt; i++) {

        if ((e_sector[i].foundKey[0] > 1) || (e_sector[i].foundKey[1] > 1)) {
            extended_legend = true;
        }

        if (e_sector[i].Key[0] == ndef_key || e_sector[i].Key[1] == ndef_key) {
            has_ndef_key = true;
        }

        if (e_sector[i].foundKey[0]) {
            snprintf(strA, sizeof(strA), _GREEN_("%012" PRIX64), e_sector[i].Key[0]);
            if (extended_legend) {
                snprintf(resA, sizeof(resA), _BRIGHT_GREEN_("%c"), e_sector[i].foundKey[0]);
            } else {
                snprintf(resA, sizeof(resA), _BRIGHT_GREEN_("%d"), e_sector[i].foundKey[0]);
            }
        } else {
            snprintf(strA, sizeof(strA), _RED_("%s"), "------------");
            snprintf(resA, sizeof(resA), _RED_("0"));
        }

        if (e_sector[i].foundKey[1]) {
            snprintf(strB, sizeof(strB), _GREEN_("%012" PRIX64), e_sector[i].Key[1]);
            if (extended_legend) {
                snprintf(resB, sizeof(resB), _BRIGHT_GREEN_("%c"), e_sector[i].foundKey[1]);
            } else {
                snprintf(resB, sizeof(resB), _BRIGHT_GREEN_("%d"), e_sector[i].foundKey[1]);
            }
        } else {
            snprintf(strB, sizeof(strB), _RED_("%s"), "------------");
            snprintf(resB, sizeof(resB), _RED_("0"));
        }

        // keep track if we use start_sector or i
        // show one sector or all.
        uint8_t s = start_sector;
        if (start_sector == 0) {
            s = i;
        }

        if (mf_sector_in_mask(aes_sectors, s)) {
            snprintf(strA, sizeof(strA), "%s", "------------");
            snprintf(strB, sizeof(strB), "%s", "------------");
            snprintf(resA, sizeof(resA), _YELLOW_("P"));
            snprintf(resB, sizeof(resB), _YELLOW_("P"));
            has_aes = true;
        }

        char extra[24] = {0x00};
        if (sectorscnt == 18 && i > 15) {
            strcat(extra, "( " _MAGENTA_("*") " )");
        }

        PrintAndLogEx(SUCCESS, " " _YELLOW_("%03d") " | %03d | %s | %s | %s | %s %s"
                      , s
                      , mfSectorTrailerOfSector(s)
                      , strA, resA
                      , strB, resB
                      , extra
                     );
    }

    PrintAndLogEx(SUCCESS, "-----+-----+--------------+---+--------------+----");

    if (extended_legend) {
        // second line padded to the first, so the closing borders line up
        int w1 = strlen("D:Dictionary / S:darkSide / U:User / R:Reused / N:Nested");
        int w2 = strlen("H:Hardnested / C:statiCnested / A:keyA") + ((has_aes) ? strlen(" / P:Plus AES") : 0);

        PrintAndLogEx(INFO, "--  "
                      _YELLOW_("D") ":Dictionary / "
                      _YELLOW_("S") ":darkSide / "
                      _YELLOW_("U") ":User / "
                      _YELLOW_("R") ":Reused / "
                      _YELLOW_("N") ":Nested"
                      "  --"
                     );
        PrintAndLogEx(INFO, "--  "
                      _YELLOW_("H") ":Hardnested / "
                      _YELLOW_("C") ":statiCnested / "
                      _YELLOW_("A") ":keyA"
                      "%s%*s  --",
                      (has_aes) ? " / " _YELLOW_("P") ":Plus AES" : "",
                      w1 - w2, ""
                     );
        if (sectorscnt == 18) {
            PrintAndLogEx(INFO, "( " _MAGENTA_("*") " ) These sectors used for signature. Lays outside of user memory");
        }

    } else {
        PrintAndLogEx(SUCCESS, "( " _RED_("0") ":Failed / " _GREEN_("1") ":Success%s )", (has_aes) ? " / " _YELLOW_("P") ":Plus AES" : "");
    }

    // MAD detection
    if (e_sector[MF_MAD1_SECTOR].foundKey[0] && e_sector[MF_MAD1_SECTOR].Key[0] == 0xA0A1A2A3A4A5) {
        PrintAndLogEx(HINT, "Hint: MAD key detected. Try " _YELLOW_("`hf mf mad`") " for more details");
    }
    // NDEF detection
    if (has_ndef_key) {
        PrintAndLogEx(HINT, "Hint: NDEF key detected. Try " _YELLOW_("`hf mf ndefread`") " for more details");
    }
    PrintAndLogEx(NORMAL, "");
}

void printKeyTableEx(size_t sectorscnt, sector_t *e_sector, uint8_t start_sector) {
    print_key_table(sectorscnt, e_sector, start_sector, NULL);
}

static void printKeyTableAes(size_t sectorscnt, sector_t *e_sector, const uint8_t *aes_sectors) {
    print_key_table(sectorscnt, e_sector, 0, aes_sectors);
}


// EMULATOR COMMANDS
static int CmdHF14AMfEGetBlk(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf egetblk",
                  "Get emulator memory block",
                  "hf mf egetblk --blk 0      -> get block 0 ( manufacturer )\n"
                  "hf mf egetblk --blk 3 -v   -> get block 3, decode sector trailer\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("b",  "blk", "<dec>", "block number"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int b = arg_get_int_def(ctx, 1, 0);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (mfc_valid_blockno(b) == false) {
        return PM3_EINVARG;
    }
    uint8_t blockno = (uint8_t)b;

    uint8_t data[16] = {0x00};
    if (mf_eml_get_mem(data, blockno, 1) == PM3_SUCCESS) {

        uint8_t sector = mfSectorNum(blockno);
        mf_print_sector_hdr(sector);
        mf_print_block_one(blockno, data, verbose);
    }
    if (verbose) {
        decode_print_st(blockno, data);
    } else {
        PrintAndLogEx(NORMAL, "");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfEGetSc(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf egetsc",
                  "Get emulator memory sector",
                  "hf mf egetsc -s 0"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s",  "sec", "<dec>", "sector number"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int s = arg_get_int_def(ctx, 1, 0);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (mfc_valid_sectorno(s) == false) {
        return PM3_EINVARG;
    }

    uint8_t sector = (uint8_t)s;
    mf_print_sector_hdr(sector);

    uint8_t blocks = mfNumBlocksPerSector(sector);
    uint8_t start = mfFirstBlockOfSector(sector);

    uint8_t data[16] = {0};
    for (int i = 0; i < blocks; i++) {
        int res = mf_eml_get_mem(data, start + i, 1);
        if (res == PM3_SUCCESS) {
            mf_print_block_one(start + i, data, verbose);
        }
    }
    if (verbose) {
        decode_print_st(start + blocks - 1, data);
    } else {
        PrintAndLogEx(NORMAL, "");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfEClear(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf eclr",
                  "It set card emulator memory to empty data blocks and key A/B FFFFFFFFFFFF",
                  "hf mf eclr"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_EML_MEMCLR, NULL, 0);
    return WaitForEmulatorWrite(CMD_HF_MIFARE_EML_MEMCLR);
}

static int CmdHF14AMfESet(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf esetblk",
                  "Set emulator memory block",
                  "hf mf esetblk --blk 1 -d 000102030405060708090a0b0c0d0e0f"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("b", "blk", "<dec>", "block number"),
        arg_str0("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int b = arg_get_int_def(ctx, 1, 0);

    uint8_t data[16] = {0x00};
    int datalen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), data, sizeof(data), &datalen);
    CLIParserFree(ctx);
    if (res) {
        PrintAndLogEx(FAILED, "Error parsing bytes");
        return PM3_EINVARG;
    }

    if (mfc_valid_blockno(b) == false) {
        return PM3_EINVARG;
    }

    if (datalen != sizeof(data)) {
        PrintAndLogEx(WARNING, "block data must include 16 HEX bytes. Got %i", datalen);
        return PM3_EINVARG;
    }

    //  1 - blocks count
    return mf_elm_set_mem(data, b, 1);
}

int CmdHF14AMfELoad(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf eload",
                  "Load emulator memory with data from ( bin/eml/json ) dump file",
                  "hf mf eload -f hf-mf-01020304.bin\n"
                  "hf mf eload --4k -f hf-mf-01020304.eml\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "ul", "MIFARE Ultralight family"),
        arg_lit0("m", "mem",  "use RDV4 spiffs"),
        arg_int0("q", "qty", "<dec>", "manually set number of blocks ( overrides )"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE];
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);
    bool mu = arg_get_lit(ctx, 6);

    bool use_spiffs = arg_get_lit(ctx, 7);
    int numblks = arg_get_int_def(ctx, 8, -1);
    bool verbose = arg_get_lit(ctx, 9);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4 + mu) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4 + mu) == 0) {
        m1 = true;
    }

    uint8_t block_width = 16;
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    uint8_t hdr_len = 0;

    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
    } else if (mu) {
        block_cnt = MFU_MAX_BLOCKS;
        block_width = MFU_BLOCK_SIZE;
        hdr_len = MFU_DUMP_PREFIX_LENGTH;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "Upload " _YELLOW_("%u") " blocks " _YELLOW_("%u") " bytes", block_cnt, block_cnt * block_width);

    if (numblks > 0) {
        block_cnt = MIN(numblks, block_cnt);
        PrintAndLogEx(INFO, "overriding number of blocks, will use " _YELLOW_("%u") " blocks " _YELLOW_("%u") " bytes", block_cnt, block_cnt * block_width);
    }

    // ICEMAN:  bug.  if device has been using ICLASS commands,
    // the device needs to load the HF fpga image. It takes about 130 ms on a RDV4.
    set_fpga_mode(FPGA_BITSTREAM_HF);

    // use RDV4 spiffs
    if (use_spiffs && IfPm3Flash() == false) {
        PrintAndLogEx(WARNING, "Device not compiled to support spiffs");
        return PM3_EINVARG;
    }

    if (use_spiffs) {

        if (fnlen > 32) {
            PrintAndLogEx(WARNING, "filename too long for spiffs, expected 32, got %u", fnlen);
            return PM3_EINVARG;
        }

        clearCommandBuffer();
        SendCommandNG(CMD_SPIFFS_ELOAD, (uint8_t *)filename, fnlen);
        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_SPIFFS_ELOAD, &resp, 2000) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            return PM3_ETIMEOUT;
        }

        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Loading file from spiffs to emulator memory failed");
            return PM3_EFLASH;
        }

        PrintAndLogEx(SUCCESS, "File transfered from spiffs to device emulator memory");
        return PM3_SUCCESS;
    }

    uint8_t *data = NULL;
    size_t bytes_read = 0;
    int res = pm3_load_dump(filename, (void **)&data, &bytes_read, (block_width * block_cnt + hdr_len));
    if (res != PM3_SUCCESS) {
        return res;
    }

    // 64 or 256 blocks.
    if ((bytes_read % block_width) != 0) {
        PrintAndLogEx(FAILED, "File content error. Size doesn't match blockwidth ");
        free(data);
        return PM3_ESOFT;
    }

    // convert plain or old mfu format to new format
    if (block_width == MFU_BLOCK_SIZE) {
        res = convert_mfu_dump_format(&data, &bytes_read, true);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Failed convert on load to new Ultralight/NTAG format");
            free(data);
            return res;
        }

        if (verbose) {
            mfu_dump_t *mfu_dump = (mfu_dump_t *)data;
            mfu_print_dump(mfu_dump, mfu_dump->pages + 1, 0, false);
        }

        // update expected blocks to match converted data.
        block_cnt = bytes_read / MFU_BLOCK_SIZE;
        PrintAndLogEx(INFO, "MIFARE Ultralight override, will use " _YELLOW_("%d") " blocks ( " _YELLOW_("%u") " bytes )", block_cnt, block_cnt * block_width);
    }

    PrintAndLogEx(INFO, "Uploading to emulator memory");
    PrintAndLogEx(INFO, "." NOLF);

    // fast push mode
    g_conn.block_after_ACK = true;

    size_t offset = 0;
    int cnt = 0;

    // 12 is the size of the struct the fct mf_eml_set_mem_xt uses to transfer to device
    uint16_t max_avail_blocks = ((g_conn.max_cmd_data_size - 12) / block_width) * block_width;
    // blockcnt of mf_eml_set_mem_xt is a byte
    max_avail_blocks = MIN(max_avail_blocks, UINT8_MAX * block_width);

    while (bytes_read && cnt < block_cnt) {
        if (bytes_read <= max_avail_blocks) {
            // Disable fast mode on last packet
            g_conn.block_after_ACK = false;
        }

        uint16_t chunk_size = MIN(max_avail_blocks, bytes_read);
        uint16_t blocks_to_send = chunk_size / block_width;

        // the first chunk zeroes the emulator memory device side, so a dump smaller
        // than the previous one can't leave a tail behind that reads back as card data
        uint8_t flags = (cnt == 0) ? MFEMUL_MEMSET_CLEAR : 0;

        res = mf_eml_set_mem_xt(data + offset, cnt, blocks_to_send, block_width, flags);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Can't set emulator mem at block: %3d", cnt);
            g_conn.block_after_ACK = false;
            free(data);
            return res;
        }
        cnt += blocks_to_send;
        offset += chunk_size;
        bytes_read -= chunk_size;
        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
    }
    free(data);
    PrintAndLogEx(NORMAL, "");

    if (block_width == MFU_BLOCK_SIZE) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfu sim -h") "`");
        // MFU / NTAG
        if ((cnt != block_cnt)) {
            PrintAndLogEx(WARNING, "Warning, Ultralight/Ntag file content, Loaded %d blocks of expected %d blocks into emulator memory", cnt, block_cnt);
            return PM3_SUCCESS;
        }
    } else {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mf sim -h") "`");
        // MFC
        if ((cnt != block_cnt)) {
            PrintAndLogEx(WARNING, "Error, file content, Only loaded %d blocks, must be %d blocks into emulator memory", cnt, block_cnt);
            return PM3_SUCCESS;
        }
        PrintAndLogEx(INFO, "Done!");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfESave(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf esave",
                  "Save emulator memory to file ( bin/json ) ",
                  "hf mf esave\n"
                  "hf mf esave --4k\n"
                  "hf mf esave --4k -f hf-mf-01020304.eml"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE];
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;

    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
    }

    int bytes = block_cnt * MFBLOCK_SIZE;

    // reserv memory
    uint8_t *dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    memset(dump, 0, bytes);

    PrintAndLogEx(INFO, "downloading %u bytes from emulator memory", bytes);
    if (!GetFromDevice(BIG_BUF_EML, dump, bytes, 0, NULL, 0, NULL, 2500, false)) {
        PrintAndLogEx(WARNING, "Fail, transfer from device time-out");
        free(dump);
        return PM3_ETIMEOUT;
    }

    // user supplied filename?
    if (fnlen < 1) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-mf-");
        FillFileNameByUID(fptr, dump, "-dump", 4);
    }

    pm3_save_mf_dump(filename, dump, bytes, jsfCardMemory);
    free(dump);
    return PM3_SUCCESS;
}

static int CmdHF14AMfEView(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf eview",
                  "It displays emulator memory",
                  "hf mf eview\n"
                  "hf mf eview --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "sk", "Save extracted keys to binary file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);
    bool verbose = arg_get_lit(ctx, 5);
    bool save_keys = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;

    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    int bytes = block_cnt * MFBLOCK_SIZE;

    uint8_t *dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    PrintAndLogEx(INFO, "downloading emulator memory");
    if (GetFromDevice(BIG_BUF_EML, dump, bytes, 0, NULL, 0, NULL, 2500, false) == false) {
        PrintAndLogEx(WARNING, "Fail, transfer from device time-out");
        free(dump);
        return PM3_ETIMEOUT;
    }

    mf_print_blocks(block_cnt, dump, verbose);

    if (verbose) {
        mf_print_keys(block_cnt, dump);
    }

    if (save_keys) {
        mf_save_keys_from_arr(block_cnt, dump);
    }

    free(dump);
    return PM3_SUCCESS;
}

static int CmdHF14AMfECFill(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ecfill",
                  "Dump card and transfer the data to emulator memory.\n"
                  "Keys must be in the emulator memory",
                  "hf mf ecfill          --> use key type A\n"
                  "hf mf ecfill --4k -b  --> target 4K card with key type B"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", NULL, "input key type is key A(def)"),
        arg_lit0("b", NULL, "input key type is key B"),
        arg_int0("c", NULL, "<dec>", "input key type is key A + offset"),
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes, only for option -c"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 1) && arg_get_lit(ctx, 2)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 2)) {
        keytype = MF_KEY_B;
    }
    uint8_t prev_keytype = keytype;
    keytype = arg_get_int_def(ctx, 3, keytype);
    if ((arg_get_lit(ctx, 1) || arg_get_lit(ctx, 2)) && (keytype != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    }
    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 4, key, &keylen);
    if ((keytype > MF_KEY_B) && (keylen != 6)) {
        PrintAndLogEx(WARNING, "Missing key");
        return PM3_EINVARG;
    }
    if ((keytype <= MF_KEY_B) && (keylen > 0)) {
        PrintAndLogEx(WARNING, "Ignoring provided key");
    }

    bool m0 = arg_get_lit(ctx, 5);
    bool m1 = arg_get_lit(ctx, 6);
    bool m2 = arg_get_lit(ctx, 7);
    bool m4 = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t sectors_cnt = MIFARE_1K_MAXSECTOR;

    if (m0) {
        sectors_cnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        sectors_cnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        sectors_cnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        sectors_cnt = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    mfc_eload_t payload = {
        .sectorcnt = sectors_cnt,
        .keytype = keytype
    };
    memcpy(payload.key, key, sizeof(payload.key));

    clearCommandBuffer();
    uint64_t t1 = msclock();
    SendCommandNG(CMD_HF_MIFARE_EML_LOAD, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_EML_LOAD, &resp, 1500) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }
    t1 = msclock() - t1;

    if (resp.status == PM3_SUCCESS)
        PrintAndLogEx(SUCCESS, "Fill ( " _GREEN_("ok") " ) in " _YELLOW_("%" PRIu64) " ms", t1);
    else
        PrintAndLogEx(FAILED, "Fill ( " _RED_("fail") " )");

    return resp.status;
}

static int CmdHF14AMfEKeyPrn(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ekeyprn",
                  "Download and print the keys from emulator memory",
                  "hf mf ekeyprn --1k --> print MFC 1K keyset\n"
                  "hf mf ekeyprn -w   --> write keys to binary file"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("w", "write", "write keys to binary file `hf-mf-<UID>-key.bin`"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool create_dumpfile = arg_get_lit(ctx, 1);
    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    size_t sectors_cnt = MIFARE_1K_MAXSECTOR;

    if (m0) {
        sectors_cnt = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        sectors_cnt = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        sectors_cnt = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        sectors_cnt = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    // create/initialize key storage structure
    sector_t *e_sector = NULL;
    if (initSectorTable(&e_sector, sectors_cnt) != PM3_SUCCESS) {
        return PM3_EMALLOC;
    }

    // read UID from EMUL
    uint8_t data[16];
    if (mf_eml_get_mem(data, 0, 1) != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "error get block 0");
        free(e_sector);
        return PM3_ESOFT;
    }

    // assuming 4byte UID.
    uint8_t uid[4];
    memcpy(uid, data, sizeof(uid));

    // download keys from EMUL
    for (uint8_t i = 0; i < sectors_cnt; i++) {

        if (mf_eml_get_mem(data, mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1, 1) != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "error get block %d", mfFirstBlockOfSector(i) + mfNumBlocksPerSector(i) - 1);
            e_sector[i].foundKey[0] = false;
            e_sector[i].foundKey[1] = false;
        } else {
            e_sector[i].foundKey[0] = true;
            e_sector[i].Key[0] = bytes_to_num(data, 6);
            e_sector[i].foundKey[1] = true;
            e_sector[i].Key[1] = bytes_to_num(data + 10, 6);
        }
    }

    // print keys
    printKeyTable(sectors_cnt, e_sector);

    // dump the keys
    if (create_dumpfile) {

        char filename[FILE_PATH_SIZE] = {0};
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-mf-");
        FillFileNameByUID(fptr + strlen(fptr), uid, "-key", sizeof(uid));
        createMfcKeyDump(filename, sectors_cnt, e_sector);
    }

    free(e_sector);
    return PM3_SUCCESS;
}

// CHINESE MAGIC COMMANDS
static int CmdHF14AMfCSetUID(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf csetuid",
                  "Set UID, ATQA, and SAK for magic gen1a card",
                  "hf mf csetuid -u 01020304\n"
                  "hf mf csetuid -w -u 01020304 --atqa 0004 --sak 08"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("w", "wipe", "wipes card with backdoor cmd`"),
        arg_str0("u", "uid",  "<hex>", "UID, 4/7 hex bytes"),
        arg_str0("a", "atqa", "<hex>", "ATQA, 2 hex bytes"),
        arg_str0("s", "sak",  "<hex>", "SAK, 1 hex byte"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t wipe_card = arg_get_lit(ctx, 1);

    int uidlen = 0;
    uint8_t uid[7] = {0x00};
    CLIGetHexWithReturn(ctx, 2, uid, &uidlen);

    int alen = 0;
    uint8_t atqa[2] = {0x00};
    CLIGetHexWithReturn(ctx, 3, atqa, &alen);

    int slen = 0;
    uint8_t sak[1] = {0x00};
    CLIGetHexWithReturn(ctx, 4, sak, &slen);
    CLIParserFree(ctx);

    // sanity checks
    if (uidlen != 4 && uidlen != 7) {
        PrintAndLogEx(FAILED, "UID must be 4 or 7 hex bytes. Got %d", uidlen);
        return PM3_EINVARG;
    }
    if (alen && alen != 2) {
        PrintAndLogEx(FAILED, "ATQA must be 2 hex bytes. Got %d", alen);
        return PM3_EINVARG;
    }
    if (slen && slen != 1) {
        PrintAndLogEx(FAILED, "SAK must be 1 hex byte. Got %d", slen);
        return PM3_EINVARG;
    }

    uint8_t old_uid[7] = {0};
    uint8_t verify_uid[7] = {0};

    int res = mf_chinese_set_uid(
                  uid,
                  uidlen,
                  (alen) ? atqa : NULL,
                  (slen) ? sak : NULL,
                  old_uid,
                  verify_uid,
                  wipe_card
              );

    if (res) {
        PrintAndLogEx(ERR, "Can't set UID. error %d", res);
        return PM3_ESOFT;
    }

    res = memcmp(uid, verify_uid, uidlen);

    PrintAndLogEx(SUCCESS, "Old UID... %s", sprint_hex(old_uid, uidlen));
    PrintAndLogEx(SUCCESS, "New UID... %s ( %s )",
                  sprint_hex(verify_uid, uidlen),
                  (res == 0) ? _GREEN_("verified") : _RED_("fail")
                 );
    return PM3_SUCCESS;
}

static int CmdHF14AMfCWipe(const char *cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf cwipe",
                  "Wipe gen1 magic chinese card.\n"
                  "Set UID / ATQA / SAK / Data / Keys / Access to default values",
                  "hf mf cwipe\n"
                  "hf mf cwipe -u 09080706 -a 0004 -s 18 --> set UID, ATQA and SAK and wipe card");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("u", "uid",  "<hex>", "UID, 4 hex bytes"),
        arg_str0("a", "atqa", "<hex>", "ATQA, 2 hex bytes"),
        arg_str0("s", "sak",  "<hex>", "SAK, 1 hex byte"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, cmd, argtable, true);

    int uidlen = 0;
    uint8_t uid[8] = {0x00};
    CLIGetHexWithReturn(ctx, 1, uid, &uidlen);

    int alen = 0;
    uint8_t atqa[2] = {0x00};
    CLIGetHexWithReturn(ctx, 2, atqa, &alen);

    int slen = 0;
    uint8_t sak[1] = {0x00};
    CLIGetHexWithReturn(ctx, 3, sak, &slen);
    CLIParserFree(ctx);

    if (uidlen && uidlen != 4) {
        PrintAndLogEx(ERR, "UID length must be 4 bytes, got %d", uidlen);
        return PM3_EINVARG;
    }
    if (alen && alen != 2) {
        PrintAndLogEx(ERR, "ATQA length must be 2 bytes, got %d", alen);
        return PM3_EINVARG;
    }
    if (slen && slen != 1) {
        PrintAndLogEx(ERR, "SAK length must be 1 byte, got %d", slen);
        return PM3_EINVARG;
    }

    int res = mf_chinese_wipe((uidlen) ? uid : NULL, (alen) ? atqa : NULL, (slen) ? sak : NULL);
    if (res) {
        PrintAndLogEx(ERR, "Can't wipe card. error %d", res);
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Card wiped successfully");
    return PM3_SUCCESS;
}

static int CmdHF14AMfCSetBlk(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf csetblk",
                  "Set block data on a magic gen1a card",
                  "hf mf csetblk --blk 1 -d 000102030405060708090a0b0c0d0e0f"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("b", "blk", "<dec>", "block number"),
        arg_str0("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_lit0("w", "wipe", "wipes card with backdoor cmd before writing"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int b = arg_get_int_def(ctx, 1, -1);

    uint8_t data[MFBLOCK_SIZE] = {0x00};
    int datalen = 0;
    CLIGetHexWithReturn(ctx, 2, data, &datalen);

    uint8_t wipe_card = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (b < 0 ||  b >= MIFARE_4K_MAXBLOCK) {
        PrintAndLogEx(FAILED, "target block number out-of-range, got %i", b);
        return PM3_EINVARG;
    }

    if (datalen != MFBLOCK_SIZE) {
        PrintAndLogEx(FAILED, "expected 16 bytes data, got %i", datalen);
        return PM3_EINVARG;
    }

    uint8_t params = MAGIC_SINGLE | MAGIC_WUPC;

    if (wipe_card) {
        params |= MAGIC_WIPE;
    }

    PrintAndLogEx(INFO, "Writing block number:%2d data:%s", b, sprint_hex_inrow(data, sizeof(data)));

    int res = mf_chinese_set_block(b, data, NULL, params);
    if (res) {
        PrintAndLogEx(ERR, "Can't write block. error=%d", res);
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfCLoad(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf cload",
                  "Load magic gen1a card with data from ( bin/eml/json ) dump file\n"
                  "or from emulator memory.",
                  "hf mf cload --emu\n"
                  "hf mf cload -f hf-mf-01020304.eml\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k",   "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k",   "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k",   "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "emu",  "from emulator memory"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);
    bool fill_from_emulator = arg_get_lit(ctx, 6);

    CLIParserFree(ctx);

    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    char s[8];
    memset(s, 0, sizeof(s));
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
        strncpy(s, "Mini", 5);
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
        strncpy(s, "1K", 3);
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
        strncpy(s, "2K", 3);
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
        strncpy(s, "4K", 3);
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    if (fill_from_emulator) {

        PrintAndLogEx(INFO, "Start upload from emulator memory");
        PrintAndLogEx(INFO, "." NOLF);

        for (int b = 0; b < block_cnt; b++) {
            int flags = 0;
            uint8_t buf8[MFBLOCK_SIZE] = {0x00};

            // read from emul memory
            if (mf_eml_get_mem(buf8, b, 1)) {
                PrintAndLogEx(WARNING, "Can't read from emul block: %d", b);
                return PM3_ESOFT;
            }

            // switch on field and send magic sequence
            if (b == 0) {
                flags = MAGIC_INIT | MAGIC_WUPC;
            }

            // just write
            if (b == 1) {
                flags = 0;
            }

            // Done. Magic Halt and switch off field.
            if (b == (block_cnt - 1)) {
                flags = MAGIC_HALT + MAGIC_OFF;
            }

            // write to card
            if (mf_chinese_set_block(b, buf8, NULL, flags)) {
                PrintAndLogEx(WARNING, "Can't set magic card block: %d", b);
                PrintAndLogEx(HINT, "Hint: For GDM cards use `" _YELLOW_("hf mf gdmload --emu") "`");
                return PM3_ESOFT;
            }
            PrintAndLogEx(NORMAL, "." NOLF);
            fflush(stdout);
        }
        PrintAndLogEx(NORMAL, "");
        return PM3_SUCCESS;
    }

    // reserve memory
    uint8_t *data = NULL;
    size_t bytes_read = 0;
    int res = pm3_load_dump(filename, (void **)&data, &bytes_read, (MFBLOCK_SIZE * block_cnt));
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (bytes_read != (block_cnt * MFBLOCK_SIZE)) {
        PrintAndLogEx(ERR, "File content error. Read %zu bytes", bytes_read);
        free(data);
        return PM3_EFILE;
    }

    PrintAndLogEx(INFO, "Copying to magic gen1a MIFARE Classic " _GREEN_("%s"), s);
    PrintAndLogEx(INFO, "." NOLF);

    int blockno = 0;
    int flags = 0;
    while (bytes_read) {

        // switch on field and send magic sequence
        if (blockno == 0) {
            flags = MAGIC_INIT | MAGIC_WUPC;
        }

        // write
        if (blockno == 1) {
            flags = 0;
        }

        // switch off field
        if (blockno == (block_cnt - 1)) {
            flags = MAGIC_HALT + MAGIC_OFF;
        }

        if (mf_chinese_set_block(blockno, data + (MFBLOCK_SIZE * blockno), NULL, flags)) {
            PrintAndLogEx(WARNING, "Can't set magic card block: %d", blockno);
            PrintAndLogEx(HINT, "Hint: For GDM cards use `" _YELLOW_("hf mf gdmload") "`");
            free(data);
            return PM3_ESOFT;
        }

        bytes_read -= MFBLOCK_SIZE;

        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);

        blockno++;

        if (blockno >= block_cnt) break;
    }
    PrintAndLogEx(NORMAL, "\n");

    free(data);

    // confirm number written blocks. Must be 20, 64 or 256 blocks
    if (blockno != block_cnt) {
        PrintAndLogEx(ERR, "File content error. There must be %d blocks", block_cnt);
        return PM3_EFILE;
    }

    PrintAndLogEx(SUCCESS,
                  "Card loaded " _YELLOW_("%d") " blocks from %s"
                  , block_cnt
                  , (fill_from_emulator ? "emulator memory" : "file")
                 );
    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

static int CmdHF14AMfCGetBlk(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf cgetblk",
                  "Get block data from magic Chinese card.\n"
                  "Only works with magic gen1a cards",
                  "hf mf cgetblk --blk 0      --> get block 0 ( manufacturer )\n"
                  "hf mf cgetblk --blk 3 -v   --> get block 3, decode sector trailer\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("b",  "blk", "<dec>", "block number"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int b = arg_get_int_def(ctx, 1, 0);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (mfc_valid_blockno(b) == false) {
        return PM3_EINVARG;
    }

    uint8_t blockno = (uint8_t)b;
    uint8_t data[16] = {0};
    int res = mf_chinese_get_block(blockno, data, MAGIC_SINGLE | MAGIC_WUPC);
    if (res) {
        PrintAndLogEx(ERR, "Can't read block. error=%d", res);
        return PM3_ESOFT;
    }

    uint8_t sector = mfSectorNum(blockno);
    mf_print_sector_hdr(sector);
    mf_print_block_one(blockno, data, verbose);

    if (verbose) {
        decode_print_st(blockno, data);
    } else {
        PrintAndLogEx(NORMAL, "");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfCGetSc(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf cgetsc",
                  "Get sector data from magic Chinese card.\n"
                  "Only works with magic gen1a cards",
                  "hf mf cgetsc -s 0"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s",  "sec", "<dec>", "sector number"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int s = arg_get_int_def(ctx, 1, 0);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (mfc_valid_sectorno(s) == false) {
        return PM3_EINVARG;
    }

    uint8_t sector = (uint8_t)s;
    mf_print_sector_hdr(sector);

    uint8_t blocks = 4;
    uint8_t start = sector * 4;
    if (sector >= 32) {
        blocks = 16;
        start = 128 + (sector - 32) * 16;
    }

    int flags = MAGIC_INIT + MAGIC_WUPC;
    uint8_t data[16] = {0};
    for (int i = 0; i < blocks; i++) {
        if (i == 1) flags = 0;
        if (i == blocks - 1) flags = MAGIC_HALT + MAGIC_OFF;

        int res = mf_chinese_get_block(start + i, data, flags);
        if (res) {
            PrintAndLogEx(ERR, "Can't read block. %d error=%d", start + i, res);
            return PM3_ESOFT;
        }
        mf_print_block_one(start + i, data, verbose);
    }
    if (verbose) {
        decode_print_st(start + blocks - 1, data);
    } else {
        PrintAndLogEx(NORMAL, "");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfCSave(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf csave",
                  "Save magic gen1a card memory to file ( bin/json )"
                  "or into emulator memory",
                  "hf mf csave\n"
                  "hf mf csave --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0(NULL, "emu", "to emulator memory"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE];
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);
    bool fill_emulator = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    char s[6];
    memset(s, 0, sizeof(s));
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
        strncpy(s, "Mini", 5);
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
        strncpy(s, "1K", 3);
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
        strncpy(s, "2K", 3);
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
        strncpy(s, "4K", 3);
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    PrintAndLogEx(SUCCESS, "Dumping magic Gen1a MIFARE Classic " _GREEN_("%s") " card memory", s);
    PrintAndLogEx(INFO, "." NOLF);

    // Select card to get UID/UIDLEN information
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_6362 = 0;
    if (WaitForIso14aReply(&resp, 1500, NULL, &sel_6362) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        return PM3_ETIMEOUT;
    }

    /*
        0: couldn't read
        1: OK, with ATS
        2: OK, no ATS
        3: proprietary Anticollision
    */
    uint64_t select_status = sel_6362;
    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return PM3_SUCCESS;
    }

    // store card info
    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    // reserve memory
    uint16_t bytes = block_cnt * MFBLOCK_SIZE;
    uint8_t *dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    // switch on field and send magic sequence
    uint8_t flags = MAGIC_INIT + MAGIC_WUPC;
    for (uint16_t i = 0; i < block_cnt; i++) {

        // read
        if (i == 1) {
            flags = 0;
        }
        // switch off field
        if (i == block_cnt - 1) {
            flags = MAGIC_HALT + MAGIC_OFF;
        }

        if (mf_chinese_get_block(i, dump + (i * MFBLOCK_SIZE), flags)) {
            PrintAndLogEx(WARNING, "Can't get magic card block: %d", i);
            PrintAndLogEx(HINT, "Hint: Verify your card size and try again or reposition tag");
            free(dump);
            return PM3_ESOFT;
        }
        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
    }
    PrintAndLogEx(NORMAL, "");

    if (fill_emulator) {
        PrintAndLogEx(INFO, "uploading to emulator memory");
        PrintAndLogEx(INFO, "." NOLF);
        // fast push mode
        g_conn.block_after_ACK = true;
        for (int i = 0; i < block_cnt; i += 5) {
            int cnt = MIN(5, block_cnt - i);
            if (i + cnt == block_cnt) {
                // Disable fast mode on last packet
                g_conn.block_after_ACK = false;
            }

            // the first packet zeroes the emulator memory, as in hf mf eload
            uint8_t memset_flags = (i == 0) ? MFEMUL_MEMSET_CLEAR : 0;

            if (mf_eml_set_mem_xt(dump + (i * MFBLOCK_SIZE), i, cnt, MFBLOCK_SIZE, memset_flags) != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "Can't set emul block: " _YELLOW_("%d"), i);
            }

            if (i % 64 == 0) {
                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(INFO, "" NOLF) ;
            }
            PrintAndLogEx(NORMAL, "." NOLF);
            fflush(stdout);
        }
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, "uploaded " _YELLOW_("%d") " bytes to emulator memory", bytes);
    }

    // user supplied filename?
    if (fnlen < 1) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-mf-");
        FillFileNameByUID(fptr, card.uid, "-dump", card.uidlen);
    }

    pm3_save_mf_dump(filename, dump, bytes, jsfCardMemory);
    free(dump);
    return PM3_SUCCESS;
}

static int CmdHF14AMfCView(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf cview",
                  "View `magic gen1a` card memory",
                  "hf mf cview\n"
                  "hf mf cview --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);
    bool verbose = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    char s[6];
    memset(s, 0, sizeof(s));
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
        strncpy(s, "Mini", 5);
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
        strncpy(s, "1K", 3);
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
        strncpy(s, "2K", 3);
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
        strncpy(s, "4K", 3);
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }
    PrintAndLogEx(SUCCESS, "View magic Gen1a MIFARE Classic " _GREEN_("%s"), s);
    PrintAndLogEx(INFO, "." NOLF);

    // Select card to get UID/UIDLEN information
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_6513 = 0;
    if (WaitForIso14aReply(&resp, 1500, NULL, &sel_6513) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        return PM3_ETIMEOUT;
    }

    /*
        0: couldn't read
        1: OK, with ATS
        2: OK, no ATS
        3: proprietary Anticollision
    */
    uint64_t select_status = sel_6513;

    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return PM3_ERFTRANS;
    }

    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    // reserve memory
    uint16_t bytes = block_cnt * MFBLOCK_SIZE;
    uint8_t *dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    // switch on field and send magic sequence
    uint8_t flags = MAGIC_INIT + MAGIC_WUPC;
    for (uint16_t i = 0; i < block_cnt; i++) {
        // read
        if (i == 1) {
            flags = 0;
        }
        // switch off field
        if (i == block_cnt - 1) {
            flags = MAGIC_HALT + MAGIC_OFF;
        }

        if (mf_chinese_get_block(i, dump + (i * MFBLOCK_SIZE), flags)) {
            PrintAndLogEx(WARNING, "Can't get magic card block: " _YELLOW_("%u"), i);
            PrintAndLogEx(HINT, "Hint: Verify your card size and try again or reposition tag");
            free(dump);
            return PM3_ESOFT;
        }
        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
    }

    PrintAndLogEx(NORMAL, "");
    mf_print_blocks(block_cnt, dump, verbose);

    if (verbose) {
        mf_print_keys(block_cnt, dump);
    }

    free(dump);
    return PM3_SUCCESS;
}

//needs nt, ar, at, Data to decrypt
static int CmdHf14AMfDecryptBytes(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf decrypt",
                  "Decrypt Crypto-1 encrypted bytes given some known state of crypto. See tracelog to gather needed values",
                  "hf mf decrypt --nt b830049b --ar 9248314a --at 9280e203 -d 41e586f9\n"
                  " -> 41e586f9 becomes 3003999a\n"
                  " -> which annotates 30 03 [99 9a] read block 3 [crc]"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, "nt",  "<hex>", "tag nonce"),
        arg_str1(NULL, "ar",  "<hex>", "ar_enc, encrypted reader response"),
        arg_str1(NULL, "at",  "<hex>", "at_enc, encrypted tag response"),
        arg_str1("d", "data", "<hex>", "encrypted data, taken directly after at_enc and forward"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint32_t nt = 0;
    int res = arg_get_u32_hexstr_def(ctx, 1, 0, &nt);
    if (res != 1) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "check `nt` parameter");
        return PM3_EINVARG;
    }

    uint32_t ar_enc = 0;
    res = arg_get_u32_hexstr_def(ctx, 2, 0, &ar_enc);
    if (res != 1) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "check `ar` parameter");
        return PM3_EINVARG;
    }

    uint32_t at_enc = 0;
    res = arg_get_u32_hexstr_def(ctx, 3, 0, &at_enc);
    if (res != 1) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "check `at` parameter");
        return PM3_EINVARG;
    }

    int datalen = 0;
    uint8_t data[512] = {0x00};
    CLIGetHexWithReturn(ctx, 4, data, &datalen);
    CLIParserFree(ctx);

    PrintAndLogEx(INFO, "nt....... %08X", nt);
    PrintAndLogEx(INFO, "ar enc... %08X", ar_enc);
    PrintAndLogEx(INFO, "at enc... %08X", at_enc);

    return try_decrypt_word(nt, ar_enc, at_enc, data, datalen);
}

static int CmdHf14AMfSetMod(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf setmod",
                  "Sets the load modulation strength of a MIFARE Classic EV1 card",
                  "hf mf setmod -k ffffffffffff -0"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("0", NULL, "normal modulation"),
        arg_lit0("1", NULL, "strong modulation ( def )"),
        arg_str0("k", "key", "<hex>", "key A, Sector 0,  6 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 3, key, &keylen);
    CLIParserFree(ctx);

    if (m0 + m1 > 1) {
        PrintAndLogEx(WARNING, "please select one modulation");
        return PM3_EINVARG;
    }

    mf_setmod_t payload = {0};
    memcpy(payload.key, key, sizeof(payload.key));

    if (m1) {
        payload.mod = 1;
    } else {
        payload.mod = 0;
    }

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_SETMOD, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_SETMOD, &resp, 1500) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_SUCCESS)
        PrintAndLogEx(SUCCESS, "Change ( " _GREEN_("ok") " )");
    else
        PrintAndLogEx(FAILED, "Change ( " _RED_("fail") " )");

    return resp.status;
}

// MIFARE NACK bug detection
static int CmdHf14AMfNack(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf nack",
                  "Test a MIFARE Classic based card for the NACK bug",
                  "hf mf nack"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output`"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    if (verbose) {
        PrintAndLogEx(INFO, "Started testing card for NACK bug. Press Enter to abort");
    }

    detect_classic_nackbug(verbose);
    return PM3_SUCCESS;
}

static int CmdHF14AMfAuth4(const char *Cmd) {
    uint8_t keyn[20] = {0};
    int keynlen = 0;
    uint8_t key[16] = {0};
    int keylen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf auth4",
                  "Executes AES authentication command in ISO14443-4",
                  "hf mf auth4 -n 4000 -k 000102030405060708090a0b0c0d0e0f -> executes authentication\n"
                  "hf mf auth4 -n 9003 -k FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF -> executes authentication\n");

    void *argtable[] = {
        arg_param_begin,
        arg_str1("n", NULL, "<hex>", "key num, 2 hex bytes"),
        arg_str1("k", "key", "<hex>", "key, 16 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIGetHexWithReturn(ctx, 1, keyn, &keynlen);
    CLIGetHexWithReturn(ctx, 2, key, &keylen);
    CLIParserFree(ctx);

    if (keynlen != 2) {
        PrintAndLogEx(ERR, "Key number must be 2 bytes. Got... %d", keynlen);
        return PM3_ESOFT;
    }

    if (keylen != 16) {
        PrintAndLogEx(ERR, "Key must be 16 bytes. Got... %d", keylen);
        return PM3_ESOFT;
    }

    return MifareAuth4(NULL, keyn, key, false, true, false, true, true, false);
}


// MAD sector: public MAD key A, then --ma as key A, --mb as key B, last -k as key A
static int mf_read_mad_sector(uint8_t sectorNo, const uint8_t *mad_ka, const uint8_t *mad_kb, const uint8_t *key, uint8_t *data) {

    if (mf_read_sector(sectorNo, MF_KEY_A, g_mifare_mad_key, data) == PM3_SUCCESS) {
        return PM3_SUCCESS;
    }

    if (mad_ka && mf_read_sector(sectorNo, MF_KEY_A, mad_ka, data) == PM3_SUCCESS) {
        return PM3_SUCCESS;
    }

    if (mad_kb && mf_read_sector(sectorNo, MF_KEY_B, mad_kb, data) == PM3_SUCCESS) {
        return PM3_SUCCESS;
    }

    if (key && mf_read_sector(sectorNo, MF_KEY_A, key, data) == PM3_SUCCESS) {
        return PM3_SUCCESS;
    }
    return PM3_ESOFT;
}

// https://www.nxp.com/docs/en/application-note/AN10787.pdf
static int CmdHF14AMfMAD(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf mad",
                  "Checks and prints MIFARE Application Directory ( MAD )",
                  "hf mf mad -> shows MAD if exists\n"
                  "hf mf mad --aid e103 -k ffffffffffff -b -> shows NDEF data if exists. read card with custom key and key B\n"
                  "hf mf mad --dch -k ffffffffffff -> decode CardHolder information\n"
                  "hf mf mad --mb 112233445566 -> read MAD with custom MAD key B\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v",  "verbose",  "verbose output"),
        arg_str0(NULL, "aid",      "<hex>", "print all sectors with specified aid"),
        arg_str0("k",  "key",      "<hex>", "key for printing sectors"),
        arg_lit0("b",  "keyb",     "use key B for access printing sectors ( by default: key A )"),
        arg_lit0(NULL, "be",       "( optional, BigEndian )"),
        arg_lit0(NULL, "dch",      "decode Card Holder information"),
        arg_str0("f",  "file",     "<fn>", "load dump file and decode MAD"),
        arg_lit0(NULL, "force",    "force decode ( skip key check )"),
        arg_lit0(NULL, "override", "override failed crc check"),
        arg_lit0("2",  "mad2",     "read MAD2 sector 0x10 even if GPB says MAD v1"),
        arg_str0(NULL, "ma",       "<hex>", "custom MAD key A"),
        arg_str0(NULL, "mb",       "<hex>", "custom MAD key B"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    uint8_t aid[2] = {0};
    int aidlen = 0;
    CLIGetHexWithReturn(ctx, 2, aid, &aidlen);
    uint8_t userkey[6] = {0};
    int keylen = 0;
    CLIGetHexWithReturn(ctx, 3, userkey, &keylen);
    bool keyB = arg_get_lit(ctx, 4);
    bool swapmad = arg_get_lit(ctx, 5);
    bool decodeholder = arg_get_lit(ctx, 6);
    bool force = arg_get_lit(ctx, 8);
    bool override = arg_get_lit(ctx, 9);
    bool force_mad2 = arg_get_lit(ctx, 10);

    uint8_t mad_ka[MIFARE_KEY_SIZE] = {0};
    int mad_kalen = 0;
    CLIGetHexWithReturn(ctx, 11, mad_ka, &mad_kalen);
    uint8_t mad_kb[MIFARE_KEY_SIZE] = {0};
    int mad_kblen = 0;
    CLIGetHexWithReturn(ctx, 12, mad_kb, &mad_kblen);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 7), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    CLIParserFree(ctx);

    if (keylen && keylen != 6) {
        PrintAndLogEx(WARNING, "Key must be 12 hex digits. Got %d", keylen * 2);
        return PM3_EINVARG;
    }

    if ((mad_kalen && mad_kalen != MIFARE_KEY_SIZE) || (mad_kblen && mad_kblen != MIFARE_KEY_SIZE)) {
        PrintAndLogEx(WARNING, "MAD key must be 12 hex digits");
        return PM3_EINVARG;
    }

    if (aidlen && aidlen != 2) {
        PrintAndLogEx(WARNING, "AID must be 4 hex digits. Got %d", aidlen * 2);
        return PM3_EINVARG;
    }

    if (fnlen > 0) {

        // read dump file
        uint8_t *dump = NULL;
        size_t bytes_read = 0;
        int res = pm3_load_dump(filename, (void **)&dump, &bytes_read, MIFARE_4K_MAX_BYTES);
        if (res != PM3_SUCCESS) {
            return res;
        }

        uint16_t block_cnt = MIN(MIFARE_1K_MAXBLOCK, (bytes_read / MFBLOCK_SIZE));
        if (bytes_read == MIFARE_MINI_MAX_BYTES)
            block_cnt = MIFARE_MINI_MAXBLOCK;
        else if (bytes_read == MIFARE_1K_EV1_MAX_BYTES)
            block_cnt = MIFARE_1K_EV1_MAXBLOCK;
        else if (bytes_read == MIFARE_2K_MAX_BYTES)
            block_cnt = MIFARE_2K_MAXBLOCK;
        else if (bytes_read == MIFARE_4K_MAX_BYTES)
            block_cnt = MIFARE_4K_MAXBLOCK;

        if (verbose) {
            PrintAndLogEx(INFO, "File size %zu bytes, file blocks %d ( 0x%x )", bytes_read, block_cnt, block_cnt);
        }

        // MAD detection
        if (bytes_read < sizeof(mad1_sector_t)) {
            PrintAndLogEx(FAILED, "Dump file too small for MAD1 ( %zu < %zu )", bytes_read, sizeof(mad1_sector_t));
            free(dump);
            return PM3_EINVARG;
        }

        const mad1_sector_t *s0 = (const mad1_sector_t *)dump;

        if ((HasMADKey(s0) == false) && (force == false)) {
            PrintAndLogEx(FAILED, "No MAD key was detected in the dump file");
            free(dump);
            return PM3_ESOFT;
        }

        const mad2_sector_t *s16 = NULL;
        size_t mad2_off = mfFirstBlockOfSector(MF_MAD2_SECTOR) * MFBLOCK_SIZE;
        if (bytes_read >= mad2_off + sizeof(mad2_sector_t))
            s16 = (const mad2_sector_t *)(dump + mad2_off);

        MADPrintHeader();
        bool haveMAD2 = false;
        MAD1DecodeAndPrint(s0, swapmad, verbose, &haveMAD2);

        if (is_valid_hid_card(dump, bytes_read)) {
            (void)hid_parser_parse(dump, bytes_read);
        }

        int sector = -1;
        sector = DetectHID(s0, 0x4910);
        if (sector > -1) {
            // decode it
            PrintAndLogEx(INFO, "");
            PrintAndLogEx(INFO, _CYAN_("VIGIK PACS detected"));
        }

        if ((haveMAD2 || force_mad2) && s16) {
            MAD2DecodeAndPrint(s16, swapmad, verbose);
        }

        if (aidlen == 2 || decodeholder) {
            mad_entry_list_t mad_list = {0};
            if (MADDecodeEx(s0, s16, &mad_list, swapmad, override, force_mad2)) {
                PrintAndLogEx(ERR, "can't decode MAD");
                free(dump);
                return PM3_ESOFT;
            }

            uint16_t aaid = 0x0004;
            if (aidlen == 2) {

                aaid = (aid[0] << 8) + aid[1];

                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(INFO, "-------------- " _CYAN_("AID 0x%04x") " ---------------", aaid);

                for (size_t i = 0; i < mad_list.len; i++) {
                    if (aaid != mad_list.entries[i].aid)
                        continue;
                    uint8_t sno = mad_list.entries[i].sector;
                    size_t sec_off = mfFirstBlockOfSector(sno) * MFBLOCK_SIZE;
                    if (sec_off + mfNumBlocksPerSector(sno) * MFBLOCK_SIZE > bytes_read)
                        continue;
                    for (int j = 0; j < mfNumBlocksPerSector(sno) - (verbose ? 0 : 1); j++)
                        PrintAndLogEx(NORMAL, " [%03d] %s", mfFirstBlockOfSector(sno) + j, sprint_hex(dump + sec_off + (j * MFBLOCK_SIZE), MFBLOCK_SIZE));
                }
            }

            if (decodeholder) {

                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(INFO, "-------- " _CYAN_("Card Holder Info 0x%04x") " --------", aaid);

                uint8_t chdata[MIFARE_4K_MAX_BYTES] = {0};
                int chdatalen = 0;
                for (size_t i = 0; i < mad_list.len; i++) {
                    if (aaid != mad_list.entries[i].aid)
                        continue;
                    uint8_t sno = mad_list.entries[i].sector;
                    size_t sec_off = mfFirstBlockOfSector(sno) * MFBLOCK_SIZE;
                    size_t data_size = (mfNumBlocksPerSector(sno) - 1) * MFBLOCK_SIZE;
                    if (sec_off + data_size > bytes_read)
                        continue;
                    if ((size_t)chdatalen + data_size > sizeof(chdata))
                        break;
                    memcpy(&chdata[chdatalen], dump + sec_off, data_size);
                    chdatalen += data_size;
                }
                if (chdatalen > 0) {
                    MADCardHolderInfoDecode(chdata, chdatalen, verbose);
                } else {
                    PrintAndLogEx(WARNING, "no Card Holder Info data");
                }
            }
        }
        free(dump);
        return PM3_SUCCESS;
    }

    if (g_session.pm3_present == false)
        return PM3_ENOTTY;


    mad1_sector_t sector0 = {0};
    mad2_sector_t mad2_sector = {0};

    const uint8_t *pka = (mad_kalen) ? mad_ka : NULL;
    const uint8_t *pkb = (mad_kblen) ? mad_kb : NULL;
    const uint8_t *puk = (keylen) ? userkey : NULL;

    if (mf_read_mad_sector(MF_MAD1_SECTOR, pka, pkb, puk, (uint8_t *)&sector0) != PM3_SUCCESS) {
        if (pka || pkb || puk) {
            PrintAndLogEx(ERR, "error, read sector 0. card doesn't have MAD or the custom key is wrong");
        } else {
            PrintAndLogEx(WARNING, "error, read sector 0. card doesn't have MAD or doesn't have MAD on default keys");
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf mad --ma`") " or " _YELLOW_("`--mb`") " with your custom MAD key");
        }
        return PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "Authentication ( " _GREEN_("ok") " )");

    const mad2_sector_t *pmad2 = NULL;
    if (MADHasMAD2(&sector0) || force_mad2) {
        if (mf_read_mad_sector(MF_MAD2_SECTOR, pka, pkb, puk, (uint8_t *)&mad2_sector) == PM3_SUCCESS) {
            PrintAndLogEx(INFO, "Authentication ( " _GREEN_("ok") " )");
            pmad2 = &mad2_sector;
        } else {
            PrintAndLogEx(WARNING, "error, read sector 0x10. card doesn't have MAD 2 or the key is wrong, skipping MAD 2");
        }
    }

    MADPrintHeader();

    bool haveMAD2 = false;
    MAD1DecodeAndPrint(&sector0, swapmad, verbose, &haveMAD2);

    if ((haveMAD2 || force_mad2) && pmad2) {
        MAD2DecodeAndPrint(pmad2, swapmad, verbose);
    }

    if (aidlen == 2 || decodeholder) {
        mad_entry_list_t mad_list = {0};
        if (MADDecodeEx(&sector0, pmad2, &mad_list, swapmad, override, force_mad2)) {
            PrintAndLogEx(ERR, "can't decode MAD");
            return PM3_ESOFT;
        }

        // copy default NDEF key
        uint8_t akey[6] = {0};
        memcpy(akey, g_mifare_ndef_key, 6);

        // user specified key
        if (keylen == 6) {
            memcpy(akey, userkey, sizeof(akey));
        }

        uint16_t aaid = 0x0004;
        if (aidlen == 2) {

            aaid = (aid[0] << 8) + aid[1];

            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "-------------- " _CYAN_("AID 0x%04x") " ---------------", aaid);

            for (size_t i = 0; i < mad_list.len; i++) {
                if (aaid == mad_list.entries[i].aid) {
                    uint8_t sno = mad_list.entries[i].sector;
                    uint8_t vsector[MFBLOCK_SIZE * 16] = {0};
                    if (mf_read_sector(sno, keyB ? MF_KEY_B : MF_KEY_A, akey, vsector)) {
                        PrintAndLogEx(NORMAL, "");
                        PrintAndLogEx(ERR, "error, read sector %d", sno);
                        return PM3_ESOFT;
                    }

                    for (int j = 0; j < mfNumBlocksPerSector(sno) - (verbose ? 0 : 1); j++)
                        PrintAndLogEx(NORMAL, " [%03d] %s", mfFirstBlockOfSector(sno) + j, sprint_hex(&vsector[j * MFBLOCK_SIZE], MFBLOCK_SIZE));
                }
            }
        }

        if (decodeholder) {

            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "-------- " _CYAN_("Card Holder Info 0x%04x") " --------", aaid);

            uint8_t data[MIFARE_4K_MAX_BYTES] = {0};
            int datalen = 0;

            for (size_t i = 0; i < mad_list.len; i++) {
                if (aaid == mad_list.entries[i].aid) {
                    uint8_t sno = mad_list.entries[i].sector;
                    uint8_t vsector[MFBLOCK_SIZE * 16] = {0};
                    if (mf_read_sector(sno, keyB ? MF_KEY_B : MF_KEY_A, akey, vsector)) {
                        PrintAndLogEx(NORMAL, "");
                        PrintAndLogEx(ERR, "error, read sector %d", sno);
                        return PM3_ESOFT;
                    }

                    // skip ST block
                    size_t data_size = (mfNumBlocksPerSector(sno) - 1) * MFBLOCK_SIZE;
                    memcpy(&data[datalen], vsector, data_size);
                    datalen += data_size;
                }
            }

            if (!datalen) {
                PrintAndLogEx(WARNING, "no Card Holder Info data");
                return PM3_SUCCESS;
            }
            MADCardHolderInfoDecode(data, datalen, verbose);
        }
    }

    if (verbose) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "------------ " _CYAN_("MAD v1 sector raw") " -------------");
        for (int i = 0; i < 4; i ++) {
            PrintAndLogEx(INFO, "[%d] %s", i, sprint_hex(MF_SECTOR_BLOCK(sector0, i), MFBLOCK_SIZE));
        }

        if (pmad2) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "------------ " _CYAN_("MAD v2 sector raw") " -------------");
            for (int i = 0; i < 4; i ++) {
                PrintAndLogEx(INFO, "[%d] %s", i, sprint_hex(MF_SECTOR_BLOCK(*pmad2, i), MFBLOCK_SIZE));
            }
        }
    }

    return PM3_SUCCESS;
}

int CmdHFMFNDEFRead(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ndefread",
                  "Prints NFC Data Exchange Format ( NDEF )\n"
                  "If the default MAD key fails, the MAD is read with the custom key ( -k )",
                  "hf mf ndefread -> shows NDEF parsed data\n"
                  "hf mf ndefread -vv -> shows NDEF parsed and raw data\n"
                  "hf mf ndefread -f myfilename                   -> save raw NDEF to file\n"
                  "hf mf ndefread --aid e103 -k ffffffffffff -b -> shows NDEF data with custom AID, key and with key B\n"
                  "hf mf ndefread --ma 112233445566 -> read MAD with custom MAD key A\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_litn("v",  "verbose",  0, 2, "Verbose output"),
        arg_str0(NULL, "aid",      "<aid>", "replace default aid for NDEF"),
        arg_str0("k",  "key",      "<key>", "replace default key for NDEF"),
        arg_lit0("b",  "keyb",     "use key B for access sectors ( by default: key A )"),
        arg_str0("f", "file", "<fn>", "save raw NDEF to file"),
        arg_lit0(NULL, "override", "override failed crc check"),
        arg_lit0("2", "mad2", "read MAD2 sector 0x10 even if GPB says MAD v1"),
        arg_str0(NULL, "ma", "<hex>", "custom MAD key A"),
        arg_str0(NULL, "mb", "<hex>", "custom MAD key B"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool verbose = arg_get_lit(ctx, 1);
    bool verbose2 = arg_get_lit(ctx, 1) > 1;
    uint8_t aid[2] = {0};

    int aidlen;
    CLIGetHexWithReturn(ctx, 2, aid, &aidlen);
    uint8_t key[6] = {0};

    int keylen;
    CLIGetHexWithReturn(ctx, 3, key, &keylen);
    bool keyB = arg_get_lit(ctx, 4);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 5), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool override = arg_get_lit(ctx, 6);
    bool force_mad2 = arg_get_lit(ctx, 7);

    uint8_t mad_ka[MIFARE_KEY_SIZE] = {0};
    int mad_kalen = 0;
    CLIGetHexWithReturn(ctx, 8, mad_ka, &mad_kalen);
    uint8_t mad_kb[MIFARE_KEY_SIZE] = {0};
    int mad_kblen = 0;
    CLIGetHexWithReturn(ctx, 9, mad_kb, &mad_kblen);
    CLIParserFree(ctx);

    if (keylen && keylen != 6) {
        PrintAndLogEx(WARNING, "Key must be 12 hex digits. Got %d", keylen * 2);
        return PM3_EINVARG;
    }

    if ((mad_kalen && mad_kalen != MIFARE_KEY_SIZE) || (mad_kblen && mad_kblen != MIFARE_KEY_SIZE)) {
        PrintAndLogEx(WARNING, "MAD key must be 12 hex digits");
        return PM3_EINVARG;
    }

    if (aidlen && aidlen != 2) {
        PrintAndLogEx(WARNING, "AID must be 4 hex digits. Got %d", aidlen * 2);
        return PM3_EINVARG;
    }

    uint16_t ndef_aid = NDEF_MFC_AID;
    if (aidlen == 2) {
        ndef_aid = (aid[0] << 8) + aid[1];
    }

    uint8_t ndefkey[6] = {0};
    memcpy(ndefkey, g_mifare_ndef_key, 6);
    if (keylen == 6) {
        memcpy(ndefkey, key, 6);
    }

    mad1_sector_t sector0 = {0};
    mad2_sector_t mad2_sector = {0};
    uint8_t data[4096] = {0};
    int datalen = 0;

    if (verbose) {
        PrintAndLogEx(INFO, "reading MAD v1 sector");
    }

    const uint8_t *pka = (mad_kalen) ? mad_ka : NULL;
    const uint8_t *pkb = (mad_kblen) ? mad_kb : NULL;
    const uint8_t *puk = (keylen) ? key : NULL;

    if (mf_read_mad_sector(MF_MAD1_SECTOR, pka, pkb, puk, (uint8_t *)&sector0)) {
        if (pka || pkb || puk) {
            PrintAndLogEx(ERR, "error, read sector 0. card doesn't have MAD or the custom key is wrong");
        } else {
            PrintAndLogEx(ERR, "error, read sector 0. card doesn't have MAD or doesn't have MAD on default keys");
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf ndefread --ma`") " or " _YELLOW_("`--mb`") " with your custom MAD key");
        }
        return PM3_ESOFT;
    }

    const mad2_sector_t *pmad2 = NULL;
    if (MADHasMAD2(&sector0) || force_mad2) {

        if (verbose) {
            PrintAndLogEx(INFO, "reading MAD v2 sector");
        }

        if (mf_read_mad_sector(MF_MAD2_SECTOR, pka, pkb, puk, (uint8_t *)&mad2_sector) == PM3_SUCCESS) {
            pmad2 = &mad2_sector;
        } else {
            PrintAndLogEx(WARNING, "error, read sector 0x10. card doesn't have MAD 2 or the key is wrong, skipping MAD 2");
        }
    }

    bool haveMAD2 = false;
    int res = MADCheck(&sector0, pmad2, verbose, &haveMAD2);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "MAD error %d", res);
        if (override) {
            PrintAndLogEx(INFO, "overriding CRC check");
        } else {
            return res;
        }
    }

    mad_entry_list_t mad_list = {0};
    res = MADDecodeEx(&sector0, pmad2, &mad_list, false, override, force_mad2);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "can't decode MAD");
        return res;
    }

    PrintAndLogEx(INFO, "reading data from tag");
    for (size_t i = 0; i < mad_list.len; i++) {
        if (ndef_aid == mad_list.entries[i].aid) {
            uint8_t sno = mad_list.entries[i].sector;
            uint8_t vsector[MFBLOCK_SIZE * 16] = {0};
            if (mf_read_sector(sno, keyB ? MF_KEY_B : MF_KEY_A, ndefkey, vsector)) {
                PrintAndLogEx(ERR, "error, reading sector %d ", sno);
                return PM3_ESOFT;
            }

            size_t data_size = (mfNumBlocksPerSector(sno) - 1) * MFBLOCK_SIZE;
            memcpy(&data[datalen], vsector, data_size);
            datalen += data_size;

            PrintAndLogEx(INPLACE, "%zu", i);
        }
    }
    PrintAndLogEx(NORMAL, "");

    if (datalen == 0) {
        PrintAndLogEx(WARNING, "no NDEF data");
        return PM3_SUCCESS;
    }

    if (verbose2) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("MFC NDEF raw") " ----------------");
        print_buffer(data, datalen, 1);
    }

    res = NDEFDecodeAndPrint(data, datalen, verbose);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(INFO, "Trying to parse NDEF records w/o NDEF header");
        res = NDEFRecordsDecodeAndPrint(data, datalen, verbose);
    }

    // if given a filename, save it
    if (fnlen) {
        // get total NDEF length before save. If fails, we save it all
        size_t n = 0;
        if (NDEFGetTotalLength(data, datalen, &n) != PM3_SUCCESS) {
            n = datalen;
        }

        pm3_save_dump(filename, data, n, jsfNDEF);
    }

    if (verbose == false) {
        PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf ndefread -v`") " for more details");
    } else {
        if (verbose2 == false) {
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf ndefread -vv`") " for more details");
        }
    }
    return PM3_SUCCESS;
}

// https://www.nxp.com/docs/en/application-note/AN1305.pdf
int CmdHFMFNDEFFormat(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ndefformat",
                  "format MIFARE Classic Tag as a NFC tag with Data Exchange Format ( NDEF )\n"
                  "If no <name> given, UID will be used as filename. \n"
                  "It will try default keys and MAD keys to detect if tag is already formatted in order to write.\n"
                  "\n"
                  "If not, it will try finding a key file based on your UID.  ie, if you ran autopwn before",
                  "hf mf ndefformat\n"
                  // "hf mf ndefformat --mini                        --> MIFARE Mini\n"
                  "hf mf ndefformat --1k                          --> MIFARE Classic 1k\n"
                  // "hf mf ndefformat --2k                          --> MIFARE 2k\n"
                  // "hf mf ndefformat --4k                          --> MIFARE 4k\n"
                  "hf mf ndefformat --keys hf-mf-01020304-key.bin --> MIFARE 1k with keys from specified file\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "keys", "<fn>", "filename of keys"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int keyfnlen = 0;
    char keyFilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)keyFilename, FILE_PATH_SIZE, &keyfnlen);

    bool m0 = arg_get_lit(ctx, 2);
    bool m1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);

    CLIParserFree(ctx);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t numSectors = MIFARE_1K_MAXSECTOR;

    if (m0) {
        numSectors = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        numSectors = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        numSectors = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        numSectors = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }


    if (g_session.pm3_present == false) {
        return PM3_ENOTTY;
    }

    // Select card to get UID/UIDLEN/ATQA/SAK information
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_7411 = 0;
    if (WaitForIso14aReply(&resp, 1500, NULL, &sel_7411) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        return PM3_ETIMEOUT;
    }

    uint64_t select_status = sel_7411;
    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return PM3_SUCCESS;
    }

    DropField();


    // init keys to default key
    uint8_t keyA[MIFARE_4K_MAXSECTOR][MIFARE_KEY_SIZE];
    uint8_t keyB[MIFARE_4K_MAXSECTOR][MIFARE_KEY_SIZE];

    for (uint8_t i = 0; i < MIFARE_4K_MAXSECTOR; i++) {
        memcpy(keyA[i], g_mifare_default_key, sizeof(g_mifare_default_key));
        memcpy(keyB[i], g_mifare_default_key, sizeof(g_mifare_default_key));
    }

    // test if MAD key is used
    uint64_t key64 = 0;

    // check if we can authenticate to sector
    if (mf_check_keys(0, MF_KEY_A, true, 1, (uint8_t *)g_mifare_mad_key, &key64) == PM3_SUCCESS) {

        // if used,  assume KEY A is MAD/NDEF set.
        memcpy(keyA[0], g_mifare_mad_key, sizeof(g_mifare_mad_key));
        memcpy(keyB[0], g_mifare_mad_key_b, sizeof(g_mifare_mad_key_b));
        for (uint8_t i = 1; i < MIFARE_4K_MAXSECTOR; i++) {
            memcpy(keyA[i], g_mifare_ndef_key, sizeof(g_mifare_ndef_key));
        }
    }

    // Do we have a keyfile based from UID?
    if (keyfnlen == 0) {
        char *fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (fptr) {
            strncpy(keyFilename, fptr, sizeof(keyFilename) - 1);
        }
        free(fptr);
        DropField();
    }

    // load key file if exist
    if (strlen(keyFilename)) {
        //
        size_t alen = 0, blen = 0;
        uint8_t *tmpA, *tmpB;
        if (loadFileBinaryKey(keyFilename, "", (void **)&tmpA, (void **)&tmpB, &alen, &blen, true) != PM3_SUCCESS) {
            goto skipfile;
        }

        for (int i = 0; i < numSectors; i++) {
            memcpy(keyA[i], tmpA + (i * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
            memcpy(keyB[i], tmpB + (i * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
        }
        free(tmpA);
        free(tmpB);
    }

skipfile:
    ;

    uint8_t firstblocks[8][16] = {
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        { 0x14, 0x01, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1 },
        { 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1 },
        { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x78, 0x77, 0x88, 0xC1, 0x89, 0xEC, 0xA9, 0x7F, 0x8C, 0x2A },
        { 0x03, 0x00, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7, 0x7F, 0x07, 0x88, 0x40, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF },
    };

    // main loop
    for (int i = 0; i < numSectors; i++) {
        for (int j = 0; j < mfNumBlocksPerSector(j); j++) {

            uint8_t b = (mfFirstBlockOfSector(i) + j);
            uint8_t block[16] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

            switch (b) {
                case 0: {
                    continue;
                }
                case 1:
                case 2:
                case 3:
                case 4:
                case 5:
                case 6:
                case 7: {
                    memcpy(block, firstblocks[b], MFBLOCK_SIZE);
                    break;
                }
                default: {
                    if (mfIsSectorTrailerBasedOnBlocks(i, j)) {
                        // ST NDEF
                        memcpy(block, firstblocks[7], MFBLOCK_SIZE);
                    }
                    break;
                }
            }

            // write to card,  try B key first
            if (mf_write_block(b, MF_KEY_B, keyB[i], block) != PM3_SUCCESS) {
                // try A key,
                if (mf_write_block(b, MF_KEY_A, keyA[i], block) != PM3_SUCCESS) {
                    return PM3_EFAILED;
                }
            }
            PrintAndLogEx(INPLACE, "Formatting block %u", b);
        }
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

int CmdHFMFNDEFWrite(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ndefwrite",
                  "Write raw NDEF hex bytes to tag. This commands assumes tag already been NFC/NDEF formatted.\n",
                  "hf mf ndefwrite -d 0300FE      -> write empty record to tag\n"
                  "hf mf ndefwrite -f myfilename\n"
                  "hf mf ndefwrite -f myfilename -k a0a1a2a3a4a5  -> custom key for NDEF sectors\n"
                  "hf mf ndefwrite -f myfilename --mb 112233445566 -> custom MAD key B\n"
                  "hf mf ndefwrite -d 033fd1023a53709101195405656e2d55534963656d616e2054776974746572206c696e6b5101195502747769747465722e636f6d2f686572726d616e6e31303031\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("d", NULL, "<hex>", "raw NDEF hex bytes"),
        arg_str0("f", "file", "<fn>", "write raw NDEF file to tag"),
        arg_lit0("p", NULL, "fix NDEF record headers / terminator block if missing"),
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0("2", "mad2", "read MAD2 sector 0x10 even if GPB says MAD v1"),
        arg_str0("k", "key", "<hex>", "custom key for NDEF sectors, last try for MAD"),
        arg_str0(NULL, "ma", "<hex>", "custom MAD key A"),
        arg_str0(NULL, "mb", "<hex>", "custom MAD key B"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t raw[4096] = {0};
    int rawlen;
    CLIGetHexWithReturn(ctx, 1, raw, &rawlen);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 2), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool fix_msg = arg_get_lit(ctx, 3);

    bool m0 = arg_get_lit(ctx, 4);
    bool m1 = arg_get_lit(ctx, 5);
    bool m2 = arg_get_lit(ctx, 6);
    bool m4 = arg_get_lit(ctx, 7);
    bool verbose = arg_get_lit(ctx, 8);
    bool force_mad2 = arg_get_lit(ctx, 9);

    uint8_t key[MIFARE_KEY_SIZE] = {0};
    int keylen = 0;
    CLIGetHexWithReturn(ctx, 10, key, &keylen);

    uint8_t mad_ka[MIFARE_KEY_SIZE] = {0};
    int mad_kalen = 0;
    CLIGetHexWithReturn(ctx, 11, mad_ka, &mad_kalen);
    uint8_t mad_kb[MIFARE_KEY_SIZE] = {0};
    int mad_kblen = 0;
    CLIGetHexWithReturn(ctx, 12, mad_kb, &mad_kblen);

    CLIParserFree(ctx);

    if (keylen && keylen != MIFARE_KEY_SIZE) {
        PrintAndLogEx(WARNING, "Key must be 12 hex digits. Got %d", keylen * 2);
        return PM3_EINVARG;
    }

    if ((mad_kalen && mad_kalen != MIFARE_KEY_SIZE) || (mad_kblen && mad_kblen != MIFARE_KEY_SIZE)) {
        PrintAndLogEx(WARNING, "MAD key must be 12 hex digits");
        return PM3_EINVARG;
    }

    // explicit --mini / --1k rules out a MAD2
    bool type_given = ((m0 + m1 + m2 + m4) > 0);

    // validations
    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    uint8_t numSectors = MIFARE_1K_MAXSECTOR;

    if (m0) {
        numSectors = MIFARE_MINI_MAXSECTOR;
    } else if (m1) {
        numSectors = MIFARE_1K_MAXSECTOR;
    } else if (m2) {
        numSectors = MIFARE_2K_MAXSECTOR;
    } else if (m4) {
        numSectors = MIFARE_4K_MAXSECTOR;
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Number of sectors selected: %u", numSectors);
    }

    if (g_session.pm3_present == false) {
        PrintAndLogEx(FAILED, "No Proxmark3 device present");
        return PM3_ENOTTY;
    }

    if ((rawlen && fnlen) || (rawlen == 0 && fnlen == 0)) {
        PrintAndLogEx(WARNING, "Please specify either raw hex or filename");
        return PM3_EINVARG;
    }

    const uint8_t *pka = (mad_kalen) ? mad_ka : NULL;
    const uint8_t *pkb = (mad_kblen) ? mad_kb : NULL;
    const uint8_t *puk = (keylen) ? key : NULL;

    // read MAD Sector 0
    mad1_sector_t sector0 = {0};
    if (mf_read_mad_sector(MF_MAD1_SECTOR, pka, pkb, puk, (uint8_t *)&sector0)) {
        if (pka || pkb || puk) {
            PrintAndLogEx(ERR, "error, reading sector 0. Card doesn't have MAD or the custom key is wrong");
        } else {
            PrintAndLogEx(ERR, "error, reading sector 0. Card doesn't have MAD or doesn't have MAD on default keys");
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf ndefwrite --ma`") " or " _YELLOW_("`--mb`") " with your custom MAD key");
        }
        return PM3_ESOFT;
    }

    int res = PM3_SUCCESS;

    // NDEF for MIFARE CLASSIC has different memory size available.

    int32_t bytes = rawlen;

    // read dump file
    if (fnlen) {
        uint8_t *dump = NULL;
        size_t bytes_read = 0;
        res = pm3_load_dump(filename, (void **)&dump, &bytes_read, sizeof(raw));
        if (res != PM3_SUCCESS) {
            return res;
        }
        memcpy(raw, dump, bytes_read);
        bytes = bytes_read;
        free(dump);
    }

    // Has raw bytes ndef message header?bytes
    switch (raw[0]) {
        case 0x00:
        case 0x01:
        case 0x02:
        case 0x03:
        case 0xFD:
        case 0xFE: {
            break;
        }
        default: {
            if (fix_msg == false) {
                PrintAndLogEx(WARNING, "raw NDEF message doesn't have a proper header,  continuing...");
            } else {
                if (bytes + 2 > sizeof(raw)) {
                    PrintAndLogEx(WARNING, "no room for header, exiting...");
                    return PM3_EMALLOC;
                }
                uint8_t tmp_raw[4096];
                memcpy(tmp_raw, raw, sizeof(tmp_raw));
                raw[0] = 0x03;
                raw[1] = bytes;
                memcpy(raw + 2, tmp_raw, sizeof(raw) - 2);
                bytes += 2;
                PrintAndLogEx(SUCCESS, "Added generic message header ( 0x03 )");
            }
        }
    }

    // Has raw bytes ndef a terminator block?
    if (raw[bytes - 1] != 0xFE) {
        if (fix_msg == false) {
            PrintAndLogEx(WARNING, "raw NDEF message doesn't have a terminator block,  continuing...");
        } else {

            if (bytes + 1 > sizeof(raw)) {
                PrintAndLogEx(WARNING, "no room for terminator block, exiting...");
                return PM3_EMALLOC;
            }
            raw[bytes] = 0xFE;
            bytes++;
            PrintAndLogEx(SUCCESS, "Added terminator block ( 0xFE )");
        }
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Num of Bytes... %u", bytes);
        print_buffer(raw, bytes, 0);
    }

    // read MAD Sector 16
    mad2_sector_t mad2_sector = {0};
    const mad2_sector_t *pmad2 = NULL;
    if (MADHasMAD2(&sector0) || force_mad2) {
        if (type_given && numSectors <= MF_MAD2_SECTOR) {
            PrintAndLogEx(WARNING, "MIFARE type has no sector 0x10, skipping MAD 2");
        } else if (mf_read_mad_sector(MF_MAD2_SECTOR, pka, pkb, puk, (uint8_t *)&mad2_sector) == PM3_SUCCESS) {
            pmad2 = &mad2_sector;
        } else {
            PrintAndLogEx(WARNING, "error, reading sector 0x10. Card doesn't have MAD 2 or the key is wrong, skipping MAD 2");
        }
    }

    mad_entry_list_t mad_list = {0};
    res = MADDecodeEx(&sector0, pmad2, &mad_list, false, false, force_mad2);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "can't decode MAD");
        return res;
    }

    uint8_t freemem[MIFARE_4K_MAXSECTOR] = {0};
    uint16_t sum = 0;
    uint8_t block_no = 0;
    for (size_t i = 0; i < mad_list.len; i++) {
        uint8_t sno = mad_list.entries[i].sector;
        freemem[sno] = (mad_list.entries[i].aid == NDEF_MFC_AID);

        if (freemem[sno]) {

            if (block_no == 0) {
                block_no = mfFirstBlockOfSector(sno);
            }

            if (verbose) {
                PrintAndLogEx(INFO, "Sector %u is NDEF formatted", sno);
            }
            sum += (mfNumBlocksPerSector(sno) - 1) * MFBLOCK_SIZE;
        }
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Total avail ndef mem... %u", sum);
        PrintAndLogEx(INFO, "First block............ %u", block_no);
    }

    if (sum < bytes) {
        PrintAndLogEx(WARNING, "Raw NDEF message is larger than available NDEF formatted memory");
        return PM3_EINVARG;
    }

    // main loop - write blocks
    uint8_t *ptr_raw = raw;
    while (bytes > 0) {

        uint8_t block[MFBLOCK_SIZE] = { 0x00 };

        if (bytes < MFBLOCK_SIZE) {
            memcpy(block, ptr_raw, bytes);
        } else {
            memcpy(block, ptr_raw, MFBLOCK_SIZE);
            ptr_raw += MFBLOCK_SIZE;
        }

        // custom key first, as key B then key A
        bool written = false;
        if (keylen) {
            written = (mf_write_block(block_no, MF_KEY_B, key, block) == PM3_SUCCESS) ||
                      (mf_write_block(block_no, MF_KEY_A, key, block) == PM3_SUCCESS);
        }

        // write to card,  try B key first
        if (written == false && mf_write_block(block_no,  MF_KEY_B, g_mifare_default_key, block) != PM3_SUCCESS) {

            // try A key,

            if (mf_write_block(block_no, MF_KEY_A, g_mifare_ndef_key, block) != PM3_SUCCESS) {
                return PM3_EFAILED;
            }
        }

        PrintAndLogEx(INPLACE, "%u", block_no);

        // find next available block
        block_no++;

        if (mfIsSectorTrailer(block_no)) {
            block_no++;
            // skip sectors which isn't ndef formatted
            while (freemem[mfSectorNum(block_no)] == 0) {
                block_no++;
            }
        }

        bytes -= MFBLOCK_SIZE;
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHFMFPersonalize(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf personalize",
                  "Personalize the UID of a MIFARE Classic EV1 card. This is only possible \n"
                  "if it is a 7Byte UID card and if it is not already personalized.",
                  "hf mf personalize --f0                    -> double size UID\n"
                  "hf mf personalize --f1                    -> double size UID, optional usage of selection process shortcut\n"
                  "hf mf personalize --f2                    -> single size random ID\n"
                  "hf mf personalize --f3                    -> single size NUID\n"
                  "hf mf personalize -b -k B0B1B2B3B4B5 --f3 -> use key B = 0xB0B1B2B3B4B5"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", NULL, "use key A to authenticate sector 0 ( def )"),
        arg_lit0("b", NULL, "use key B to authenticate sector 0"),
        arg_str0("k",  "key", "<hex>", "key ( def FFFFFFFFFFFF )"),
        arg_lit0(NULL, "f0", "UIDFO, double size UID"),
        arg_lit0(NULL, "f1", "UIDF1, double size UID, optional usage of selection process shortcut"),
        arg_lit0(NULL, "f2", "UIDF2, single size random ID"),
        arg_lit0(NULL, "f3", "UIDF3, single size NUID"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool use_a = arg_get_lit(ctx, 1);
    bool use_b = arg_get_lit(ctx, 2);

    if (use_a + use_b > 1) {
        PrintAndLogEx(ERR, "error, use only one key type");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t keytype = 0;
    if (use_b) {
        keytype = 1;
    }

    uint8_t key[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    int key_len;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 3), key, 6, &key_len);
    if (res || (!res && key_len && key_len != 6)) {
        PrintAndLogEx(ERR, "ERROR: not a valid key. Key must be 12 hex digits");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool f0 = arg_get_lit(ctx, 4);
    bool f1 = arg_get_lit(ctx, 5);
    bool f2 = arg_get_lit(ctx, 6);
    bool f3 = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    uint8_t tmp = f0 + f1 + f2 + f3;
    if (tmp > 1) {
        PrintAndLogEx(WARNING, "select only one key type");
        return PM3_EINVARG;
    }

    if (tmp == 0) {
        PrintAndLogEx(WARNING, "select one key type");
        return PM3_EINVARG;
    }

    uint8_t pers_option = MIFARE_EV1_UIDF3;
    if (f0) {
        pers_option = MIFARE_EV1_UIDF0;
    } else if (f1) {
        pers_option = MIFARE_EV1_UIDF1;
    } else if (f2) {
        pers_option = MIFARE_EV1_UIDF2;
    }

    CLIParserFree(ctx);

    mf_personalize_uid_t payload;
    payload.keytype = keytype;
    payload.pers_option = pers_option;
    memcpy(payload.key, key, sizeof(payload.key));

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_PERSONALIZE_UID, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_PERSONALIZE_UID, &resp, 2500) == false) {
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Personalization ( %s )", _GREEN_("ok"));
    } else {
        PrintAndLogEx(FAILED, "Personalization ( %s )",  _RED_("fail"));
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf mf", "mf -c");
}

static int CmdHf14AGen3UID(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gen3uid",
                  "Set UID for magic Gen3 card _without_ changes to manufacturer block 0",
                  "hf mf gen3uid --uid 01020304       --> set 4 byte uid\n"
                  "hf mf gen3uid --uid 01020304050607 --> set 7 byte uid"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("u", "uid", "<hex>", "UID 4/7 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t uid[7] = {0};
    int uidlen = 0;
    CLIGetHexWithReturn(ctx, 1, uid, &uidlen);
    CLIParserFree(ctx);

    // sanity checks
    if (uidlen != 4 && uidlen != 7) {
        PrintAndLogEx(FAILED, "UID must be 4 or 7 hex bytes. Got %d", uidlen);
        return PM3_EINVARG;
    }

    uint8_t old_uid[10] = {0};

    int res = mf_chinese_gen_3_uid(uid, uidlen, old_uid);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Can't set UID");
        PrintAndLogEx(HINT, "Hint: Are you sure your card is a Gen3?");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Old UID... %s", sprint_hex(old_uid, uidlen));
    PrintAndLogEx(SUCCESS, "New UID... %s", sprint_hex(uid, uidlen));
    return PM3_SUCCESS;
}

static int CmdHf14AGen3Block(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gen3blk",
                  "Overwrite full manufacturer block for magic Gen3 card\n"
                  " - You can specify part of manufacturer block as\n"
                  "   4/7-bytes for UID change only\n"
                  "\n"
                  "NOTE: BCC and ATQA will be calculated automatically\n"
                  "SAK will be automatically set to default values if not specified"
                  ,
                  "hf mf gen3blk                      --> print current data\n"
                  "hf mf gen3blk -d 01020304          --> set 4 byte uid\n"
                  "hf mf gen3blk -d 01020304050607    --> set 7 byte uid \n"
                  "hf mf gen3blk -d 01020304FFFFFFFF0102030405060708"

                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("d", "data", "<hex>", "manufacturer block data up to 16 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t data[MFBLOCK_SIZE] = {0x00};
    int datalen = 0;
    CLIGetHexWithReturn(ctx, 1, data, &datalen);
    CLIParserFree(ctx);

    uint8_t new_block[MFBLOCK_SIZE] = {0x00};
    int res = mf_chinese_gen_3_block(data, datalen, new_block);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Can't change manufacturer block data. error %d", res);
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Current block... %s", sprint_hex_inrow(new_block, sizeof(new_block)));
    return PM3_SUCCESS;
}

static int CmdHf14AGen3Freeze(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gen3freeze",
                  "Perma lock further UID changes. No more UID changes available after operation completed\n"
                  "\nNote: operation is " _RED_("! irreversible !"),

                  "hf mf gen3freeze -y"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit1("y", "yes", "confirm UID lock operation"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    bool confirm = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    if (confirm == false) {
        PrintAndLogEx(INFO, "please confirm that you want to perma lock the card");
        return PM3_SUCCESS;
    }

    int res = mf_chinese_gen_3_freeze();
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Can't lock UID changes. error %d", res);
    } else {
        PrintAndLogEx(SUCCESS, "MFC Gen3 UID card is now perma-locked");
    }
    return res;
}

#define FURUI_MAX_TRACES    8
static int mfc_furui_recovery(uint8_t items, uint8_t tracedata[FURUI_MAX_TRACES][18]) {
    // recover key from collected traces
    // outer loop
    for (uint8_t i = 0; i < items; i++) {

        // first
        nonces_t data;
        data.cuid = bytes_to_num(tracedata[i], 4);
        data.nonce = bytes_to_num(tracedata[i] + 6, 4);
        data.nr = bytes_to_num(tracedata[i] + 10, 4);
        data.ar = bytes_to_num(tracedata[i] + 14, 4);
        data.at = 0;

        // inner loop
        for (uint8_t j = i + 1; j < items; j++) {

            uint8_t *p = tracedata[j];
            PrintAndLogEx(INFO, "%u... %s", i, sprint_hex_inrow(p, 18));

            // since data stored as block number but its the same key for all blocks in one sector
            // we compare with sector number here
            uint8_t s = mfSectorNum(tracedata[i][4]);
            if (mfSectorNum(p[4]) == s) {

                data.nonce2 = bytes_to_num(p + 6, 4);
                data.nr2 = bytes_to_num(p + 10, 4);
                data.ar2 = bytes_to_num(p + 14, 4);
                data.sector = s;
                data.keytype = tracedata[i][5];
                data.state = FIRST;

                uint64_t key64 = -1;
                if (mfkey32_moebius(&data, &key64)) {
                    PrintAndLogEx(SUCCESS, "UID: %s Sector %02x key %c [ "_GREEN_("%012" PRIX64) " ]",
                                  sprint_hex_inrow(tracedata[i], 4),
                                  data.sector,
                                  (data.keytype == 0x60) ? 'A' : 'B',
                                  key64
                                 );
                    break;
                }
            }
        }
    }
    return PM3_SUCCESS;
}

static int mfc_supercard_gen2_recovery(uint8_t items, uint8_t tracedata[FURUI_MAX_TRACES][18]) {
    for (uint8_t i = 0; i < items; i++) {
        uint8_t *tmp = tracedata[i];

        // first
        uint16_t NT0 = (tmp[6] << 8) | tmp[7];

        nonces_t data;
        data.cuid = bytes_to_num(tmp, 4);
        data.nonce = prng_successor(NT0, 31);
        data.nr = bytes_to_num(tmp + 8, 4);
        data.ar = bytes_to_num(tmp + 12, 4);
        data.at = 0;

        // second
        for (uint8_t j = i + 1; j < items; j++) {
            uint8_t *p = tracedata[j];

            // since data stored as block number but its the same key for all blocks in one sector
            // we compare with sector number here
            uint8_t s = mfSectorNum(tmp[5]);
            if (mfSectorNum(p[5]) == s) {

                NT0 = (p[6] << 8) | p[7];

                data.nonce2 = prng_successor(NT0, 31);
                data.nr2 = bytes_to_num(p + 8, 4);
                data.ar2 = bytes_to_num(p + 12, 4);
                data.sector = s;
                data.keytype = tmp[4];
                data.state = FIRST;

                uint64_t key64 = -1;
                if (mfkey32_moebius(&data, &key64)) {
                    PrintAndLogEx(SUCCESS, "UID: %s Sector %02x key %c [ "_GREEN_("%012" PRIX64) " ]",
                                  sprint_hex_inrow(tmp, 4),
                                  data.sector,
                                  (data.keytype == 0x60) ? 'A' : 'B',
                                  key64
                                 );
                    break;
                }
            }
        }
    }
    return PM3_SUCCESS;
}

// super card generation 2, UID write
#define SUPER_GEN2_UID_LEN      7       // UID bytes sent, zero padded
#define SUPER_GEN2_ACK          0x11    // command accepted
#define SUPER_GEN2_COMMITTED    0x22    // halt answer

// select a super card. Clears the trace when the field is kept, so a later `hf 14a list` holds only the write
static int mfc_supercard_select(bool keep_field_on, iso14a_card_select_t *card) {

    uint32_t flags = ISO14A_CONNECT | ISO14A_NO_RATS;
    if (keep_field_on) {
        flags |= ISO14A_NO_DISCONNECT | ISO14A_CLEARTRACE;
    }

    clearCommandBuffer();
    SendIso14aReader(flags, NULL, 0);

    PacketResponseNG resp;
    uint16_t len = 0;
    uint8_t sel = 0;
    if (WaitForIso14aReply(&resp, 1500, &len, &sel) == false) {
        return PM3_ETIMEOUT;
    }

    if (sel == 0) {
        return PM3_ECARDEXCHANGE;
    }

    if (len < sizeof(iso14a_card_select_t)) {
        PrintAndLogEx(FAILED, "Short select answer, %u bytes. Client and firmware out of sync?", len);
        return PM3_ELENGTH;
    }

    memcpy(card, resp.data.asBytes, sizeof(iso14a_card_select_t));

    if (card->uidlen == 0) {
        return PM3_ECARDEXCHANGE;
    }
    return PM3_SUCCESS;
}

// one frame of the gen2 UID write. PM3_ECARDEXCHANGE when the card stayed silent,
// PM3_EWRONGANSWER when it answered and refused
static int mfc_supercard_gen2_frame(uint8_t cmd, uint8_t arg, uint8_t status) {

    uint8_t data[2] = {cmd, arg};
    uint32_t flags = ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT;

    clearCommandBuffer();
    SendIso14aReader(flags, data, sizeof(data));

    PacketResponseNG resp;
    uint16_t len = 0;
    if (WaitForIso14aReply(&resp, 1500, &len, NULL) == false) {
        return PM3_ETIMEOUT;
    }

    PrintAndLogEx(DEBUG, "%02X %02X >>> %s", cmd, arg, sprint_hex_inrow(resp.data.asBytes, len));

    // the device reports a silent card as a zero length answer, not as a timeout
    if (len == 0) {
        return PM3_ECARDEXCHANGE;
    }

    // 18 byte answer on the wire, 16 byte payload plus CRC. Only the payload is required
    if (len < 16) {
        PrintAndLogEx(FAILED, "Short answer... %s", sprint_hex_inrow(resp.data.asBytes, len));
        return PM3_ELENGTH;
    }

    if (resp.data.asBytes[0] != status || resp.data.asBytes[1] != arg) {
        PrintAndLogEx(FAILED, "Card answered... %s, expected status %02X arg %02X",
                      sprint_hex_inrow(resp.data.asBytes, len), status, arg);
        return PM3_EWRONGANSWER;
    }
    return PM3_SUCCESS;
}

// change UID on a super card generation 2. Knock, UID one byte per command,
// then HLTA, which commits - without it the card discards the write on field drop
static int mfc_supercard_gen2_set_uid(const uint8_t *uid, uint8_t uidlen) {

    static const uint8_t knock[] = {0xF3, 0x2A, 0xBD, 0xEF, 0x01};

    iso14a_card_select_t old_card = {0};

    int res = mfc_supercard_select(true, &old_card);
    if (res != PM3_SUCCESS) {
        if (res == PM3_ETIMEOUT) {
            PrintAndLogEx(FAILED, "Device did not answer the select command");
        } else {
            PrintAndLogEx(FAILED, "Failed to select card, is it on the antenna?");
        }
        DropField();
        return res;
    }

    // these parts are physically 4 or 7 byte, the length is not changeable
    if (old_card.uidlen != uidlen) {
        PrintAndLogEx(FAILED, "Card UID is " _YELLOW_("%u") " bytes, new UID is " _YELLOW_("%u") " bytes", old_card.uidlen, uidlen);
        DropField();
        return PM3_EINVARG;
    }

    for (uint8_t i = 0; i < ARRAYLEN(knock); i++) {
        res = mfc_supercard_gen2_frame(0x30, knock[i], SUPER_GEN2_ACK);
        if (res != PM3_SUCCESS) {
            if (res == PM3_ECARDEXCHANGE) {
                PrintAndLogEx(FAILED, "Card stopped answering at knock command " _YELLOW_("%u") " of %zu", i + 1, ARRAYLEN(knock));
            } else {
                PrintAndLogEx(FAILED, "Card rejected knock command " _YELLOW_("%u") " of %zu", i + 1, ARRAYLEN(knock));
                PrintAndLogEx(HINT, "Hint: Are you sure your card is a super card gen 2?");
            }
            DropField();
            return res;
        }
    }

    uint8_t new_uid[SUPER_GEN2_UID_LEN] = {0};
    memcpy(new_uid, uid, uidlen);

    for (uint8_t i = 0; i < SUPER_GEN2_UID_LEN; i++) {
        res = mfc_supercard_gen2_frame(0x30, new_uid[i], SUPER_GEN2_ACK);
        if (res != PM3_SUCCESS) {
            if (res == PM3_ECARDEXCHANGE) {
                PrintAndLogEx(FAILED, "Card stopped answering at UID byte " _YELLOW_("%u") " of %u, the write is incomplete", i + 1, SUPER_GEN2_UID_LEN);
                PrintAndLogEx(HINT, "Hint: Try running the command again");
            } else {
                PrintAndLogEx(FAILED, "Card rejected UID byte " _YELLOW_("%u") " of %u", i + 1, SUPER_GEN2_UID_LEN);
            }
            DropField();
            return res;
        }
    }

    // not fatal, the UID read back below decides the outcome
    int res_halt = mfc_supercard_gen2_frame(0x50, 0x00, SUPER_GEN2_COMMITTED);
    if (res_halt != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Card did not acknowledge the commit ( %d ), verifying anyway", res_halt);
    }

    DropField();

    iso14a_card_select_t new_card = {0};
    res = PM3_ETIMEOUT;

    // card is writing, it ignores the first activation attempts
    for (uint8_t i = 0; i < 4 && res != PM3_SUCCESS; i++) {
        msleep(150);
        res = mfc_supercard_select(false, &new_card);
        PrintAndLogEx(DEBUG, "verify activation %u... %d", i + 1, res);
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Card did not answer after the commit, can't verify the new UID");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf 14a info") "`");
        return PM3_EPARTIAL;
    }

    if (new_card.uidlen != uidlen || memcmp(new_card.uid, uid, uidlen) != 0) {
        PrintAndLogEx(FAILED, "Super card UID change [ " _RED_("fail") " ]");
        PrintAndLogEx(INFO, "Card UID... %s", sprint_hex(new_card.uid, new_card.uidlen));
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Old UID... %s", sprint_hex(old_card.uid, old_card.uidlen));
    PrintAndLogEx(SUCCESS, "New UID... %s", sprint_hex(new_card.uid, new_card.uidlen));
    PrintAndLogEx(SUCCESS, "Super card UID change ( " _GREEN_("ok") " )");
    return PM3_SUCCESS;
}

static int CmdHf14AMfSuperCard(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf supercard",
                  "Extract info from a `super card`",
                  "hf mf supercard              -> recover key\n"
                  "hf mf supercard -r           -> reset card\n"
                  "hf mf supercard -u 11223344  -> change UID\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("r", "reset", "Reset card"),
        arg_str0("u", "uid", "<hex>", "New UID ( 4 hex bytes, or 7 on generation 2 )"),
        arg_lit0(NULL, "furui", "Furui detection card"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool reset_card = arg_get_lit(ctx, 1);
    uint8_t uid[7] = {0};
    int uidlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), uid, sizeof(uid), &uidlen);
    bool is_furui = arg_get_lit(ctx, 3);

    CLIParserFree(ctx);

    // sanity checks
    if (res) {
        PrintAndLogEx(ERR, "UID must be 4 or 7 hex bytes");
        return PM3_EINVARG;
    }

    if (uidlen && uidlen != 4 && uidlen != 7) {
        PrintAndLogEx(ERR, "UID must be 4 or 7 hex bytes. Got %d", uidlen);
        return PM3_EINVARG;
    }

    uint8_t tracedata[FURUI_MAX_TRACES][18];

    // Super card FURUI
    if (is_furui) {

        // no reset on super card FURUI
        if (uidlen || reset_card) {
            PrintAndLogEx(FAILED, "Not supported on this card");
            return PM3_ENOTIMPL;
        }

        // read 8 traces
        uint8_t i;
        for (i = 0; i < FURUI_MAX_TRACES; i++) {

            uint8_t data[] = {0xAA, 0xA8, 0x00, i};
            uint32_t flags = ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_RATS;
            clearCommandBuffer();
            SendIso14aReader(flags, data, sizeof(data));
            // CONNECT + RAW, so the device answers twice: select first, then the raw exchange
            if (WaitForIso14aReply(NULL, 1500, NULL, NULL) == false) {
                break;
            }

            PacketResponseNG resp;
            uint16_t len = 0;
            if (WaitForIso14aReply(&resp, 1500, &len, NULL) == false) {
                break;
            }

            len &= 0xFFFF;
            if (len != 20) {
                break; // Not trace data
            }

            PrintAndLogEx(DEBUG, ">>> %s", sprint_hex_inrow(resp.data.asBytes, len));
            memcpy(&tracedata[i], resp.data.asBytes, len - 2);
        }

        return mfc_furui_recovery(i, tracedata);
    }

#define SUPER_MAX_TRACES    7

    // read 7 traces from super card generation 1,2
    uint8_t i = 0;
    for (i = 0; i < SUPER_MAX_TRACES; i++) {

        uint8_t data[] = {0x30, i};
        uint32_t flags = ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_RATS;
        clearCommandBuffer();
        SendIso14aReader(flags, data, sizeof(data));
        // CONNECT + RAW, so the device answers twice: select first, then the raw exchange
        if (WaitForIso14aReply(NULL, 1500, NULL, NULL) == false) {
            break;
        }

        PacketResponseNG resp;
        uint16_t len = 0;
        if (WaitForIso14aReply(&resp, 1500, &len, NULL) == false) {
            break;
        }

        len &= 0xFFFF;
        if (len != 18) {
            break; // Not trace data
        }

        PrintAndLogEx(DEBUG, ">>> %s", sprint_hex_inrow(resp.data.asBytes, len));
        memcpy(&tracedata[i], resp.data.asBytes, len - 2);
    }

    // Super card generation 2
    if (i == SUPER_MAX_TRACES) {

        // no reset on super card generation 2.
        if (reset_card) {
            PrintAndLogEx(FAILED, "Not supported on this card");
            return PM3_ENOTIMPL;
        }

        // change UID on a super card generation 2
        if (uidlen) {
            return mfc_supercard_gen2_set_uid(uid, uidlen);
        }

        // recover key from collected traces
        return mfc_supercard_gen2_recovery(i, tracedata);
    }

    // Super card generation 1

    // Commands:
    // a0 - set UID
    // b0 - read traces
    // c0 - clear card
    bool activate_field = true;
    bool keep_field_on = true;

    // change UID on a super card generation 1
    if (uidlen) {

        // generation 1 is 4 byte UID only
        if (uidlen != 4) {
            PrintAndLogEx(FAILED, "Super card generation 1 UID must be 4 hex bytes");
            return PM3_EINVARG;
        }

        keep_field_on = false;
        uint8_t response[6];
        int resplen = 0;

        // --------------- CHANGE UID ----------------
        uint8_t aCHANGE[] = {0x00, 0xa6, 0xa0, 0x00, 0x05, 0xff, 0xff, 0xff, 0xff, 0x00};
        memcpy(aCHANGE + 5, uid, uidlen);
        res = ExchangeAPDU14a(
                  aCHANGE, sizeof(aCHANGE),
                  activate_field,
                  keep_field_on,
                  response, sizeof(response),
                  &resplen
              );

        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Super card UID change [ " _RED_("fail") " ]");
            DropField();
            return res;
        }

        PrintAndLogEx(SUCCESS, "Super card UID change ( " _GREEN_("ok") " )");
        return PM3_SUCCESS;
    }

    // reset a super card generation 1
    if (reset_card) {
        keep_field_on = false;
        uint8_t response[6];
        int resplen = 0;

        // --------------- RESET CARD ----------------
        uint8_t aRESET[] = {0x00, 0xa6, 0xc0, 0x00};
        res = ExchangeAPDU14a(
                  aRESET, sizeof(aRESET),
                  activate_field,
                  keep_field_on,
                  response, sizeof(response),
                  &resplen
              );

        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Super card reset [ " _RED_("fail") " ]");
            DropField();
            return res;
        }
        PrintAndLogEx(SUCCESS, "Super card reset ( " _GREEN_("ok") " )");
        return PM3_SUCCESS;
    }

    uint8_t responseA[22];
    uint8_t responseB[22];
    int respAlen = 0;
    int respBlen = 0;

    // --------------- First ----------------
    uint8_t aFIRST[] = {0x00, 0xa6, 0xb0, 0x00, 0x10};
    res = ExchangeAPDU14a(aFIRST, sizeof(aFIRST), activate_field, keep_field_on, responseA, sizeof(responseA), &respAlen);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    // --------------- Second ----------------
    activate_field = false;
    keep_field_on = false;

    uint8_t aSECOND[] = {0x00, 0xa6, 0xb0, 0x01, 0x10};
    res = ExchangeAPDU14a(aSECOND, sizeof(aSECOND), activate_field, keep_field_on, responseB, sizeof(responseB), &respBlen);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t outA[16] = {0};
    uint8_t outB[16] = {0};

    uint8_t key[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    for (i = 0; i < 16; i += 8) {
        des_decrypt(outA + i, responseA + i, key);
        des_decrypt(outB + i, responseB + i, key);
    }

    PrintAndLogEx(DEBUG, " in : %s", sprint_hex_inrow(responseA, respAlen));
    PrintAndLogEx(DEBUG, "out : %s", sprint_hex_inrow(outA, sizeof(outA)));
    PrintAndLogEx(DEBUG, " in : %s", sprint_hex_inrow(responseB, respAlen));
    PrintAndLogEx(DEBUG, "out : %s", sprint_hex_inrow(outB, sizeof(outB)));

    if (memcmp(outA, "\x01\x01\x01\x01\x01\x01\x01\x01", 8) == 0) {
        PrintAndLogEx(INFO, "No trace recorded");
        return PM3_SUCCESS;
    }

    // second trace?
    if (memcmp(outB, "\x01\x01\x01\x01\x01\x01\x01\x01", 8) == 0) {
        PrintAndLogEx(INFO, "Only one trace recorded");
        return PM3_SUCCESS;
    }

    nonces_t data;

    // first
    uint16_t NT0 = (outA[6] << 8) | outA[7];
    data.cuid = bytes_to_num(outA, 4);
    data.nonce = prng_successor(NT0, 31);
    data.nr = bytes_to_num(outA + 8, 4);
    data.ar = bytes_to_num(outA + 12, 4);
    data.at = 0;

    // second
    NT0 = (outB[6] << 8) | outB[7];
    data.nonce2 = prng_successor(NT0, 31);
    data.nr2 = bytes_to_num(outB + 8, 4);
    data.ar2 = bytes_to_num(outB + 12, 4);
    data.sector = mfSectorNum(outA[5]);
    data.keytype = outA[4];
    data.state = FIRST;

    PrintAndLogEx(DEBUG, "A Sector %02x", data.sector);
    PrintAndLogEx(DEBUG, "A NT  %08x", data.nonce);
    PrintAndLogEx(DEBUG, "A NR  %08x", data.nr);
    PrintAndLogEx(DEBUG, "A AR  %08x", data.ar);
    PrintAndLogEx(DEBUG, "");
    PrintAndLogEx(DEBUG, "B NT  %08x", data.nonce2);
    PrintAndLogEx(DEBUG, "B NR  %08x", data.nr2);
    PrintAndLogEx(DEBUG, "B AR  %08x", data.ar2);

    uint64_t key64 = -1;
    if (mfkey32_moebius(&data, &key64)) {
        PrintAndLogEx(SUCCESS, "UID: %s Sector %02x key %c [ " _GREEN_("%012" PRIX64) " ]",
                      sprint_hex_inrow(outA, 4),
                      data.sector,
                      (data.keytype == 0x60) ? 'A' : 'B',
                      key64
                     );
    } else {
        PrintAndLogEx(FAILED, "failed to recover any key");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AMfWipe(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf wipe",
                  "Wipe card to zeros and default keys/acc. This command takes a key file to wipe card\n"
                  "Will use UID from card to generate keyfile name if not specified.\n"
                  "New A/B keys.....  FF FF FF FF FF FF\n"
                  "New acc rights...  FF 07 80\n"
                  "New GPB..........  69",
                  "hf mf wipe                --> reads card uid to generate file name\n"
                  "hf mf wipe --gen2         --> force write to S0, B0 manufacture block\n"
                  "hf mf wipe -f mykey.bin   --> use mykey.bin\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f",  "file", "<fn>", "key filename"),
        arg_lit0(NULL, "gen2", "force write to Sector 0, block 0  ( GEN2 )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int keyfnlen = 0;
    char keyFilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)keyFilename, FILE_PATH_SIZE, &keyfnlen);

    bool gen2 = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    char *fptr;
    if (keyfnlen == 0) {
        fptr = GenerateFilename("hf-mf-", "-key.bin");
        if (fptr == NULL) {
            return PM3_ESOFT;
        }
        strncpy(keyFilename, fptr, sizeof(keyFilename) - 1);
        free(fptr);
    }

    uint8_t *keys;
    size_t keyslen = 0;
    if (loadFile_safeEx(keyFilename, ".bin", (void **)&keys, (size_t *)&keyslen, false) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "failed to load key file");
        return PM3_ESOFT;
    }

    uint8_t keyA[MIFARE_4K_MAXSECTOR * MIFARE_KEY_SIZE];
    uint8_t keyB[MIFARE_4K_MAXSECTOR * MIFARE_KEY_SIZE];
    uint8_t num_sectors = 0;

    uint8_t mf[MFBLOCK_SIZE];
    switch (keyslen) {
        case (MIFARE_MINI_MAX_KEY_SIZE): {
            PrintAndLogEx(INFO, "Loaded keys matching MIFARE Classic Mini 320b");
            memcpy(keyA, keys, (MIFARE_MINI_MAXSECTOR * MIFARE_KEY_SIZE));
            memcpy(keyB, keys + (MIFARE_MINI_MAXSECTOR * MIFARE_KEY_SIZE), (MIFARE_MINI_MAXSECTOR * MIFARE_KEY_SIZE));
            num_sectors = NumOfSectors('0');
            memcpy(mf, "\x11\x22\x33\x44\x44\x09\x04\x00\x62\x63\x64\x65\x66\x67\x68\x69", MFBLOCK_SIZE);
            break;
        }
        case (MIFARE_1K_EV1_MAX_KEY_SIZE): {
            PrintAndLogEx(INFO, "Loaded keys matching MIFARE Classic 1K Ev1");
            memcpy(keyA, keys, (MIFARE_1K_EV1_MAXSECTOR * MIFARE_KEY_SIZE));
            memcpy(keyB, keys + (MIFARE_1K_EV1_MAXSECTOR * MIFARE_KEY_SIZE), (MIFARE_1K_EV1_MAXSECTOR * MIFARE_KEY_SIZE));
            num_sectors = NumOfSectors('1');
            memcpy(mf, "\x11\x22\x33\x44\x44\x08\x04\x00\x62\x63\x64\x65\x66\x67\x68\x69", MFBLOCK_SIZE);
            break;
        }
        case (MIFARE_1K_MAX_KEY_SIZE): {
            PrintAndLogEx(INFO, "Loaded keys matching MIFARE Classic 1K");
            memcpy(keyA, keys, (MIFARE_1K_MAXSECTOR * MIFARE_KEY_SIZE));
            memcpy(keyB, keys + (MIFARE_1K_MAXSECTOR * MIFARE_KEY_SIZE), (MIFARE_1K_MAXSECTOR * MIFARE_KEY_SIZE));
            num_sectors = NumOfSectors('1');

            memcpy(mf, "\x11\x22\x33\x44\x44\x08\x04\x00\x62\x63\x64\x65\x66\x67\x68\x69", MFBLOCK_SIZE);
            break;
        }
        case (MIFARE_4K_MAX_KEY_SIZE): {
            PrintAndLogEx(INFO, "Loaded keys matching MIFARE Classic 4K");
            memcpy(keyA, keys, (MIFARE_4K_MAXSECTOR * MIFARE_KEY_SIZE));
            memcpy(keyB, keys + (MIFARE_4K_MAXSECTOR * MIFARE_KEY_SIZE), (MIFARE_4K_MAXSECTOR * MIFARE_KEY_SIZE));
            num_sectors = NumOfSectors('4');
            memcpy(mf, "\x11\x22\x33\x44\x44\x18\x02\x00\x62\x63\x64\x65\x66\x67\x68\x69", MFBLOCK_SIZE);
            break;
        }
        default: {
            PrintAndLogEx(INFO, "wrong key file size.  got %zu", keyslen);
            goto out;
        }
    }

    if (gen2) {
        PrintAndLogEx(INFO, "Forcing overwrite of sector 0 / block 0 ");
    } else {
        PrintAndLogEx(INFO, "Skipping sector 0 / block 0");
    }

    PrintAndLogEx(NORMAL, "");

    uint8_t zeros[MFBLOCK_SIZE] = {0};
    memset(zeros, 0x00, sizeof(zeros));
    uint8_t st[MFBLOCK_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    PrintAndLogEx(INFO, " blk | ");
    PrintAndLogEx(INFO, "-----+------------------------------------------------------------");
    // time to wipe card
    for (uint8_t s = 0; s < num_sectors; s++) {

        for (uint8_t b = 0; b < mfNumBlocksPerSector(s); b++) {

            if (kbd_enter_pressed()) {
                PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
                goto out;
            }

            // Skip write to manufacture block if not enforced
            if (s == 0 && b == 0 && gen2 == false) {
                continue;
            }

            uint8_t data[26];
            memset(data, 0, sizeof(data));
            if (mfIsSectorTrailerBasedOnBlocks(s, b)) {
                memcpy(data + 10, st, sizeof(st));
            } else {
                memcpy(data + 10, zeros, sizeof(zeros));
            }

            // add correct manufacture block if UID Gen2
            if (s == 0 && b == 0 && gen2) {
                memcpy(data + 10, mf, sizeof(mf));
            }

            // try both A/B keys, start with B key first
            for (int8_t kt = MF_KEY_B; kt > -1; kt--) {

                if (kt == MF_KEY_A) {
                    memcpy(data, keyA + (s * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
                } else {
                    memcpy(data, keyB + (s * MIFARE_KEY_SIZE), MIFARE_KEY_SIZE);
                }

                PrintAndLogEx(INFO, " %3d | %s" NOLF, mfFirstBlockOfSector(s) + b, sprint_hex(data + 10, MFBLOCK_SIZE));
                clearCommandBuffer();
                mf_writeblock_ex_t payload = {
                    .wakeup = MF_WAKE_WUPA,
                    .auth_cmd = MIFARE_AUTH_KEYA + (kt & 0xF),
                    .write_cmd = ISO14443A_CMD_WRITEBLOCK,
                    .block_no = mfFirstBlockOfSector(s) + b,
                };
                memcpy(payload.key, data, MIFARE_KEY_SIZE);
                memcpy(payload.block_data, data + 10, MFBLOCK_SIZE);

                SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));
                PacketResponseNG resp;
                if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500)) {
                    int8_t isOK = resp.status;
                    if (isOK == PM3_SUCCESS) {
                        PrintAndLogEx(NORMAL, "- key %c ( " _GREEN_("ok") " )", (kt == MF_KEY_A) ? 'A' : 'B');
                        break;
                    } else {
                        PrintAndLogEx(NORMAL, "- key %c ( " _RED_("fail") " )", (kt == MF_KEY_A) ? 'A' : 'B');
                    }
                } else {
                    PrintAndLogEx(WARNING, "command execution time out");
                }
            }
        }
    }

    PrintAndLogEx(INFO, "-----+------------------------------------------------------------");
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "Done!");
out:
    free(keys);
    return PM3_SUCCESS;
}

static int CmdHF14AMfView(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf view",
                  "Print a MIFARE Classic dump file ( bin/eml/json )",
                  "hf mf view -f hf-mf-01020304-dump.bin\n"
                  "hf mf view --selftest"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "sk", "Save extracted keys to binary file"),
        arg_lit0(NULL, "selftest", "Run the dump parsers self tests and exit"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE];
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    bool save_keys = arg_get_lit(ctx, 3);
    bool selftest = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    if (selftest) {
        int res = vigik_selftest();
        if (res != PM3_SUCCESS) {
            return res;
        }
        res = hexact_selftest();
        if (res != PM3_SUCCESS) {
            return res;
        }
        res = rkf_selftest();
        if (res != PM3_SUCCESS) {
            return res;
        }
        return transit_mfc_selftest();
    }

    if (fnlen == 0) {
        PrintAndLogEx(ERR, "Specify a filename with `-f` or run `--selftest`");
        return PM3_EINVARG;
    }

    // read dump file
    uint8_t *dump = NULL;
    size_t bytes_read = 0;
    int res = pm3_load_dump(filename, (void **)&dump, &bytes_read, MIFARE_4K_MAX_BYTES);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint16_t block_cnt = MIN(MIFARE_1K_MAXBLOCK, (bytes_read / MFBLOCK_SIZE));
    if (bytes_read == MIFARE_MINI_MAX_BYTES) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
    } else if (bytes_read == MIFARE_1K_EV1_MAX_BYTES) {
        block_cnt = MIFARE_1K_EV1_MAXBLOCK;
    } else if (bytes_read == MIFARE_2K_MAX_BYTES) {
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (bytes_read == MIFARE_4K_MAX_BYTES) {
        block_cnt = MIFARE_4K_MAXBLOCK;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "File size %zu bytes, file blocks %d ( 0x%x )", bytes_read, block_cnt, block_cnt);
    }

    res = mf_view_dump(dump, bytes_read, block_cnt, verbose, save_keys);
    free(dump);
    return res;
}

static int parse_gtu_cfg(uint8_t *d, size_t n) {

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "---------- " _CYAN_("GTU Gen4 Configuration") " -------------------------------------");
    if (n != 30 && n != 32 && n != 31) {
        PrintAndLogEx(INFO, "%s", sprint_hex_inrow(d, n));
        PrintAndLogEx(INFO, "%zu bytes", n);
        PrintAndLogEx(WARNING, "Unknown config format");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, _YELLOW_("%s"), sprint_hex_inrow(d, n));
    PrintAndLogEx(INFO, "%zu bytes", n);
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, _CYAN_("Config 1 - UID & modes"));
    PrintAndLogEx(INFO, "%s", sprint_hex_inrow(d, 8));
    PrintAndLogEx(INFO, "%02X.............. " NOLF, d[0]);
    bool is_ul_enabled = (d[0] == 1);
    switch (d[0]) {
        case 0x00: {
            PrintAndLogEx(NORMAL, "MIFARE Classic mode");
            break;
        }
        case 0x01: {
            PrintAndLogEx(NORMAL, "MIFARE Ultralight/NTAG mode");
            break;
        }
        default: {
            PrintAndLogEx(NORMAL, _RED_("unknown"));
            break;
        }
    }

    PrintAndLogEx(INFO, "..%02X............ UID " NOLF, d[1]);

    switch (d[1]) {
        case 0x00:
            PrintAndLogEx(NORMAL, _GREEN_("4") " byte");
            break;
        case 0x01:
            PrintAndLogEx(NORMAL, _GREEN_("7") " byte");
            break;
        case 0x02:
            PrintAndLogEx(NORMAL, _GREEN_("10") " byte");
            break;
        default:
            PrintAndLogEx(NORMAL, _RED_("unknown"));
            break;
    }

    PrintAndLogEx(INFO, "...." _YELLOW_("%s") ".... " _YELLOW_("Password"), sprint_hex_inrow(&d[2], 4));
    PrintAndLogEx(INFO, "............%02X.. GTU mode " NOLF, d[6]);
    switch (d[6]) {
        case 0x00:
            PrintAndLogEx(NORMAL, _GREEN_("pre-write") " - shadow data can be written");
            break;
        case 0x01:
            PrintAndLogEx(NORMAL, _GREEN_("restore mode"));
            break;
        case 0x02:
            PrintAndLogEx(NORMAL, "disabled");
            break;
        case 0x03:
            PrintAndLogEx(NORMAL, "disabled, high speed R/W mode for Ultralight ?");
            break;
        default:
            PrintAndLogEx(NORMAL, _RED_("unknown"));
            break;
    }

    uint8_t atslen = d[7];
    if (atslen == 0) {
        PrintAndLogEx(INFO, "..............%02X ATS length %u bytes ( %s )", d[7], atslen, _YELLOW_("zero"));
    } else if (atslen <= 16) {
        PrintAndLogEx(INFO, "..............%02X ATS length %u bytes ( %s )", d[7], atslen, _GREEN_("ok"));
    } else {
        PrintAndLogEx(INFO, "..............%02X ATS length %u bytes ( %s )", d[7], atslen, _RED_("fail"));
        atslen = 0;
    }

    PrintAndLogEx(INFO, "");

    // ATS seems to have 16 bytes reserved
    PrintAndLogEx(INFO, _CYAN_("Config 2 - ATS"));
    PrintAndLogEx(INFO, "%s", sprint_hex_inrow(d + 8, 16));
    if ((atslen > 0) && (atslen <= 16)) {
        PrintAndLogEx(INFO, "%s.............. ATS ( %d bytes )", sprint_hex_inrow(&d[8], d[7]), d[7]);
        PrintAndLogEx(INFO, "..................%s Reserved for ATS", sprint_hex_inrow(d + 8 + d[7], 16 - d[7]));
    } else {
        PrintAndLogEx(INFO, "%s.............. %u Reserved for ATS", sprint_hex_inrow(&d[8], 16), 16);
    }

    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, _CYAN_("Config 3 - Limits"));
    PrintAndLogEx(INFO, "%s", sprint_hex_inrow(d + 24, (n - 24)));
    PrintAndLogEx(INFO, "%02X%02X............ ATQA", d[24], d[25]);
    PrintAndLogEx(INFO, "....%02X.......... SAK", d[26]);
    PrintAndLogEx(INFO, "......%02X........ " NOLF, d[27]);
    switch (d[27]) {
        case 0x00:
            PrintAndLogEx(NORMAL, "%s", (is_ul_enabled) ? _GREEN_("Ultralight EV1")  : "Ultralight Ev1");
            break;
        case 0x01:
            PrintAndLogEx(NORMAL, "%s", (is_ul_enabled) ? _GREEN_("NTAG")  : "NTAG");
            break;
        case 0x02:
            PrintAndLogEx(NORMAL, "%s", (is_ul_enabled) ? _GREEN_("Ultralight C")  : "Ultralight C");
            break;
        case 0x03:
            PrintAndLogEx(NORMAL, "%s", (is_ul_enabled) ? _GREEN_("Ultralight")  : "Ultralight");
            break;
        default:
            PrintAndLogEx(NORMAL, _RED_("unknown"));
            break;
    }

    PrintAndLogEx(INFO, "........%02X...... Max R/W sectors", d[28]);
    PrintAndLogEx(INFO, "..........%02X.... " NOLF, d[29]);
    switch (d[29]) {
        case 0x00:
            PrintAndLogEx(NORMAL, _GREEN_("CUID enabled"));
            break;
        case 0x01:
            PrintAndLogEx(NORMAL, "CUID disabled");
            break;
        case 0x02:
            PrintAndLogEx(NORMAL, "Default value. Same behaviour as 00?");
            break;
        default:
            PrintAndLogEx(NORMAL, _RED_("unknown"));
            break;
    }
    PrintAndLogEx(INFO, "............%s unknown", sprint_hex_inrow(d + 30, n - 30));
    PrintAndLogEx(INFO, "");
    return PM3_SUCCESS;
}

// info about Gen4 GTU card
static int CmdHF14AGen4Info(const char *cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ginfo",
                  "Read info about magic gen4 GTU card.",
                  "hf mf ginfo                  --> get info with default password 00000000\n"
                  "hf mf ginfo --pwd 01020304   --> get info with password\n"
                  "hf mf ginfo -d 00000000000002090978009102BDAC19131011121314151604001800FF0002FD -v --> decode config block"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_str0("p", "pwd", "<hex>", "password 4 bytes"),
        arg_str0("d", "data", "<hex>", "config bytes 31 or 32 bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 2, pwd, &pwd_len);

    int dlen = 0;
    uint8_t data[32] = {0};
    CLIGetHexWithReturn(ctx, 3, data, &dlen);
    CLIParserFree(ctx);

    if (pwd_len != 0 && pwd_len != 4) {
        PrintAndLogEx(FAILED, "Password must be 4 bytes length, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    uint8_t resp[40] = {0};
    size_t resplen = 0;
    int res = 0;
    char new_umc_version = '?'; // Try and account for future revisions of the 06a0 being flagged

    if (dlen == 0) {
        if (IfPm3Iso14443a()) {

            res = mfG4GetConfig(pwd, resp, &resplen, verbose);
            if (res != PM3_SUCCESS || resplen == 0) {
                if (res == PM3_ETIMEOUT) {
                    PrintAndLogEx(ERR, "No card in the field or card command timeout.");
                } else {
                    PrintAndLogEx(ERR, "Error get config. Maybe not a Gen4 card?. error=%d rlen=%zu", res, resplen);
                }
                return PM3_ESOFT;
            }
        } else {
            PrintAndLogEx(ERR, "Offline mode, please provide data");
            return PM3_ESOFT;
        }

    } else if (dlen != 32 && dlen != 31) {
        PrintAndLogEx(FAILED, "Data must be 32 or 31 bytes length, got " _YELLOW_("%u"), dlen);
        return PM3_EINVARG;
    } else {
        memcpy(resp, data, dlen);
        resplen = dlen;
    }

    // Which version? This is for the 06a0
    if (resplen == 32 && (unsigned char)resp[resplen - 2] + (unsigned char)resp[resplen - 1] == 0xFF) {
        // The 06a0 v1 has a 32 byte config where the last two sum to 0xFF
        new_umc_version = '1';
    } else if (resplen == 31) {
        // The 06a0 v2 has a 31 byte config
        new_umc_version = '2';
    }

    parse_gtu_cfg(resp, resplen);
    if (IfPm3Iso14443a() == false) {
        return PM3_SUCCESS;
    }

    uint8_t uid_len = resp[1];

    res = mfG4GetFactoryTest(pwd, resp, &resplen, false);
    if (res == PM3_SUCCESS && resplen >= 2) {

        PrintAndLogEx(INFO, "");
        PrintAndLogEx(INFO, _CYAN_("Factory test"));
        if (verbose) {
            PrintAndLogEx(INFO, "Raw......... %s", sprint_hex_inrow(resp, resplen));
        }

        if (memcmp(resp + resplen - 2, "\x66\x66", 2) == 0) {
            PrintAndLogEx(INFO, "Card type... Generic ( %02X%02X )", resp[resplen - 2], resp[resplen - 1]);

        } else if (memcmp(resp + resplen - 2, "\x02\xAA", 2) == 0) {
            PrintAndLogEx(INFO, "Card type... " _RED_("Limited functionality") " ( " _RED_("%02X%02X") " )", resp[resplen - 2], resp[resplen - 1]);

        } else if (memcmp(resp + resplen - 2, "\x03\xA0", 2) == 0) {
            PrintAndLogEx(INFO, "Card type... Old card version ( %02X%02X )", resp[resplen - 2], resp[resplen - 1]);

        } else if (memcmp(resp + resplen - 2, "\x06\xA0", 2) == 0) {

            PrintAndLogEx(INFO, "Card type... " _GREEN_("New card version") " ( " _GREEN_("%02X%02X v%c") " )", resp[resplen - 2], resp[resplen - 1], new_umc_version);

        } else {
            PrintAndLogEx(INFO, "Card type... " _RED_("unknown") " ( " _RED_("%02X%02X") " )", resp[resplen - 2], resp[resplen - 1]);
        }
    }

    // read block 0
    res = mfG4GetBlock(pwd, 0, resp, MAGIC_INIT | MAGIC_OFF);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "");
        PrintAndLogEx(INFO, _CYAN_("Block 0 test"));
        PrintAndLogEx(INFO, "Block 0..... %s", sprint_hex_inrow(resp, 16));

        switch (uid_len) {
            case 0x00:
                PrintAndLogEx(INFO, "UID [4]..... %s", sprint_hex_inrow(resp, 4));
                break;
            case 0x01:
                PrintAndLogEx(INFO, "UID [7]..... %s", sprint_hex_inrow(resp, 7));
                break;
            case 0x02:
                PrintAndLogEx(INFO, "UID [10..... %s", sprint_hex_inrow(resp, 10));
                break;
            default:
                break;
        }
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

// Read block from Gen4 GTU card
static int CmdHF14AGen4GetBlk(const char *cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf ggetblk",
                  "Get block data from magic gen4 GTU card.",
                  "hf mf ggetblk --blk 0      --> get block 0 ( manufacturer )\n"
                  "hf mf ggetblk --blk 3 -v   --> get block 3, decode sector trailer\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("b",  "blk", "<dec>", "block number"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_str0("p", "pwd", "<hex>", "password 4bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, cmd, argtable, false);
    int b = arg_get_int_def(ctx, 1, 0);
    bool verbose = arg_get_lit(ctx, 2);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 3, pwd, &pwd_len);
    CLIParserFree(ctx);

    //validate args
    if (mfc_valid_blockno(b) == false) {
        return PM3_EINVARG;
    }

    if (pwd_len != 4 && pwd_len != 0) {
        PrintAndLogEx(FAILED, "Must specify 4 bytes, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    uint8_t blockno = (uint8_t)b;
    uint8_t data[16] = {0};

    PrintAndLogEx(NORMAL, "Block: %x", blockno) ;

    int res = mfG4GetBlock(pwd, blockno, data, MAGIC_INIT | MAGIC_OFF);
    if (res) {
        PrintAndLogEx(ERR, "Can't read block. error=%d", res);
        return PM3_ESOFT;
    }

    uint8_t sector = mfSectorNum(blockno);
    mf_print_sector_hdr(sector);
    mf_print_block_one(blockno, data, verbose);

    if (verbose) {
        decode_print_st(blockno, data);
    } else {
        PrintAndLogEx(NORMAL, "");
    }

    return PM3_SUCCESS;
}

// Load dump to Gen4 GTU card
static int CmdHF14AGen4Load(const char *cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gload",
                  "Load magic gen4 gtu card with data from ( bin/eml/json ) dump file\n"
                  "or from emulator memory.",
                  "hf mf gload --emu\n"
                  "hf mf gload -f hf-mf-01020304.eml\n"
                  "hf mf gload -p AABBCCDD --4k -v -f hf-mf-01020304-dump.bin\n"
                  "\n"
                  "Card must be configured beforehand with `script run hf_mf_ultimatecard`.\n"
                  "Blocks are 16 bytes long."
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "1k+",  "MIFARE Classic Ev1 1k / S50"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("p", "pwd", "<hex>", "password 4bytes"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "emu", "from emulator memory"),
        arg_int0(NULL, "start", "<dec>", "index of block to start writing ( def 0 )"),
        arg_int0(NULL, "end", "<dec>", "index of block to end writing ( default last block )"),
        arg_param_end
    };

    CLIExecWithReturn(ctx, cmd, argtable, false);
    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m1ev1 = arg_get_lit(ctx, 3);
    bool m2 = arg_get_lit(ctx, 4);
    bool m4 = arg_get_lit(ctx, 5);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 6, pwd, &pwd_len);

    bool verbose = arg_get_lit(ctx, 7);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 8), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool fill_from_emulator = arg_get_lit(ctx, 9);

    int start = arg_get_int_def(ctx, 10, 0);
    int end = arg_get_int_def(ctx, 11, -1);

    CLIParserFree(ctx);

    // validations
    if (pwd_len != 4 && pwd_len != 0) {
        PrintAndLogEx(FAILED, "Must specify 4 bytes, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    if ((m0 + m1 + m2 + m4 + m1ev1) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4 + m1ev1) == 0) {
        m1 = true;
    }

    char s[8];
    memset(s, 0, sizeof(s));
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
        strncpy(s, "Mini", 5);
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
        strncpy(s, "1K", 3);
    } else if (m1ev1) {
        block_cnt = MIFARE_1K_EV1_MAXBLOCK;
        strncpy(s, "1K Ev1", 7);
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
        strncpy(s, "2K", 3);
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
        strncpy(s, "4K", 3);
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    if (fill_from_emulator && (fnlen != 0)) {
        PrintAndLogEx(WARNING, "Please specify file or emulator memory, but not both");
        return PM3_EINVARG;
    }

    if (!fill_from_emulator && (fnlen == 0)) {
        PrintAndLogEx(WARNING, "Please specify file or emulator memory");
        return PM3_EINVARG;
    }

    if (end == -1) {
        end = block_cnt - 1;
    }

    if (start < 0 || end < 0) {
        PrintAndLogEx(WARNING, "start and end must be positive integers");
        return PM3_EINVARG ;
    }

    if (start > end) {
        PrintAndLogEx(WARNING, "start cannot be more than end");
        return PM3_EINVARG ;
    }

    if (start >= block_cnt) {
        PrintAndLogEx(WARNING, "Last block for Mifare %s is %d. Start is too high.", s, block_cnt - 1) ;
        return PM3_EINVARG ;
    }

    if (end >= block_cnt) {
        PrintAndLogEx(WARNING, "Last block for Mifare %s is %d. End is too high.", s, block_cnt - 1) ;
        return PM3_EINVARG ;
    }

    uint8_t *data = NULL;
    size_t bytes_read = 0;

    if (fill_from_emulator) {
        data = calloc(block_cnt * MFBLOCK_SIZE, sizeof(uint8_t));
        if (data == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            return PM3_EMALLOC;
        }

        PrintAndLogEx(INFO, "downloading emulator memory");
        if (GetFromDevice(BIG_BUF_EML, data, block_cnt * MFBLOCK_SIZE, 0, NULL, 0, NULL, 2500, false) == false) {
            PrintAndLogEx(WARNING, "Fail, transfer from device time-out");
            free(data);
            return PM3_ETIMEOUT;
        }

    } else {
        // read from file
        int res = pm3_load_dump(filename, (void **)&data, &bytes_read, (MFBLOCK_SIZE * MIFARE_4K_MAXBLOCK));
        if (res != PM3_SUCCESS) {
            return res;
        }

        // check file size corresponds to card size.
        if (bytes_read != (block_cnt * MFBLOCK_SIZE))  {
            PrintAndLogEx(ERR, "File content error. Read %zu bytes, expected %i", bytes_read, block_cnt * MFBLOCK_SIZE);
            if (data != NULL) free(data);
            return PM3_EFILE;
        }
    }

    if (verbose) {
        if (fnlen == 0) {
            PrintAndLogEx(INFO, "Read %d blocks from emulator memory", block_cnt);
        }
    }

    PrintAndLogEx(INFO, "Copying to magic gen4 GTU MIFARE Classic " _GREEN_("%s"), s);
    PrintAndLogEx(INFO, "Block... %d - %d", start, end);

    // copy to card
    for (uint16_t blockno = start; blockno <= end; blockno++) {

        // 4k writes can be long, so we split status each 64 block boundary.
        if (blockno % 64 == 0 || blockno == start) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "" NOLF) ;
        }
        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);

        // write block
        uint8_t flags = 0 ;
        if (blockno == start) flags |= MAGIC_INIT ;
        if (blockno == end)   flags |= MAGIC_OFF ;

        int res = mfG4SetBlock(pwd, blockno, data + (blockno * MFBLOCK_SIZE), flags);
        if (res !=  PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Can't set magic card block: %d. error=%d", blockno, res);
            PrintAndLogEx(HINT, "Hint: Verify your card size and try again or try another tag position");
            free(data);
            return PM3_ESOFT;
        }
    }
    PrintAndLogEx(NORMAL, "\n");

    if (data != NULL) {
        free(data);
    }

    PrintAndLogEx(SUCCESS,
                  "Card loaded " _YELLOW_("%d") " blocks from %s"
                  , end - start + 1
                  , (fill_from_emulator ? "emulator memory" : "file")
                 );
    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

// Write block to Gen4 GTU card
static int CmdHF14AGen4SetBlk(const char *cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gsetblk",
                  "Set block data on a magic gen4 GTU card",
                  "hf mf gsetblk --blk 1 -d 000102030405060708090a0b0c0d0e0f"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("b", "blk", "<dec>", "block number"),
        arg_str0("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_str0("p", "pwd", "<hex>", "password 4bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, cmd, argtable, false);

    int b = arg_get_int_def(ctx, 1, -1);

    uint8_t data[MFBLOCK_SIZE] = {0x00};
    int datalen = 0;
    CLIGetHexWithReturn(ctx, 2, data, &datalen);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 3, pwd, &pwd_len);

    CLIParserFree(ctx);

    // validations
    if (pwd_len != 4 && pwd_len != 0) {
        PrintAndLogEx(FAILED, "Must specify 4 bytes, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    CLIParserFree(ctx);

    if (b < 0 ||  b >= MIFARE_4K_MAXBLOCK) {
        PrintAndLogEx(FAILED, "target block number out-of-range, got %i", b);
        return PM3_EINVARG;
    }

    if (datalen != MFBLOCK_SIZE) {
        PrintAndLogEx(FAILED, "expected 16 bytes data, got %i", datalen);
        return PM3_EINVARG;
    }

    // write block
    PrintAndLogEx(INFO, "Writing block number:%2d data:%s", b, sprint_hex_inrow(data, sizeof(data)));

    uint8_t blockno = (uint8_t)b;
    int res = mfG4SetBlock(pwd, blockno, data, MAGIC_INIT | MAGIC_OFF);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Can't write block. error=%d", res);
        return PM3_ESOFT;
    }

    return PM3_SUCCESS;
}

static int CmdHF14AGen4View(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gview",
                  "View `magic gen4 gtu` card memory",
                  "hf mf gview\n"
                  "hf mf gview --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("p", "pwd", "<hex>", "password 4bytes"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 5, pwd, &pwd_len);

    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    // validations
    if (pwd_len != 4 && pwd_len != 0) {
        PrintAndLogEx(FAILED, "Must specify 4 bytes, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    char s[6];
    memset(s, 0, sizeof(s));
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
        strncpy(s, "Mini", 5);
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
        strncpy(s, "1K", 3);
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
        strncpy(s, "2K", 3);
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
        strncpy(s, "4K", 3);
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }
    PrintAndLogEx(SUCCESS, "View magic gen4 GTU MIFARE Classic " _GREEN_("%s"), s);

    // reserve memory
    uint16_t bytes = block_cnt * MFBLOCK_SIZE;
    uint8_t *dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    for (uint16_t i = 0; i < block_cnt; i++) {

        uint8_t flags = 0 ;
        if (i == 0) {
            flags |= MAGIC_INIT;
        }

        if (i + 1 == block_cnt) {
            flags |= MAGIC_OFF;
        }

        int res = mfG4GetBlock(pwd, i, dump + (i * MFBLOCK_SIZE), flags);
        if (res !=  PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Can't get magic card block: %u. error=%d", i, res);
            PrintAndLogEx(HINT, "Hint: Verify your card size and try again or try another tag position");
            free(dump);
            return PM3_ESOFT;
        }

        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
        // 4k READs can be long, so we split status each 64 blocks.
        if (i % 64 == 0) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "" NOLF) ;
        }
    }

    PrintAndLogEx(NORMAL, "");
    mf_print_blocks(block_cnt, dump, verbose);

    if (verbose) {
        mf_print_keys(block_cnt, dump);
    }

    free(dump);
    return PM3_SUCCESS;
}

// save contents of Gent4 GTU card to file / emulator
static int CmdHF14AGen4Save(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gsave",
                  "Save `magic gen4 gtu` card memory to file ( bin/json )"
                  "or into emulator memory",
                  "hf mf gsave\n"
                  "hf mf gsave --4k\n"
                  "hf mf gsave -p DEADBEEF -f hf-mf-01020304.json"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "mini", "MIFARE Classic Mini / S20"),
        arg_lit0(NULL, "1k", "MIFARE Classic 1k / S50 ( def )"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("p", "pwd", "<hex>", "password 4 bytes"),
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "emu", "to emulator memory"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool m0 = arg_get_lit(ctx, 1);
    bool m1 = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 5, pwd, &pwd_len);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE];
    CLIParamStrToBuf(arg_get_str(ctx, 6), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    bool fill_emulator = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    // ICEMAN:  bug.  if device has been using ICLASS commands,
    // the device needs to load the HF fpga image. It takes about 130 ms on a RDV4.
    set_fpga_mode(FPGA_BITSTREAM_HF);

    // validations
    if (pwd_len != 4 && pwd_len != 0) {
        PrintAndLogEx(FAILED, "Must specify 4 bytes, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    if ((m0 + m1 + m2 + m4) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    } else if ((m0 + m1 + m2 + m4) == 0) {
        m1 = true;
    }

    char s[6];
    memset(s, 0, sizeof(s));
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (m0) {
        block_cnt = MIFARE_MINI_MAXBLOCK;
        strncpy(s, "Mini", 5);
    } else if (m1) {
        block_cnt = MIFARE_1K_MAXBLOCK;
        strncpy(s, "1K", 3);
    } else if (m2) {
        block_cnt = MIFARE_2K_MAXBLOCK;
        strncpy(s, "2K", 3);
    } else if (m4) {
        block_cnt = MIFARE_4K_MAXBLOCK;
        strncpy(s, "4K", 3);
    } else {
        PrintAndLogEx(WARNING, "Please specify a MIFARE Type");
        return PM3_EINVARG;
    }

    // Select card to get UID/UIDLEN information
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_9410 = 0;
    if (WaitForIso14aReply(&resp, 1500, NULL, &sel_9410) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        return PM3_ETIMEOUT;
    }

    /*
        0: couldn't read
        1: OK, with ATS
        2: OK, no ATS
        3: proprietary Anticollision
    */
    uint64_t select_status = sel_9410;
    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return PM3_SUCCESS;
    }

    // store card info
    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    // reserve memory
    uint16_t bytes = block_cnt * MFBLOCK_SIZE;
    uint8_t *dump = calloc(bytes, sizeof(uint8_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    PrintAndLogEx(SUCCESS, "Dumping magic gen4 GTU MIFARE Classic " _GREEN_("%s") " card memory", s);
    PrintAndLogEx(INFO, "." NOLF);

    for (uint16_t i = 0; i < block_cnt; i++) {
        uint8_t flags = 0 ;
        if (i == 0) {
            flags |= MAGIC_INIT;
        }
        if (i + 1 == block_cnt) {
            flags |= MAGIC_OFF;
        }

        int res = mfG4GetBlock(pwd, i, dump + (i * MFBLOCK_SIZE), flags);
        if (res !=  PM3_SUCCESS) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(WARNING, "Can't get magic card block: %u. error=%d", i, res);
            PrintAndLogEx(HINT, "Hint: Verify your card size and try again or try another tag position");
            free(dump);
            return PM3_ESOFT;
        }


        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
        // 4k READs can be long, so we split status each 64 blocks.
        if (((i % 64) == 0) && (i != 0)) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "" NOLF) ;
        }
    }

    PrintAndLogEx(NORMAL, "");

    if (fill_emulator) {
        PrintAndLogEx(INFO, "uploading to emulator memory");
        PrintAndLogEx(INFO, "." NOLF);
        // fast push mode
        g_conn.block_after_ACK = true;

        size_t offset = 0;
        int cnt = 0;
        uint16_t bytes_left = bytes ;

        // 12 is the size of the struct the fct mf_eml_set_mem_xt uses to transfer to device
        uint16_t max_avail_blocks = ((g_conn.max_cmd_data_size - 12) / MFBLOCK_SIZE) * MFBLOCK_SIZE;

        while (bytes_left > 0 && cnt < block_cnt) {
            if (bytes_left == MFBLOCK_SIZE) {
                // Disable fast mode on last packet
                g_conn.block_after_ACK = false;
            }

            uint16_t chunk_size = MIN(max_avail_blocks, bytes_left);
            uint16_t blocks_to_send = chunk_size / MFBLOCK_SIZE;

            // the first packet zeroes the emulator memory, as in hf mf eload
            uint8_t flags = (cnt == 0) ? MFEMUL_MEMSET_CLEAR : 0;

            if (mf_eml_set_mem_xt(dump + offset, cnt, blocks_to_send, MFBLOCK_SIZE, flags) != PM3_SUCCESS) {
                PrintAndLogEx(FAILED, "Can't set emulator mem at block: %3d", cnt);
                free(dump);
                return PM3_ESOFT;
            }

            cnt += blocks_to_send;
            offset += chunk_size;
            bytes_left -= chunk_size;
            PrintAndLogEx(NORMAL, "." NOLF);
            fflush(stdout);
        }

        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, "uploaded " _YELLOW_("%d") " bytes to emulator memory", bytes);
    }

    // user supplied filename?
    if (fnlen < 1) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-mf-");
        FillFileNameByUID(fptr, card.uid, "-dump", card.uidlen);
    }

    pm3_save_mf_dump(filename, dump, bytes, jsfCardMemory);
    free(dump);
    return PM3_SUCCESS;
}

// change Gent4 GTU card access password
static int CmdHF14AGen4ChangePwd(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gchpwd",
                  "Change access password for Gen4 GTU card. WARNING! If you dont KNOW the password - you CAN'T access it!!!",
                  "hf mf gchpwd --pwd 00000000 --newpwd 01020304"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("p", "pwd", "<hex>", "password 4 bytes"),
        arg_str0("n", "newpwd", "<hex>", "new password 4 bytes"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int pwd_len = 0;
    uint8_t pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 1, pwd, &pwd_len);

    int new_pwd_len = 0;
    uint8_t new_pwd[4] = {0};
    CLIGetHexWithReturn(ctx, 2, new_pwd, &new_pwd_len);

    bool verbose = arg_get_lit(ctx, 3);

    CLIParserFree(ctx);

    if (pwd_len != 4) {
        PrintAndLogEx(FAILED, "Old password must be 4 bytes long, got " _YELLOW_("%u"), pwd_len);
        return PM3_EINVARG;
    }

    if (new_pwd_len != 4) {
        PrintAndLogEx(FAILED, "New password must be 4 bytes long, got " _YELLOW_("%u"), new_pwd_len);
        return PM3_EINVARG;
    }

    int res = mfG4ChangePassword(pwd, new_pwd, verbose);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Change password error");
        return res;
    }

    PrintAndLogEx(SUCCESS, "Change password ( " _GREEN_("ok") " )");
    return PM3_SUCCESS;
}

static void parse_gdm_cfg(const uint8_t *d) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "------------------- " _CYAN_("GDM Gen4 Configuration") " -----------------------------------------");
    PrintAndLogEx(SUCCESS,  _YELLOW_("%s"), sprint_hex_inrow(d, MFBLOCK_SIZE));
    PrintAndLogEx(SUCCESS,  _YELLOW_("%02X%02X") "............................ %s %s"
                  , d[0]
                  , d[1]
                  , (d[0] == 0x85 && d[1] == 0x00) ? "Magic wakeup disabled" : _GREEN_("Magic wakeup enabled")
                  , (d[0] == 0x85 && d[1] == 0x00) ? "" : ((d[0] == 0x7A && d[1] == 0xFF) ? _GREEN_("with GDM cfg block access") : _RED_(", no GDM cfg block access"))
                 );
    PrintAndLogEx(SUCCESS, "...." _YELLOW_("%02X") ".......................... Magic wakeup style " _YELLOW_("%s"), d[2], ((d[2] == 0x85) ? "GDM 20(7)/23" : "Gen1a 40(7)/43"));
    PrintAndLogEx(SUCCESS, "......" _YELLOW_("%02X%02X%02X") ".................... unknown", d[3], d[4], d[5]);
    PrintAndLogEx(SUCCESS, "............" _YELLOW_("%02X") ".................. %s", d[6], (d[6] == 0x5A) ? "Key B use blocked when readable by ACL" : "Key B use allowed when readable by ACL");
    PrintAndLogEx(SUCCESS, ".............." _YELLOW_("%02X") "................ %s", d[7], (d[7] == 0x5A) ? _GREEN_("CUID enabled") : "CUID Disabled");
    PrintAndLogEx(SUCCESS, "................" _YELLOW_("%02X") ".............. n/a", d[8]);

    const char *pers;
    switch (d[9]) {
        case 0x5A:
            pers = _YELLOW_("Unfused");
            break;
        case 0xC3:
            pers = _CYAN_("UIDFO, double size UID");
            break;
        case 0xA5:
            pers = _CYAN_("UIDF1, double size UID, optional usage of selection process shortcut");
            break;
        case 0x87:
            pers = _GREEN_("UIDF2, single size random ID");
            break;
        case 0x69:
            pers = _GREEN_("UIDF3, single size NUID");
            break;
        default:
            pers = "4B UID from Block 0";
            break;
    }
    PrintAndLogEx(SUCCESS, ".................." _YELLOW_("%02X") "............ MFC EV1 perso. " _YELLOW_("%s"), d[9], pers);
    PrintAndLogEx(SUCCESS, "...................." _YELLOW_("%02X") ".......... %s", d[10], (d[10] == 0x5A) ? _GREEN_("Shadow mode enabled") : "Shadow mode disabled");
    PrintAndLogEx(SUCCESS, "......................" _YELLOW_("%02X") "........ %s", d[11], (d[11] == 0x5A) ? _GREEN_("Magic auth enabled") : "Magic auth disabled");
    PrintAndLogEx(SUCCESS, "........................" _YELLOW_("%02X") "...... %s", d[12], (d[12] == 0x5A) ? _GREEN_("Static encrypted nonce enabled") : "Static encrypted nonce disabled");
    PrintAndLogEx(SUCCESS, ".........................." _YELLOW_("%02X") ".... %s", d[13], (d[13] == 0x5A) ? _GREEN_("MFC EV1 signature enabled") : "MFC EV1 signature disabled");
    PrintAndLogEx(SUCCESS, "............................" _YELLOW_("%02X") ".. n/a", d[14]);
    PrintAndLogEx(SUCCESS, ".............................." _YELLOW_("%02X") " SAK", d[15]);
    PrintAndLogEx(NORMAL, "");
}

static int CmdHF14AGen4_GDM_ParseCfg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmparsecfg",
                  "Parse configuration data on a GDM card",
                  "hf mf gdmparsecfg -d 850000000000000000005A5A00000008"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t block[MFBLOCK_SIZE] = {0x00};
    int blen = 0;
    CLIGetHexWithReturn(ctx, 1, block, &blen);
    CLIParserFree(ctx);

    if (blen != MFBLOCK_SIZE) {
        PrintAndLogEx(WARNING, "expected %u HEX bytes. got %i", MFBLOCK_SIZE, blen);
        return PM3_EINVARG;
    }

    parse_gdm_cfg(block);

    return PM3_SUCCESS;
}

// mifare signature keys (keys + ACL): 75CCB59C9BED/4B791BEA7BCC
// Use in gdmsethidblk and to restore it in gdmwipe / gdmsetsig.
static const uint8_t MF_SIGNATURE_KEYS[MFBLOCK_SIZE] = {
    0x75, 0xCC, 0xB5, 0x9C, 0x9B, 0xED, 0x70, 0xF0,
    0xF8, 0x69, 0x4B, 0x79, 0x1B, 0xEA, 0x7B, 0xCC
};

// Read the 16-byte GDM config block (0xE0). On success fills cfg[MFBLOCK_SIZE].
static int gdm_read_config(uint8_t wakeup, uint8_t auth_cmd, const uint8_t *key, uint8_t *cfg) {
    mf_readblock_ex_t payload = {
        .read_cmd = MIFARE_MAGIC_GDM_READ_CFG,
        .block_no = 0,
        .wakeup = wakeup,
        .auth_cmd = auth_cmd
    };
    memcpy(payload.key, key, 6);

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_READBL_EX, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "Failed to read config: timeout");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS || resp.length != MFBLOCK_SIZE) {
        PrintAndLogEx(FAILED, "Failed to read config. Status: %d", resp.status);
        return PM3_EFAILED;
    }
    memcpy(cfg, resp.data.asBytes, MFBLOCK_SIZE);
    return PM3_SUCCESS;
}

// Write the 16-byte GDM config block (0xE1).
static int gdm_write_config(uint8_t wakeup, uint8_t auth_cmd, const uint8_t *key, const uint8_t *cfg) {
    mf_writeblock_ex_t payload = {
        .wakeup = wakeup,
        .auth_cmd = auth_cmd,
        .write_cmd = MIFARE_MAGIC_GDM_WRITE_CFG,
        .block_no = 0
    };
    memcpy(payload.key, key, 6);
    memcpy(payload.block_data, cfg, MFBLOCK_SIZE);

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "Failed to write config: timeout");
        return PM3_ETIMEOUT;
    }
    if (resp.status == PM3_ETEAROFF) {
        PrintAndLogEx(INFO, "Tear off triggered");
        return resp.status;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Failed to write config. Status: %d", resp.status);
        return resp.status;
    }
    return PM3_SUCCESS;
}

// Resolve the GDM wakeup/auth mode from the CLI wakeup flags.
// Validates the key length and flag combination, applies defaults
// (a key implies --wupa; nothing specified defaults to --gdm), and on
// success fills *wakeup_type / *auth_cmd. Returns PM3_EINVARG on a bad combo.
static int gdm_resolve_wakeup(bool gdm, bool gen1a, bool wupa, int keylen,
                              uint8_t *wakeup_type, uint8_t *auth_cmd) {
    if (keylen != 6 && keylen != 0) {
        PrintAndLogEx(FAILED, "Must specify 6 bytes, got " _YELLOW_("%u"), keylen);
        return PM3_EINVARG;
    }

    int wakeup_count = gdm + gen1a + wupa;
    if (wakeup_count > 1) {
        PrintAndLogEx(FAILED, "Can only specify a single wakeup mode ( --gdm, --gen1a, or --wupa )");
        return PM3_EINVARG;
    }

    // a key with no explicit wakeup implies --wupa
    if (keylen > 0 && wakeup_count == 0) {
        wupa = true;
    }
    if (wupa && keylen == 0) {
        PrintAndLogEx(FAILED, "Must specify key ( -k ) when using --wupa mode");
        return PM3_EINVARG;
    }
    if ((gen1a || gdm) && keylen != 0) {
        PrintAndLogEx(FAILED, "Cannot use a key in combination with --gdm or --gen1a wakeup");
        return PM3_EINVARG;
    }

    if (gen1a) {
        *wakeup_type = MF_WAKE_GEN1A;
        *auth_cmd = 0;
    } else if (wupa) {
        *wakeup_type = MF_WAKE_WUPA;
        *auth_cmd = MIFARE_MAGIC_GDM_AUTH_KEY;
    } else {
        // default: gdm alt wakeup
        *wakeup_type = MF_WAKE_GDM_ALT;
        *auth_cmd = 0;
    }
    return PM3_SUCCESS;
}

// A single wakeup/auth attempt: wakeup type, magic-auth command, and key.
typedef struct {
    uint8_t wakeup_type;
    uint8_t auth_cmd;
    uint8_t key[6];
} gdm_wakeup_t;

static const char *gdm_wakeup_name(const gdm_wakeup_t *w) {
    if (w->auth_cmd == MIFARE_MAGIC_GDM_AUTH_KEY) {
        return "WUPA + magic auth";
    }
    if (w->wakeup_type == MF_WAKE_GEN1A) {
        return "gen1a (40/43)";
    }
    return "gdm alt (20/23)";
}

// Build the wakeup attempts to try. Explicit --gdm/--gen1a/--wupa (or a key) => 1 attempt;
static int gdm_wakeup_attempts(bool gdm, bool gen1a, bool wupa, const uint8_t *key, int keylen,
                               bool prefer_auth, gdm_wakeup_t attempts[3], int *count) {
    if (gdm || gen1a || wupa || keylen > 0) {
        uint8_t wt = 0, ac = 0;
        if (gdm_resolve_wakeup(gdm, gen1a, wupa, keylen, &wt, &ac) != PM3_SUCCESS) {
            return PM3_EINVARG;
        }
        attempts[0].wakeup_type = wt;
        attempts[0].auth_cmd = ac;
        memcpy(attempts[0].key, key, 6);
        *count = 1;
        return PM3_SUCCESS;
    }

    static const uint8_t types_blk[3]  = { MF_WAKE_GEN1A, MF_WAKE_GDM_ALT, MF_WAKE_WUPA };
    static const uint8_t auths_blk[3]  = { 0, 0, MIFARE_MAGIC_GDM_AUTH_KEY };
    static const uint8_t types_auth[3] = { MF_WAKE_WUPA, MF_WAKE_GEN1A, MF_WAKE_GDM_ALT };
    static const uint8_t auths_auth[3] = { MIFARE_MAGIC_GDM_AUTH_KEY, 0, 0 };
    const uint8_t *types = prefer_auth ? types_auth : types_blk;
    const uint8_t *auths = prefer_auth ? auths_auth : auths_blk;
    for (int i = 0; i < 3; i++) {
        attempts[i].wakeup_type = types[i];
        attempts[i].auth_cmd = auths[i];
        memset(attempts[i].key, 0, 6);
    }
    *count = 3;
    return PM3_SUCCESS;
}

// Read a single block with one wakeup attempt. Quiet: returns status, prints nothing.
static int gdm_try_read(uint8_t read_cmd, int block_no, const gdm_wakeup_t *w, uint8_t *out) {
    mf_readblock_ex_t payload = {
        .read_cmd = read_cmd,
        .block_no = block_no,
        .wakeup = w->wakeup_type,
        .auth_cmd = w->auth_cmd
    };
    memcpy(payload.key, w->key, sizeof(payload.key));

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_READBL_EX, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_READBL_EX, &resp, 1500) == false) {
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS || resp.length != MFBLOCK_SIZE) {
        return PM3_EFAILED;
    }
    memcpy(out, resp.data.asBytes, MFBLOCK_SIZE);
    return PM3_SUCCESS;
}

// One bad answer should not spoil a whole card read.
static int gdm_try_read_retry(uint8_t read_cmd, int block_no, const gdm_wakeup_t *w, uint8_t *out) {
    int res = PM3_EFAILED;
    for (int i = 0; i < 3 && res != PM3_SUCCESS; i++) {
        res = gdm_try_read(read_cmd, block_no, w, out);
    }
    return res;
}

// Try each attempt against `probe_blk`; return the index of the first that reads
// successfully (data in `out`), or -1 if all fail.
static int gdm_pick_wakeup(uint8_t read_cmd, int probe_blk, const gdm_wakeup_t *attempts,
                           int count, uint8_t *out) {
    for (int i = 0; i < count; i++) {
        if (gdm_try_read(read_cmd, probe_blk, &attempts[i], out) == PM3_SUCCESS) {
            return i;
        }
    }
    return -1;
}

// Probe with a matching READ to select the WRITE wakeup mode, avoiding partial writes.
static int gdm_resolve_for_write(bool gdm, bool gen1a, bool wupa,
                                 const uint8_t *key, int keylen,
                                 uint8_t probe_read_cmd, int probe_blk,
                                 bool needs_backdoor, const char *cmd_name,
                                 gdm_wakeup_t *out_w,
                                 uint8_t *out_probe_data, bool *out_have_probe) {
    if (out_have_probe != NULL) {
        *out_have_probe = false;
    }

    bool explicit_mode = (gdm || gen1a || wupa || keylen > 0);
    // config reads can use magic auth; data/hidden reads usually cannot, so try backdoors first
    bool prefer_auth = (probe_read_cmd == MIFARE_MAGIC_GDM_READ_CFG);

    gdm_wakeup_t attempts[3];
    int n_attempts = 0;
    if (gdm_wakeup_attempts(gdm, gen1a, wupa, key, keylen, prefer_auth, attempts, &n_attempts) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    // Explicit wakeup: no probe, keep legacy single-attempt behaviour.
    if (explicit_mode) {
        *out_w = attempts[0];
        return PM3_SUCCESS;
    }

    uint8_t buf[MFBLOCK_SIZE] = {0};
    int idx = gdm_pick_wakeup(probe_read_cmd, probe_blk, attempts, n_attempts, buf);
    if (idx < 0) {
        if (needs_backdoor) {
            // WUPA magic auth still reads config
            gdm_wakeup_t w = { .wakeup_type = MF_WAKE_WUPA, .auth_cmd = MIFARE_MAGIC_GDM_AUTH_KEY };
            memset(w.key, 0, sizeof(w.key));
            if (gdm_try_read(MIFARE_MAGIC_GDM_READ_CFG, 0, &w, buf) == PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "This card only responds to WUPA magic auth; " _YELLOW_("%s") " needs a gen1a/gdm backdoor", cmd_name);
                PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mf gdmsetcfg --wakestyle gen1a --wupa -k <key>") "`");
                return PM3_EFAILED;
            }
        }
        PrintAndLogEx(FAILED, "Could not find a working wakeup for " _YELLOW_("%s"), cmd_name);
        return PM3_EFAILED;
    }

    *out_w = attempts[idx];
    if (out_probe_data != NULL) {
        memcpy(out_probe_data, buf, MFBLOCK_SIZE);
    }
    if (out_have_probe != NULL) {
        *out_have_probe = true;
    }
    PrintAndLogEx(INFO, "Auto-detected wakeup: " _YELLOW_("%s"), gdm_wakeup_name(out_w));
    return PM3_SUCCESS;
}

// Read on/off: 1 = on, 0 = off, -1 = absent, -2 = invalid.
static int gdm_arg_onoff(CLIParserContext *ctx, int idx) {
    struct arg_str *a = arg_get_str(ctx, idx);
    if (a->count == 0) {
        return -1;
    }
    const char *s = a->sval[0];
    if (strcasecmp(s, "on") == 0 || strcmp(s, "1") == 0) {
        return 1;
    }
    if (strcasecmp(s, "off") == 0 || strcmp(s, "0") == 0) {
        return 0;
    }
    PrintAndLogEx(FAILED, "Expected on/off or 1/0, got `%s`", s);
    return -2;
}

typedef enum {
    GDM_UID_SOURCE_BLOCK0,
    GDM_UID_SOURCE_HIDDEN0,
    GDM_UID_SOURCE_HIDDEN1,
    GDM_UID_SOURCE_RANDOM,
} gdm_uid_source_t;

static gdm_uid_source_t gdm_uid_source_from_config(uint8_t perso) {
    if (perso == 0x5A || perso == 0xC3 || perso == 0xA5) {
        return GDM_UID_SOURCE_HIDDEN0;
    }
    if (perso == 0x69) {
        return GDM_UID_SOURCE_HIDDEN1;
    }
    if (perso == 0x87) {
        return GDM_UID_SOURCE_RANDOM;
    }
    return GDM_UID_SOURCE_BLOCK0;
}

// current is NULL when the card's config could not be read.
// via_magic_auth: the current config was read using magic auth, so the card is known to support it.
static int gdm_validate_config_change(const uint8_t *current, const uint8_t *candidate, bool via_magic_auth, bool force) {
    bool magic_wakeup = candidate[0] == 0x7A && candidate[1] == 0xFF && (candidate[2] == 0x00 || candidate[2] == 0x85);
    bool unsafe_access = !magic_wakeup && candidate[11] != 0x5A;

    // Some cards (e.g. UFUID) have no magic auth and ignore byte 11, so sealing them is permanent
    bool wakeup_changed = (current == NULL) || memcmp(current, candidate, 3) != 0;
    bool unproven_auth = !magic_wakeup && !unsafe_access && wakeup_changed && !via_magic_auth;

    // Only values that select a UID source other than block 0 need prepared storage
    bool perso_changed = (current == NULL) || (current[9] != candidate[9]);
    bool to_block0 = gdm_uid_source_from_config(candidate[9]) == GDM_UID_SOURCE_BLOCK0;
    bool unsafe_uid = perso_changed && !to_block0;

    if (unsafe_access) {
        PrintAndLogEx(WARNING, "This configuration would disable all known magic access methods");
        PrintAndLogEx(HINT, "Hint: keep a gen1a/gdm wakeup or Magic Auth enabled");
    }

    if (unproven_auth) {
        PrintAndLogEx(WARNING, "This disables the magic wakeup, but Magic Auth was not used to read this card and may not work");
        PrintAndLogEx(HINT, "Hint: enable Magic Auth first, then retry with `" _YELLOW_("--wupa -k <key>") "`");
    }

    if (unsafe_uid) {
        PrintAndLogEx(WARNING, "Setting UID personality byte 9 to %02X without preparing UID storage may make the card unselectable", candidate[9]);
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mf gdmsetuid -u <uid>") "` instead, it prepares the UID and sets byte 9");
    } else if (current != NULL && to_block0 && gdm_uid_source_from_config(current[9]) != GDM_UID_SOURCE_BLOCK0) {
        // block 0 may still hold a 7-byte UID layout, which has no valid 4-byte BCC
        PrintAndLogEx(WARNING, "The card will use the 4-byte UID in block 0; selection fails if its BCC is not valid");
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mf gdmsetuid -u <4b>") "` to switch to a 4-byte UID safely");
    }

    if (!unsafe_access && !unproven_auth && !unsafe_uid) {
        return PM3_SUCCESS;
    }

    if (force) {
        PrintAndLogEx(WARNING, "Proceeding with unsafe configuration because of " _YELLOW_("--force"));
        return PM3_SUCCESS;
    }
    PrintAndLogEx(WARNING, "Refusing unsafe configuration without " _YELLOW_("--force") ". No config was written.");
    return PM3_EINVARG;
}

// Report how a config write changes card access. current is NULL when it could not be read.
static void gdm_print_wakeup_changes(const uint8_t *current, const uint8_t *config) {
    bool enable_changed = (current == NULL) || memcmp(current, config, 2) != 0;
    bool style_changed = (current == NULL) || (current[2] != config[2]);

    if (config[0] == 0x85 && config[1] == 0x00) {
        if (enable_changed) {
            PrintAndLogEx(INFO, "Set magic wakeup to off ( backdoor sealed )");
            // without magic auth the config check has already warned
            if (config[11] == 0x5A) {
                PrintAndLogEx(WARNING, "Both gdm and gen1a wakeups will be disabled; only WUPA magic auth remains");
                PrintAndLogEx(WARNING, "Magic auth may not reach hidden blocks, so `gdmsetuid` and `gdmsethidblk` may stop working");
            }
        }
    } else if (config[0] == 0x7A && config[1] == 0xFF) {
        if (enable_changed) {
            PrintAndLogEx(INFO, "Set magic wakeup to on");
        }
        if (style_changed && (config[2] == 0x85 || config[2] == 0x00)) {
            PrintAndLogEx(INFO, "Set wakeup style to %s", (config[2] == 0x85) ? "gdm alt ( 20/23 )" : "gen1a ( 40/43 )");
            PrintAndLogEx(WARNING, "After this write the card answers " _YELLOW_("--%s") " only, not the other one",
                          (config[2] == 0x85) ? "gdm" : "gen1a");
        }
    }
}

static void gdm_print_flag_changes(const uint8_t *current, const uint8_t *config) {
    static const struct {
        uint8_t idx;
        const char *name;
    } flags[] = {
        { 7, "CUID mode" },
        { 9, "CL2 mode" },
        { 10, "Shadow mode" },
        { 11, "Magic auth" },
        { 12, "Static encrypted nonce" },
        { 13, "Signature sector" },
    };

    for (size_t i = 0; i < ARRAYLEN(flags); i++) {
        uint8_t idx = flags[i].idx;
        if (current[idx] != config[idx]) {
            PrintAndLogEx(INFO, "Set %s to %s", flags[i].name, (config[idx] == 0x5A) ? "on" : "off");
        }
    }

    if (current[9] != config[9] && config[9] == 0x5A) {
        PrintAndLogEx(WARNING, "CL2 ( 7b UID ) perso enabled via config flag only. This does NOT set a valid 7-byte UID");
    }
}

static int CmdHF14AGen4_GDM_Cfg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmgetcfg",
                  "Get configuration data from a GDM card.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( tries WUPA magic auth,\n"
                  "then gen1a, then gdm alt ). Use `--gdm`/`--gen1a`/`--wupa` to force one.",
                  "hf mf gdmgetcfg\n"
                  "hf mf gdmgetcfg --gen1a\n"
                  "hf mf gdmgetcfg --wupa -k FFFFFFFFFFFF"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "use gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 1, key, &keylen);
    bool gdm = arg_get_lit(ctx, 2);
    bool gen1a = arg_get_lit(ctx, 3);
    bool wupa = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    gdm_wakeup_t attempts[3];
    int n_attempts = 0;
    if (gdm_wakeup_attempts(gdm, gen1a, wupa, key, keylen, true, attempts, &n_attempts) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    uint8_t cfg[MFBLOCK_SIZE] = {0};
    int idx = gdm_pick_wakeup(MIFARE_MAGIC_GDM_READ_CFG, 0, attempts, n_attempts, cfg);
    if (idx < 0) {
        PrintAndLogEx(FAILED, "Failed to read config block");
        if (n_attempts > 1) {
            PrintAndLogEx(HINT, "Hint: Tried WUPA/gen1a/gdm wakeups; card may be sealed or use a non-default magic auth key");
        }
        return PM3_EFAILED;
    }
    if (n_attempts > 1) {
        PrintAndLogEx(INFO, "Auto-detected wakeup: " _YELLOW_("%s"), gdm_wakeup_name(&attempts[idx]));
    }

    parse_gdm_cfg(cfg);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_SetCfg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmsetcfg",
                  "Set configuration data on a GDM card\n"
                  "Can either write raw 16 bytes ( -d ) or configure specific flags.\n"
                  "Reads the current config before applying raw data or flags.\n"
                  "If that read fails, `-d` with `--force` and an `access:` flag writes anyway.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( WUPA magic auth, gen1a, or gdm alt ).\n"
                  "`access:` flags select how this command talks to the card; `config:` flags change what is stored.\n"
                  "Disabling all magic access or enabling a UID personality requires `--force`.\n"
                  "So does disabling the wakeup when the config was not read with magic auth.\n"
                  "To change the UID or its length, prefer `hf mf gdmsetuid`.",
                  "hf mf gdmsetcfg -d 850000000000000000005A5A00000008\n"
                  "hf mf gdmsetcfg --cuid on --wakestyle gen1a\n"
                  "hf mf gdmsetcfg --wakestyle off\n"
                  "hf mf gdmsetcfg --shadow off --sigsec off --wupa -k FFFFFFFFFFFF"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("d", "data", "<hex>", "raw bytes to write, 16 hex bytes"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for regular wakeup )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_str0(NULL, "cuid", "<on|off>", "config: Gen2/CUID mode"),
        arg_str0(NULL, "cl2", "<on|off>", "config: CL2 mode ( 7-byte UID ) - prefer `hf mf gdmsetuid -u <uid>`, which sets this too"),
        arg_str0(NULL, "shadow", "<on|off>", "config: Shadow mode"),
        arg_str0(NULL, "magicauth", "<on|off>", "config: Magic auth ( what --wupa uses )"),
        arg_str0(NULL, "statenc", "<on|off>", "config: Static encrypted nonce"),
        arg_str0(NULL, "sigsec", "<on|off>", "config: Signature sector"),
        arg_str0(NULL, "wakestyle", "<gdm|gen1a|off>", "config: backdoor - gdm ( 7AFF85 ), gen1a ( 7AFF00 ), or off ( 8500, seal )"),
        arg_lit0(NULL, "force", "allow an unsafe config, or a raw write when the config cannot be read"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t block[MFBLOCK_SIZE] = {0x00};
    int blen = 0;
    CLIGetHexWithReturn(ctx, 1, block, &blen);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 2, key, &keylen);

    bool gdm = arg_get_lit(ctx, 3);
    bool gen1a = arg_get_lit(ctx, 4);
    bool wupa = arg_get_lit(ctx, 5);

    // read <on|off> flags into tri-states (1/0/-1) before freeing ctx
    int cuid_flag = gdm_arg_onoff(ctx, 6);
    int cl2_flag = gdm_arg_onoff(ctx, 7);
    int shadow_flag = gdm_arg_onoff(ctx, 8);
    int magicauth_flag = gdm_arg_onoff(ctx, 9);
    int statenc_flag = gdm_arg_onoff(ctx, 10);
    int sigsec_flag = gdm_arg_onoff(ctx, 11);
    if (cuid_flag == -2 || cl2_flag == -2 || shadow_flag == -2 ||
            magicauth_flag == -2 || statenc_flag == -2 || sigsec_flag == -2) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    // Backdoor selector, the only control for it: gdm -> 7AFF85, gen1a -> 7AFF00, off -> 8500.
    enum { WS_NONE, WS_GDM, WS_GEN1A, WS_OFF } wakestyle = WS_NONE;
    struct arg_str *ws = arg_get_str(ctx, 12);
    if (ws->count > 0) {
        if (strcasecmp(ws->sval[0], "gdm") == 0) {
            wakestyle = WS_GDM;
        } else if (strcasecmp(ws->sval[0], "gen1a") == 0) {
            wakestyle = WS_GEN1A;
        } else if (strcasecmp(ws->sval[0], "off") == 0) {
            wakestyle = WS_OFF;
        } else {
            PrintAndLogEx(FAILED, "--wakestyle must be " _YELLOW_("gdm") ", " _YELLOW_("gen1a") " or " _YELLOW_("off") ", got `%s`", ws->sval[0]);
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
    }
    bool force = arg_get_lit(ctx, 13);

    CLIParserFree(ctx);

    if (blen != 0 && blen != MFBLOCK_SIZE) {
        PrintAndLogEx(WARNING, "expected %u HEX bytes. got %i", MFBLOCK_SIZE, blen);
        return PM3_EINVARG;
    }

    bool any_flag = (cuid_flag != -1 || cl2_flag != -1 || shadow_flag != -1 ||
                     magicauth_flag != -1 || statenc_flag != -1 || sigsec_flag != -1 ||
                     wakestyle != WS_NONE);
    if (blen == 0 && any_flag == false) {
        PrintAndLogEx(FAILED, "Must specify at least one configuration flag, or provide raw data using -d");
        return PM3_EINVARG;
    }

    // Auto-detect wakeup by probing a config read (reachable via magic auth or either backdoor).
    gdm_wakeup_t gw;
    uint8_t probe_cfg[MFBLOCK_SIZE] = {0};
    bool have_probe = false;
    int wres = gdm_resolve_for_write(gdm, gen1a, wupa, key, keylen,
                                     MIFARE_MAGIC_GDM_READ_CFG, 0, false, "hf mf gdmsetcfg",
                                     &gw, probe_cfg, &have_probe);
    if (wres != PM3_SUCCESS) {
        return wres;
    }
    uint8_t wakeup_type = gw.wakeup_type;
    uint8_t auth_cmd = gw.auth_cmd;
    memcpy(key, gw.key, sizeof(key));

    // Read config - reuse the block already read while auto-probing the wakeup.
    uint8_t current_config[MFBLOCK_SIZE] = {0};
    bool have_current = true;
    if (have_probe) {
        memcpy(current_config, probe_cfg, MFBLOCK_SIZE);
    } else if (gdm_read_config(wakeup_type, auth_cmd, key, current_config) != PM3_SUCCESS) {
        // flags need the current config to merge into, raw data does not
        if (blen != MFBLOCK_SIZE) {
            return PM3_EFAILED;
        }
        if (force == false) {
            PrintAndLogEx(HINT, "Hint: Use " _YELLOW_("--force") " to write raw data without reading the config first");
            return PM3_EFAILED;
        }
        PrintAndLogEx(WARNING, "Current config is unknown, writing raw data because of " _YELLOW_("--force"));
        have_current = false;
    }

    uint8_t config[MFBLOCK_SIZE];
    memcpy(config, current_config, MFBLOCK_SIZE);

    if (blen == MFBLOCK_SIZE) {
        if (any_flag) {
            PrintAndLogEx(WARNING, "Ignoring config flags since -d raw data is provided.");
        }
        memcpy(config, block, MFBLOCK_SIZE);
    } else {

#define APPLY_CONFIG_FLAG(flag, idx) \
        if (flag != -1) { \
            config[idx] = (flag == 1) ? 0x5A : 0x00; \
        }

        if (wakestyle == WS_OFF) {
            config[0] = 0x85;
            config[1] = 0x00;
        } else if (wakestyle == WS_GDM || wakestyle == WS_GEN1A) {
            config[0] = 0x7A;
            config[1] = 0xFF;
            config[2] = (wakestyle == WS_GDM) ? 0x85 : 0x00;
        }

        APPLY_CONFIG_FLAG(cuid_flag, 7);
        APPLY_CONFIG_FLAG(cl2_flag, 9);
        APPLY_CONFIG_FLAG(shadow_flag, 10);
        APPLY_CONFIG_FLAG(magicauth_flag, 11);
        APPLY_CONFIG_FLAG(statenc_flag, 12);
        APPLY_CONFIG_FLAG(sigsec_flag, 13);
#undef APPLY_CONFIG_FLAG
    }

    if (have_current && memcmp(current_config, config, MFBLOCK_SIZE) == 0) {
        PrintAndLogEx(SUCCESS, "No changes needed, config already matches parameters");
        return PM3_SUCCESS;
    }

    const uint8_t *known_config = have_current ? current_config : NULL;
    bool via_magic_auth = have_current && (auth_cmd == MIFARE_MAGIC_GDM_AUTH_KEY);
    int vres = gdm_validate_config_change(known_config, config, via_magic_auth, force);
    if (vres != PM3_SUCCESS) {
        return vres;
    }

    gdm_print_wakeup_changes(known_config, config);
    if (blen == 0) {
        gdm_print_flag_changes(current_config, config);
    }

    int res = gdm_write_config(wakeup_type, auth_cmd, key, config);
    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(SUCCESS, "Config updated successfully");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf gdmgetcfg") "` to verify");
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_SetBlk(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmsetblk",
                  "Set public block data on a GDM card\n"
                  "With no wakeup flag it auto-detects the card's access mode ( gen1a, gdm alt, or WUPA magic auth ).\n"
                  "`--force` param is used to override warnings like bad ACL writes.\n"
                  "          if not specified, it will exit if detected",
                  "hf mf gdmsetblk --blk 1 -d 000102030405060708090a0b0c0d0e0f\n"
                  "hf mf gdmsetblk --blk 1 -d 000102030405060708090a0b0c0d0e0f --gen1a\n"
                  "hf mf gdmsetblk --blk 1 -d 000102030405060708090a0b0c0d0e0f --wupa -k FFFFFFFFFFFF"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1(NULL, "blk", "<dec>", "public block number"),
        arg_str1("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_lit0(NULL, "force", "override warnings"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int b = arg_get_int_def(ctx, 1, 1);

    uint8_t block[MFBLOCK_SIZE] = {0x00};
    int blen = 0;
    CLIGetHexWithReturn(ctx, 2, block, &blen);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 3, key, &keylen);

    bool gdm = arg_get_lit(ctx, 4);
    bool gen1a = arg_get_lit(ctx, 5);
    bool wupa = arg_get_lit(ctx, 6);
    bool force = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (blen != MFBLOCK_SIZE) {
        PrintAndLogEx(WARNING, "expected %u HEX bytes. got %i", MFBLOCK_SIZE, blen);
        return PM3_EINVARG;
    }

    if (b < 0 ||  b >= MIFARE_4K_MAXBLOCK) {
        PrintAndLogEx(FAILED, "target block number out-of-range, got %i", b);
        return PM3_EINVARG;
    }

    // Auto-detect wakeup by probing a public-block read of the target block.
    gdm_wakeup_t gw;
    int wres = gdm_resolve_for_write(gdm, gen1a, wupa, key, keylen,
                                     ISO14443A_CMD_READBLOCK, b, false, "hf mf gdmsetblk",
                                     &gw, NULL, NULL);
    if (wres != PM3_SUCCESS) {
        return wres;
    }
    uint8_t wakeup_type = gw.wakeup_type;
    uint8_t auth_cmd = gw.auth_cmd;
    memcpy(key, gw.key, sizeof(key));

    uint8_t blockno = (uint8_t)b;

    if (mf_analyse_st_block(blockno, block, force) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "Writing block no %d, key %s", blockno, sprint_hex_inrow(key, sizeof(key)));
    PrintAndLogEx(INFO, "data: %s", sprint_hex(block, sizeof(block)));

    mf_writeblock_ex_t write_payload = {
        .wakeup = wakeup_type,
        .auth_cmd = auth_cmd,
        .write_cmd = ISO14443A_CMD_WRITEBLOCK, // 0xA0 for public blocks
        .block_no = blockno
    };
    memcpy(write_payload.key, key, sizeof(write_payload.key));
    memcpy(write_payload.block_data, block, sizeof(write_payload.block_data));

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&write_payload, sizeof(write_payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Write ( " _GREEN_("ok") " )");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf rdbl") "` to verify");
    } else if (resp.status == PM3_ETEAROFF) {
        PrintAndLogEx(INFO, "Tear off triggered");
        return resp.status;
    } else {
        PrintAndLogEx(FAILED, "Write ( " _RED_("fail") " )");
    }
    return resp.status;
}

static int CmdHF14AGen4_GDM_SetHidBlk(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmsethidblk",
                  "Write hidden block data on a GDM card.\n"
                  "Hidden blocks 0-7 map to the card's hidden sector area.\n"
                  "With no wakeup flag it auto-detects a backdoor ( gen1a or gdm alt ); a WUPA-only card is rejected.\n"
                  "`--force` param is used to override warnings like bad BCC or ACL writes.\n"
                  "          if not specified, it will exit if detected",
                  "hf mf gdmsethidblk --blk 0 -d 880494716904EA0C2394510800000000\n"
                  "hf mf gdmsethidblk --blk 0 -d 880494716904EA0C2394510800000000 --gen1a\n"
                  "hf mf gdmsethidblk --blk 7 -d FFFFFFFFFFFF07808069FFFFFFFFFFFF --force\n"
                  "hf mf gdmsethidblk --blk 0 -d 880494716904EA0C2394510800000000 --wupa -k FFFFFFFFFFFF"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1(NULL, "blk", "<dec>", "hidden block number ( 0-7 )"),
        arg_str1("d", "data", "<hex>", "bytes to write, 16 hex bytes"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_lit0(NULL, "force", "override warnings"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int b = arg_get_int_def(ctx, 1, 0);

    uint8_t block[MFBLOCK_SIZE] = {0x00};
    int blen = 0;
    CLIGetHexWithReturn(ctx, 2, block, &blen);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 3, key, &keylen);

    bool gdm = arg_get_lit(ctx, 4);
    bool gen1a = arg_get_lit(ctx, 5);
    bool wupa = arg_get_lit(ctx, 6);
    bool force = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    // --- validate data length ---
    if (blen != MFBLOCK_SIZE) {
        PrintAndLogEx(WARNING, "expected %u HEX bytes. got %i", MFBLOCK_SIZE, blen);
        return PM3_EINVARG;
    }

    // --- validate block range ---
    if (b < 0 || b > 255) {
        PrintAndLogEx(FAILED, "hidden block number out-of-range, got %i", b);
        return PM3_EINVARG;
    }

    // --- validate key length + resolve wakeup mode ---
    // Auto-detect wakeup by probing a hidden-block read; hidden writes need a gen1a/gdm backdoor.
    gdm_wakeup_t gw;
    int wres = gdm_resolve_for_write(gdm, gen1a, wupa, key, keylen,
                                     MIFARE_MAGIC_GDM_READBLOCK, b, true, "hf mf gdmsethidblk",
                                     &gw, NULL, NULL);
    if (wres != PM3_SUCCESS) {
        return wres;
    }
    uint8_t wakeup_type = gw.wakeup_type;
    uint8_t auth_cmd = gw.auth_cmd;
    memcpy(key, gw.key, sizeof(key));

    uint8_t blockno = (uint8_t)b;

    // --- data sanity checks (unless --force) ---
    if (!force) {

        // block 0 and block 1: BCC and SAK validation
        if (blockno == 0 || blockno == 1) {

            // determine UID length by SAK0 (data[5])
            // SAK0 == 0x04 means cascade level 2 => 7-byte UID
            bool is_7byte_uid = (block[5] == 0x04);

            // BCC0 check: data[4] == data[0] ^ data[1] ^ data[2] ^ data[3]
            uint8_t expected_bcc0 = block[0] ^ block[1] ^ block[2] ^ block[3];
            if (block[4] != expected_bcc0) {
                PrintAndLogEx(WARNING, "BCC0 mismatch! data[4]=%02X, expected %02X ( data[0]^data[1]^data[2]^data[3] )", block[4], expected_bcc0);
                PrintAndLogEx(INFO, "Use `" _YELLOW_("--force") "` to override and write this data");
                return PM3_EINVARG;
            }

            // 7-byte UID additional checks (only for block 0)
            if (is_7byte_uid && blockno == 0) {

                // BCC1 check: data[10] == data[6] ^ data[7] ^ data[8] ^ data[9]
                uint8_t expected_bcc1 = block[6] ^ block[7] ^ block[8] ^ block[9];
                if (block[10] != expected_bcc1) {
                    PrintAndLogEx(WARNING, "BCC1 mismatch! data[10]=%02X, expected %02X ( data[6]^data[7]^data[8]^data[9] )", block[10], expected_bcc1);
                    PrintAndLogEx(INFO, "Use `" _YELLOW_("--force") "` to override and write this data");
                    return PM3_EINVARG;
                }
            }
        }

        // block 7: sector trailer ACL check
        // hidden block 7 = hidden sector 1 block 3, maps to regular block 7
        if (blockno == 7) {
            // standard sector 17 key/ACL block - allow without warning
            if (memcmp(block, MF_SIGNATURE_KEYS, MFBLOCK_SIZE) != 0) {
                if (mf_analyse_st_block(7, block, force) != PM3_SUCCESS) {
                    return PM3_EINVARG;
                }
            }
        }
    }

    PrintAndLogEx(INFO, "Writing hidden block no %d", blockno);
    PrintAndLogEx(INFO, "data: %s", sprint_hex(block, sizeof(block)));

    // --- build payload ---
    mf_writeblock_ex_t payload = {
        .wakeup = wakeup_type,
        .auth_cmd = auth_cmd,
        .write_cmd = MIFARE_MAGIC_GDM_WRITEBLOCK,
        .block_no = blockno,
    };
    memcpy(payload.block_data, block, sizeof(payload.block_data));
    memcpy(payload.key, key, sizeof(payload.key));

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Write ( " _GREEN_("ok") " )");
    } else if (resp.status == PM3_ETEAROFF) {
        PrintAndLogEx(INFO, "Tear off triggered");
        return resp.status;
    } else {
        PrintAndLogEx(FAILED, "Write ( " _RED_("fail") " )");
    }
    return resp.status;
}

// Shared worker for gdmgetblk / gdmgethidblk: reads a single block (--blk) or a
// whole sector (--sec) using read_cmd (0x30 public, 0x38 hidden) and prints each
// block prefixed with label.
static int gdm_read_blocks(int blk, int sec, const uint8_t *key, int keylen,
                           bool gdm, bool gen1a, bool wupa, uint8_t read_cmd, const char *label) {
    if (blk == -1 && sec == -1) {
        PrintAndLogEx(FAILED, "Must specify --blk or --sec");
        return PM3_EINVARG;
    }
    if (blk != -1 && sec != -1) {
        PrintAndLogEx(FAILED, "Cannot specify both --blk and --sec");
        return PM3_EINVARG;
    }
    if (blk != -1 && (blk < 0 || blk > 255)) {
        PrintAndLogEx(FAILED, "Block out of range ( 0-255 )");
        return PM3_EINVARG;
    }
    if (sec != -1 && (sec < 0 || sec > 39)) {
        PrintAndLogEx(FAILED, "Sector out of range ( 0-39 )");
        return PM3_EINVARG;
    }

    gdm_wakeup_t attempts[3];
    int n_attempts = 0;
    if (gdm_wakeup_attempts(gdm, gen1a, wupa, key, keylen, false, attempts, &n_attempts) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    int start_blk = (blk != -1) ? blk : mfFirstBlockOfSector(sec);
    int num_blks = (blk != -1) ? 1 : mfNumBlocksPerSector(sec);

    // probe the first block to pick a working wakeup, then reuse it for the rest
    uint8_t data[MFBLOCK_SIZE] = {0};
    int idx = gdm_pick_wakeup(read_cmd, start_blk, attempts, n_attempts, data);
    if (idx < 0) {
        PrintAndLogEx(FAILED, "Failed to read %s %d", label, start_blk);
        return PM3_EFAILED;
    }
    if (n_attempts > 1) {
        PrintAndLogEx(INFO, "Auto-detected wakeup: " _YELLOW_("%s"), gdm_wakeup_name(&attempts[idx]));
    }
    PrintAndLogEx(SUCCESS, "%s %3d: %s", label, start_blk, sprint_hex_inrow(data, MFBLOCK_SIZE));

    for (int i = 1; i < num_blks; i++) {
        int current_blk = start_blk + i;
        if (gdm_try_read(read_cmd, current_blk, &attempts[idx], data) != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Failed to read %s %d", label, current_blk);
            return PM3_EFAILED;
        }
        PrintAndLogEx(SUCCESS, "%s %3d: %s", label, current_blk, sprint_hex_inrow(data, MFBLOCK_SIZE));
    }

    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_GetHidBlk(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmgethidblk",
                  "Read hidden block(s) from a GDM card.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( WUPA magic auth, gen1a, or gdm alt ).",
                  "hf mf gdmgethidblk --blk 0\n"
                  "hf mf gdmgethidblk --sec 1 --gdm"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "blk", "<dec>", "block to read"),
        arg_int0(NULL, "sec", "<dec>", "sector to read"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "use gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int blk = arg_get_int_def(ctx, 1, -1);
    int sec = arg_get_int_def(ctx, 2, -1);
    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 3, key, &keylen);
    bool gdm = arg_get_lit(ctx, 4);
    bool gen1a = arg_get_lit(ctx, 5);
    bool wupa = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    return gdm_read_blocks(blk, sec, key, keylen, gdm, gen1a, wupa, MIFARE_MAGIC_GDM_READBLOCK, "Hidden block");
}

static int CmdHF14AGen4_GDM_GetBlk(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmgetblk",
                  "Read public block(s) from a GDM card.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( WUPA magic auth, gen1a, or gdm alt ).",
                  "hf mf gdmgetblk --blk 0\n"
                  "hf mf gdmgetblk --sec 1 --gdm"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "blk", "<dec>", "block to read"),
        arg_int0(NULL, "sec", "<dec>", "sector to read"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "use gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int blk = arg_get_int_def(ctx, 1, -1);
    int sec = arg_get_int_def(ctx, 2, -1);
    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 3, key, &keylen);
    bool gdm = arg_get_lit(ctx, 4);
    bool gen1a = arg_get_lit(ctx, 5);
    bool wupa = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    return gdm_read_blocks(blk, sec, key, keylen, gdm, gen1a, wupa, ISO14443A_CMD_READBLOCK, "Block");
}

static const char *gdm_uid_source_name(gdm_uid_source_t source) {
    switch (source) {
        case GDM_UID_SOURCE_HIDDEN0:
            return "hidden block 0 (7-byte CL2)";
        case GDM_UID_SOURCE_HIDDEN1:
            return "hidden block 1 (F3)";
        case GDM_UID_SOURCE_RANDOM:
            return "random UID (F2)";
        case GDM_UID_SOURCE_BLOCK0:
            return "real block 0 (4-byte)";
    }
    return "unknown";
}

static void gdm_build_uid4_block(const uint8_t *uid, uint8_t *block) {
    memset(block, 0, MFBLOCK_SIZE);
    memcpy(block, uid, 4);
    block[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
    block[5] = 0x08;
    block[6] = 0x04;
}

static void gdm_build_uid7_hidden_block(const uint8_t *uid, uint8_t sak, uint8_t *block) {
    memset(block, 0, MFBLOCK_SIZE);
    block[0] = 0x88;
    memcpy(&block[1], uid, 3);
    block[4] = block[0] ^ block[1] ^ block[2] ^ block[3];
    block[5] = 0x04;
    memcpy(&block[6], &uid[3], 4);
    block[10] = block[6] ^ block[7] ^ block[8] ^ block[9];
    block[11] = sak;
}

static void gdm_build_uid7_block0(const uint8_t *uid, uint8_t *block) {
    memset(block, 0, MFBLOCK_SIZE);
    memcpy(block, uid, 7);
    block[7] = 0x88;
    block[8] = 0x44;
}

static void gdm_build_uid_bridge(gdm_uid_source_t old_source, gdm_uid_source_t new_source,
                                 const uint8_t *current, const uint8_t *target, uint8_t *bridge) {
    if (new_source == GDM_UID_SOURCE_BLOCK0) {
        memcpy(bridge, target, MFBLOCK_SIZE);
        if (old_source != GDM_UID_SOURCE_BLOCK0) {
            // Keep the old personality's ATQA until config switches to 4B.
            memcpy(bridge + 8, current + 8, 2);
        }
    } else {
        memcpy(bridge, current, MFBLOCK_SIZE);
        // F3 and CL2 use real block 0 bytes 8-9, not hidden UID storage.
        bridge[8] = (new_source == GDM_UID_SOURCE_HIDDEN0) ? 0x44 : 0x04;
        bridge[9] = 0x00;
    }
}

static int gdm_write_data_block(const gdm_wakeup_t *w, uint8_t write_cmd,
                                uint8_t block_no, const uint8_t *data) {
    mf_writeblock_ex_t payload = {
        .wakeup = w->wakeup_type,
        .auth_cmd = w->auth_cmd,
        .write_cmd = write_cmd,
        .block_no = block_no,
    };
    memcpy(payload.key, w->key, sizeof(payload.key));
    memcpy(payload.block_data, data, sizeof(payload.block_data));

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp = {0};
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        return PM3_ETIMEOUT;
    }
    return resp.status;
}

static int gdm_stage_uid_block(const gdm_wakeup_t *w, uint8_t write_cmd,
                               uint8_t read_cmd, uint8_t block_no,
                               const uint8_t *data, const char *name) {
    int res = gdm_write_data_block(w, write_cmd, block_no, data);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Failed to write %s. Status: %d", name, res);
        return res;
    }

    uint8_t verify[MFBLOCK_SIZE] = {0};
    res = gdm_try_read(read_cmd, block_no, w, verify);
    if (res != PM3_SUCCESS || memcmp(data, verify, MFBLOCK_SIZE) != 0) {
        PrintAndLogEx(FAILED, "Failed to verify %s", name);
        return PM3_EPARTIAL;
    }

    PrintAndLogEx(SUCCESS, "%s written and verified", name);
    return PM3_SUCCESS;
}

static bool gdm_write_result_unknown(int status) {
    return status == PM3_ESOFT || status == PM3_ETIMEOUT || status == PM3_ETEAROFF;
}

static int gdm_select_uid(uint8_t *uid, uint8_t *uidlen) {
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_NO_RATS, NULL, 0);

    PacketResponseNG resp = {0};
    uint8_t select_status = 0;
    if (WaitForIso14aReply(&resp, 2500, NULL, &select_status) == false) {
        DropField();
        return PM3_ETIMEOUT;
    }
    if (select_status == 0) {
        DropField();
        return PM3_ECARDEXCHANGE;
    }

    const iso14a_card_select_t *card = (const iso14a_card_select_t *)resp.data.asBytes;
    if (card->uidlen != 4 && card->uidlen != 7) {
        DropField();
        return PM3_ECARDEXCHANGE;
    }

    *uidlen = card->uidlen;
    memcpy(uid, card->uid, card->uidlen);
    DropField();
    return PM3_SUCCESS;
}

static int gdm_verify_selected_uid(const uint8_t *expected, uint8_t expected_len,
                                   uint8_t *actual, uint8_t *actual_len) {
    int res = gdm_select_uid(actual, actual_len);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Card could not be selected after the UID update");
        return res;
    }
    if (*actual_len != expected_len || memcmp(actual, expected, expected_len) != 0) {
        PrintAndLogEx(FAILED, "UID verification failed. Expected %s", sprint_hex(expected, expected_len));
        PrintAndLogEx(FAILED, "Card selected with UID %s", sprint_hex(actual, *actual_len));
        return PM3_EWRONGANSWER;
    }
    return PM3_SUCCESS;
}

// Switch the card to a new UID and config. The new UID source is written and verified before
// the config selects it. block0 is the final real block 0, not used for F3. sak is for the 7-byte UID.
static int gdm_commit_uid(const gdm_wakeup_t *w, gdm_uid_source_t old_source, gdm_uid_source_t new_source,
                          const uint8_t *uid, uint8_t uidlen, uint8_t sak, const uint8_t *block0,
                          const uint8_t *old_config, const uint8_t *new_config) {
    uint8_t uid4_block[MFBLOCK_SIZE] = {0};
    uint8_t uid7_hidden[MFBLOCK_SIZE] = {0};
    if (new_source == GDM_UID_SOURCE_HIDDEN0) {
        gdm_build_uid7_hidden_block(uid, sak, uid7_hidden);
    } else if (new_source == GDM_UID_SOURCE_HIDDEN1) {
        gdm_build_uid4_block(uid, uid4_block);
    }

    uint8_t current_block0[MFBLOCK_SIZE];
    int res = gdm_try_read(ISO14443A_CMD_READBLOCK, 0, w, current_block0);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Could not read real block 0; no data was changed");
        return res;
    }
    uint8_t bridge_block0[MFBLOCK_SIZE];
    gdm_build_uid_bridge(old_source, new_source, current_block0, block0, bridge_block0);
    const uint8_t *final_block0 = (new_source == GDM_UID_SOURCE_HIDDEN1) ? bridge_block0 : block0;

    uint8_t write_cmd = ISO14443A_CMD_WRITEBLOCK;
    uint8_t read_cmd = ISO14443A_CMD_READBLOCK;
    uint8_t source_block = 0;
    const uint8_t *source_data = bridge_block0;
    if (new_source == GDM_UID_SOURCE_HIDDEN0) {
        write_cmd = MIFARE_MAGIC_GDM_WRITEBLOCK;
        read_cmd = MIFARE_MAGIC_GDM_READBLOCK;
        source_data = uid7_hidden;
    } else if (new_source == GDM_UID_SOURCE_HIDDEN1) {
        write_cmd = MIFARE_MAGIC_GDM_WRITEBLOCK;
        read_cmd = MIFARE_MAGIC_GDM_READBLOCK;
        source_block = 1;
        source_data = uid4_block;
    }
    res = gdm_stage_uid_block(w, write_cmd, read_cmd, source_block,
                              source_data, gdm_uid_source_name(new_source));
    if (res != PM3_SUCCESS) {
        if (gdm_write_result_unknown(res)) {
            PrintAndLogEx(WARNING, "The UID source write result is unknown; card storage may be partially updated");
            PrintAndLogEx(HINT, "Do not retry blindly; re-read the card state before attempting recovery");
            return PM3_EPARTIAL;
        } else if (res == PM3_EPARTIAL) {
            PrintAndLogEx(WARNING, "The UID source was written, but its readback was not verified");
            PrintAndLogEx(HINT, "The config was not changed yet, but UID storage may be changed; verify card state before retrying");
        } else {
            PrintAndLogEx(HINT, "The UID source write was rejected; the config was not changed");
        }
        return res;
    }

    if (new_source != GDM_UID_SOURCE_BLOCK0 && memcmp(current_block0, bridge_block0, MFBLOCK_SIZE) != 0) {
        res = gdm_stage_uid_block(w, ISO14443A_CMD_WRITEBLOCK, ISO14443A_CMD_READBLOCK,
                                  0, bridge_block0, "real block 0 ATQA bridge");
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "UID storage may be changed, but the ATQA bridge was not verified; config was not changed");
            return PM3_EPARTIAL;
        }
    }

    if (memcmp(old_config, new_config, MFBLOCK_SIZE) != 0) {
        if (new_source != old_source) {
            PrintAndLogEx(INFO, "Activating %s", gdm_uid_source_name(new_source));
        } else {
            PrintAndLogEx(INFO, "Updating config");
        }

        res = gdm_write_config(w->wakeup_type, w->auth_cmd, w->key, new_config);
        if (res != PM3_SUCCESS) {
            if (gdm_write_result_unknown(res)) {
                PrintAndLogEx(WARNING, "The config write result is unknown; the staged UID source may be active");
                PrintAndLogEx(HINT, "Re-read the config and verify card selection before attempting recovery");
                return PM3_EPARTIAL;
            }
            PrintAndLogEx(HINT, "The config write was rejected; the previous UID source remains selected");
            PrintAndLogEx(INFO, "The staged UID data remains in storage and may be reused after recovery");
            return res;
        }
        uint8_t verify_config[MFBLOCK_SIZE];
        if (gdm_read_config(w->wakeup_type, w->auth_cmd, w->key, verify_config) != PM3_SUCCESS ||
                memcmp(new_config, verify_config, MFBLOCK_SIZE) != 0) {
            PrintAndLogEx(WARNING, "UID storage was prepared, but the config update could not be verified");
            return PM3_EPARTIAL;
        }
    }

    uint8_t verify_uid[10] = {0};
    uint8_t verify_uidlen = 0;
    res = gdm_verify_selected_uid(uid, uidlen, verify_uid, &verify_uidlen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "The UID data was written, but normal card selection did not verify it");
        PrintAndLogEx(HINT, "The card state is partial; re-read config and UID storage before attempting recovery");
        return PM3_EPARTIAL;
    }
    if (memcmp(bridge_block0, final_block0, MFBLOCK_SIZE) != 0) {
        res = gdm_stage_uid_block(w, ISO14443A_CMD_WRITEBLOCK, ISO14443A_CMD_READBLOCK,
                                  0, final_block0, "final real block 0 representation");
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "UID changed, but final real block 0 was not verified; hidden UID cleanup was skipped");
            return PM3_EPARTIAL;
        }
    }

    bool partial = false;
    uint8_t empty_block[MFBLOCK_SIZE] = {0};
    if (old_source == GDM_UID_SOURCE_HIDDEN0 && new_source != old_source) {
        res = gdm_stage_uid_block(w, MIFARE_MAGIC_GDM_WRITEBLOCK, MIFARE_MAGIC_GDM_READBLOCK,
                                  0, empty_block, "inactive hidden block 0");
        partial = partial || (res != PM3_SUCCESS);
    } else if (old_source == GDM_UID_SOURCE_HIDDEN1 && new_source != old_source) {
        res = gdm_stage_uid_block(w, MIFARE_MAGIC_GDM_WRITEBLOCK, MIFARE_MAGIC_GDM_READBLOCK,
                                  1, empty_block, "inactive hidden block 1");
        partial = partial || (res != PM3_SUCCESS);
    }

    if (gdm_verify_selected_uid(uid, uidlen, verify_uid, &verify_uidlen) != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Card selection failed after finalizing the UID update; use the magic backdoor for recovery");
        return PM3_EPARTIAL;
    }
    if (partial) {
        PrintAndLogEx(WARNING, "UID change verified, but post-commit cleanup was incomplete");
        return PM3_EPARTIAL;
    }
    PrintAndLogEx(SUCCESS, "New UID... %s ( " _GREEN_("verified") " )", sprint_hex(verify_uid, verify_uidlen));
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_SetUid(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmsetuid",
                  "Set UID on a GDM card.\n"
                  "With no wakeup flag it auto-detects a backdoor ( gen1a or gdm alt ); a WUPA-only card is rejected.",
                  "hf mf gdmsetuid -u 01020304\n"
                  "hf mf gdmsetuid -u 01020304050607 --gen1a"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("u", "uid", "<hex>", "UID to set ( 4 or 7 hex bytes )"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_lit0(NULL, "f3d", "use F3 perso mode ( writes to hidden block 1 instead of 0 )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int uidlen = 0;
    uint8_t uid[10] = {0};
    CLIGetHexWithReturn(ctx, 1, uid, &uidlen);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 2, key, &keylen);

    bool gdm = arg_get_lit(ctx, 3);
    bool gen1a = arg_get_lit(ctx, 4);
    bool wupa = arg_get_lit(ctx, 5);
    bool f3d = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (uidlen != 4 && uidlen != 7) {
        PrintAndLogEx(FAILED, "UID must be 4 or 7 bytes, got %i", uidlen);
        return PM3_EINVARG;
    }

    uint8_t old_uid[10] = {0};
    uint8_t old_uidlen = 0;
    int old_uid_res = gdm_select_uid(old_uid, &old_uidlen);

    // Auto-detect wakeup by probing a hidden-block read; gdmsetuid needs a gen1a/gdm backdoor
    gdm_wakeup_t gw;
    int wres = gdm_resolve_for_write(gdm, gen1a, wupa, key, keylen,
                                     MIFARE_MAGIC_GDM_READBLOCK, 0, true, "hf mf gdmsetuid",
                                     &gw, NULL, NULL);
    if (wres != PM3_SUCCESS) {
        return wres;
    }
    uint8_t wakeup_type = gw.wakeup_type;
    uint8_t auth_cmd = gw.auth_cmd;
    memcpy(key, gw.key, sizeof(key));

    // Step 1: Read Config
    uint8_t config[MFBLOCK_SIZE];
    if (gdm_read_config(wakeup_type, auth_cmd, key, config) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }
    gdm_uid_source_t old_source = gdm_uid_source_from_config(config[9]);
    gdm_uid_source_t new_source = GDM_UID_SOURCE_BLOCK0;
    if (uidlen == 7) {
        new_source = GDM_UID_SOURCE_HIDDEN0;
        if (f3d) {
            PrintAndLogEx(WARNING, "F3 perso ( --f3d ) is ignored for 7-byte UID");
        }
    } else if (f3d) {
        new_source = GDM_UID_SOURCE_HIDDEN1;
    }

    if (old_uid_res == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "Old UID... %s", sprint_hex(old_uid, old_uidlen));
    } else {
        PrintAndLogEx(WARNING, "Old UID could not be selected; continuing with the magic backdoor");
    }
    PrintAndLogEx(INFO, "UID source: %s -> %s", gdm_uid_source_name(old_source), gdm_uid_source_name(new_source));

    uint8_t block0[MFBLOCK_SIZE] = {0};
    if (new_source == GDM_UID_SOURCE_HIDDEN0) {
        gdm_build_uid7_block0(uid, block0);
    } else {
        gdm_build_uid4_block(uid, block0);
    }

    uint8_t new_config[MFBLOCK_SIZE];
    memcpy(new_config, config, sizeof(new_config));
    if (new_source == GDM_UID_SOURCE_HIDDEN1) {
        new_config[9] = 0x69;
    } else if (new_source == GDM_UID_SOURCE_BLOCK0) {
        new_config[9] = 0x00;
    } else if (old_source != GDM_UID_SOURCE_HIDDEN0) {
        new_config[9] = 0x5A;
    }

    return gdm_commit_uid(&gw, old_source, new_source, uid, uidlen, 0x08, block0, config, new_config);
}

static int gdm_wipe_write_block(const gdm_wakeup_t *w, uint8_t write_cmd, uint8_t block_no, const uint8_t *data) {
    mf_writeblock_ex_t payload = {
        .wakeup = w->wakeup_type,
        .auth_cmd = w->auth_cmd,
        .write_cmd = write_cmd,
        .block_no = block_no
    };
    memcpy(payload.key, w->key, sizeof(payload.key));
    memcpy(payload.block_data, data, sizeof(payload.block_data));

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "Block %u write timed out", block_no);
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Block %u write failed. Status: %d", block_no, resp.status);
        return resp.status;
    }
    return PM3_SUCCESS;
}

static int gdm_wipe_verify_uid(const uint8_t *expected_uid) {
    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_NO_DISCONNECT, NULL, 0);

    PacketResponseNG resp;
    uint8_t select_status = 0;
    if (WaitForIso14aReply(&resp, 2500, NULL, &select_status) == false) {
        DropField();
        PrintAndLogEx(FAILED, "Could not select the card after writing the clean config");
        return PM3_ETIMEOUT;
    }

    iso14a_card_select_t card;
    memcpy(&card, resp.data.asBytes, sizeof(card));
    DropField();

    if (select_status == 0 || card.uidlen != 4 || memcmp(card.uid, expected_uid, 4) != 0) {
        PrintAndLogEx(FAILED, "Clean UID verification failed");
        if (select_status != 0) {
            PrintAndLogEx(INFO, "Expected UID: %s", sprint_hex(expected_uid, 4));
            PrintAndLogEx(INFO, "Selected UID: %s", sprint_hex(card.uid, card.uidlen));
        }
        return PM3_EFAILED;
    }

    PrintAndLogEx(SUCCESS, "Selected clean UID: %s", sprint_hex(card.uid, card.uidlen));
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_Wipe(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmwipe",
                  "Wipe a GDM card to a known clean 4-byte template.\n"
                  "Sets UID to 11223344, clears real and hidden data blocks, and sets sector trailers to default values.\n"
                  "With no wakeup flag it auto-detects a backdoor; a WUPA-only card is rejected.",
                  "hf mf gdmwipe --gdm"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_lit0("a", "all", "wipe 4K card ( 40 sectors ) instead of 1K card ( 16 sectors )"),
        arg_param_end
    };
    // allow a bare `hf mf gdmwipe` (all args optional) so the no-flag auto-detect path works
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 1, key, &keylen);

    bool gdm = arg_get_lit(ctx, 2);
    bool gen1a = arg_get_lit(ctx, 3);
    bool wupa = arg_get_lit(ctx, 4);
    bool wipe_4k = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    // Auto-detect wakeup by probing a hidden-block read; gdmwipe rewrites hidden blocks,
    // so it needs a gen1a/gdm backdoor (WUPA-only cards are rejected before any write).
    gdm_wakeup_t gw;
    int wres = gdm_resolve_for_write(gdm, gen1a, wupa, key, keylen,
                                     MIFARE_MAGIC_GDM_READBLOCK, 0, true, "hf mf gdmwipe",
                                     &gw, NULL, NULL);
    if (wres != PM3_SUCCESS) {
        return wres;
    }
    if (gw.wakeup_type == MF_WAKE_WUPA) {
        PrintAndLogEx(WARNING, "hf mf gdmwipe needs a gen1a/gdm backdoor; WUPA magic auth is insufficient");
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mf gdmsetcfg --wakestyle gen1a --wupa -k <key>") "`");
        return PM3_EFAILED;
    }
    uint8_t wakeup_type = gw.wakeup_type;
    uint8_t auth_cmd = gw.auth_cmd;
    memcpy(key, gw.key, sizeof(key));

    uint8_t clean_config[MFBLOCK_SIZE] = {0x7A, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5A, 0x00, 0x00, 0x00, 0x08};
    uint8_t cur_config[MFBLOCK_SIZE] = {0};
    if (gdm_read_config(wakeup_type, auth_cmd, key, cur_config) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Cannot preserve the current wakeup style; no data was changed");
        return PM3_EFAILED;
    }
    if (cur_config[2] == 0x00 || cur_config[2] == 0x85) {
        clean_config[2] = cur_config[2];
    } else {
        clean_config[2] = (wakeup_type == MF_WAKE_GDM_ALT) ? 0x85 : 0x00;
        PrintAndLogEx(WARNING, "Unknown wakeup style %02X; using %s", cur_config[2],
                      clean_config[2] == 0x85 ? "gdm alt ( 20/23 )" : "gen1a ( 40/43 )");
    }

    int max_sector = wipe_4k ? 40 : 16;
    uint8_t default_data[MFBLOCK_SIZE] = {0};
    uint8_t default_trailer[MFBLOCK_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t block0_data[MFBLOCK_SIZE] = {0x11, 0x22, 0x33, 0x44, 0x44, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    int failed_blocks = 0;
    int total_blocks = 0;
    uint8_t verify_data[MFBLOCK_SIZE] = {0};

    // Stage a valid 4-byte UID before changing the active UID source.
    if (gdm_wipe_write_block(&gw, ISO14443A_CMD_WRITEBLOCK, 0, block0_data) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Could not stage the clean block 0; config was not changed");
        return PM3_EFAILED;
    }
    if (gdm_try_read(ISO14443A_CMD_READBLOCK, 0, &gw, verify_data) != PM3_SUCCESS ||
            memcmp(verify_data, block0_data, MFBLOCK_SIZE) != 0) {
        PrintAndLogEx(FAILED, "Clean block 0 readback failed; config was not changed");
        return PM3_EPARTIAL;
    }
    total_blocks++;

    for (int sec = 0; sec < max_sector; sec++) {
        int first_blk = mfFirstBlockOfSector(sec);
        int num_blks = mfNumBlocksPerSector(sec);
        int trailer_blk = first_blk + num_blks - 1;

        for (int blk = first_blk; blk <= trailer_blk; blk++) {
            bool is_trailer = (blk == trailer_blk);
            uint8_t *data_to_write = is_trailer ? default_trailer : default_data;

            if (blk != 0) {
                if (gdm_wipe_write_block(&gw, ISO14443A_CMD_WRITEBLOCK, blk, data_to_write) != PM3_SUCCESS) {
                    failed_blocks++;
                }
                total_blocks++;
            }

            // Hidden blocks 0 and 1 can still hold the active 7-byte/F3 UID.
            if (blk > 1) {
                const uint8_t *hidden_data = (blk == 7) ? MF_SIGNATURE_KEYS : data_to_write;
                if (gdm_wipe_write_block(&gw, MIFARE_MAGIC_GDM_WRITEBLOCK, blk, hidden_data) != PM3_SUCCESS) {
                    failed_blocks++;
                }
                total_blocks++;
            }
        }
        PrintAndLogEx(INFO, "Wiping sector %d...", sec);
    }

    if (failed_blocks != 0) {
        PrintAndLogEx(FAILED, "Wipe incomplete - " _RED_("%d") " of %d pre-commit block writes failed", failed_blocks, total_blocks);
        PrintAndLogEx(HINT, "Hint: Config and active UID mode were left unchanged");
        return PM3_EPARTIAL;
    }

    // Commit the 4-byte personality only after its UID source is valid.
    if (gdm_write_config(wakeup_type, auth_cmd, key, clean_config) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Clean config was not committed; the card was partially wiped");
        return PM3_EPARTIAL;
    }
    PrintAndLogEx(SUCCESS, "Clean config written");

    if (gdm_wipe_verify_uid(block0_data) != PM3_SUCCESS) {
        PrintAndLogEx(HINT, "Hint: Magic wakeup remains enabled for recovery");
        return PM3_EPARTIAL;
    }

    // The clean 4-byte personality no longer uses hidden UID data.
    for (uint8_t blk = 0; blk <= 1; blk++) {
        if (gdm_wipe_write_block(&gw, MIFARE_MAGIC_GDM_WRITEBLOCK, blk, default_data) != PM3_SUCCESS) {
            failed_blocks++;
        }
    }
    if (failed_blocks != 0) {
        PrintAndLogEx(FAILED, "Clean 4-byte mode is active, but hidden UID cleanup failed");
        return PM3_EPARTIAL;
    }

    PrintAndLogEx(SUCCESS, "Wipe completed using the clean 4-byte template");
    return PM3_SUCCESS;
}

// Sector 17 is stored in hidden blocks 4-7
#define GDM_SIGSEC_BLOCK    68
#define GDM_SIGSEC_HIDBLOCK 4

static const char *gdm_size_name(uint16_t block_cnt) {
    switch (block_cnt) {
        case MIFARE_1K_EV1_MAXBLOCK:
            return "1K+";
        case MIFARE_2K_MAXBLOCK:
            return "2K";
        case MIFARE_4K_MAXBLOCK:
            return "4K";
        default:
            return "1K";
    }
}

// A smaller card may not answer above its last block, or wrap around to block 0
static bool gdm_has_blocks(const gdm_wakeup_t *w, uint16_t block_cnt) {
    uint8_t b0[MFBLOCK_SIZE] = {0};
    if (gdm_try_read_retry(ISO14443A_CMD_READBLOCK, 0, w, b0) != PM3_SUCCESS) {
        return false;
    }

    for (uint16_t b = MIFARE_1K_MAXBLOCK; b <= block_cnt; b += MIFARE_1K_MAXBLOCK) {
        uint8_t data[MFBLOCK_SIZE] = {0};
        if (gdm_try_read_retry(ISO14443A_CMD_READBLOCK, MIN(b, block_cnt - 1), w, data) != PM3_SUCCESS ||
                memcmp(data, b0, MFBLOCK_SIZE) == 0) {
            return false;
        }
    }
    return true;
}

// Length of the UID in block 0 of a dump, 0 if it has neither a valid 4 nor 7 byte layout.
static uint8_t gdm_dump_uidlen(const uint8_t *b0) {
    // 4b: UID, BCC, SAK, ATQA.  7b: UID, SAK, ATQA
    bool is_4b = (b0[0] != 0x88) && ((b0[0] ^ b0[1] ^ b0[2] ^ b0[3]) == b0[4]) && ((b0[6] & 0xC0) == 0x00);
    bool is_7b = ((b0[8] & 0xC0) == 0x40) && (b0[9] == 0x00);
    if (is_4b && is_7b) {
        // ATQA high byte or SAK
        return (b0[7] == 0x00) ? 4 : 7;
    }
    return is_4b ? 4 : (is_7b ? 7 : 0);
}

// Write a block and read it back. Writing the same data again is safe, so retry.
static int gdm_load_block(const gdm_wakeup_t *w, bool hidden, uint8_t block_no, const uint8_t *data) {
    uint8_t write_cmd = hidden ? MIFARE_MAGIC_GDM_WRITEBLOCK : ISO14443A_CMD_WRITEBLOCK;
    uint8_t read_cmd = hidden ? MIFARE_MAGIC_GDM_READBLOCK : ISO14443A_CMD_READBLOCK;

    int res = PM3_EFAILED;
    for (int i = 0; i < 3; i++) {
        res = gdm_write_data_block(w, write_cmd, block_no, data);
        if (res == PM3_ETEAROFF) {
            break;
        }

        if (res != PM3_SUCCESS) {
            continue;
        }

        uint8_t verify[MFBLOCK_SIZE] = {0};
        res = gdm_try_read(read_cmd, block_no, w, verify);
        if (res == PM3_SUCCESS) {
            if (memcmp(verify, data, MFBLOCK_SIZE) == 0) {
                return PM3_SUCCESS;
            }
            res = PM3_EWRONGANSWER;
        }
    }
    return res;
}

// Check a dump before anything is written to the card.
static int gdm_check_dump(const uint8_t *dump, uint16_t block_cnt, bool force) {
    static const uint8_t empty[4 * MFBLOCK_SIZE] = {0};
    bool has_sigsec = (block_cnt == MIFARE_1K_EV1_MAXBLOCK);
    int bad = 0;
    for (uint16_t i = 0; i < block_cnt; i++) {
        // sector 16 is not written
        if (mfIsSectorTrailer(i) == false || (has_sigsec && i == 67)) {
            continue;
        }

        if (mfValidateAccessConditions(dump + (i * MFBLOCK_SIZE) + 6) == false) {
            PrintAndLogEx(WARNING, "Invalid access conditions in sector trailer, block " _YELLOW_("%u"), i);
            bad++;
        }
    }

    if (bad && force == false) {
        PrintAndLogEx(FAILED, "Refusing to load without " _YELLOW_("--force") ". Nothing was written");
        if (has_sigsec && memcmp(dump + (GDM_SIGSEC_BLOCK * MFBLOCK_SIZE), empty, sizeof(empty)) == 0) {
            PrintAndLogEx(HINT, "Hint: Sector 17 is empty. For a 1K dump in emulator memory leave out `" _YELLOW_("--1k+") "`");
        }
        return PM3_EINVARG;
    }

    if (has_sigsec) {
        if (memcmp(dump + (64 * MFBLOCK_SIZE), empty, 3 * MFBLOCK_SIZE) != 0) {
            PrintAndLogEx(WARNING, "GDM cards have no sector 16, the data in blocks 64-66 will be " _RED_("lost"));
        } else {
            PrintAndLogEx(INFO, "GDM cards have no sector 16, blocks 64-67 are skipped");
        }

        if (memcmp(dump + (71 * MFBLOCK_SIZE) + 10, g_mifare_ql88_signature_key_b, MIFARE_KEY_SIZE) == 0) {
            PrintAndLogEx(WARNING, "This is a QL88 dump, a GDM card can't be a full copy of it");
        }
        // e.g. from cleared emulator memory
        if (memcmp(dump + (69 * MFBLOCK_SIZE), empty, 2 * MFBLOCK_SIZE) == 0 ||
                memcmp(dump + (71 * MFBLOCK_SIZE) + 10, g_mifare_default_key, MIFARE_KEY_SIZE) == 0) {
            PrintAndLogEx(WARNING, "Sector 17 has " _YELLOW_("no signature or a default key") ", it is loaded as it is");
            PrintAndLogEx(HINT, "Hint: If the original card has no sector 17, use a 1K dump or `" _YELLOW_("hf mf gdmsetcfg --sigsec off") "` afterwards");
        }
    }
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_Load(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmload",
                  "Load a 1K, 1K+ ( MFC EV1 with signature sector ), 2K or 4K dump to a GDM card, from file ( bin/eml/json )\n"
                  "or from emulator memory. Also sets the 4 or 7 byte UID mode and the signature sector to match.\n"
                  "With no wakeup flag it auto-detects a backdoor ( gen1a or gdm alt ); a WUPA-only card is rejected.",
                  "hf mf gdmload -f hf-mf-01020304-dump.bin\n"
                  "hf mf gdmload -f hf-mf-01020304-dump.bin -u 11223344   -> with another UID\n"
                  "hf mf gdmload --emu\n"
                  "hf mf gdmload --emu --1k+\n"
                  "hf mf gdmload --emu --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "emu", "from emulator memory"),
        arg_lit0(NULL, "1k+", "emulator memory has a 1K+ ( def 1K ). A file is recognised by its size"),
        arg_lit0(NULL, "2k", "emulator memory has a 2K"),
        arg_lit0(NULL, "4k", "emulator memory has a 4K"),
        arg_str0("u", "uid", "<hex>", "use this UID ( 4 or 7 hex bytes ) and a default block 0 instead of block 0 in the dump"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "force", "load sector trailers with invalid access conditions"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool from_emu = arg_get_lit(ctx, 2);
    bool emu_1kplus = arg_get_lit(ctx, 3);
    bool emu_2k = arg_get_lit(ctx, 4);
    bool emu_4k = arg_get_lit(ctx, 5);

    int uidlen = 0;
    uint8_t uid[10] = {0};
    CLIGetHexWithReturn(ctx, 6, uid, &uidlen);

    bool gdm = arg_get_lit(ctx, 7);
    bool gen1a = arg_get_lit(ctx, 8);
    bool force = arg_get_lit(ctx, 9);
    CLIParserFree(ctx);

    if (from_emu == (fnlen != 0)) {
        PrintAndLogEx(WARNING, "Please specify file or emulator memory, but not both");
        return PM3_EINVARG;
    }

    if ((emu_1kplus + emu_2k + emu_4k) > 1) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    if ((emu_1kplus || emu_2k || emu_4k) && from_emu == false) {
        PrintAndLogEx(WARNING, "`--1k+`, `--2k` and `--4k` can only be used with `--emu`");
        return PM3_EINVARG;
    }

    if (uidlen != 0 && uidlen != 4 && uidlen != 7) {
        PrintAndLogEx(FAILED, "UID must be 4 or 7 bytes, got %i", uidlen);
        return PM3_EINVARG;
    }

    // Get the dump
    uint8_t dump[MIFARE_4K_MAX_BYTES] = {0};
    uint16_t block_cnt = MIFARE_1K_MAXBLOCK;
    if (emu_1kplus) {
        block_cnt = MIFARE_1K_EV1_MAXBLOCK;
    } else if (emu_2k) {
        block_cnt = MIFARE_2K_MAXBLOCK;
    } else if (emu_4k) {
        block_cnt = MIFARE_4K_MAXBLOCK;
    }
    int res;
    if (from_emu) {
        for (uint16_t i = 0; i < block_cnt; i++) {
            if (mf_eml_get_mem(dump + (i * MFBLOCK_SIZE), i, 1) != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "Can't read from emul block: %u", i);
                return PM3_ESOFT;
            }
        }
    } else {
        uint8_t *data = NULL;
        size_t bytes_read = 0;
        res = pm3_load_dump(filename, (void **)&data, &bytes_read, MIFARE_4K_MAX_BYTES);
        if (res != PM3_SUCCESS) {
            return res;
        }

        if (bytes_read != MIFARE_1K_MAX_BYTES && bytes_read != MIFARE_1K_EV1_MAX_BYTES &&
                bytes_read != MIFARE_2K_MAX_BYTES && bytes_read != MIFARE_4K_MAX_BYTES) {
            PrintAndLogEx(FAILED, "Only 1K, 1K+, 2K and 4K dumps can be loaded, got %zu bytes", bytes_read);
            free(data);
            return PM3_EFILE;
        }
        memcpy(dump, data, bytes_read);
        block_cnt = bytes_read / MFBLOCK_SIZE;
        free(data);
    }
    bool has_sigsec = (block_cnt == MIFARE_1K_EV1_MAXBLOCK);
    bool is_4k = (block_cnt == MIFARE_4K_MAXBLOCK);
    bool own_uid = (uidlen != 0);

    // Get the UID
    if (uidlen == 4) {
        gdm_build_uid4_block(uid, dump);
    } else if (uidlen == 7) {
        gdm_build_uid7_block0(uid, dump);
    } else {
        uidlen = gdm_dump_uidlen(dump);
        if (uidlen == 0) {
            PrintAndLogEx(FAILED, "Block 0 has no valid 4 or 7 byte UID: %s", sprint_hex(dump, MFBLOCK_SIZE));
            PrintAndLogEx(HINT, "Hint: Set the UID with " _YELLOW_("-u <hex>"));
            return PM3_EINVARG;
        }
        memcpy(uid, dump, uidlen);
    }

    // SAK the card answers with. MIFARE Classic 2K has 19, Plus 2K has 08
    uint8_t *b0_sak = dump + ((uidlen == 7) ? 7 : 5);
    uint8_t sak = is_4k ? 0x18 : 0x08;
    if (block_cnt == MIFARE_2K_MAXBLOCK && (*b0_sak & 0x7F) == 0x19) {
        sak = 0x19;
    }

    if (own_uid) {
        // the default block 0 is a 1K
        *b0_sak = (uidlen == 7) ? (sak | 0x80) : sak;
        if (is_4k) {
            dump[(uidlen == 7) ? 8 : 6] = (uidlen == 7) ? 0x42 : 0x02;
        }
    } else if ((*b0_sak & 0x7F) != sak) {
        PrintAndLogEx(WARNING, "Block 0 has SAK " _YELLOW_("%02X") ", the card will answer %02X", *b0_sak, sak);
    }

    res = gdm_check_dump(dump, block_cnt, force);
    if (res != PM3_SUCCESS) {
        return res;
    }

    // Check the card. Probe a public block, ZUID and UFUID have no hidden blocks.
    gdm_wakeup_t w;
    uint8_t key[MIFARE_KEY_SIZE] = {0};
    res = gdm_resolve_for_write(gdm, gen1a, false, key, 0, ISO14443A_CMD_READBLOCK, 0, true, "hf mf gdmload",
                                &w, NULL, NULL);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (w.auth_cmd == MIFARE_MAGIC_GDM_AUTH_KEY) {
        PrintAndLogEx(WARNING, "hf mf gdmload needs a gen1a/gdm backdoor; WUPA magic auth is insufficient");
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mf gdmsetcfg --wakestyle gen1a --wupa -k <key>") "`");
        return PM3_EFAILED;
    }

    uint8_t config[MFBLOCK_SIZE] = {0};
    if (gdm_read_config(w.wakeup_type, w.auth_cmd, w.key, config) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Could not read the config. Nothing was written");
        PrintAndLogEx(HINT, "Hint: Reposition the card and try again. For other gen1a cards use `" _YELLOW_("hf mf cload") "`");
        return PM3_EFAILED;
    }

    uint8_t tmp[MFBLOCK_SIZE] = {0};
    bool has_hidden = (gdm_try_read_retry(MIFARE_MAGIC_GDM_READBLOCK, GDM_SIGSEC_HIDBLOCK, &w, tmp) == PM3_SUCCESS);

    // Also needed to leave a mode that uses them
    bool uid_hidden = (uidlen == 7) || (gdm_uid_source_from_config(config[9]) != GDM_UID_SOURCE_BLOCK0);
    if (has_hidden == false && (uid_hidden || has_sigsec || config[13] == 0x5A)) {
        PrintAndLogEx(FAILED, "Could not read the hidden blocks, they are needed for the %s. Nothing was written",
                      uid_hidden ? "UID" : "signature sector");
        PrintAndLogEx(HINT, "Hint: ZUID and UFUID cards can only be loaded with a 4 byte UID and no signature sector");
        return PM3_EFAILED;
    }

    if (block_cnt > MIFARE_1K_EV1_MAXBLOCK && gdm_has_blocks(&w, block_cnt) == false) {
        PrintAndLogEx(FAILED, "The card does not have %u blocks. Nothing was written", block_cnt);
        PrintAndLogEx(HINT, "Hint: Check the card size with `" _YELLOW_("hf mf gdmview --%s") "`", is_4k ? "4k" : "2k");
        return PM3_EFAILED;
    }

    // Without hidden blocks the card always uses block 0
    gdm_uid_source_t old_source = has_hidden ? gdm_uid_source_from_config(config[9]) : GDM_UID_SOURCE_BLOCK0;
    gdm_uid_source_t new_source = (uidlen == 7) ? GDM_UID_SOURCE_HIDDEN0 : GDM_UID_SOURCE_BLOCK0;

    // Shadow mode would drop everything written below when the field is turned off
    if (has_hidden && config[10] == 0x5A) {
        uint8_t verify[MFBLOCK_SIZE] = {0};
        config[10] = 0x00;
        if (gdm_write_config(w.wakeup_type, w.auth_cmd, w.key, config) != PM3_SUCCESS ||
                gdm_read_config(w.wakeup_type, w.auth_cmd, w.key, verify) != PM3_SUCCESS ||
                memcmp(config, verify, MFBLOCK_SIZE) != 0) {
            PrintAndLogEx(FAILED, "Could not disable shadow mode. No blocks were written");
            return PM3_EFAILED;
        }
        PrintAndLogEx(INFO, "Shadow mode disabled");
    }

    PrintAndLogEx(SUCCESS, "Loading " _GREEN_("%s") " dump with UID " _GREEN_("%s"), gdm_size_name(block_cnt), sprint_hex(uid, uidlen));
    PrintAndLogEx(INFO, "." NOLF);

    // Block 0 comes last, it is part of the UID change
    for (uint16_t i = 1; i < block_cnt; i++) {
        // sector 16 of a 1K+
        if (has_sigsec && i >= MIFARE_1K_MAXBLOCK && i < GDM_SIGSEC_BLOCK) {
            continue;
        }

        bool hidden = has_sigsec && (i >= GDM_SIGSEC_BLOCK);
        uint8_t blk = hidden ? (i - GDM_SIGSEC_BLOCK + GDM_SIGSEC_HIDBLOCK) : i;
        res = gdm_load_block(&w, hidden, blk, dump + (i * MFBLOCK_SIZE));
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(FAILED, "Failed to write %s " _YELLOW_("%u") ". Status: %d", hidden ? "hidden block" : "block", blk, res);
            PrintAndLogEx(WARNING, "Card is " _RED_("partially loaded") ", its UID was not changed");
            PrintAndLogEx(HINT, "Hint: Reposition the card and run the command again");
            return PM3_EPARTIAL;
        }
        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
    }
    PrintAndLogEx(NORMAL, "");

    uint8_t new_config[MFBLOCK_SIZE];
    memcpy(new_config, config, sizeof(new_config));
    if (new_source != old_source) {
        new_config[9] = (new_source == GDM_UID_SOURCE_HIDDEN0) ? 0x5A : 0x00;
    }

    if (has_hidden && (config[13] == 0x5A) != has_sigsec) {
        new_config[13] = has_sigsec ? 0x5A : 0x00;
        PrintAndLogEx(INFO, "Signature sector will be %s", has_sigsec ? "enabled" : "disabled");
    }

    // SAK of a 4 byte UID. Not taken from block 0, genuine cards have 88 there and answer 08
    if (config[15] != sak) {
        new_config[15] = sak;
        PrintAndLogEx(INFO, "SAK will be changed from %02X to %02X", config[15], sak);
    }

    res = gdm_commit_uid(&w, old_source, new_source, uid, uidlen, sak, dump, config, new_config);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Blocks are loaded, but the UID or config is " _RED_("not complete"));
        PrintAndLogEx(HINT, "Hint: Check the card with `" _YELLOW_("hf mf gdmgetcfg") "` first. If the config is valid, run gdmload again");
        return PM3_EPARTIAL;
    }

    PrintAndLogEx(SUCCESS, "Card loaded and verified ( " _GREEN_("ok") " )");
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_SetSig(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmsetsig",
                  "Set MFC EV1 signature on a GDM card.\n"
                  "With no wakeup flag it auto-detects a backdoor ( gen1a or gdm alt ); a WUPA-only card is rejected.",
                  "hf mf gdmsetsig -s <64 hex chars>"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("s", "sig", "<hex>", "32-byte signature ( 64 hex characters )"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int siglen = 0;
    uint8_t sig[32] = {0};
    CLIGetHexWithReturn(ctx, 1, sig, &siglen);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 2, key, &keylen);

    bool gdm = arg_get_lit(ctx, 3);
    bool gen1a = arg_get_lit(ctx, 4);
    bool wupa = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (siglen != 32) {
        PrintAndLogEx(FAILED, "Signature must be exactly 32 bytes ( 64 hex characters ), got %i bytes", siglen);
        return PM3_EINVARG;
    }

    // Auto-detect wakeup by probing a hidden-block read (block 5); gdmsetsig needs a gen1a/gdm backdoor.
    gdm_wakeup_t gw;
    int wres = gdm_resolve_for_write(gdm, gen1a, wupa, key, keylen,
                                     MIFARE_MAGIC_GDM_READBLOCK, 5, true, "hf mf gdmsetsig",
                                     &gw, NULL, NULL);
    if (wres != PM3_SUCCESS) {
        return wres;
    }
    uint8_t wakeup_type = gw.wakeup_type;
    uint8_t auth_cmd = gw.auth_cmd;
    memcpy(key, gw.key, sizeof(key));

    // Step 1: Write signature part 1 (block 5)
    mf_writeblock_ex_t write_payload = {
        .wakeup = wakeup_type,
        .auth_cmd = auth_cmd,
        .write_cmd = MIFARE_MAGIC_GDM_WRITEBLOCK, // 0xA8
        .block_no = 5
    };
    memcpy(write_payload.key, key, 6);
    memcpy(write_payload.block_data, sig, MFBLOCK_SIZE);

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&write_payload, sizeof(write_payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "Failed to write signature part 1 ( block 5 ): timeout");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Failed to write signature part 1 ( block 5 ). Status: %d", resp.status);
        return resp.status;
    }
    PrintAndLogEx(SUCCESS, "Signature part 1 written to block 5");

    // Step 2: Write signature part 2 (block 6)
    write_payload.block_no = 6;
    memcpy(write_payload.block_data, sig + MFBLOCK_SIZE, MFBLOCK_SIZE);

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&write_payload, sizeof(write_payload));
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "Failed to write signature part 2 ( block 6 ): timeout");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Failed to write signature part 2 ( block 6 ). Status: %d", resp.status);
        return resp.status;
    }
    PrintAndLogEx(SUCCESS, "Signature part 2 written to block 6");

    // Step 3: Read config and enable signature sector
    uint8_t config[MFBLOCK_SIZE];
    if (gdm_read_config(wakeup_type, auth_cmd, key, config) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    if (config[13] != 0x5A) {
        config[13] = 0x5A;
        int res = gdm_write_config(wakeup_type, auth_cmd, key, config);
        if (res != PM3_SUCCESS) {
            return res;
        }
        PrintAndLogEx(SUCCESS, "Enabled signature sector in config ( config[13] = 0x5A )");
    } else {
        PrintAndLogEx(INFO, "Signature sector already enabled in config");
    }

    // Step 4: Ensure hidden block 7 (signature sector trailer) holds the known-good value
    mf_writeblock_ex_t trailer_payload = {
        .wakeup = wakeup_type,
        .auth_cmd = auth_cmd,
        .write_cmd = MIFARE_MAGIC_GDM_WRITEBLOCK, // 0xA8 hidden write
        .block_no = 7
    };
    memcpy(trailer_payload.key, key, 6);
    memcpy(trailer_payload.block_data, MF_SIGNATURE_KEYS, MFBLOCK_SIZE);

    clearCommandBuffer();
    SendCommandNG(CMD_HF_MIFARE_WRITEBL_EX, (uint8_t *)&trailer_payload, sizeof(trailer_payload));
    if (WaitForResponseTimeout(CMD_HF_MIFARE_WRITEBL_EX, &resp, 1500) == false) {
        PrintAndLogEx(FAILED, "Failed to write signature sector trailer ( hidden block 7 ): timeout");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Failed to write signature sector trailer ( hidden block 7 ). Status: %d", resp.status);
        return resp.status;
    }
    PrintAndLogEx(SUCCESS, "Signature sector trailer written to hidden block 7");

    return PM3_SUCCESS;
}

// Sector 16 trailer of a genuine MFC EV1 1K, GDM cards have no sector 16
static const uint8_t MF_SIGNATURE_S16_KEYS[MFBLOCK_SIZE] = {
    0x5C, 0x8F, 0xF9, 0x99, 0x0D, 0xA2, 0x70, 0xF0,
    0xF8, 0x69, 0xD0, 0x1A, 0xFE, 0xEB, 0x89, 0x0A
};

typedef struct {
    uint8_t dump[MIFARE_4K_MAX_BYTES];
    uint16_t block_cnt;
    uint8_t uid[7];
    uint8_t uidlen;     // 0 = card could not be selected
    bool uid_is_static; // config was read and the UID is not random
    bool keys_hidden;   // magic auth returned key A as 0
    gdm_wakeup_t w;     // wakeup used to read the card
} gdm_card_mem_t;

// Magic auth can often read the config but not the blocks, tell how to get the backdoor.
static void gdm_print_read_hint(const gdm_wakeup_t *attempts, int count) {
    for (int i = 0; i < count; i++) {
        uint8_t cfg[MFBLOCK_SIZE] = {0};
        if (attempts[i].auth_cmd != MIFARE_MAGIC_GDM_AUTH_KEY ||
                gdm_try_read(MIFARE_MAGIC_GDM_READ_CFG, 0, &attempts[i], cfg) != PM3_SUCCESS) {
            continue;
        }

        PrintAndLogEx(WARNING, "Magic auth can't read everything on this card, use a gen1a/gdm backdoor");
        if (cfg[0] == 0x7A && cfg[1] == 0xFF) {
            PrintAndLogEx(HINT, "Hint: The backdoor is enabled, use " _YELLOW_("%s") " instead of " _YELLOW_("--wupa"), (cfg[2] == 0x85) ? "--gdm" : "--gen1a");
        } else {
            PrintAndLogEx(HINT, "Hint: Enable it with `" _YELLOW_("hf mf gdmsetcfg --wakestyle gen1a --wupa -k <key>") "`");
        }
        return;
    }
    PrintAndLogEx(HINT, "Hint: Verify that it is a GDM card and try again or reposition tag");
}

// Magic auth reads like a normal reader, key A comes back as 0.
static bool gdm_key_hidden(const gdm_wakeup_t *w, const uint8_t *trailer) {
    static const uint8_t no_key[MIFARE_KEY_SIZE] = {0};
    return (w->auth_cmd == MIFARE_MAGIC_GDM_AUTH_KEY) && (memcmp(trailer, no_key, sizeof(no_key)) == 0);
}

// Read the whole card, laid out like a `hf mf dump` file.
// block_cnt 0: 1K+ (72 blocks) if the config enables the signature sector, otherwise 1K.
static int gdm_read_card(bool gdm, bool gen1a, bool wupa, const uint8_t *key, int keylen, uint16_t block_cnt, gdm_card_mem_t *mem) {
    memset(mem, 0, sizeof(gdm_card_mem_t));

    gdm_wakeup_t attempts[3];
    int n_attempts = 0;
    if (gdm_wakeup_attempts(gdm, gen1a, wupa, key, keylen, false, attempts, &n_attempts) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    int idx = gdm_pick_wakeup(ISO14443A_CMD_READBLOCK, 0, attempts, n_attempts, mem->dump);
    if (idx < 0) {
        PrintAndLogEx(FAILED, "Failed to read block 0, no working wakeup");
        gdm_print_read_hint(attempts, n_attempts);
        return PM3_EFAILED;
    }
    mem->w = attempts[idx];
    const gdm_wakeup_t *w = &mem->w;
    if (n_attempts > 1) {
        PrintAndLogEx(INFO, "Auto-detected wakeup: " _YELLOW_("%s"), gdm_wakeup_name(w));
    }

    mem->block_cnt = (block_cnt) ? block_cnt : MIFARE_1K_MAXBLOCK;
    uint8_t cfg[MFBLOCK_SIZE] = {0};
    if (gdm_try_read_retry(MIFARE_MAGIC_GDM_READ_CFG, 0, w, cfg) == PM3_SUCCESS) {
        mem->uid_is_static = (gdm_uid_source_from_config(cfg[9]) != GDM_UID_SOURCE_RANDOM);
        if (cfg[13] == 0x5A && block_cnt) {
            PrintAndLogEx(INFO, "Config enables the signature sector, it is not read in a 2K/4K dump");
        } else if (cfg[13] == 0x5A) {
            // ZUID and UFUID have no hidden blocks, whatever their config says
            uint8_t data[MFBLOCK_SIZE] = {0};
            if (gdm_try_read_retry(MIFARE_MAGIC_GDM_READBLOCK, GDM_SIGSEC_HIDBLOCK, w, data) == PM3_SUCCESS) {
                mem->block_cnt = MIFARE_1K_EV1_MAXBLOCK;
            } else if (w->auth_cmd == MIFARE_MAGIC_GDM_AUTH_KEY) {
                PrintAndLogEx(FAILED, "Failed to read the signature sector from hidden block " _YELLOW_("%d"), GDM_SIGSEC_HIDBLOCK);
                gdm_print_read_hint(w, 1);
                return PM3_EFAILED;
            } else {
                PrintAndLogEx(WARNING, "Config enables the signature sector, but the card has no hidden blocks. Reading 1K");
            }
        }
    } else if (block_cnt) {
        PrintAndLogEx(WARNING, "Failed to read config");
    } else {
        PrintAndLogEx(WARNING, "Failed to read config, assuming a 1K without signature sector");
    }

    bool has_sigsec = (mem->block_cnt == MIFARE_1K_EV1_MAXBLOCK);
    const char *size_s = gdm_size_name(mem->block_cnt);
    PrintAndLogEx(SUCCESS, "Reading GDM MIFARE Classic " _GREEN_("%s") " card memory", size_s);
    PrintAndLogEx(INFO, "." NOLF);

    for (uint16_t i = 1; i < mem->block_cnt; i++) {
        // sector 16 of a 1K+
        if (has_sigsec && i >= MIFARE_1K_MAXBLOCK && i < GDM_SIGSEC_BLOCK) {
            continue;
        }

        bool hidden = has_sigsec && (i >= GDM_SIGSEC_BLOCK);
        uint8_t read_cmd = hidden ? MIFARE_MAGIC_GDM_READBLOCK : ISO14443A_CMD_READBLOCK;
        int blk = hidden ? (i - GDM_SIGSEC_BLOCK + GDM_SIGSEC_HIDBLOCK) : i;

        uint8_t *data = mem->dump + (i * MFBLOCK_SIZE);
        if (gdm_try_read_retry(read_cmd, blk, w, data) != PM3_SUCCESS) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(FAILED, "Failed to read %s " _YELLOW_("%d"), hidden ? "hidden block" : "block", blk);
            if (block_cnt && i >= MIFARE_1K_MAXBLOCK) {
                PrintAndLogEx(HINT, "Hint: The card may be smaller than %s", size_s);
            } else {
                gdm_print_read_hint(w, 1);
            }
            return PM3_EFAILED;
        }

        if (mfIsSectorTrailer(i) && gdm_key_hidden(w, data)) {
            mem->keys_hidden = true;
        }
        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
    }
    PrintAndLogEx(NORMAL, "");

    if (has_sigsec) {
        memcpy(mem->dump + (67 * MFBLOCK_SIZE), MF_SIGNATURE_S16_KEYS, MFBLOCK_SIZE);
        PrintAndLogEx(INFO, "GDM cards have no sector 16, blocks 64-67 are filled with EV1 defaults");
    }

    if (mem->keys_hidden) {
        PrintAndLogEx(WARNING, "Magic auth does not return key A, it is read as 0");
    }

    if (gdm_select_uid(mem->uid, &mem->uidlen) != PM3_SUCCESS) {
        mem->uidlen = 0;
        PrintAndLogEx(WARNING, "Card could not be selected, its UID was not compared with block 0");
    } else if (memcmp(mem->dump, mem->uid, mem->uidlen) != 0) {
        PrintAndLogEx(WARNING, "Card selects with UID " _YELLOW_("%s"), sprint_hex(mem->uid, mem->uidlen));
        PrintAndLogEx(WARNING, "but block 0 has       " _YELLOW_("%s"), sprint_hex(mem->dump, mem->uidlen));
    }
    return PM3_SUCCESS;
}

// The UID can come from a hidden block, a dump only has block 0 to keep it in.
// Returns true if block 0 was changed.
static bool gdm_sync_block0_uid(gdm_card_mem_t *mem) {
    uint8_t *b0 = mem->dump;
    if (mem->uidlen == 0 || mem->uid_is_static == false || memcmp(b0, mem->uid, mem->uidlen) == 0) {
        return false;
    }

    // keep SAK, ATQA and manufacturer data if block 0 already has the matching layout
    uint8_t new_b0[MFBLOCK_SIZE] = {0};
    if (mem->uidlen == 7) {
        gdm_build_uid7_block0(mem->uid, new_b0);
        memcpy(b0, new_b0, ((b0[8] & 0xC0) == 0x40) ? 7 : 10);
    } else {
        bool is_4b = ((b0[0] ^ b0[1] ^ b0[2] ^ b0[3]) == b0[4]) && ((b0[6] & 0xC0) == 0);
        gdm_build_uid4_block(mem->uid, new_b0);
        memcpy(b0, new_b0, is_4b ? 5 : 8);
    }
    return true;
}

static int CmdHF14AGen4_GDM_GetSc(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmgetsc",
                  "Get sector data from a GDM card.\n"
                  "Without `--2k` / `--4k` sector 17 is the MFC EV1 signature sector, read from hidden blocks 4-7.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( gen1a, gdm alt, or WUPA magic auth ).",
                  "hf mf gdmgetsc -s 0\n"
                  "hf mf gdmgetsc -s 17 -v\n"
                  "hf mf gdmgetsc -s 39 --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_int1("s", "sec", "<dec>", "sector number ( 0-15, 17; 2K 0-31; 4K 0-39 )"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int sec = arg_get_int_def(ctx, 1, 0);
    bool verbose = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);
    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 5, key, &keylen);
    bool gdm = arg_get_lit(ctx, 6);
    bool gen1a = arg_get_lit(ctx, 7);
    bool wupa = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    if (m2 && m4) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    // 0 = 1K or 1K+
    int max_sec = m4 ? MIFARE_4K_MAXSECTOR : (m2 ? MIFARE_2K_MAXSECTOR : 0);

    if (max_sec == 0 && sec == 16) {
        PrintAndLogEx(WARNING, "GDM cards have no sector 16");
        PrintAndLogEx(HINT, "Hint: For a 2K or 4K card use `" _YELLOW_("--2k") "` / `" _YELLOW_("--4k") "`");
        return PM3_EINVARG;
    }

    if (max_sec == 0 && (sec < 0 || sec >= MIFARE_1K_EV1_MAXSECTOR)) {
        PrintAndLogEx(WARNING, "Sector number must be 0-15 or 17");
        if (sec > 17) {
            PrintAndLogEx(HINT, "Hint: For a 2K or 4K card use `" _YELLOW_("--2k") "` / `" _YELLOW_("--4k") "`");
        }
        return PM3_EINVARG;
    }

    if (sec < 0 || (max_sec && sec >= max_sec)) {
        PrintAndLogEx(WARNING, "Sector number must be 0-%d", max_sec - 1);
        return PM3_EINVARG;
    }

    gdm_wakeup_t attempts[3];
    int n_attempts = 0;
    if (gdm_wakeup_attempts(gdm, gen1a, wupa, key, keylen, false, attempts, &n_attempts) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    bool hidden = (max_sec == 0 && sec == 17);
    uint8_t read_cmd = hidden ? MIFARE_MAGIC_GDM_READBLOCK : ISO14443A_CMD_READBLOCK;
    uint8_t first = mfFirstBlockOfSector(sec);
    uint8_t blocks = mfNumBlocksPerSector(sec);
    int src = hidden ? GDM_SIGSEC_HIDBLOCK : first;

    uint8_t data[16][MFBLOCK_SIZE] = {{0}};
    int idx = gdm_pick_wakeup(read_cmd, src, attempts, n_attempts, data[0]);
    if (idx < 0) {
        PrintAndLogEx(FAILED, "Failed to read %s " _YELLOW_("%d"), hidden ? "hidden block" : "block", src);
        if (max_sec && first >= MIFARE_1K_MAXBLOCK) {
            PrintAndLogEx(HINT, "Hint: The card may be smaller than %s", m4 ? "4K" : "2K");
        } else {
            gdm_print_read_hint(attempts, n_attempts);
        }
        return PM3_EFAILED;
    }

    if (n_attempts > 1) {
        PrintAndLogEx(INFO, "Auto-detected wakeup: " _YELLOW_("%s"), gdm_wakeup_name(&attempts[idx]));
    }

    for (int i = 1; i < blocks; i++) {
        if (gdm_try_read_retry(read_cmd, src + i, &attempts[idx], data[i]) != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Failed to read %s " _YELLOW_("%d"), hidden ? "hidden block" : "block", src + i);
            return PM3_EFAILED;
        }
    }

    if (hidden) {
        uint8_t cfg[MFBLOCK_SIZE] = {0};
        if (gdm_try_read(MIFARE_MAGIC_GDM_READ_CFG, 0, &attempts[idx], cfg) == PM3_SUCCESS && cfg[13] != 0x5A) {
            PrintAndLogEx(WARNING, "Signature sector is disabled in the config, readers can't see sector 17");
        }
    }

    if (gdm_key_hidden(&attempts[idx], data[blocks - 1])) {
        PrintAndLogEx(WARNING, "Magic auth does not return key A, it is read as 0");
    }

    mf_print_sector_hdr(sec);
    for (int i = 0; i < blocks; i++) {
        mf_print_block_one(first + i, data[i], verbose);
    }

    if (verbose) {
        decode_print_st(first + blocks - 1, data[blocks - 1]);
    } else {
        PrintAndLogEx(NORMAL, "");
    }
    return PM3_SUCCESS;
}

static int CmdHF14AGen4_GDM_View(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmview",
                  "View GDM card memory.\n"
                  "Shows 1K, or 1K+ if the MFC EV1 signature sector is enabled in the config. 2K and 4K need `--2k` / `--4k`.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( gen1a, gdm alt, or WUPA magic auth ).",
                  "hf mf gdmview\n"
                  "hf mf gdmview -v --gen1a\n"
                  "hf mf gdmview --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool verbose = arg_get_lit(ctx, 1);
    bool m2 = arg_get_lit(ctx, 2);
    bool m4 = arg_get_lit(ctx, 3);
    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 4, key, &keylen);
    bool gdm = arg_get_lit(ctx, 5);
    bool gen1a = arg_get_lit(ctx, 6);
    bool wupa = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (m2 && m4) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    uint16_t block_cnt = m4 ? MIFARE_4K_MAXBLOCK : (m2 ? MIFARE_2K_MAXBLOCK : 0);

    gdm_card_mem_t mem;
    int res = gdm_read_card(gdm, gen1a, wupa, key, keylen, block_cnt, &mem);
    if (res != PM3_SUCCESS) {
        return res;
    }
    return mf_view_dump(mem.dump, mem.block_cnt * MFBLOCK_SIZE, mem.block_cnt, verbose, false);
}

static int CmdHF14AGen4_GDM_Save(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf gdmsave",
                  "Save GDM card memory to file ( bin/json ) or into emulator memory.\n"
                  "Saves 1K, or 1K+ if the MFC EV1 signature sector is enabled in the config. 2K and 4K need `--2k` / `--4k`.\n"
                  "Block 0 is saved with the UID the card selects with. The config is not saved.\n"
                  "With no wakeup flag it auto-detects the card's access mode ( gen1a, gdm alt, or WUPA magic auth ).",
                  "hf mf gdmsave\n"
                  "hf mf gdmsave -f mydump --gen1a\n"
                  "hf mf gdmsave --emu\n"
                  "hf mf gdmsave --4k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "emu", "to emulator memory"),
        arg_lit0(NULL, "2k", "MIFARE Classic/Plus 2k"),
        arg_lit0(NULL, "4k", "MIFARE Classic 4k / S70"),
        arg_str0("k", "key", "<hex>", "key 6 bytes ( only for --wupa mode )"),
        arg_lit0(NULL, "gdm", "access: force gdm alt ( 20/23 ) magic wakeup"),
        arg_lit0(NULL, "gen1a", "access: force gen1a ( 40/43 ) magic wakeup"),
        arg_lit0(NULL, "wupa", "access: force regular wakeup ( WUPA + magic auth with key )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool fill_emulator = arg_get_lit(ctx, 2);
    bool m2 = arg_get_lit(ctx, 3);
    bool m4 = arg_get_lit(ctx, 4);
    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 5, key, &keylen);
    bool gdm = arg_get_lit(ctx, 6);
    bool gen1a = arg_get_lit(ctx, 7);
    bool wupa = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    if (m2 && m4) {
        PrintAndLogEx(WARNING, "Only specify one MIFARE Type");
        return PM3_EINVARG;
    }

    uint16_t block_cnt = m4 ? MIFARE_4K_MAXBLOCK : (m2 ? MIFARE_2K_MAXBLOCK : 0);

    gdm_card_mem_t mem;
    int res = gdm_read_card(gdm, gen1a, wupa, key, keylen, block_cnt, &mem);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (mem.keys_hidden) {
        PrintAndLogEx(FAILED, "Nothing saved, the dump would have wrong keys");
        gdm_print_read_hint(&mem.w, 1);
        return PM3_EFAILED;
    }

    if (gdm_sync_block0_uid(&mem)) {
        PrintAndLogEx(INFO, "Saving block 0 with the selected UID");
    }

    uint16_t bytes = mem.block_cnt * MFBLOCK_SIZE;

    if (fill_emulator) {
        PrintAndLogEx(INFO, "uploading to emulator memory");
        // fast push mode
        g_conn.block_after_ACK = true;
        for (int i = 0; i < mem.block_cnt; i += 5) {
            int cnt = MIN(5, mem.block_cnt - i);
            if (i + cnt == mem.block_cnt) {
                // Disable fast mode on last packet
                g_conn.block_after_ACK = false;
            }

            // the first packet zeroes the emulator memory, as in hf mf eload
            uint8_t flags = (i == 0) ? MFEMUL_MEMSET_CLEAR : 0;
            res = mf_eml_set_mem_xt(mem.dump + (i * MFBLOCK_SIZE), i, cnt, MFBLOCK_SIZE, flags);
            if (res != PM3_SUCCESS) {
                g_conn.block_after_ACK = false;
                PrintAndLogEx(FAILED, "Can't set emulator mem at block: %3d", i);
                break;
            }
        }

        if (res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "uploaded " _YELLOW_("%u") " bytes to emulator memory", bytes);
        }
    }

    // user supplied filename?
    if (fnlen < 1) {
        bool use_uid = (mem.uidlen != 0 && mem.uid_is_static);
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-mf-");
        FillFileNameByUID(fptr, use_uid ? mem.uid : mem.dump, "-dump", use_uid ? mem.uidlen : 4);
    }

    int save_res = pm3_save_mf_dump(filename, mem.dump, bytes, jsfCardMemory);
    return (save_res != PM3_SUCCESS) ? save_res : res;
}



static int CmdHF14AMfValue(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf value",
                  "MIFARE Classic value data commands\n",
                  "hf mf value --blk 16 -k FFFFFFFFFFFF --set 1000\n"
                  "hf mf value --blk 16 -k FFFFFFFFFFFF --inc 10\n"
                  "hf mf value --blk 16 -k FFFFFFFFFFFF -b --dec 10\n"
                  "hf mf value --blk 16 -k FFFFFFFFFFFF -b --get\n"
                  "hf mf value --blk 16 -k FFFFFFFFFFFF --res --transfer 30 --tk FFFFFFFFFFFF --> transfer block 16 value to block 30 ( even if block can't be incremented by ACL )\n"
                  "hf mf value --get -d 87D612007829EDFF87D6120011EE11EE\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes"),
        arg_lit0("a", NULL, "input key type is key A ( def )"),
        arg_lit0("b", NULL, "input key type is key B"),
        arg_u64_0(NULL, "inc", "<dec>", "Increment value by X ( 0 - 2147483647 )"),
        arg_u64_0(NULL, "dec", "<dec>", "Decrement value by X ( 0 - 2147483647 )"),
        arg_u64_0(NULL, "set", "<dec>", "Set value to X ( -2147483647 - 2147483647 )"),
        arg_u64_0(NULL, "transfer", "<dec>", "Transfer value to other block ( after inc/dec/restore )"),
        arg_str0(NULL, "tkey", "<hex>", "transfer key, 6 hex bytes ( if transfer is preformed to other sector )"),
        arg_lit0(NULL, "ta", "transfer key type is key A ( def )"),
        arg_lit0(NULL, "tb", "transfer key type is key B"),
        arg_lit0(NULL, "get", "Get value from block"),
        arg_lit0(NULL, "res", "Restore ( copy value to card buffer, should be used with --transfer )"),
        arg_int0(NULL, "blk", "<dec>", "block number"),
        arg_str0("d", "data", "<hex>", "block data to extract values from ( 16 hex bytes )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int keylen = 0;
    uint8_t key[6] = {0};
    CLIGetHexWithReturn(ctx, 1, key, &keylen);
    mfc_check_cli_key("Key", key, &keylen);

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 2) && arg_get_lit(ctx, 3)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 3)) {
        keytype = MF_KEY_B;
    }


    /*
        Value    /Value   Value    BLK /BLK BLK /BLK
        00000000 FFFFFFFF 00000000 10  EF   10  EF
        BLK is used to reference where the backup come from, I suspect it's just the current block for the actual value ?
        increment and decrement are an unsigned value
        set value is a signed value

        We are getting signed and/or bigger values to allow a default to be set meaning users did not supply that option.
    */
    bool has_inc = (arg_get_u64_count(ctx, 4) > 0);
    bool has_dec = (arg_get_u64_count(ctx, 5) > 0);
    bool has_trn = (arg_get_u64_count(ctx, 7) > 0);
    int64_t incval = (int64_t)arg_get_u64_def(ctx, 4, -1);
    int64_t decval = (int64_t)arg_get_u64_def(ctx, 5, -1);
    int64_t setval = (int64_t)arg_get_u64_def(ctx, 6, 0x7FFFFFFFFFFFFFFF);  // out of bounds (for int32) so not set
    int64_t trnval = (int64_t)arg_get_u64_def(ctx, 7, -1);  // block to transfer to

    int transferkeylen = 0;
    uint8_t transferkey[6] = {0};
    CLIGetHexWithReturn(ctx, 8, transferkey, &transferkeylen);
    mfc_check_cli_key("Transfer key", transferkey, &transferkeylen);

    uint8_t transferkeytype = MF_KEY_A;
    if (arg_get_lit(ctx, 9) && arg_get_lit(ctx, 10)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single transfer key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 10)) {
        transferkeytype = MF_KEY_B;
    }

    bool getval = arg_get_lit(ctx, 11);
    bool resval = arg_get_lit(ctx, 12);

    int blk = arg_get_int_def(ctx, 13, 1);

    int dlen = 0;
    uint8_t data[16] = {0};
    CLIGetHexWithReturn(ctx, 14, data, &dlen);
    bool has_readback = false;

    CLIParserFree(ctx);

    // sanity checks
    if (mfc_valid_blockno(blk) == false) {
        return PM3_EINVARG;
    }
    uint8_t blockno = blk;

    if (has_trn && (mfc_valid_blockno(trnval) == false)) {
        return PM3_EINVARG;
    }

    // Action:  0 Increment, 1 - Decrement, 2 - Restore, 3 - Set, 4 - Get, 5 - Decode from data
    // iceman:  TODO - should be enum
    uint8_t action = 4;
    uint32_t value = 0;

    // Need to check we only have 1 of inc/dec/set and get the value from the selected option
    int optionsprovided = 0;

    if (has_inc) {
        optionsprovided++;
        action = 0;
        if ((incval <= 0) || (incval > 2147483647)) {
            PrintAndLogEx(WARNING, "increment value must be between 1 and 2147483647. Got %" PRId64, incval);
            return PM3_EINVARG;
        } else
            value = (uint32_t)incval;
    }

    if (has_dec) {
        optionsprovided++;
        action = 1;
        if ((decval <= 0) || (decval > 2147483647)) {
            PrintAndLogEx(WARNING, "decrement value must be between 1 and 2147483647. Got %" PRId64, decval);
            return PM3_EINVARG;
        } else
            value = (uint32_t)decval;
    }

    if (setval != 0x7FFFFFFFFFFFFFFF) {
        optionsprovided++;
        action = 3;
        if ((setval < -2147483647) || (setval > 2147483647)) {
            PrintAndLogEx(WARNING, "set value must be between -2147483647 and 2147483647. Got %" PRId64, setval);
            return PM3_EINVARG;
        } else
            value = (uint32_t)setval;
    }

    if (resval) {
        if (has_trn == false) {
            PrintAndLogEx(WARNING, "You can't use restore without using transfer");
            return PM3_EINVARG;
        }

        optionsprovided++;
        action = 2;
    }

    if (dlen != 0)  {
        optionsprovided++;
        action = 5;
        if (dlen != 16) {
            PrintAndLogEx(WARNING, "data length must be 16 hex bytes long, got %d", dlen);
            return PM3_EINVARG;
        }
    }

    if (optionsprovided > 1) {
        PrintAndLogEx(WARNING, "must have one and only one of --inc, --dec, --set or --data");
        return PM3_EINVARG;
    }

    if (has_trn && action > 2) {
        PrintAndLogEx(WARNING, "You can't use transfer without using --inc, --dec or --res");
        return PM3_EINVARG;
    }

    if (has_trn && transferkeylen == 0 && mfSectorNum(trnval) != mfSectorNum(blockno)) {
        PrintAndLogEx(WARNING, "Transfer is preformed to other sector, but no key for new sector provided");
        return PM3_EINVARG;
    }

    // don't want to write value data and break something
    if ((blockno == 0) ||
            (mfIsSectorTrailer(blockno)) ||
            (trnval == 0) ||
            (has_trn && mfIsSectorTrailer(trnval))) {
        PrintAndLogEx(WARNING, "invalid block number, should be a data block");
        return PM3_EINVARG;
    }

    if (action < 4) {

        uint8_t isok = true;
        if (g_session.pm3_present == false) {
            return PM3_ENOTTY;
        }

        // 0 Increment, 1 - Decrement, 2 - Restore, 3 - Set, 4 - Get, 5 - Decode from data
        uint8_t block[MFBLOCK_SIZE] = {0x00};
        if (action <= 2) {
            memcpy(block, (uint8_t *)&value, 4);
        } else {
            // set value block
            PrintAndLogEx(INFO, "set value to : %d", (int32_t)value);
            uint32_t invertvalue = value ^ 0xFFFFFFFF;
            memcpy(block, (uint8_t *)&value, 4);
            memcpy(block + 4, (uint8_t *)&invertvalue, 4);
            memcpy(block + 8, (uint8_t *)&value, 4);
            block[12] = blockno;
            block[13] = (blockno ^ 0xFF);
            block[14] = blockno;
            block[15] = (blockno ^ 0xFF);
        }

        mf_value_t payload = {
            .blockno = blockno,
            .keytype = keytype,
            .transfer_keytype = transferkeytype,
            // 00 if increment, 01 if decrement, 02 if restore, 03 if set
            .action = action,
        };
        memcpy(payload.key, key, sizeof(key));

        if (action == 0) {
            PrintAndLogEx(INFO, "Value incremented by : %d", (int32_t)value);
        }
        if (action == 1) {
            PrintAndLogEx(INFO, "Value decremented by : %d", (int32_t)value);
        }

        if (trnval != -1) {

            // transfer to block
            payload.transfer_blockno = trnval;

            memcpy(payload.transfer_key, transferkey, sizeof(transferkey));
            if (mfSectorNum(trnval) != mfSectorNum(blockno)) {
                payload.need_auth = 1; // should send nested auth
            }
            PrintAndLogEx(INFO, "Transfer block no %u to block %" PRId64, blockno, trnval);

        } else {
            payload.transfer_blockno = 0;
            if (keytype < 2) {
                PrintAndLogEx(INFO, "Writing block no %u, key type:%c - %s", blockno, (keytype == MF_KEY_B) ? 'B' : 'A', sprint_hex_inrow(key, sizeof(key)));
            } else {
                PrintAndLogEx(INFO, "Writing block no %u, key type:%02x - %s", blockno, MIFARE_AUTH_KEYA + keytype, sprint_hex_inrow(key, sizeof(key)));
            }
        }

        memcpy(payload.blockdata, block, sizeof(block));

        clearCommandBuffer();
        SendCommandNG(CMD_HF_MIFARE_VALUE, (uint8_t *)&payload, sizeof(payload));

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_MIFARE_VALUE, &resp, 1500) == false) {
            PrintAndLogEx(FAILED, "command execution time out");
            return PM3_ETIMEOUT;
        }
        isok = (resp.status == PM3_SUCCESS);

        // device reads the block back in the same session
        if (isok && resp.length == MFBLOCK_SIZE) {
            memcpy(data, resp.data.asBytes, MFBLOCK_SIZE);
            has_readback = true;
        }

        if (isok) {
            PrintAndLogEx(SUCCESS, "Update ... : " _GREEN_("success"));
            getval = true;
            // all ok so set flag to read current value
        } else {
            PrintAndLogEx(FAILED, "Update ... : " _RED_("failed"));
        }
    }

    // If all went well getval will be true, so read the current value and display
    if (getval) {
        int32_t readvalue;
        int res = -1;

        if (action == 5) {
            res = PM3_SUCCESS;
            // already have data from command line
        } else if (action < 4) {
            res = (has_readback) ? PM3_SUCCESS : PM3_ESOFT;
        } else {
            if (trnval == -1) {
                res = mf_read_block(blockno, keytype, key, data);
            } else {
                if (mfSectorNum(trnval) != mfSectorNum(blockno)) {
                    res = mf_read_block(trnval, transferkeytype, transferkey, data);
                } else {
                    res = mf_read_block(trnval, keytype, key, data);
                }
            }
        }

        if (res == PM3_SUCCESS) {
            if (mfc_value(data, &readvalue))  {
                PrintAndLogEx(SUCCESS, "Dec ...... : " _YELLOW_("%" PRIi32), readvalue);
                PrintAndLogEx(SUCCESS, "Hex ...... : " _YELLOW_("0x%" PRIX32), readvalue);
            } else {
                PrintAndLogEx(FAILED, "No value block detected");
            }
        } else {
            PrintAndLogEx(FAILED, "failed to read value block");
        }
    }

    return PM3_SUCCESS;
}

// Encode the normalized Wiegand payload into the sentinel-prefixed byte layout stored in
// the HID-specific MIFARE payload block.
static int hfmf_encodehid_pack_block5(const char *binstr, uint8_t *block) {
    if (block == NULL) {
        return PM3_EINVARG;
    }

    // MIFARE block 5 stores the Wiegand payload with the same sentinel-prefixed layout
    // expected by existing HID cards: one leading 1 followed by the logical payload bits.
    return wiegand_pack_sentinel_bytes(binstr, block + 1, MFBLOCK_SIZE - 1);
}

static int CmdHFMFHidEncode(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf encodehid",
                  "Encode HID/Wiegand data to a MIFARE Classic card\n"
                  "Use one of --bin, --raw, --new, or --wiegand/--fc/--cn",
                  "hf mf encodehid --bin 10001111100000001010100011            -> FC 31 CN 337 ( H10301 )\n"
                  "hf mf encodehid --raw 063E02A3\n"
                  "hf mf encodehid --new 068F80A8C0\n"
                  "hf mf encodehid -w H10301 --fc 31 --cn 337\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "bin", "<bin>", "Binary string i.e 0001001001"),
        arg_str0(NULL, "raw", "<hex>", "HID raw hex with sentinel bit already present"),
        arg_str0(NULL, "new", "<hex>", "new ASN.1 PACS hex from `wiegand encode --new`"),
        arg_u64_0(NULL, "fc", "<dec>", "facility code"),
        arg_u64_0(NULL, "cn", "<dec>", "card number"),
        arg_str0("w",   "wiegand", "<format>", "see " _YELLOW_("`wiegand list`") " for available formats"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t bin[121] = {0};
    int bin_len = sizeof(bin) - 1; // CLIGetStrWithReturn does not guarantee string to be null-terminated
    CLIGetStrWithReturn(ctx, 1, bin, &bin_len);
    bin[bin_len] = '\0';

    uint8_t raw[15] = {0};
    int raw_len = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), raw, sizeof(raw), &raw_len);

    uint8_t new_pacs[13] = {0};
    int new_pacs_len = 0;
    res |= CLIParamHexToBuf(arg_get_str(ctx, 3), new_pacs, sizeof(new_pacs), &new_pacs_len);

    wiegand_card_t card;
    memset(&card, 0, sizeof(wiegand_card_t));
    card.FacilityCode = arg_get_u32_def(ctx, 4, 0);
    card.CardNumber = arg_get_u64_def(ctx, 5, 0);

    char format[16] = {0};
    int format_len = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 6), (uint8_t *)format, sizeof(format), &format_len);

    bool verbose = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (res) {
        PrintAndLogEx(ERR, "Error parsing hex input");
        return PM3_EINVARG;
    }

    if (bin_len > 119) {
        PrintAndLogEx(ERR, "Binary wiegand string must be less than 120 bits");
        return PM3_EINVARG;
    }

    int input_modes = 0;
    input_modes += (bin_len > 0);
    input_modes += (raw_len > 0);
    input_modes += (new_pacs_len > 0);
    input_modes += (format_len > 0 || card.FacilityCode != 0 || card.CardNumber != 0);
    if (input_modes != 1) {
        PrintAndLogEx(ERR, "Use exactly one of `--bin`, `--raw`, `--new`, or `--wiegand/--fc/--cn`");
        return PM3_EINVARG;
    }

    if (format_len > 0 && card.FacilityCode == 0 && card.CardNumber == 0) {
        PrintAndLogEx(ERR, "`--wiegand` requires `--fc` or `--cn`");
        return PM3_EINVARG;
    }

    if (format_len == 0 && (card.FacilityCode != 0 || card.CardNumber != 0)) {
        PrintAndLogEx(ERR, "`--fc` and `--cn` require `--wiegand`");
        return PM3_EINVARG;
    }

    uint8_t card_blocks[] = {
        0x1B, 0x01, 0x4D, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x78, 0x77, 0x88, 0xC1, 0x89, 0xEC, 0xA9, 0x7F, 0x8C, 0x2A,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x49, 0x44, 0x20, 0x49, 0x53, 0x78, 0x77, 0x88, 0xAA, 0x20, 0x47, 0x52, 0x45, 0x41, 0x54,
    };

    wiegand_input_t input;
    memset(&input, 0, sizeof(input));
    if (bin_len) {
        res = wiegand_set_plain_binstr((char *)bin, &input);
    } else if (raw_len) {
        res = wiegand_pack_from_raw_hid(raw, raw_len, &input);
    } else if (new_pacs_len) {
        res = wiegand_set_new_pacs_binstr(new_pacs, new_pacs_len, &input);
    } else {
        int format_idx = HIDFindCardFormat(format);
        if (format_idx == -1) {
            PrintAndLogEx(WARNING, "Unknown format: " _YELLOW_("%s"), format);
            return PM3_EINVARG;
        }
        res = wiegand_pack_from_formatted(format_idx, &card, false, &input);
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to encode HID input");
        return res;
    }

    // Unlike LF HID transport, block 5 only needs the normalized bitstring. Raw/new/formatted
    // inputs all converge here after the shared Wiegand layer has stripped transport framing.
    if (hfmf_encodehid_pack_block5(input.binstr, card_blocks + (MFBLOCK_SIZE * 4)) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Encoded Wiegand payload is too large to fit in the MIFARE payload");
        return PM3_EINVARG;
    }

    uint8_t empty[MIFARE_KEY_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    bool write_ok = true;
    for (uint8_t i = 0; i < (sizeof(card_blocks) / MFBLOCK_SIZE); i++) {

        if (verbose) {
            PrintAndLogEx(INFO, "Writing %u - %s", (i + 1), sprint_hex_inrow(card_blocks + (i * MFBLOCK_SIZE), MFBLOCK_SIZE));
        }

        if (mf_write_block((i + 1), MF_KEY_A, empty, card_blocks + (i * MFBLOCK_SIZE)) == PM3_EFAILED) {
            if (mf_write_block((i + 1), MF_KEY_B, empty, card_blocks + (i * MFBLOCK_SIZE)) == PM3_EFAILED) {
                PrintAndLogEx(WARNING, "failed writing block %d using default empty key", (i + 1));
                write_ok = false;
                break;
            }
        }
    }
    if (write_ok == false) {
        PrintAndLogEx(WARNING, "Make sure card is wiped before running this command");
    }
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHF14AMfSAM(const char *Cmd) {
    return hid_sam_iso14a_cmd(Cmd, "hf mf sam", CMD_HF_SAM_MFC, HID_SRC_MFC);
}

static bool mf_info_transit_check(void *ctx, uint8_t sector, uint8_t keytype, const uint8_t *keys, size_t n, uint64_t *found) {
    (void)ctx;
    uint8_t kb[16 * MIFARE_KEY_SIZE];
    n = MIN(n, ARRAYLEN(kb) / MIFARE_KEY_SIZE);
    memcpy(kb, keys, n * MIFARE_KEY_SIZE);
    return mf_check_keys(mfFirstBlockOfSector(sector), keytype, false, n, kb, found) == PM3_SUCCESS;
}

// Transit fingerprint, reuses the keys info found, then the two stage signature probe
static void mf_info_transit(const sector_t *e_sector, uint8_t sectors, uint8_t keytype, const uint8_t *key,
                            const uint8_t *uid, uint8_t uidlen, transit_idents_t *ids) {

    transit_mfc_info_t info;
    memset(&info, 0, sizeof(info));
    info.uid = uid;
    info.uidlen = uidlen;
    for (uint8_t s = 0; e_sector != NULL && s < sectors && s < TRANSIT_MFC_MAX_SECTORS; s++) {
        for (uint8_t t = 0; t < 2; t++) {
            info.found[s][t] = e_sector[s].foundKey[t];
            info.key[s][t] = e_sector[s].Key[t];
        }
    }

    // MAD block 1 with the sector 0 key info found
    uint8_t blk1[MFBLOCK_SIZE] = {0};
    if (keytype != 0xFF && mf_read_block(1, keytype, key, blk1) == PM3_SUCCESS) {
        info.block1 = blk1;
    }

    transit_mfc_probe(&info, TRANSIT_MFC_MAX_SECTORS, mf_info_transit_check, NULL);
    transit_mfc_identify(&info, ids);
}

// Fab by revision byte. Not from a public spec, seen in a vendor app.
static const char *mfc_nxp_fab_str(uint8_t rev) {
    switch (rev) {
        case 0x46:
        case 0xC0:
        case 0xE0:
            return "ICN8";
        case 0x47:
            return "Fishkill";
        case 0x48:
        case 0xC1:
            return "ASMC";
        case 0xC2:
        case 0xC4:
        case 0xC7:
        case 0xE1:
        case 0xE2:
            return "SSMC";
        case 0xC8:
        case 0xE3:
        case 0xE4:
            return "TSMC";
        default:
            return NULL;
    }
}

static bool mfc_nxp_revision_known(uint8_t rev) {
    return (rev >= 0x44 && rev <= 0x48) || rev == 0x50 || rev == 0x64 ||
           (rev >= 0xC0 && rev <= 0xC9) || (rev >= 0xE0 && rev <= 0xE5);
}

// Year from two BCD digits, -1 when not valid
static int mfc_nxp_bcd_year(uint8_t b) {
    int y = transit_bcd(b);
    return (y < 0) ? -1 : 2000 + y;
}

// Production week and year from block 0, layouts also from the vendor app
static bool mfc_nxp_date(const uint8_t *b, bool uid7, uint8_t rev, int *week, int *year) {
    int w = -1;
    int y = -1;

    if (uid7) {
        if (rev == 0xC2 || rev == 0xC5) {
            return false;
        }
        w = transit_bcd(b[14]);
        y = mfc_nxp_bcd_year(b[15]);
    } else if (isdigit(b[12]) && isdigit(b[13]) && b[14] >= '0' && b[14] <= 'C' && isdigit(b[15])) {
        // ASCII, the tens of the year count on after 9, so ':' is 200x
        w = ((b[12] - '0') * 10) + (b[13] - '0');
        y = ((b[14] - '0') * 10) + (b[15] - '0');
        if (y >= 80) {
            y += 1900;
        } else if (y <= 1) {
            y += 2000;
        } else {
            return false;
        }
    } else if (b[9] == 0 || b[15] == 0) {
        return false;
    } else if (rev == 0xC5 || rev == 0xC6) {
        w = b[9];
        y = 2000 + b[15];
    } else if (rev == 0xC2 || rev == 0xC4 || (rev >= 0xC7 && rev <= 0xC9) || (rev >= 0xE1 && rev <= 0xE5)) {
        w = transit_bcd(b[9]);
        y = mfc_nxp_bcd_year(b[15]);
    } else {
        w = transit_bcd(b[14]);
        y = mfc_nxp_bcd_year(b[15]);
    }

    if (w < 1 || w > 53 || y < 1980 || y > 2049) {
        return false;
    }
    *week = w;
    *year = y;
    return true;
}

// Block 0 is easy to copy, so this is what the card reports, not a proof
static void mfc_print_nxp_production(const uint8_t *b, const uint8_t *uid, uint8_t uidlen, bool backdoor) {
    bool uid4 = (uidlen == 4) && (memcmp(uid, b, 4) == 0);
    // a random 4 byte UID has the 7 byte one in block 0
    bool uid7 = (uid4 == false) && (b[0] == 0x04) && (uidlen == 4 || (uidlen == 7 && memcmp(uid, b, 7) == 0));
    if (uid4 && (b[0] ^ b[1] ^ b[2] ^ b[3]) != b[4]) {
        return;
    }

    if (uid4 == false && uid7 == false) {
        return;
    }

    uint8_t rev = uid7 ? b[10] : b[8];
    if (mfc_nxp_revision_known(rev) == false) {
        return;
    }

    // a clone chip, only the old MF1ICS5003 and 5004 have a backdoor key
    if (backdoor && rev != 0x44 && rev != 0x45) {
        return;
    }

    const char *fab = mfc_nxp_fab_str(rev);
    int week = 0;
    int year = 0;
    char date[24] = {0};
    if (mfc_nxp_date(b, uid7, rev, &week, &year)) {
        snprintf(date, sizeof(date), ", week %d / %d", week, year);
    }
    PrintAndLogEx(SUCCESS, " NXP: rev %02X%s%s%s", rev, (fab != NULL) ? ", " : "", (fab != NULL) ? fab : "", date);
}

static int CmdHF14AMfInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf info",
                  "Information and check vulnerabilities in a MIFARE Classic card\n"
                  "Some cards in order to extract information you need to specify key\n"
                  "and/or specific keys in the command line",
                  "hf mf info\n"
                  "hf mf info -k FFFFFFFFFFFF -n -v\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "blk", "<dec>", "block number"),
        arg_lit0("a", NULL, "input key type is key A ( def )"),
        arg_lit0("b", NULL, "input key type is key B"),
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes"),
        arg_lit0("n", "nack", "do nack test"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int blockn = arg_get_int_def(ctx, 1, 0);
    if (mfc_valid_blockno(blockn) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 2) && arg_get_lit(ctx, 3)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 3)) {
        keytype = MF_KEY_B;
    }

    int keylen = 0;
    uint8_t key[100 * MIFARE_KEY_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CLIGetHexWithReturn(ctx, 4, key, &keylen);

    bool do_nack_test = arg_get_lit(ctx, 5);
    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    uint8_t dbg_curr = DBG_NONE;
    if (getDeviceDebugLevel(&dbg_curr) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    if (keylen != 0 && keylen != MIFARE_KEY_SIZE) {
        PrintAndLogEx(ERR, "Key length must be %u bytes, got %d", MIFARE_KEY_SIZE, keylen);
        return PM3_EINVARG;
    }

    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE | ISO14A_NO_DISCONNECT, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_11243 = 0;
    if (WaitForIso14aReply(&resp, 2500, NULL, &sel_11243) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        DropField();
        return PM3_ETIMEOUT;
    }

    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    /*
        0: couldn't read
        1: OK, with ATS
        2: OK, no ATS
        3: proprietary Anticollision
    */
    uint64_t select_status = sel_11243;

    // try to request ATS even if tag claims not to support it. If yes => 4
    if (select_status == 2) {
        uint8_t rats[] = { 0xE0, 0x80 }; // FSDI=8 (FSD=256), CID=0
        clearCommandBuffer();
        SendIso14aReader(ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT, rats, sizeof(rats));
        uint16_t rlen_11266 = 0;
        if (WaitForIso14aReply(&resp, 2500, &rlen_11266, NULL) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            return PM3_ETIMEOUT;
        }

        // Only a well formed ATS, TL plus the bytes TL counts plus CRC, means the
        // PICC entered ISO14443-4.  A 4 bit NAK to RATS is not an ATS.
        if ((rlen_11266 > 3) && (resp.data.asBytes[0] == rlen_11266 - 2)) {
            memcpy(card.ats, resp.data.asBytes, rlen_11266);
            card.ats_len = rlen_11266; // note: ats_len includes CRC Bytes
            select_status = 4;
        }
    }

    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return select_status;
    }

    if (select_status == 3) {
        PrintAndLogEx(INFO, "Card doesn't support standard iso14443-3 anticollision");

        if (verbose) {
            PrintAndLogEx(SUCCESS, "ATQA: %02X %02X", card.atqa[1], card.atqa[0]);
        }
        return select_status;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("ISO14443-a Information") " -----------------------------");
    PrintAndLogEx(SUCCESS, " UID: " _GREEN_("%s"), sprint_hex(card.uid, card.uidlen));
    PrintAndLogEx(SUCCESS, "ATQA: " _GREEN_("%02X %02X"), card.atqa[1], card.atqa[0]);
    PrintAndLogEx(SUCCESS, " SAK: " _GREEN_("%02X [%" PRIu64 "]"), card.sak, select_status);


    uint8_t ats_hist_pos = 0;
    if ((card.ats_len > 3) && (card.ats[0] > 1)) {
        ats_hist_pos = 2;
        ats_hist_pos += (card.ats[1] & 0x10) == 0x10;
        ats_hist_pos += (card.ats[1] & 0x20) == 0x20;
        ats_hist_pos += (card.ats[1] & 0x40) == 0x40;
    }

    version_hw_t version_hw = {0};
    // if 4b UID or NXP, try to get version
    int res = hf14a_getversion_data(&card, select_status, &version_hw);
    DropField();
    bool version_hw_available = (res == PM3_SUCCESS);

    int card_type = detect_nxp_card(card.sak
                                    , ((card.atqa[1] << 8) + card.atqa[0])
                                    , select_status
                                    , card.ats_len - ats_hist_pos
                                    , card.ats + ats_hist_pos
                                    , card.ats_len
                                    , card.ats
                                    , version_hw_available
                                    , &version_hw
                                   );

    if ((card_type & MTDESFIRE) == MTDESFIRE) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "MIFARE DESFire detected");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfdes info") "`");
        goto out;
    }

    if ((card_type & MTULTRALIGHT) == MTULTRALIGHT) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "MIFARE Ultralight / NTAG detected");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfu info") "`");
        goto out;
    }

    if ((card_type & MTPLUS) == MTPLUS) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "MIFARE Plus detected");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfp info") "`");
    }

    if ((card_type & MTEMV) == MTEMV) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "EMV detected");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("emv info") "`");
    }

    // SAK 20, no MIFARE Classic emulation
    if ((card_type & HID_SEOS) == HID_SEOS) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "HID SEOS detected");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf seos info") "`");
        goto out;
    }

    if ((card_type & MTFUDAN) == MTFUDAN) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "FUDAN FM11RF005 detected");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf fudan dump") "`");
        goto out;
    }

    if (setDeviceDebugLevel(verbose ? MAX(dbg_curr, DBG_INFO) : DBG_NONE, false) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    uint8_t fkey[MIFARE_KEY_SIZE] = {0};
    uint8_t fKeyType = 0xFF;

    uint64_t tmpkey = 0;
    mfc_algo_saflok_one(card.uid, 0, MF_KEY_A, &tmpkey);
    num_to_bytes(tmpkey, MIFARE_KEY_SIZE, key + MIFARE_KEY_SIZE);
    mfc_algo_microel_one(card.uid, 0, MF_KEY_A, &tmpkey);
    num_to_bytes(tmpkey, MIFARE_KEY_SIZE, key + (2 * MIFARE_KEY_SIZE));

    int sectorsCnt = 2;
    uint8_t *keyBlock = NULL;
    uint32_t keycnt = 0;
    res = mf_load_keys(&keyBlock, &keycnt, key, MIFARE_KEY_SIZE * 3, NULL, 0, true, false);
    if (res != PM3_SUCCESS) {
        return res;
    }

    // create/initialize key storage structure
    sector_t *e_sector = NULL;
    if (initSectorTable(&e_sector, sectorsCnt) != PM3_SUCCESS) {
        free(keyBlock);
        return PM3_EMALLOC;
    }

    // probe first, the NXP line goes under SAK
    uint8_t blockdata[MFBLOCK_SIZE] = {0};
    res = mf_check_keys_fast(sectorsCnt, true, true, 1, keycnt, keyBlock, e_sector, false, verbose);
    bool keys_found = (res == PM3_SUCCESS || res == PM3_EPARTIAL);
    // Identify Backdoor keyed cards
    if (keys_found) {

        if (e_sector[0].foundKey[MF_KEY_A]) {
            num_to_bytes(e_sector[0].Key[MF_KEY_A], MIFARE_KEY_SIZE, fkey);
            if (mf_read_block(0, MF_KEY_A, fkey, blockdata) == PM3_SUCCESS) {
                fKeyType = MF_KEY_A;
            }
        }

        if (e_sector[0].foundKey[MF_KEY_B]) {
            if (fKeyType == 0xFF) {
                num_to_bytes(e_sector[0].Key[MF_KEY_B], MIFARE_KEY_SIZE, fkey);
                if (mf_read_block(0, MF_KEY_B, fkey, blockdata) == PM3_SUCCESS) {
                    fKeyType = MF_KEY_B;
                }
            }
        }
    }

    uint8_t k08s[MIFARE_KEY_SIZE] = {0xA3, 0x96, 0xEF, 0xA4, 0xE2, 0x4F};
    uint8_t k08[MIFARE_KEY_SIZE] = {0xA3, 0x16, 0x67, 0xA8, 0xCE, 0xC1};
    uint8_t k32n[MIFARE_KEY_SIZE] = {0x51, 0x8B, 0x33, 0x54, 0xE7, 0x60};
    uint8_t k32n2[MIFARE_KEY_SIZE] = {0x73, 0xB9, 0x83, 0x6C, 0xF1, 0x68};
    const uint8_t *bd_key = NULL;
    if (mf_read_block(0, 4, k08s, blockdata) == PM3_SUCCESS) {
        bd_key = k08s;
    } else if (mf_read_block(0, 4, k08, blockdata) == PM3_SUCCESS) {
        bd_key = k08;
    } else if (mf_read_block(0, 4, k32n, blockdata) == PM3_SUCCESS) {
        bd_key = k32n;
    } else if (mf_read_block(0, 4, k32n2, blockdata) == PM3_SUCCESS) {
        bd_key = k32n2;
    }

    if (bd_key != NULL) {
        fKeyType = MF_KEY_BD;
        memcpy(fkey, bd_key, sizeof(fkey));
    }

    bool bd_same = false;
    uint8_t bd_hint_type = 0xFF;
    if ((fKeyType == MF_KEY_A) || (fKeyType == MF_KEY_B)) {
        // we've a key but not a backdoor key
        uint8_t blockdata2[MFBLOCK_SIZE] = {0};
        if (mf_read_block(0, fKeyType + 4, fkey, blockdata2) == PM3_SUCCESS) {
            bd_same = true;
        } else if (detect_classic_auth(MF_KEY_BD)) {
            bd_hint_type = fKeyType;
            fKeyType = MF_KEY_BD;
        }
    }

    bool have_block0 = (fKeyType != 0xFF);

    uint16_t magic = mf_magic_ident(true, MF_KEY_B, e_sector[0].Key[MF_KEY_B]);
    if (magic == MAGIC_FLAG_NONE) {
        magic = mf_magic_ident(true, MF_KEY_A, e_sector[0].Key[MF_KEY_A]);
    }

    // MIFARE Plus and emulated cards answer RATS
    if (have_block0 && (card.ats_len == 0) && (magic == MAGIC_FLAG_NONE)) {
        mfc_print_nxp_production(blockdata, card.uid, card.uidlen, (fKeyType == MF_KEY_BD));
    }

    uint8_t signature[32] = {0};
    res = read_mfc_ev1_signature(signature);
    if (res == PM3_SUCCESS) {
        mfc_ev1_print_signature(card.uid, card.uidlen, signature, sizeof(signature));
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Keys Information"));

    if (keys_found) {

        if (e_sector[0].foundKey[MF_KEY_A]) {
            PrintAndLogEx(SUCCESS, "Sector 0 key A... " _GREEN_("%012" PRIX64), e_sector[0].Key[MF_KEY_A]);
        }

        if (e_sector[0].foundKey[MF_KEY_B]) {
            PrintAndLogEx(SUCCESS, "Sector 0 key B... " _GREEN_("%012" PRIX64), e_sector[0].Key[MF_KEY_B]);
        }

        if (e_sector[1].foundKey[MF_KEY_A]) {
            PrintAndLogEx(SUCCESS, "Sector 1 key A... " _GREEN_("%012" PRIX64), e_sector[1].Key[MF_KEY_A]);
        }

        if (e_sector[1].foundKey[MF_KEY_B]) {
            PrintAndLogEx(SUCCESS, "Sector 1 key B... " _GREEN_("%012" PRIX64), e_sector[1].Key[MF_KEY_B]);
        }
    }

    if (bd_key != NULL) {
        PrintAndLogEx(SUCCESS, "Backdoor key..... " _YELLOW_("%s"), sprint_hex_inrow(bd_key, MIFARE_KEY_SIZE));
    }

    if (bd_same) {
        PrintAndLogEx(SUCCESS, "Backdoor key..... " _GREEN_("same as key A/B"));
    } else if (bd_hint_type != 0xFF) {
        PrintAndLogEx(SUCCESS, "Backdoor key..... " _RED_("detected but unknown!"));
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf nested --blk 0 -%s -k %s --tblk 0 --tc %i") "`"
                      , (bd_hint_type == MF_KEY_A) ? "a" : "b"
                      , sprint_hex_inrow(fkey, MIFARE_KEY_SIZE)
                      , bd_hint_type + 4
                     );
    }

    if (have_block0) {
        PrintAndLogEx(SUCCESS, "Block 0.......... %s | " NOLF, sprint_hex_inrow(blockdata, MFBLOCK_SIZE));
        PrintAndLogEx(NORMAL, "%s", sprint_ascii(blockdata + 8, 8));
    }

    transit_idents_t transit_ids;
    mf_info_transit(e_sector, sectorsCnt, fKeyType, fkey, card.uid, card.uidlen, &transit_ids);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Fingerprint"));
    bool expect_static_enc_nonce = false;

    if (fKeyType != 0xFF) {
        // cards with known backdoor
        if (card.sak != 0x20  && memcmp(blockdata + 8, "\x62\x63\x64\x65\x66\x67\x68\x69", 8) == 0) {
            // backdoor might be present, or just a clone reusing Fudan MF data...
            PrintAndLogEx(SUCCESS, "Fudan based card");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08s, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x08\x04\x00", 3) == 0
                   && (blockdata[8] == 0x03 || blockdata[8] == 0x04 || blockdata[8] == 0x05) && blockdata[15] == 0x90) {
            // 0390/0490/0590 with RF08S backdoor key
            PrintAndLogEx(SUCCESS, "Fudan FM11RF08S %02X%02X", blockdata[8], blockdata[15]);
            expect_static_enc_nonce = true;
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08s, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x08\x04\x00", 3) == 0
                   && (blockdata[8] == 0x03 || blockdata[8] == 0x04) && blockdata[15] == 0x91) {
            // 0391/0491 with RF08S backdoor key
            PrintAndLogEx(SUCCESS, "Fudan FM11RF08 %02X%02X with advanced verification method", blockdata[8], blockdata[15]);
            expect_static_enc_nonce = false;
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08s, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x00\x03\x00\x10", 4) == 0
                   && blockdata[15] == 0x90) {
            // 1090 with RF08S backdoor key
            PrintAndLogEx(SUCCESS, "Fudan FM11RF08S-7B %02X%02X", blockdata[8], blockdata[15]);
            expect_static_enc_nonce = true;
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x08\x04\x00", 3) == 0
                   && (blockdata[8] == 0x04 || blockdata[8] == 0x05) && blockdata[15] == 0x98) {
            // 0498/0598 with RF08 backdoor key
            PrintAndLogEx(SUCCESS, "Fudan FM11RF08S %02X%02X", blockdata[8], blockdata[15]);
            expect_static_enc_nonce = true;
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x08\x04\x00", 3) == 0
                   && (blockdata[8] >= 0x01 && blockdata[8] <= 0x03) && blockdata[15] == 0x1D) {
            // 011D/021D/031D with RF08 backdoor key
            PrintAndLogEx(SUCCESS, "Fudan FM11RF08");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x00\x01\x00\x10", 4) == 0
                   && blockdata[15] == 0x1D) {
            // 101D with RF08 backdoor key
            PrintAndLogEx(SUCCESS, "Fudan FM11RF08-7B");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k32n, sizeof(fkey)) == 0
                   && card.sak == 0x18 && memcmp(blockdata + 5, "\x18\x02\x00\x46\x44\x53\x37\x30\x56\x30\x31", 11) == 0) {
            PrintAndLogEx(SUCCESS, "Fudan FM11RF32N");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k32n2, sizeof(fkey)) == 0
                   && card.sak == 0x18 && memcmp(blockdata + 5, "\x18\x02\x00\x46\x44\x53\x37\x30\x56\x30\x31", 11) == 0) {
            PrintAndLogEx(SUCCESS, "Fudan FM11RF32N ( variant )");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x19 && memcmp(blockdata + 8, "\x69\x44\x4C\x4B\x56\x32\x01\x92", 8) == 0) {
            PrintAndLogEx(SUCCESS, "Fudan-based iDTRONICS IDT M1K ? ( SAK=19 )");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x20 && memcmp(blockdata + 8, "\x62\x63\x64\x65\x66\x67\x68\x69", 8) == 0) {
            PrintAndLogEx(SUCCESS, "Fudan FM11RF32 ( SAK=20 )");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x28 && (
                       (memcmp(blockdata + 5, "\x28\x04\x00\x90\x10\x15\x01\x00\x00\x00\x00", 11) == 0) ||
                       (memcmp(blockdata + 5, "\x28\x04\x00\x90\x11\x15\x01\x00\x00\x00\x00", 11) == 0))) {
            // Note: it also has ATS =
            // 10 78 80 90 02 20 90 00 00 00 00 00 + UID + CRC
            PrintAndLogEx(SUCCESS, "Fudan FM1208-10");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x28 && memcmp(blockdata + 5, "\x28\x04\x00\x90\x93\x56\x09\x00\x00\x00\x00", 11) == 0) {
            // Note: it also has ATS =
            // 0E 28 B0 20 90 00 00 00 00 00 + UID + CRC
            PrintAndLogEx(SUCCESS, "Fudan FM1216-110");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x28 && memcmp(blockdata + 5, "\x28\x04\x00\x90\x53\xB7\x0C\x00\x00\x00\x00", 11) == 0) {
            // Note: it also has ATS =
            // 10 78 80 B0 02 20 90 00 00 00 00 00 + UID + CRC
            PrintAndLogEx(SUCCESS, "Fudan FM1216-137");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x28 && memcmp(blockdata + 5, "\x28\x04\x00\x90\x02\x78\x01\x00\x00\x00\x00", 11) == 0) {
            // Note: it also has ATS =
            // 10 78 80 B0 02 20 90 00 00 00 00 00 + UID + CRC
            PrintAndLogEx(SUCCESS, "Fudan FM1216(?)");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x88 && memcmp(blockdata + 5, "\x88\x04\x00\x43", 4) == 0) {
            PrintAndLogEx(SUCCESS, "Infineon SLE66R35");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x88\x04\x00\x44", 4) == 0) {
            PrintAndLogEx(SUCCESS, "NXP MF1ICS5003");
        } else if (fKeyType == MF_KEY_BD && memcmp(fkey, k08, sizeof(fkey)) == 0
                   && card.sak == 0x08 && memcmp(blockdata + 5, "\x88\x04\x00\x45", 4) == 0) {
            PrintAndLogEx(SUCCESS, "NXP MF1ICS5004");
        } else if (fKeyType == MF_KEY_BD) {
            PrintAndLogEx(SUCCESS, _RED_("Unknown card with backdoor"));
            PrintAndLogEx(INFO, "Please report details!");
        } else
            // other cards
            if (card.sak == 0x08 && memcmp(blockdata + 5, "\x88\x04\x00\x46", 4) == 0) {
                PrintAndLogEx(SUCCESS, "NXP MF1ICS5005");
            } else if (card.sak == 0x08 && memcmp(blockdata + 5, "\x88\x04\x00\x47", 4) == 0) {
                PrintAndLogEx(SUCCESS, "NXP MF1ICS5006");
            } else if (card.sak == 0x09 && memcmp(blockdata + 5, "\x89\x04\x00\x47", 4) == 0) {
                PrintAndLogEx(SUCCESS, "NXP MF1ICS2006");
            } else if (card.sak == 0x08 && memcmp(blockdata + 5, "\x88\x04\x00\x48", 4) == 0) {
                PrintAndLogEx(SUCCESS, "NXP MF1ICS5007");
            } else if (card.sak == 0x08 && memcmp(blockdata + 5, "\x88\x04\x00\xc0", 4) == 0) {
                PrintAndLogEx(SUCCESS, "NXP MF1ICS5035");
            } else if (transit_ids.count == 0) {
                PrintAndLogEx(INFO, "n/a");
            }

        if (keycnt > 1 && e_sector != NULL && e_sector[1].foundKey[MF_KEY_A] && (e_sector[1].Key[MF_KEY_A] == 0x2A2C13CC242A)) {
            PrintAndLogEx(SUCCESS, "dormakaba Saflok detected");
            ParseAndPrintSaflokData(&e_sector[0], &e_sector[1]);
        }

    } else if (transit_ids.count == 0) {
        PrintAndLogEx(INFO, "n/a");
    }

    transit_print_idents(&transit_ids);
    transit_print_ident_hints(&transit_ids, NULL);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Magic Tag Information"));
    if (magic == MAGIC_FLAG_NONE) {
        PrintAndLogEx(INFO, "n/a");
    } else {
        mf_magic_print(magic);
    }

    free(keyBlock);
    free(e_sector);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("PRNG Information"));

    res = detect_classic_static_nonce();
    if (res == NONCE_STATIC) {
        PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes"));
    }

    if (res == NONCE_NORMAL) {
        // not static
        res = detect_classic_prng();
        if (res == 1) {
            PrintAndLogEx(SUCCESS, "Prng............... " _GREEN_("weak"));
        } else if (res == 0) {
            PrintAndLogEx(SUCCESS, "Prng............... " _YELLOW_("hard"));
        } else {
            PrintAndLogEx(FAILED, "Prng............... " _RED_("fail"));
        }

        bool tested_static_nonce = false;
        int result_static_nonce = 0;

        // detect static encrypted nonce
        if (keylen == MIFARE_KEY_SIZE) {
            res = detect_classic_static_encrypted_nonce(blockn, keytype, key);
            if (res == NONCE_STATIC) {
                PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes"));
                fKeyType = 0xFF; // dont detect twice
            } else if (res == NONCE_SUPERSTATIC) {
                PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes, even when nested"));
                fKeyType = 0xFF; // dont detect twice
            } else if (res == NONCE_STATIC_ENC) {
                PrintAndLogEx(SUCCESS, "Static enc nonce... " _RED_("yes"));
                fKeyType = 0xFF; // dont detect twice
            }
            result_static_nonce = res;
            tested_static_nonce = true;
        }

        if (fKeyType != 0xFF) {
            res = detect_classic_static_encrypted_nonce(0, fKeyType, fkey);
            if (res == NONCE_STATIC) {
                PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes"));
            } else if (res == NONCE_SUPERSTATIC) {
                PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes, even when nested"));
            } else if (res == NONCE_STATIC_ENC) {
                PrintAndLogEx(SUCCESS, "Static enc nonce... " _RED_("yes"));
            }
            result_static_nonce = res;
            tested_static_nonce = true;
        }
        if (tested_static_nonce) {
            if ((result_static_nonce == NONCE_STATIC_ENC) && (!expect_static_enc_nonce)) {
                PrintAndLogEx(WARNING, "Static enc nonce detected on a card not supposed to support it, please report... ");
            }
            if ((result_static_nonce != NONCE_STATIC_ENC) && (expect_static_enc_nonce)) {
                PrintAndLogEx(WARNING, "Static enc nonce not detected on a card supposed to support it, please report... ");
            }
        }

        if (do_nack_test) {
            detect_classic_nackbug(verbose);
        }
    }

    if (res == NONCE_STATIC_ENC) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf sen") "`");
    }

out:
    if (setDeviceDebugLevel(dbg_curr, false) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHF14AMfISEN(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mf isen",
                  "Information about Static Encrypted Nonce properties in a MIFARE Classic card",
                  "hf mf isen\n"
                  "Default behavior:\n"
                  "auth(blk)-auth(blk2)-auth(blk2)-...\n"
                  "Default behavior when wrong key2:\n"
                  "auth(blk)-auth(blk2) auth(blk)-auth(blk2) ...\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "blk", "<dec>", "block number"),
        arg_lit0("a", NULL, "input key type is key A ( def )"),
        arg_lit0("b", NULL, "input key type is key B"),
        arg_int0("c", NULL, "<dec>", "input key type is key A + offset"),
        arg_str0("k", "key", "<hex>", "key, 6 hex bytes"),
        arg_int0(NULL, "blk2", "<dec>", "nested block number ( default=same )"),
        arg_lit0(NULL, "a2", "nested input key type is key A ( default=same )"),
        arg_lit0(NULL, "b2", "nested input key type is key B ( default=same )"),
        arg_int0(NULL, "c2", "<dec>", "nested input key type is key A + offset"),
        arg_str0(NULL, "key2", "<hex>", "nested key, 6 hex bytes ( default=same )"),
        arg_int0("n", NULL, "<dec>", "number of nonces ( default=2 )"),
        arg_lit0(NULL, "reset", "reset between attempts, even if auth was successful"),
        arg_lit0(NULL, "hardreset", "hard reset ( RF off/on ) between attempts, even if auth was successful"),
        arg_lit0(NULL, "addread", "auth(blk)-read(blk)-auth(blk2)"),
        arg_lit0(NULL, "addauth", "auth(blk)-auth(blk)-auth(blk2)"),
        arg_lit0(NULL, "incblk2", "auth(blk)-auth(blk2)-auth(blk2+4)-..."),
        arg_lit0(NULL, "corruptnrar", "corrupt {nR}{aR}, but with correct parity"),
        arg_lit0(NULL, "corruptnrarparity", "correct {nR}{aR}, but with corrupted parity"),
        arg_rem("", ""),
        arg_rem("FM11RF08S specific options:", "Incompatible with above options, except -k; output in JSON"),
        arg_lit0(NULL, "collect_fm11rf08s", "collect all nT/{nT}/par_err."),
        arg_lit0(NULL, "collect_fm11rf08s_with_data", "collect all nT/{nT}/par_err and data blocks."),
        arg_lit0(NULL, "collect_fm11rf08s_without_backdoor", "collect all nT/{nT}/par_err without backdoor. Requires first auth keytype and block"),
        arg_str0("f", "file", "<fn>", "Specify a filename for collected data"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int blockn = arg_get_int_def(ctx, 1, 0);
    if (mfc_valid_blockno(blockn) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t keytype = MF_KEY_A;
    if (arg_get_lit(ctx, 2) && arg_get_lit(ctx, 3)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 3)) {
        keytype = MF_KEY_B;
    }

    uint8_t prev_keytype = keytype;
    keytype = arg_get_int_def(ctx, 4, keytype);
    if ((arg_get_lit(ctx, 2) || arg_get_lit(ctx, 3)) && (keytype != prev_keytype)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single input key type");
        return PM3_EINVARG;
    }

    int keylen = 0;
    uint8_t key[MIFARE_KEY_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CLIGetHexWithReturn(ctx, 5, key, &keylen);

    int blockn_nested = arg_get_int_def(ctx, 6, blockn);
    if (mfc_valid_blockno(blockn_nested) == false) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t keytype_nested = keytype;
    if (arg_get_lit(ctx, 7) && arg_get_lit(ctx, 8)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single nested input key type");
        return PM3_EINVARG;
    } else if (arg_get_lit(ctx, 7)) {
        keytype_nested = MF_KEY_A;
    } else if (arg_get_lit(ctx, 8)) {
        keytype_nested = MF_KEY_B;
    }

    uint8_t prev_keytype_nested = keytype_nested;
    keytype_nested = arg_get_int_def(ctx, 9, keytype_nested);
    if ((arg_get_lit(ctx, 7) || arg_get_lit(ctx, 8)) && (keytype_nested != prev_keytype_nested)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single nested input key type");
        return PM3_EINVARG;
    }

    int keylen_nested = 0;
    uint8_t key_nested[MIFARE_KEY_SIZE];
    memcpy(key_nested, key, MIFARE_KEY_SIZE);
    CLIGetHexWithReturn(ctx, 10, key_nested, &keylen_nested);

    int nr_nested = arg_get_int_def(ctx, 11, 2);

    bool reset = arg_get_lit(ctx, 12);
    bool hardreset = arg_get_lit(ctx, 13);
    if (reset && hardreset) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Choose one single type of reset");
        return PM3_EINVARG;
    }

    bool addread = arg_get_lit(ctx, 14);
    bool addauth = arg_get_lit(ctx, 15);
    bool incblk2 = arg_get_lit(ctx, 16);
    bool corruptnrar = arg_get_lit(ctx, 17);
    bool corruptnrarparity = arg_get_lit(ctx, 18);
    bool collect_fm11rf08s = arg_get_lit(ctx, 21);
    bool collect_fm11rf08s_with_data = arg_get_lit(ctx, 22);
    if (collect_fm11rf08s_with_data) {
        collect_fm11rf08s = 1;
    }

    bool collect_fm11rf08s_without_backdoor = arg_get_lit(ctx, 23);
    if (collect_fm11rf08s_without_backdoor) {
        collect_fm11rf08s = 1;
    }

    if (collect_fm11rf08s_with_data && collect_fm11rf08s_without_backdoor) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Don't mix with_data and without_backdoor options");
        return PM3_EINVARG;
    }

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 24), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    CLIParserFree(ctx);

    uint8_t dbg_curr = DBG_NONE;
    if (getDeviceDebugLevel(&dbg_curr) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    if (keylen != 0 && keylen != MIFARE_KEY_SIZE) {
        PrintAndLogEx(ERR, "Key length must be %u bytes", MIFARE_KEY_SIZE);
        return PM3_EINVARG;
    }

    if (keylen_nested != 0 && keylen_nested != MIFARE_KEY_SIZE) {
        PrintAndLogEx(ERR, "Key length must be %u bytes", MIFARE_KEY_SIZE);
        return PM3_EINVARG;
    }

    clearCommandBuffer();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
    PacketResponseNG resp;
    uint8_t sel_11813 = 0;
    if (WaitForIso14aReply(&resp, 2500, NULL, &sel_11813) == false) {
        PrintAndLogEx(DEBUG, "iso14443a card select timeout");
        return 0;
    }

    iso14a_card_select_t card;
    memcpy(&card, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));

    /*
        0: couldn't read
        1: OK, with ATS
        2: OK, no ATS
        3: proprietary Anticollision
    */
    uint64_t select_status = sel_11813;

    if (select_status == 0) {
        PrintAndLogEx(DEBUG, "iso14443a card select failed");
        return select_status;
    }

    if (select_status == 3) {
        PrintAndLogEx(INFO, "Card doesn't support standard iso14443-3 anticollision");
    }

    if (collect_fm11rf08s) {
        uint64_t t1 = msclock();
        uint32_t flags = (collect_fm11rf08s_with_data ? MF_ACQ_STATIC_WITH_DATA : 0) |
                         (collect_fm11rf08s_without_backdoor ? MF_ACQ_STATIC_NO_BACKDOOR : 0);
        mf_acquire_nonces_t snpayload = {
            .blockno = blockn,
            .keytype = keytype,
            .flags = flags,
        };
        memcpy(snpayload.key, key, sizeof(snpayload.key));
        SendCommandNG(CMD_HF_MIFARE_ACQ_STATIC_ENCRYPTED_NONCES, (uint8_t *)&snpayload, sizeof(snpayload));
        if (WaitForResponseTimeout(CMD_HF_MIFARE_ACQ_STATIC_ENCRYPTED_NONCES, &resp, 2500)) {
            if (resp.status != PM3_SUCCESS || resp.length < sizeof(mf_nonces_resp_t)) {
                return NONCE_FAIL;
            }
        } else {
            PrintAndLogEx(WARNING, "Fail, transfer from device time-out");
            return PM3_ETIMEOUT;
        }

        const uint8_t *snonces = ((const mf_nonces_resp_t *)resp.data.asBytes)->nonces;
        uint8_t num_sectors = MIFARE_1K_MAXSECTOR + 1;
        iso14a_fm11rf08s_nonces_with_data_t nonces_dump = {0};
        for (uint8_t sec = 0; sec < num_sectors; sec++) {
            // reconstruct full nt
            uint32_t nt;
            nt = bytes_to_num(snonces + ((sec * 2) * 8), 2);
            nt = nt << 16 | prng_successor(nt, 16);
            num_to_bytes(nt, 4, nonces_dump.nt[sec][0]);
            nt = bytes_to_num(snonces + (((sec * 2) + 1) * 8), 2);
            nt = nt << 16 | prng_successor(nt, 16);
            num_to_bytes(nt, 4, nonces_dump.nt[sec][1]);
        }
        for (uint8_t sec = 0; sec < num_sectors; sec++) {
            memcpy(nonces_dump.nt_enc[sec][0], snonces + ((sec * 2) * 8) + 4, 4);
            memcpy(nonces_dump.nt_enc[sec][1], snonces + (((sec * 2) + 1) * 8) + 4, 4);
        }
        for (uint8_t sec = 0; sec < num_sectors; sec++) {
            nonces_dump.par_err[sec][0] = snonces[((sec * 2) * 8) + 2];
            nonces_dump.par_err[sec][1] = snonces[(((sec * 2) + 1) * 8) + 2];
        }
        if (collect_fm11rf08s_with_data) {
            int bytes = MIFARE_1K_MAXBLOCK * MFBLOCK_SIZE;

            uint8_t *dump = calloc(bytes, sizeof(uint8_t));
            if (dump == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                return PM3_EFAILED;
            }
            if (GetFromDevice(BIG_BUF_EML, dump, bytes, 0, NULL, 0, NULL, 2500, false) == false) {
                PrintAndLogEx(WARNING, "Fail, transfer from device time-out");
                free(dump);
                return PM3_ETIMEOUT;
            }
            for (uint8_t blk = 0; blk < MIFARE_1K_MAXBLOCK; blk++) {
                memcpy(nonces_dump.blocks[blk], dump + blk * MFBLOCK_SIZE, MFBLOCK_SIZE);
            }
            free(dump);
        }
        t1 = msclock() - t1;
        PrintAndLogEx(SUCCESS, "time: " _YELLOW_("%" PRIu64) " ms", t1);

        if (fnlen == 0) {
            snprintf(filename, sizeof(filename), "hf-mf-%s-nonces%s", sprint_hex_inrow(card.uid, card.uidlen), collect_fm11rf08s_with_data ? "_with_data" : "");
        }
        if (pm3_save_fm11rf08s_nonces(filename, &nonces_dump, collect_fm11rf08s_with_data) != PM3_SUCCESS) {
            return PM3_EFAILED;
        }
        return PM3_SUCCESS;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("ISO14443-a Information") " -----------------------------");
    PrintAndLogEx(SUCCESS, " UID: " _GREEN_("%s"), sprint_hex(card.uid, card.uidlen));
    PrintAndLogEx(SUCCESS, "ATQA: " _GREEN_("%02X %02X"), card.atqa[1], card.atqa[0]);
    PrintAndLogEx(SUCCESS, " SAK: " _GREEN_("%02X [%" PRIu64 "]"), card.sak, select_status);

//    if (setDeviceDebugLevel(DBG_DEBUG, false) != PM3_SUCCESS) {
    if (setDeviceDebugLevel(DBG_EXTENDED, false) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    int res = detect_classic_static_encrypted_nonce_ex(blockn, keytype, key, blockn_nested, keytype_nested, key_nested, nr_nested, reset, hardreset, addread, addauth, incblk2, corruptnrar, corruptnrarparity, true);
    if (res == NONCE_STATIC) {
        PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes"));
    } else if (res == NONCE_SUPERSTATIC) {
        PrintAndLogEx(SUCCESS, "Static nonce....... " _YELLOW_("yes, even when nested"));
    } else if (res == NONCE_STATIC_ENC) {
        PrintAndLogEx(SUCCESS, "Static enc nonce... " _RED_("yes"));
    }

    if (res == NONCE_STATIC_ENC) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mf sen") "`");
    }

    if (setDeviceDebugLevel(dbg_curr, false) != PM3_SUCCESS) {
        return PM3_EFAILED;
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHF14AMfKeyGen(const char *Cmd) {
    CLIParserContext *ctx;

    char kdf_list[512] = {0};
    snprintf(kdf_list, sizeof(kdf_list), "Available KDFs:");

    const kdf_t *kdf_table = get_kdf_table();
    size_t kdf_table_size = get_kdf_table_size();

    for (size_t i = 0; i < kdf_table_size; i++) {
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "\n    %zu - %s", i, kdf_table[i].name);
        strncat(kdf_list, tmp, sizeof(kdf_list) - strlen(kdf_list) - 1);
    }

    char help_text[768] = {0};
    snprintf(help_text, sizeof(help_text),
             "Generate key table for some known KDFs\n%s", kdf_list);

    CLIParserInit(&ctx, "hf mf keygen",
                  help_text,
                  "hf mf keygen -r -k 0\n"
                  "hf mf keygen -r -d -k 0\n"
                  "hf mf keygen -u 11223344 -k 0\n"
                  "hf mf keygen -u 11223344 -k 1\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("u", "uid", "<hex>", "UID 4/7 hex bytes"),
        arg_lit0("r", NULL, "Read UID from tag"),
        arg_lit0("d", NULL, "Dump keys to file"),
        arg_int0("k", "kdf", "<dec>", "KDF algorithm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int u_len = 0;
    uint8_t uid[7] = {0x00};
    CLIGetHexWithReturn(ctx, 1, uid, &u_len);
    bool use_tag = arg_get_lit(ctx, 2);
    bool dump_keys = arg_get_lit(ctx, 3);
    int kdf_idx = arg_get_int_def(ctx, 4, -1);
    CLIParserFree(ctx);

    if (kdf_idx < 0 || kdf_idx >= kdf_table_size) {
        PrintAndLogEx(WARNING, "Invalid KDF algorithm index. Must be 0-%zu", kdf_table_size - 1);
        return PM3_EINVARG;
    }

    kdf_t kdf = kdf_table[kdf_idx];

    if (use_tag) {
        // read uid from tag
        int res = mf_read_uid(uid, &u_len, NULL);
        if (res != PM3_SUCCESS) {
            return res;
        }
    }

    if (u_len != kdf.uid_length) {
        PrintAndLogEx(WARNING, "UID with length %d is required for %s",
                      kdf.uid_length,
                      kdf.name);
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "-----------------------------------");
    PrintAndLogEx(INFO, " KDF...... " _YELLOW_("%s"), kdf.name);
    PrintAndLogEx(INFO, " UID %db... " _YELLOW_("%s"), u_len, sprint_hex(uid, u_len));
    PrintAndLogEx(INFO, "-----------------------------------");

    int sector_count = kdf.sector_count;
    uint8_t *keys = calloc(sector_count * 2 * 6, sizeof(uint8_t));
    if (keys == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    kdf.kdf_function(uid, keys);

    sector_t *e_sector = NULL;
    if (initSectorTable(&e_sector, sector_count) != PM3_SUCCESS) {
        free(keys);
        return PM3_EMALLOC;
    }

    // write required info for table
    for (int i = 0; i < sector_count; i++) {
        e_sector[i].foundKey[0] = true;
        e_sector[i].foundKey[1] = true;
        e_sector[i].Key[0] = bytes_to_num(keys + (i * 6), 6);
        e_sector[i].Key[1] = bytes_to_num(keys + ((sector_count + i) * 6), 6);
    }

    printKeyTable(sector_count, e_sector);

    if (dump_keys) {
        char fn[FILE_PATH_SIZE] = {0};
        snprintf(fn, sizeof(fn), "hf-mf-%s-key", sprint_hex_inrow(uid, u_len));
        saveFileEx(fn, ".bin", keys, sector_count * 2 * 6, spDump);
    }

    free(keys);
    free(e_sector);
    return PM3_SUCCESS;
}

static command_t CommandTable[] = {
    {"help",        CmdHelp,                AlwaysAvailable, "This help"},
    {"list",        CmdHF14AMfList,         AlwaysAvailable, "List MIFARE history"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "----------------------- " _CYAN_("recovery") " -----------------------"},
    {"darkside",    CmdHF14AMfDarkside,     IfPm3Iso14443a,  "Darkside attack"},
    {"nested",      CmdHF14AMfNested,       IfPm3Iso14443a,  "Nested attack"},
    {"hardnested",  CmdHF14AMfNestedHard,   AlwaysAvailable, "Nested attack for hardened MIFARE Classic cards"},
    {"staticnested", CmdHF14AMfNestedStatic, IfPm3Iso14443a, "Nested attack against static nonce MIFARE Classic cards"},
    {"sen",         CmdHF14AMfSEN,          IfPm3Iso14443a,  "FM11RF08S Static Encrypted Nonce attack"},
    {"brute",       CmdHF14AMfSmartBrute,   IfPm3Iso14443a,  "Smart bruteforce to exploit weak key generators"},
    {"autopwn",     CmdHF14AMfAutoPWN,      IfPm3Iso14443a,  "Automatic key recovery tool for MIFARE Classic"},
//    {"keybrute",    CmdHF14AMfKeyBrute,     IfPm3Iso14443a,  "J_Run's 2nd phase of multiple sector nested authentication key recovery"},
    {"nack",        CmdHf14AMfNack,         IfPm3Iso14443a,  "Test for MIFARE NACK bug"},
    {"chk",         CmdHF14AMfChk,          IfPm3Iso14443a,  "Check keys"},
    {"fchk",        CmdHF14AMfChk_fast,     IfPm3Iso14443a,  "Check keys fast, targets all keys on card"},
    {"decrypt",     CmdHf14AMfDecryptBytes, AlwaysAvailable, "Decrypt Crypto1 data from sniff or trace"},
    {"supercard",   CmdHf14AMfSuperCard,    IfPm3Iso14443a,  "Extract info from a `super card`"},
    {"keygen",      CmdHF14AMfKeyGen,       AlwaysAvailable, "Generate key table for some known KDFs"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "----------------------- " _CYAN_("operations") " -----------------------"},
    {"auth4",       CmdHF14AMfAuth4,        IfPm3Iso14443a,  "ISO14443-4 AES authentication"},
    {"acl",         CmdHF14AMfAcl,          AlwaysAvailable, "Decode and print MIFARE Classic access rights bytes"},
    {"dump",        CmdHF14AMfDump,         IfPm3Iso14443a,  "Dump MIFARE Classic tag to binary file"},
    {"info",        CmdHF14AMfInfo,         IfPm3Iso14443a,  "Tag information"},
    {"isen",        CmdHF14AMfISEN,         IfPm3Iso14443a,  "Information Static Encrypted Nonces"},
    {"mad",         CmdHF14AMfMAD,          AlwaysAvailable, "Checks and prints MAD"},
    {"madread",     CmdMADMFRead,           IfPm3Iso14443a,  "Read data from MAD AID sectors"},
    {"madwrite",    CmdMADMFWrite,          IfPm3Iso14443a,  "Write data to MAD AID sectors"},
    {"madverify",   CmdMADMFVerify,         IfPm3Iso14443a,  "Verify data in MAD AID sectors"},
    {"personalize", CmdHFMFPersonalize,     IfPm3Iso14443a,  "Personalize UID ( MIFARE Classic EV1 only )"},
    {"rdbl",        CmdHF14AMfRdBl,         IfPm3Iso14443a,  "Read MIFARE Classic block"},
    {"rdsc",        CmdHF14AMfRdSc,         IfPm3Iso14443a,  "Read MIFARE Classic sector"},
    {"restore",     CmdHF14AMfRestore,      IfPm3Iso14443a,  "Restore MIFARE Classic binary file to tag"},
    {"sam",         CmdHF14AMfSAM,          IfPm3Smartcard,  "Extract PACS via a HID SAM"},
    {"setmod",      CmdHf14AMfSetMod,       IfPm3Iso14443a,  "Set MIFARE Classic EV1 load modulation strength"},
    {"value",       CmdHF14AMfValue,        AlwaysAvailable, "Value blocks"},
    {"view",        CmdHF14AMfView,         AlwaysAvailable, "Display content from tag dump file"},
    {"wipe",        CmdHF14AMfWipe,         IfPm3Iso14443a,  "Wipe card to zeros and default keys/acc"},
    {"wrbl",        CmdHF14AMfWrBl,         IfPm3Iso14443a,  "Write MIFARE Classic block"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "----------------------- " _CYAN_("simulation") " -----------------------"},
    {"sim",         CmdHF14AMfSim,          IfPm3Iso14443a,  "Simulate MIFARE card"},
    {"ecfill",      CmdHF14AMfECFill,       IfPm3Iso14443a,  "Fill emulator memory with help of keys from emulator"},
    {"eclr",        CmdHF14AMfEClear,       IfPm3Iso14443a,  "Clear emulator memory"},
    {"egetblk",     CmdHF14AMfEGetBlk,      IfPm3Iso14443a,  "Get emulator memory block"},
    {"egetsc",      CmdHF14AMfEGetSc,       IfPm3Iso14443a,  "Get emulator memory sector"},
    {"ekeyprn",     CmdHF14AMfEKeyPrn,      IfPm3Iso14443a,  "Print keys from emulator memory"},
    {"eload",       CmdHF14AMfELoad,        IfPm3Iso14443a,  "Upload file into emulator memory"},
    {"esave",       CmdHF14AMfESave,        IfPm3Iso14443a,  "Save emulator memory to file"},
    {"esetblk",     CmdHF14AMfESet,         IfPm3Iso14443a,  "Set emulator memory block"},
    {"eview",       CmdHF14AMfEView,        IfPm3Iso14443a,  "View emulator memory"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "----------------------- " _CYAN_("magic gen1") " -----------------------"},
    {"cgetblk",     CmdHF14AMfCGetBlk,      IfPm3Iso14443a,  "Read block from card"},
    {"cgetsc",      CmdHF14AMfCGetSc,       IfPm3Iso14443a,  "Read sector from card"},
    {"cload",       CmdHF14AMfCLoad,        IfPm3Iso14443a,  "Load dump to card"},
    {"csave",       CmdHF14AMfCSave,        IfPm3Iso14443a,  "Save dump from card into file or emulator"},
    {"csetblk",     CmdHF14AMfCSetBlk,      IfPm3Iso14443a,  "Write block to card"},
    {"csetuid",     CmdHF14AMfCSetUID,      IfPm3Iso14443a,  "Set UID on card"},
    {"cview",       CmdHF14AMfCView,        IfPm3Iso14443a,  "View card"},
    {"cwipe",       CmdHF14AMfCWipe,        IfPm3Iso14443a,  "Wipe card to default UID/Sectors/Keys"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "----------------------- " _CYAN_("magic gen3") " -----------------------"},
    {"gen3uid",     CmdHf14AGen3UID,        IfPm3Iso14443a,  "Set UID without changing manufacturer block"},
    {"gen3blk",     CmdHf14AGen3Block,      IfPm3Iso14443a,  "Overwrite manufacturer block"},
    {"gen3freeze",  CmdHf14AGen3Freeze,     IfPm3Iso14443a,  "Perma lock UID changes. irreversible"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "-------------------- " _CYAN_("magic gen4 GTU") " --------------------------"},
    {"ginfo",       CmdHF14AGen4Info,       AlwaysAvailable,  "Info about configuration of the card"},
    {"ggetblk",     CmdHF14AGen4GetBlk,     IfPm3Iso14443a,  "Read block from card"},
    {"gload",       CmdHF14AGen4Load,       IfPm3Iso14443a,  "Load dump to card"},
    {"gsave",       CmdHF14AGen4Save,       IfPm3Iso14443a,  "Save dump from card into file or emulator"},
    {"gsetblk",     CmdHF14AGen4SetBlk,     IfPm3Iso14443a,  "Write block to card"},
    {"gview",       CmdHF14AGen4View,       IfPm3Iso14443a,  "View card"},
    {"gchpwd",      CmdHF14AGen4ChangePwd,  IfPm3Iso14443a,  "Change card access password. Warning!"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "-------------------- " _CYAN_("magic gen4 GDM") " --------------------------"},
    {"gdmgetcfg",   CmdHF14AGen4_GDM_Cfg,       IfPm3Iso14443a,  "Get configuration data from GDM card"},
    {"gdmsetcfg",   CmdHF14AGen4_GDM_SetCfg,    IfPm3Iso14443a,  "Set configuration data on GDM card"},
    {"gdmparsecfg", CmdHF14AGen4_GDM_ParseCfg,  AlwaysAvailable, "Parse configuration data for GDM card"},
    {"gdmgetblk",   CmdHF14AGen4_GDM_GetBlk,    IfPm3Iso14443a,  "Read public block from GDM card"},
    {"gdmsetblk",   CmdHF14AGen4_GDM_SetBlk,    IfPm3Iso14443a,  "Write public block to GDM card"},
    {"gdmgethidblk", CmdHF14AGen4_GDM_GetHidBlk, IfPm3Iso14443a, "Read hidden block from GDM card"},
    {"gdmsethidblk", CmdHF14AGen4_GDM_SetHidBlk, IfPm3Iso14443a, "Write hidden block to GDM card"},
    {"gdmload", CmdHF14AGen4_GDM_Load, IfPm3Iso14443a, "Load dump to GDM card"},
    {"gdmsetuid", CmdHF14AGen4_GDM_SetUid, IfPm3Iso14443a, "Set UID on GDM card"},
    {"gdmwipe", CmdHF14AGen4_GDM_Wipe, IfPm3Iso14443a, "Wipe GDM card to a clean template"},
    {"gdmsetsig", CmdHF14AGen4_GDM_SetSig, IfPm3Iso14443a, "Set MFC EV1 signature on GDM card"},
    {"gdmgetsc",    CmdHF14AGen4_GDM_GetSc,     IfPm3Iso14443a,  "Read sector from GDM card"},
    {"gdmsave",     CmdHF14AGen4_GDM_Save,      IfPm3Iso14443a,  "Save dump from GDM card into file or emulator"},
    {"gdmview",     CmdHF14AGen4_GDM_View,      IfPm3Iso14443a,  "View GDM card"},
    {"-----------", CmdHelp,                IfPm3Iso14443a,  "----------------------- " _CYAN_("ndef") " -----------------------"},
    {"ndefformat",  CmdHFMFNDEFFormat,      IfPm3Iso14443a,  "Format MIFARE Classic Tag as NFC Tag"},
    {"ndefread",    CmdHFMFNDEFRead,        IfPm3Iso14443a,  "Read and print NDEF records from card"},
    {"ndefwrite",   CmdHFMFNDEFWrite,       IfPm3Iso14443a,  "Write NDEF records to card"},
    {"encodehid",   CmdHFMFHidEncode,       IfPm3Iso14443a,  "Encode a HID Credential / NDEF record to card"},
    {NULL, NULL, NULL, NULL}

};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFMF(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
