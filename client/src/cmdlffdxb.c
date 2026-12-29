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
// Low frequency fdx-b tag commands
// Differential Biphase, rf/32, 128 bits (known)
//-----------------------------------------------------------------------------

#include "cmdlffdxb.h"
#include <inttypes.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>        // tolower
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "commonutil.h"
#include "ui.h"           // PrintAndLog
#include "cmddata.h"
#include "cmdlf.h"        // lf read
#include "crc16.h"        // for checksum crc-16_ccitt
#include "iso3166.h"      // country lookup
#include "protocols.h"    // for T55xx config register definitions
#include "lfdemod.h"      // parityTest
#include "cmdlft55xx.h"   // verifywrite
#include "cliparser.h"
#include "cmdlfem4x05.h"  // EM defines

/*
    FDX-B ISO11784/85 demod  (aka animal tag)  BIPHASE, inverted, rf/32,  with preamble of 00000000001 (128bits)
    8 databits + 1 parity (1)
    CIITT 16 checksum
    NATIONAL CODE, ICAR database
    COUNTRY CODE (ISO3166) or http://cms.abvma.ca/uploads/ManufacturersISOsandCountryCodes.pdf
    FLAG (animal/non-animal)

    38 IDbits
    10 country code
    1 extra app bit
    14 reserved bits
    1 animal bit
    16 ccitt CRC chksum over 64bit ID CODE.
    24 appli bits.

    sample: 985121004515220  [ 37FF65B88EF94 ]
*/

static int CmdHelp(const char *Cmd);

static int getFDXBBits(uint64_t national_code, uint16_t country_code, uint8_t is_animal, uint8_t is_extended, uint32_t extended, uint8_t *bits) {

    if (bits == NULL) {
        return PM3_ESOFT;
    }
    // add preamble ten 0x00 and one 0x01
    memset(bits, 0x00, 10);
    bits[10] = 1;

    // 128bits
    // every 9th bit is 0x01, but we can just fill the rest with 0x01 and overwrite
    memset(bits, 0x01, 128);

    // add preamble ten 0x00 and one 0x01
    memset(bits, 0x00, 10);

    // add reserved
    num_to_bytebitsLSBF(0x00, 7, bits + 66);
    num_to_bytebitsLSBF(0x00 >> 7, 7, bits + 74);

    // add animal flag - OK
    bits[81] = is_animal;

    // add extended flag - OK
    bits[65] = is_extended;

    // add national code 40bits - OK
    num_to_bytebitsLSBF(national_code >> 0, 8, bits + 11);
    num_to_bytebitsLSBF(national_code >> 8, 8, bits + 20);
    num_to_bytebitsLSBF(national_code >> 16, 8, bits + 29);
    num_to_bytebitsLSBF(national_code >> 24, 8, bits + 38);
    num_to_bytebitsLSBF(national_code >> 32, 6, bits + 47);

    // add country code - OK
    num_to_bytebitsLSBF(country_code >> 0, 2, bits + 53);
    num_to_bytebitsLSBF(country_code >> 2, 8, bits + 56);

    // add crc-16 - OK
    uint8_t raw[8];
    for (uint8_t i = 0; i < 8; ++i)
        raw[i] = bytebits_to_byte(bits + 11 + i * 9, 8);

    init_table(CRC_11784);
    uint16_t crc = crc16_fdxb(raw, 8);
    num_to_bytebitsLSBF(crc >> 0, 8, bits + 83);
    num_to_bytebitsLSBF(crc >> 8, 8, bits + 92);

    // extended data - OK
    num_to_bytebitsLSBF(extended >> 0, 8, bits + 101);
    num_to_bytebitsLSBF(extended >> 8, 8, bits + 110);
    num_to_bytebitsLSBF(extended >> 16, 8, bits + 119);

    // 8  16 24 32 40 48 49
    // A8 28 0C 92 EA 6F 00 01
    // A8 28 0C 92 EA 6F 80 00
    return PM3_SUCCESS;
}

// trailer of a Bio-Thermo chip: 00000000 0000000P TTTTTTTT, P the odd parity of T
static uint32_t getFDXBBioThermo(uint8_t temperature) {
    return ((bitcount32(temperature) & 0x1) ? 0 : 0x100) | temperature;
}

// FDX-B ISO11784/85 demod  (aka animal tag)  BIPHASE, inverted, rf/32,  with preamble of 00000000001 (128bits)
// 8 databits + 1 parity (1)
// CIITT 16 chksum
// NATIONAL CODE, ICAR database
// COUNTRY CODE (ISO3166) or http://cms.abvma.ca/uploads/ManufacturersISOsandCountryCodes.pdf
// FLAG (animal/non-animal)
/*
38 IDbits
10 country code
1 extra app bit
14 reserved bits
1 animal bit
16 ccitt CRC chksum over 64bit ID CODE.
24 appli bits.

-- sample: 985121004515220  [ 37FF65B88EF94 ]
*/
/*
static int CmdFDXBdemodBI(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far

    int clk = 32;
    int invert = 1, errCnt = 0, offset = 0, maxErr = 100;
    uint8_t bs[MAX_DEMOD_BUF_LEN];
    size_t size = getFromGraphBuf(bs);

    errCnt = askdemod(bs, &size, &clk, &invert, maxErr, 0, 0);
    if (errCnt < 0 || errCnt > maxErr) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDXB no data or error found %d, clock: %d", errCnt, clk);
        return PM3_ESOFT;
    }

    errCnt = BiphaseRawDecode(bs, &size, &offset, 1);
    if (errCnt < 0 || errCnt > maxErr) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDXB BiphaseRawDecode: %d", errCnt);
        return PM3_ESOFT;
    }

    int preambleIndex = detectFDXB(bs, &size);
    if (preambleIndex < 0) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDXB preamble not found :: %d", preambleIndex);
        return PM3_ESOFT;
    }
    if (size != 128) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDXB incorrect data length found");
        return PM3_ESOFT;
    }

    setDemodBuff(bs, 128, preambleIndex);

    // remove marker bits (1's every 9th digit after preamble) (pType = 2)
    size = removeParity(bs, preambleIndex + 11, 9, 2, 117);
    if (size != 104) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDXB error removeParity:: %d", size);
        return PM3_ESOFT;
    }
    PrintAndLogEx(SUCCESS, "\nFDX-B / ISO 11784/5 Animal Tag ID Found:");

    //got a good demod
    uint64_t NationalCode = ((uint64_t)(bytebits_to_byteLSBF(bs + 32, 6)) << 32) | bytebits_to_byteLSBF(bs, 32);
    uint32_t countryCode = bytebits_to_byteLSBF(bs + 38, 10);
    uint8_t dataBlockBit = bs[48];
    uint32_t reservedCode = bytebits_to_byteLSBF(bs + 49, 14);
    uint8_t animalBit = bs[63];
    uint32_t crc_16 = bytebits_to_byteLSBF(bs + 64, 16);
    uint32_t extended = bytebits_to_byteLSBF(bs + 80, 24);

    uint64_t rawid = ((uint64_t)bytebits_to_byte(bs, 32) << 32) | bytebits_to_byte(bs + 32, 32);
    uint8_t raw[8];
    num_to_bytes(rawid, 8, raw);

    PrintAndLogEx(SUCCESS, "Raw ID Hex: %s", sprint_hex(raw, 8));

    uint16_t calcCrc = crc16_kermit(raw, 8);
    PrintAndLogEx(SUCCESS, "Animal ID:     %04u-%012" PRIu64, countryCode, NationalCode);
    PrintAndLogEx(SUCCESS, "National Code: %012" PRIu64, NationalCode);
    PrintAndLogEx(SUCCESS, "CountryCode:   %04u", countryCode);

    PrintAndLogEx(SUCCESS, "Reserved/RFU:      %u", reservedCode);
    PrintAndLogEx(SUCCESS, "Animal Tag:        %s", animalBit ? _YELLOW_("True") : "False");
    PrintAndLogEx(SUCCESS, "Has extended data: %s [0x%X]", dataBlockBit ? _YELLOW_("True") : "False", extended);
    PrintAndLogEx(SUCCESS, "CRC:           0x%04X - [%04X] - %s", crc_16, calcCrc, (calcCrc == crc_16) ? _GREEN_("ok") : _RED_("fail") );

    if (g_debugMode) {
        PrintAndLogEx(DEBUG, "Start marker %d;   Size %d", preambleIndex, size);
        char *bin = sprint_bytebits_bin_break(bs, size, 16);
        PrintAndLogEx(DEBUG, "DEBUG BinStream:\n%s", bin);
    }
    return PM3_SUCCESS;
}
*/

// Manufacturers list, country codes are in iso3166.c
static const fdxbManufacturerMapping_t fdxbManufacturerMapping[] = {
    { 952, "JECTA" },
    { 953, "Cromasa Identificacion electronica S.A."},
    { 955, "Reseaumatique" },
    { 956, "Trovan Ltd. (ACK Reunite)" },
    { 958, "Pet ID" },
    { 959, "Global ID Technologies" },
    { 961, "Mannings I.A.I.D." },
    { 963, "Korth Eletro Mecanica LTDA" },
    { 965, "4D Technology Co. Ltd" },
    { 966, "PetCode" },
    { 967, "Rfdynamics / M4S ID in Canada" },
    { 968, "AEG / EIDAP in Canada" },
    { 972, "Planet ID" },
    { 975, "Sokymat" },
    { 977, "AVID" },
    { 978, "Ordicam" },
    { 981, "Microfindr, Datamars, Found Animals, Crystal Tag, Banfield, Bayer resQ, Peeva" },
    { 982, "24 Pet Watch (Allflex)" },
    { 985, "HomeAgain (Destron Fearing/Digital Angel)" },
    { 991, "Peeva" },
    { 999, "Test range" },
    { 0,   "n/a" } // must be the last entry
};

static const char *mapFDBX(uint16_t countryCode) {
    const char *country = getCountryName(countryCode);
    if (country != NULL) {
        return country;
    }

    uint16_t i = 0;
    while (fdxbManufacturerMapping[i].code > 0) {
        if (countryCode == fdxbManufacturerMapping[i].code) {
            return fdxbManufacturerMapping[i].desc;
        }
        i++;
    }
    return fdxbManufacturerMapping[i].desc;
}

//see ASKDemod for what args are accepted
//almost the same demod as cmddata.c/CmdFDXBdemodBI
int demodFDXB(bool verbose) {
    // Differential Biphase / di-phase (inverted biphase)
    // get binary from ask wave
    if (ASKbiphaseDemod(0, 32, 1, 100, false) != PM3_SUCCESS) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDX-B ASKbiphaseDemod failed");
        return PM3_ESOFT;
    }

    size_t size = g_DemodBufferLen;
    int preambleIndex = detectFDXB(g_DemodBuffer, &size);
    if (preambleIndex < 0) {

        if (preambleIndex == -1)
            PrintAndLogEx(DEBUG, "DEBUG: Error - FDX-B too few bits found");
        else if (preambleIndex == -2)
            PrintAndLogEx(DEBUG, "DEBUG: Error - FDX-B preamble not found");
        else if (preambleIndex == -3)
            PrintAndLogEx(DEBUG, "DEBUG: Error - FDX-B Size not correct: %zu", size);
        else
            PrintAndLogEx(DEBUG, "DEBUG: Error - FDX-B ans: %d", preambleIndex);
        return PM3_ESOFT;
    }

    // set and leave g_DemodBuffer intact
    setDemodBuff(g_DemodBuffer, 128, preambleIndex);
    setClockGrid(g_DemodClock, g_DemodStartIdx + (preambleIndex * g_DemodClock));

    // remove marker bits (1's every 9th digit after preamble) (pType = 2)
    size = removeParity(g_DemodBuffer, 11, 9, 2, 117);
    if (size != 104) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - FDX-B error removeParity: %zu", size);
        return PM3_ESOFT;
    }

    // got a good demod
    uint8_t offset;
    // ISO: bits 27..64
    uint64_t NationalCode = ((uint64_t)(bytebits_to_byteLSBF(g_DemodBuffer + 32, 6)) << 32) | bytebits_to_byteLSBF(g_DemodBuffer, 32);

    offset = 38;
    // ISO: bits 17..26
    uint16_t countryCode = bytebits_to_byteLSBF(g_DemodBuffer + offset, 10);

    offset += 10;
    // ISO: bits 16
    uint8_t dataBlockBit = g_DemodBuffer[offset];

    offset++;
    // ISO: bits 15
    uint8_t rudiBit = g_DemodBuffer[offset];

    offset++;
    // ISO: bits 12..14, starting digit of the visual number (ISO 11784:2024)
    uint32_t visualStart = bytebits_to_byteLSBF(g_DemodBuffer + offset, 3);

    offset += 3;
    // ISO: bits 10..11
    uint32_t reservedCode = bytebits_to_byteLSBF(g_DemodBuffer + offset, 2);

    offset += 2;
    // ISO: bits 5..9
    uint32_t userInfo = bytebits_to_byteLSBF(g_DemodBuffer + offset, 5);

    offset += 5;
    // ISO: bits 2..4
    uint32_t replacementNr = bytebits_to_byteLSBF(g_DemodBuffer + offset, 3);

    offset += 3;
    uint8_t animalBit = g_DemodBuffer[offset];

    offset++;
    uint16_t crc = bytebits_to_byteLSBF(g_DemodBuffer + offset, 16);

    offset += 16;
    uint32_t extended = bytebits_to_byteLSBF(g_DemodBuffer + offset, 24);

    uint8_t raw[13] = {0};
    for (int i = 0; i < sizeof(raw); i++) {
        raw[i] = bytebits_to_byte(g_DemodBuffer + (i * 8), 8);
    }

    if (verbose == false) {
        PROMPT_CLEARLINE;
        PrintAndLogEx(SUCCESS, "Animal code......... " _GREEN_("%03u %012"PRIu64), countryCode, NationalCode);
        return PM3_SUCCESS;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, _CYAN_("FDX-B / ISO 11784/5 Animal"));
    PrintAndLogEx(SUCCESS, "Animal code......... " _GREEN_("%03u %012"PRIu64), countryCode, NationalCode);
    PrintAndLogEx(SUCCESS, "National ID code.... " _GREEN_("%012" PRIu64) " ( 0x%010" PRIX64 " )", NationalCode, NationalCode);
    PrintAndLogEx(SUCCESS, "Country code........ " _GREEN_("%03u") " - %s", countryCode, mapFDBX(countryCode));
    PrintAndLogEx(SUCCESS, "Starting digit...... %u ( 0x%02X )", visualStart, visualStart);
    PrintAndLogEx(SUCCESS, "Reserved field...... %u ( 0x%02X )", reservedCode, reservedCode);
    PrintAndLogEx(SUCCESS, "Animal bit.......... %s", animalBit ? _YELLOW_("True") : "False");
    PrintAndLogEx(SUCCESS, "Data block flag..... %s", dataBlockBit ? _YELLOW_("True") : "False");
    PrintAndLogEx(SUCCESS, "Trailer............. 0x%06X", extended);
    PrintAndLogEx(SUCCESS, "RUDI-bit............ %s", rudiBit ? _YELLOW_("True") " ( advanced transponder )" : "False");
    // ISO 24631-6: user information on two digits, retagging counter on one
    PrintAndLogEx(SUCCESS, "User information.... %02u ( 0x%02X )", userInfo, userInfo);
    PrintAndLogEx(SUCCESS, "Retagging counter... %u ( 0x%02X )", replacementNr, replacementNr);

    // crc only calculated over NORMAL data (8 bytes)
    uint8_t c[] = {0, 0};
    compute_crc(CRC_11784, raw, 8, &c[0], &c[1]);
    PrintAndLogEx(SUCCESS, "CRC-16.............. 0x%04X ( %s )", crc, (crc == (c[1] << 8 | c[0])) ? _GREEN_("ok") : _RED_("fail"));
    // iceman: crc doesn't protect the extended data?
    PrintAndLogEx(SUCCESS, "Raw................. " _GREEN_("%s"), sprint_hex(raw, sizeof(raw)));

    if (g_debugMode) {
        PrintAndLogEx(DEBUG, "Start marker %d;   Size %zu", preambleIndex, size);
        char *bin = sprint_bytebits_bin_break(g_DemodBuffer, size, 16);
        PrintAndLogEx(DEBUG, "DEBUG bin stream:\n%s", bin);
    }

    uint8_t bt_temperature = extended & 0xff;
    // only the exact layout of the chips, every other bit clear
    bool is_bt_temperature = (extended == getFDXBBioThermo(bt_temperature));

    if (is_bt_temperature) {
        float bt_F = 74 + bt_temperature * 0.2;
        float bt_C = (bt_F - 32) / 1.8;
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, "Bio-Thermo detected");
        PrintAndLogEx(INFO,    "  temperature... " _GREEN_("%.2f")" F / " _GREEN_("%.2f") " C", bt_F, bt_C);
    }

    // set block 0 for later
    //g_DemodConfig = T55x7_MODULATION_DIPHASE | T55x7_BITRATE_RF_32 | 4 << T55x7_MAXBLOCK_SHIFT;

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdFdxBDemod(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf fdxb demod",
                  "Try to find FDX-B preamble, if found decode / descramble data",
                  "lf fdxb demod"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return demodFDXB(true);
}

static int CmdFdxBReader(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf fdxb reader",
                  "read a FDX-B animal tag\n"
                  "Note that the continuous mode is less verbose",
                  "lf fdxb reader -@   -> continuous reader mode"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("@", NULL, "optional - continuous reader mode"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool cm = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    sample_config config;
    memset(&config, 0, sizeof(sample_config));
    int res = lf_getconfig(&config);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "failed to get current device LF config");
        return res;
    }

    config.verbose = false;

    int16_t old_div = config.divisor;

    if (cm) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    // 134 kHz for animal tags, then 125 kHz for emulators tuned there
    const int16_t divisors[] = {LF_DIVISOR_134, LF_DIVISOR_125};

    int ret = PM3_SUCCESS;
    do {

        for (size_t i = 0; i < ARRAYLEN(divisors); i++) {
            config.divisor = divisors[i];
            res = lf_setconfig(&config);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "failed to change to %s KHz LF configuration", (divisors[i] == LF_DIVISOR_134) ? "134" : "125");
                return res;
            }

            lf_read(false, 10000);
            ret = demodFDXB(!cm); // be verbose only if not in continuous mode
            if (ret == PM3_SUCCESS) {
                break;
            }
        }

    } while (cm && (kbd_enter_pressed() == false));


    if (old_div != config.divisor) {
        config.divisor = old_div;
        res = lf_setconfig(&config);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "failed to restore LF configuration");
            return res;
        }
    }
    return ret;
}

static int CmdFdxBClone(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf fdxb clone",
                  "clone a FDX-B tag to a T55x7, Q5/T5555 or EM4305/4469 tag.",
                  "lf fdxb clone --country 999 --national 1337 --animal        -> encode for T55x7 tag, with animal bit\n"
                  "lf fdxb clone --country 999 --national 1337 --extended 016A -> encode for T55x7 tag, with extended data\n"
                  "lf fdxb clone --country 999 --national 1337 --biothermo 106 -> encode for T55x7 tag, Bio-Thermo 95.20 F\n"
                  "lf fdxb clone --country 999 --national 1337 --q5            -> encode for Q5/T5555 tag\n"
                  "lf fdxb clone --country 999 --national 1337 --em            -> encode for EM4305/4469"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_1("c", "country", "<dec>", "country code"),
        arg_u64_1("n", "national", "<dec>", "national code"),
        arg_str0(NULL, "extended", "<hex>", "extended data"),
        arg_lit0("a", "animal", "optional - set animal bit"),
        arg_lit0(NULL, "q5", "optional - specify writing to Q5/T5555 tag"),
        arg_lit0(NULL, "em", "optional - specify writing to EM4305/4469 tag"),
        arg_u64_0(NULL, "biothermo", "<dec>", "Bio-Thermo temperature value 0-255, 74 + 0.2 x value F"),
        arg_lit0(NULL, "no-datablock", "optional - leave the data block flag clear, as Bio-Thermo chips do"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t country_code = arg_get_u64_def(ctx, 1, 0);
    uint64_t national_code = arg_get_u64_def(ctx, 2, 0);

    int extended_len = 0;
    uint8_t edata[3] = {0};
    CLIGetHexWithReturn(ctx, 3, edata, &extended_len);

    bool is_animal = arg_get_lit(ctx, 4);
    bool q5 = arg_get_lit(ctx, 5);
    bool em = arg_get_lit(ctx, 6);
    bool has_biothermo = (arg_get_u64_count(ctx, 7) > 0);
    uint64_t biothermo = arg_get_u64_def(ctx, 7, 0);
    bool no_datablock = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    if (q5 && em) {
        PrintAndLogEx(FAILED, "Can't specify both Q5 and EM4305 at the same time");
        return PM3_EINVARG;
    }

    uint32_t extended = 0;
    bool has_extended = false;
    if (extended_len) {
        extended = bytes_to_num(edata, extended_len);
        has_extended = true;
    }

    // the frame carries 10 bits of country code and 38 of national code
    if (country_code > 0x3FF || national_code > 0x3FFFFFFFFF) {
        PrintAndLogEx(FAILED, "Country code has a max value of 1023 and national code has a max value of 274877906943");
        return PM3_EINVARG;
    }

    if (has_extended && has_biothermo) {
        PrintAndLogEx(FAILED, "Can't specify both extended data and Bio-Thermo at the same time");
        return PM3_EINVARG;
    }

    if (biothermo > 0xFF) {
        PrintAndLogEx(FAILED, "Bio-Thermo has a max value of 255");
        return PM3_EINVARG;
    }

    if (has_biothermo) {
        extended = getFDXBBioThermo(biothermo);
    }
    // Bio-Thermo chips send their temperature with the data block flag clear
    bool data_block = has_extended && (no_datablock == false);

    PrintAndLogEx(INFO, "Country code........ %"PRIu64, country_code);
    PrintAndLogEx(INFO, "National ID code.... %"PRIu64, national_code);
    PrintAndLogEx(INFO, "Animal bit.......... %s", is_animal ? _YELLOW_("True") : "False");
    PrintAndLogEx(INFO, "Data block flag..... %s", data_block ? _YELLOW_("True") : "False");
    PrintAndLogEx(INFO, "Trailer............. 0x%06"PRIX32, extended);
    if (has_biothermo) {
        float bt_F = 74 + biothermo * 0.2;
        PrintAndLogEx(INFO, "Bio-Thermo.......... %"PRIu64" ( %.2f F / %.2f C )", biothermo, bt_F, (bt_F - 32) / 1.8);
    }
    PrintAndLogEx(INFO, "Starting digit...... 0 ( 0x00 )");
    PrintAndLogEx(INFO, "Reserved field...... 0 ( 0x00 )");

    uint8_t *bs = calloc(128, sizeof(uint8_t));
    if (bs == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    if (getFDXBBits(national_code, country_code, is_animal, data_block, extended, bs) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Error with tag bitstream generation.");
        free(bs);
        return PM3_ESOFT;
    }

    uint32_t blocks[5] = {T55x7_MODULATION_DIPHASE | T55x7_BITRATE_RF_32 | 4 << T55x7_MAXBLOCK_SHIFT, 0, 0, 0, 0};
    char cardtype[16] = {"T55x7"};

    // Q5
    if (q5) {
        blocks[0] = T5555_FIXED | T5555_MODULATION_DIPHASE | T5555_SET_BITRATE(32) | 4 << T5555_MAXBLOCK_SHIFT;
        snprintf(cardtype, sizeof(cardtype), "Q5/T5555");
    }

    // EM4305
    if (em) {
        blocks[0] = EM4305_FDXB_CONFIG_BLOCK;
        snprintf(cardtype, sizeof(cardtype), "EM4305/4469");
    }

    // convert from bit stream to block data
    blocks[1] = bytebits_to_byte(bs, 32);
    blocks[2] = bytebits_to_byte(bs + 32, 32);
    blocks[3] = bytebits_to_byte(bs + 64, 32);
    blocks[4] = bytebits_to_byte(bs + 96, 32);

    free(bs);

    PrintAndLogEx(INFO, "Preparing to clone FDX-B to " _YELLOW_("%s") " with animal code: " _GREEN_("%03"PRIu64" %012"PRIu64)
                  , cardtype
                  , country_code
                  , national_code
                 );
    print_blocks(blocks,  ARRAYLEN(blocks));

    int res;
    if (em) {
        res = em4x05_clone_tag(blocks, ARRAYLEN(blocks), 0, false);
    } else {
        res = clone_t55xx_tag(blocks, ARRAYLEN(blocks), q5);
    }
    PrintAndLogEx(SUCCESS, "Done!");
    PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`lf fdxb reader`") " to verify");
    return res;
}

static int CmdFdxBSim(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf fdxb sim",
                  "Enables simulation of  FDX-B animal tag.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.",
                  "lf fdxb sim --country 999 --national 1337 --animal\n"
                  "lf fdxb sim --country 999 --national 1337 --extended 016A\n"
                  "lf fdxb sim --country 999 --national 1337 --biothermo 106\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_1("c", "country", "<dec>", "country code"),
        arg_u64_1("n", "national", "<dec>", "national code"),
        arg_str0(NULL, "extended", "<hex>", "extended data"),
        arg_lit0("a", "animal", "optional - set animal bit"),
        arg_u64_0(NULL, "biothermo", "<dec>", "Bio-Thermo temperature value 0-255, 74 + 0.2 x value F"),
        arg_lit0(NULL, "no-datablock", "optional - leave the data block flag clear, as Bio-Thermo chips do"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t country_code = arg_get_u64_def(ctx, 1, 0);
    uint64_t national_code = arg_get_u64_def(ctx, 2, 0);
    int extended_len = 0;
    uint8_t edata[3] = {0};
    CLIGetHexWithReturn(ctx, 3, edata, &extended_len);

    bool is_animal = arg_get_lit(ctx, 4);
    bool has_biothermo = (arg_get_u64_count(ctx, 5) > 0);
    uint64_t biothermo = arg_get_u64_def(ctx, 5, 0);
    bool no_datablock = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    uint32_t extended = 0;
    bool has_extended = false;
    if (extended_len) {
        extended = bytes_to_num(edata, extended_len);
        has_extended = true;
    }

    // the frame carries 10 bits of country code and 38 of national code
    if (country_code > 0x3FF || national_code > 0x3FFFFFFFFF) {
        PrintAndLogEx(FAILED, "Country code has a max value of 1023 and national code has a max value of 274877906943");
        return PM3_EINVARG;
    }

    if (has_extended && has_biothermo) {
        PrintAndLogEx(FAILED, "Can't specify both extended data and Bio-Thermo at the same time");
        return PM3_EINVARG;
    }

    if (biothermo > 0xFF) {
        PrintAndLogEx(FAILED, "Bio-Thermo has a max value of 255");
        return PM3_EINVARG;
    }

    if (has_biothermo) {
        extended = getFDXBBioThermo(biothermo);
    }
    // Bio-Thermo chips send their temperature with the data block flag clear
    bool data_block = has_extended && (no_datablock == false);

    PrintAndLogEx(INFO, "Country code........ %"PRIu64, country_code);
    PrintAndLogEx(INFO, "National ID code.... %"PRIu64, national_code);
    PrintAndLogEx(INFO, "Animal bit.......... %s", is_animal ? _YELLOW_("True") : "False");
    PrintAndLogEx(INFO, "Data block flag..... %s", data_block ? _YELLOW_("True") : "False");
    PrintAndLogEx(INFO, "Trailer............. 0x%06"PRIX32, extended);
    if (has_biothermo) {
        float bt_F = 74 + biothermo * 0.2;
        PrintAndLogEx(INFO, "Bio-Thermo.......... %"PRIu64" ( %.2f F / %.2f C )", biothermo, bt_F, (bt_F - 32) / 1.8);
    }
    PrintAndLogEx(INFO, "Starting digit...... 0 ( 0x00 )");
    PrintAndLogEx(INFO, "Reserved field...... 0 ( 0x00 )");

    PrintAndLogEx(SUCCESS, "Simulating FDX-B animal code: " _YELLOW_("%03"PRIu64" %012"PRIu64), country_code, national_code);

    uint8_t *bs = calloc(128, sizeof(uint8_t));
    if (bs == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    if (getFDXBBits(national_code, country_code, is_animal, data_block, extended, bs) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Error with tag bitstream generation.");
        free(bs);
        return PM3_ESOFT;
    }

    // 32, no STT, BIPHASE INVERTED == diphase
    lf_asksim_t *payload = calloc(1, sizeof(lf_asksim_t) + 128);
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(bs);
        return PM3_EMALLOC;
    }
    payload->encoding = 2;
    payload->invert = 1;
    payload->separator = 0;
    payload->clock = 32;
    memcpy(payload->data, bs, 128);

    clearCommandBuffer();
    SendCommandNG(CMD_LF_ASK_SIMULATE, (uint8_t *)payload,  sizeof(lf_asksim_t) + 128);

    free(bs);
    free(payload);

    return lfsim_wait_check(CMD_LF_ASK_SIMULATE);
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,      AlwaysAvailable, "this help"},
    {"demod",   CmdFdxBDemod,  AlwaysAvailable, "demodulate a FDX-B ISO11784/85 tag from the GraphBuffer"},
    {"reader",  CmdFdxBReader, IfPm3Lf,         "attempt to read at 134 kHz, then 125 kHz, and extract tag data"},
    {"clone",   CmdFdxBClone,  IfPm3Lf,         "clone animal ID tag to T55x7, Q5/T5555 or EM4305/4469"},
    {"sim",     CmdFdxBSim,    IfPm3Lf,         "simulate Animal ID tag"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFFdxB(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

// Ask/Biphase Demod then try to locate an ISO 11784/85 ID
// BitStream must contain previously askrawdemod and biphasedemoded data
int detectFDXB(uint8_t *dest, size_t *size) {
    //make sure buffer has enough data
    if (*size < 128 * 2) return -1;
    size_t startIdx = 0;
    uint8_t preamble[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (!preambleSearch(dest, preamble, sizeof(preamble), size, &startIdx))
        return -2; //preamble not found
    if (*size < 128) return -3; //wrong demoded size
    //return start position
    return (int)startIdx;
}
