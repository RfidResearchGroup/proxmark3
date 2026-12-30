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
// Command: hf mf list. It shows data from arm buffer.
//-----------------------------------------------------------------------------

#include "cmdhflist.h"

#include <inttypes.h>
#include <string.h>
#include <stdio.h>

#include "commonutil.h"  // ARRAYLEN
#include "mifare/mifarehost.h"
#include "parity.h"         // oddparity
#include "ui.h"
#include "crc16.h"
#include "crapto1/crapto1.h"
#include "iso14b.h"
#include "iso15693tools.h"    // ISO15_REQ_PROTOCOL_EXT
#include "protocols.h"
#include "cmdhficlass.h"
#include "cmdhfcalypso.h"
#include "mifare/mifaredefault.h"  // mifare consts
#include "cmdhfseos.h"
#include "iso7816/apduinfo.h"

enum MifareAuthSeq {
    masNone,
    masNt,
    masNrAr,
    masAt,
    masAuthComplete,
    masFirstData,
    masData,
    masError,
};
static enum MifareAuthSeq MifareAuthState;
static AuthData_t AuthData;

// Set while the previous reader frame was a bit oriented ANTICOLLISION, whose
// answer completes a split byte and so carries no CRC either.
static bool gs_14a_anticoll_answer = false;

// ISO 14443-4 session: set after the ATS, cleared by WUPA / REQA / HLTA / DESELECT
static bool gs_14a4_active = false;
// RATS seen, the next tag frame is the ATS
static bool gs_14a4_ats_pending = false;
// [0] reader, [1] tag: last I-block had the chaining bit, so the next one is continuation data
static bool gs_14a4_chained[2] = {false, false};
// last reader I-block was decoded as APDU, so the tag answer ends in SW1 SW2
static bool gs_14a4_apdu_open = false;
// last annotateIso14443a() frame was a response APDU ending in SW1 SW2
static bool gs_14a4_last_sw = false;

// last Type A timeslot reader command, names the tag answer to it
static uint8_t gs_14a_ts_cmd = 0;

bool annotateIso14443aLastHasSW(void) {
    return gs_14a4_last_sw;
}

static void iso14a4_reset(void) {
    gs_14a4_active = false;
    gs_14a4_ats_pending = false;
    gs_14a4_chained[0] = false;
    gs_14a4_chained[1] = false;
    gs_14a4_apdu_open = false;
}

void ClearAuthData(void) {
    gs_14a_anticoll_answer = false;
    iso14a4_reset();
    AuthData.uid = 0;
    AuthData.nt = 0;
    AuthData.first_auth = true;
    AuthData.ks2 = 0;
    AuthData.ks3 = 0;
}


static int gs_ntag_i2c_state = 0;
static int gs_mfuc_state = 0;
static uint8_t gs_mfuc_authdata[3][16] = {{0}};
static uint8_t *gs_mfuc_key = NULL;

/**
 * @brief iso14443A_CRC_check Checks CRC in command or response
 * @param isResponse
 * @param data
 * @param len
 * @return  0 : CRC-command, CRC not ok
 *          1 : CRC-command, CRC ok
 *          2 : Not crc-command
 */

uint8_t iso14443A_CRC_check(bool isResponse, uint8_t *d, uint16_t n) {

    // Neither half of a bit oriented ANTICOLLISION exchange carries a CRC: the
    // request stops mid byte and the answer completes it.  NVB counts SEL and
    // NVB themselves, so 0x20..0x67 is the anticollision range and only a
    // SELECT, NVB 0x70, ends in a CRC.  `hf 14a antifuzz` pushes a reader past
    // cascade level 3, hence the whole odd 0x93..0x9F range.
    //
    // The answer carries nothing that identifies it, so it is recognised by the
    // request it follows - frames reach us in order.
    if (isResponse == false) {
        gs_14a_anticoll_answer = (n >= 2 &&
                                  (d[0] & 1) &&
                                  d[0] >= ISO14443A_CMD_ANTICOLL_OR_SELECT &&
                                  d[0] <= 0x9F &&
                                  d[1] >= 0x20 && d[1] <= 0x67);
        if (gs_14a_anticoll_answer) {
            return 2;
        }
    } else if (gs_14a_anticoll_answer) {
        gs_14a_anticoll_answer = false;
        return 2;
    }

    if (n < 3) {
        return 2;
    }

    // an ANTICOLLISION answer, UID and BCC, has no CRC: its BCC tells it from
    // a five byte ISO14443-4 answer
    if (isResponse && (n == 5) && ((d[0] ^ d[1] ^ d[2] ^ d[3]) == d[4])) {
        return 2;
    }

    return check_crc(CRC_14443_A, d, n);
}

uint8_t seos_CRC_check(bool isResponse, uint8_t *d, uint16_t n) {
    return iso14443A_CRC_check(isResponse, d, n);
}


uint8_t mifare_CRC_check(bool isResponse, uint8_t *data, uint16_t len) {
    switch (MifareAuthState) {
        case masNone:
        case masError:
            return iso14443A_CRC_check(isResponse, data, len);
        case masNt:
        case masNrAr:
        case masAt:
        case masAuthComplete:
        case masFirstData:
        case masData:
            break;
    }
    return 2;
}

/**
 * @brief iso14443B_CRC_check Checks CRC
 * @param data
 * @param len
 * @return  0 : CRC-command, CRC not ok
 *          1 : CRC-command, CRC ok
 *          2 : Not crc-command
 */
uint8_t iso14443B_CRC_check(uint8_t *d, uint16_t n) {
    return check_crc(CRC_14443_B, d, n);
}

uint8_t iso15693_CRC_check(uint8_t *d, uint16_t n) {
    return check_crc(CRC_15693, d, n);
}

uint8_t felica_CRC_check(uint8_t *d, uint16_t n) {
    return check_crc(CRC_FELICA, d, n);
}

/**
 * @brief iclass_CRC_Ok Checks CRC in command or response
 * @param isResponse
 * @param data
 * @param len
 * @return  0 : CRC-command, CRC not ok
 *          1 : CRC-command, CRC ok
 *          2 : Not crc-command
 */
uint8_t iclass_CRC_check(bool isResponse, uint8_t *d, uint16_t n) {
    //CRC commands (and responses) are all at least 4 bytes
    if (n < 4) return 2;

    //Commands to tag
    //Don't include the command byte
    if (isResponse == false) {
        /**
          These commands should have CRC. Total length leftmost
          4 READ
          4 READ4
          12 UPDATE - unsecured, ends with CRC16
          14 UPDATE - secured, ends with signature instead
          4 PAGESEL
          **/
        //Covers three of them
        if (n == 4 || n == 12) {
            return check_crc(CRC_ICLASS, d + 1, n - 1);
        }
        return 2;
    }
    /**
    These tag responses should have CRC. Total length leftmost

    10  READ      data[8] crc[2]
    34  READ4     data[32]crc[2]
    10  UPDATE    data[8] crc[2]
    10 SELECT     csn[8] crc[2]
    10  IDENTIFY  asnb[8] crc[2]
    10  PAGESEL   block1[8] crc[2]
    10  DETECT    csn[8] crc[2]

    These should not

    4  CHECK      chip_response[4]
    8  READCHECK  data[8]
    1  ACTALL     sof[1]
    1  ACT        sof[1]

    In conclusion, without looking at the command; any response
    of length 10 or 34 should have CRC
      **/
    if (n != 10 && n != 34) return 2;

    return check_crc(CRC_ICLASS, d, n);
}


static int annotateEcp(char *exp, size_t size, const uint8_t *cmd, uint16_t cmdsize) {
    if (cmdsize < 7 || cmd[0] != ECP_HEADER) {
        return PM3_ESOFT;
    }

    // Byte 0 is a header
    // Byte 1 indicates format version
    // Version 0x01 format is 7 bytes long (including CRC)
    // Version 0x02 format is at least 7 bytes long, including CRC.
    // The low nibble of byte 2 defines extra payload length.
    if (cmd[1] == 0x01 && cmdsize == 7) {
        snprintf(exp, size, "ECP1");
        return PM3_SUCCESS;
    }

    if (cmd[1] == 0x02 && cmdsize == (cmd[2] & 0x0F) + 7) {
        // Byte 3 is the reader type
        switch (cmd[3]) {
            case 0x01:
                snprintf(exp, size, "ECP2 (Transit)");
                break;
            case 0x02:
                snprintf(exp, size, "ECP2 (Access)");
                break;
            case 0x03:
                snprintf(exp, size, "ECP2 (Identity)");
                break;
            case 0x05:
                snprintf(exp, size, "ECP2 (AirDrop)");
                break;
            default:
                snprintf(exp, size, "ECP2");
                break;
        }
        return PM3_SUCCESS;
    }

    return PM3_ESOFT;
}

// "name(operand)", or the name alone when the frame stops before the operand
static void annotateCmdOperand(char *exp, size_t size, const char *name, bool color, const uint8_t *cmd, uint16_t cmdsize) {
    if (cmdsize < 2) {
        snprintf(exp, size, "%s", name);
    } else if (color) {
        snprintf(exp, size, "%s(" _MAGENTA_("%d") ")", name, cmd[1]);
    } else {
        snprintf(exp, size, "%s(%d)", name, cmd[1]);
    }
}

int applyIso14443a(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response) {

    if (cmdsize == 0) {
        return PM3_ESOFT;
    }

    if (is_response == false) {
        if ((gs_ntag_i2c_state == 1) && (cmdsize == 6) && (memcmp(cmd + 1, "\x00\x00\x00", 3) == 0)) {
            snprintf(exp, size, "SECTOR(" _MAGENTA_("%d") ")", cmd[0]);
            gs_ntag_i2c_state = 0;
            return PM3_SUCCESS;
        }

        if (annotateEcp(exp, size, cmd, cmdsize) == PM3_SUCCESS) {
            return PM3_SUCCESS;
        }

        gs_ntag_i2c_state = 0;
        switch (cmd[0]) {
            case MAGSAFE_CMD_WUPA_1:
            case MAGSAFE_CMD_WUPA_2:
            case MAGSAFE_CMD_WUPA_3:
            case MAGSAFE_CMD_WUPA_4:
                snprintf(exp, size, "MAGSAFE WUPA");
                break;
            case ISO14443A_CMD_WUPA:
                snprintf(exp, size, "WUPA");
                iso14a4_reset();
                break;
            // 93 20 = Anticollision (usage: 9320 - answer: 4bytes UID+1byte UID-bytes-xor)
            // 93 50 = Bit oriented anti-collision (usage: 9350+ up to 5bytes, 9350 answer - up to 5bytes UID+BCC)
            // 93 70 = Select (usage: 9370+5bytes 9370 answer - answer: 1byte SAK)
            // 95 xx / 97 xx are the same for cascade level 2 and 3.  ISO 14443-3
            // defines no level above 3, but `hf 14a antifuzz` walks a reader up
            // the whole odd 0x93..0x9F range, so decode that range too.
            case ISO14443A_CMD_ANTICOLL_OR_SELECT:
            case ISO14443A_CMD_ANTICOLL_OR_SELECT_2:
            case ISO14443A_CMD_ANTICOLL_OR_SELECT_3:
            case 0x99:
            case 0x9B:
            case 0x9D:
            case 0x9F: {
                // one suffix for every level past the first, so an ordinary
                // trace keeps reading "ANTICOLL" / "SELECT_UID"
                char lvl[8] = {0};
                uint8_t level = ((cmd[0] - ISO14443A_CMD_ANTICOLL_OR_SELECT) >> 1) + 1;
                if (level > 1) {
                    snprintf(lvl, sizeof(lvl), "-%u", level);
                }

                if (cmdsize < 2) {
                    snprintf(exp, size, "SELECT_XXX%s", lvl);
                } else if (cmd[1] == 0x70) {
                    snprintf(exp, size, "SELECT_UID%s", lvl);
                } else if (cmd[1] >= 0x20 && cmd[1] <= 0x67 && (cmd[1] & 0x0F) < 8) {
                    // NVB counts SEL and NVB themselves, so 0x20 is "no UID bits
                    // known" and 0x67 is "39 known".  Anything in between is a
                    // bit oriented request, and how far the reader has got is
                    // the whole story of a collision storm.
                    uint8_t known = (uint8_t)((((cmd[1] >> 4) - 2) * 8) + (cmd[1] & 0x0F));
                    if (known) {
                        snprintf(exp, size, "ANTICOLL%s(" _MAGENTA_("%u") " bit%s)", lvl, known, (known == 1) ? "" : "s");
                    } else {
                        snprintf(exp, size, "ANTICOLL%s", lvl);
                    }
                } else {
                    snprintf(exp, size, "SELECT_XXX%s", lvl);
                }
                break;
            }
            case ISO14443A_CMD_REQA:
                snprintf(exp, size, "REQA");
                iso14a4_reset();
                break;
            case ISO14443A_CMD_READBLOCK:
                annotateCmdOperand(exp, size, "READBLOCK", true, cmd, cmdsize);
                break;
            case ISO14443A_CMD_WRITEBLOCK:
                annotateCmdOperand(exp, size, "WRITEBLOCK", true, cmd, cmdsize);
                break;
            case ISO14443A_CMD_HALT:
                snprintf(exp, size, "HALT");
                MifareAuthState = masNone;
                iso14a4_reset();
                break;
            case ISO14443A_CMD_RATS: {
                if (cmdsize < 2) {
                    snprintf(exp, size, "RATS");
                    break;
                }
                uint16_t fsdi2fsd[] = {16, 24, 32, 40, 48, 64, 96, 128, 256, 512, 1024, 2048, 4096, 4096, 4096, 4096};
                snprintf(exp, size, "RATS - FSDI=%x (FSD=%u), CID=%x", (cmd[1] & 0xF0) >> 4, fsdi2fsd[(cmd[1] & 0xF0) >> 4], (cmd[1] & 0x0F));
                if (cmdsize == 4) {
                    iso14a4_reset();
                    gs_14a4_ats_pending = true;
                }
                break;
            }
            /* Actually, PPSS is Dx
            case ISO14443A_CMD_PPS:
                snprintf(exp, size, "PPS");
                break;
            */
            case ISO14443A_CMD_OPTS:
                snprintf(exp, size, "REQA_t");
                gs_14a_ts_cmd = ISO14443A_CMD_OPTS;
                break;
            case MIFARE_CMD_INC:
                annotateCmdOperand(exp, size, "INC", true, cmd, cmdsize);
                break;
            case MIFARE_CMD_DEC:
                annotateCmdOperand(exp, size, "DEC", true, cmd, cmdsize);
                break;
            case MIFARE_CMD_RESTORE:

                if (cmdsize == 4) {
                    // cmd0 == 0xC2 and cmd1 == 0xFF
                    // high probability its SELECT SECTOR COMMAND:
                    if (cmd[1] == 0xFF) {
                        snprintf(exp, size, "SELECT SECTOR");
                        gs_ntag_i2c_state = 1;
                    } else {
                        snprintf(exp, size, "RESTORE(" _MAGENTA_("%d") ")", cmd[1]);
                    }
                } else {
                    return PM3_ESOFT;
                }

                break;
            case MIFARE_CMD_TRANSFER:
                // FM11NT082C REQ_AUTH shares 0xB0, without a block operand
                if (cmdsize == 3) {
                    snprintf(exp, size, "FM11 REQ AUTH");
                } else {
                    annotateCmdOperand(exp, size, "TRANSFER", true, cmd, cmdsize);
                }
                break;
            case MIFARE_AUTH_KEYA: {
                if (cmdsize > 3) {
                    snprintf(exp, size, "AUTH-A(" _MAGENTA_("%d") ")", cmd[1]);
                    MifareAuthState = masNt;
                } else {
                    // case MIFARE_ULEV1_VERSION :  both 0x60.
                    snprintf(exp, size, "EV1 VERSION");
                }
                break;
            }
            case MIFARE_AUTH_KEYB: {
                MifareAuthState = masNt;
                annotateCmdOperand(exp, size, "AUTH-B", true, cmd, cmdsize);
                break;
            }
            case MIFARE_MAGIC_GDM_AUTH_KEY: {
                if (cmdsize > 3) {
                    snprintf(exp, size, "MAGIC AUTH (" _MAGENTA_("%d") ")", cmd[1]);
                    MifareAuthState = masNt;
                }
                break;
            }
            case MIFARE_MAGIC_GDM_WRITEBLOCK: {
                annotateCmdOperand(exp, size, "MAGIC WRITEBLOCK", true, cmd, cmdsize);
                break;
            }
            case MIFARE_MAGICWUPC1:
                snprintf(exp, size, "MAGIC WUPC1");
                break;
            case MIFARE_MAGICWUPC2:
                snprintf(exp, size, "MAGIC WUPC2");
                break;
            case MIFARE_MAGICWIPEC:
                snprintf(exp, size, "MAGIC WIPEC");
                break;
            case MIFARE_ULC_AUTH_1:
                gs_mfuc_state = 1;
                snprintf(exp, size, "AUTH-1 ");
                break;
            case MIFARE_ULC_AUTH_2:
                if ((gs_mfuc_state == 2) && (cmdsize == 19)) {
                    memcpy(gs_mfuc_authdata[1], &cmd[1], 16);
                    if (trace_mfuc_try_default_3des_keys(&gs_mfuc_key, gs_mfuc_state, gs_mfuc_authdata) == PM3_SUCCESS) {
// buffer too small to print the full key,
// so we give just a hint that one of the default keys was used
//                        snprintf(exp, size, "AUTH-2 KEY: " _YELLOW_("%s"), sprint_hex(gs_mfuc_key, 16));
                        snprintf(exp, size, "AUTH-2 KEY: " _GREEN_("%02X%02X%02X%02X..."), gs_mfuc_key[0], gs_mfuc_key[1], gs_mfuc_key[2], gs_mfuc_key[3]);
                    } else {
                        snprintf(exp, size, "AUTH-2");
                    }
                    gs_mfuc_state = 3;
                } else {
                    return PM3_ESOFT;
                }
                break;
            case MIFARE_ULEV1_AUTH:
                if (cmdsize == 7)
                    snprintf(exp, size, "PWD-AUTH: " _GREEN_("%02X%02X%02X%02X"), cmd[1], cmd[2], cmd[3], cmd[4]);
                else
                    snprintf(exp, size, "PWD-AUTH");
                break;
            case MIFARE_ULEV1_FASTREAD : {
                if (cmdsize >= 3 && cmd[2] <= 0xE6)
                    snprintf(exp, size, "READ RANGE (" _MAGENTA_("%d-%d") ")", cmd[1], cmd[2]);
                else if (cmdsize >= 3)
                    // outside limits, useful for some tags...
                    snprintf(exp, size, "READ RANGE (" _MAGENTA_("%d-%d") ") (?)", cmd[1], cmd[2]);
                else
                    snprintf(exp, size, "READ RANGE");
                break;
            }
            case MIFARE_ULC_WRITE : {
                if (cmdsize < 2)
                    snprintf(exp, size, "WRITEBLOCK");
                else if (cmd[1] < 0x21)
                    snprintf(exp, size, "WRITEBLOCK(" _MAGENTA_("%d") ")", cmd[1]);
                else if (cmdsize >= 6)
                    // outside limits, useful for some tags...
                    snprintf(exp, size, "WRITEBLOCK(" _MAGENTA_("%d") ") (%s)", cmd[1], sprint_hex_inrow(cmd + 2, 4));
                break;
            }
            case MIFARE_ULEV1_READ_CNT : {
                if (cmdsize > 1 && cmd[1] < 5)
                    snprintf(exp, size, "READ CNT(" _MAGENTA_("%d") ")", cmd[1]);
                else
                    snprintf(exp, size, "?");
                break;
            }
            case MIFARE_ULEV1_INCR_CNT : {
                if (cmdsize >= 5 && cmd[1] < 5) {
                    uint32_t v = MemLeToUint3byte(cmd + 2);
                    snprintf(exp, size, "INCR CNT(" _MAGENTA_("%d") ") %u", cmd[1], v);
                } else {
                    snprintf(exp, size, "?");
                }
                break;
            }
            case MIFARE_ULEV1_READSIG:
                snprintf(exp, size, "READ SIG");
                break;
            case MIFARE_ULEV1_CHECKTEAR:
                annotateCmdOperand(exp, size, "CHK TEARING", true, cmd, cmdsize);
                break;
            case MIFARE_ULEV1_VCSL:
                snprintf(exp, size, "VCSL");
                break;
            case FUDAN_NT082C_READ_REG:
                if (cmdsize == 4) {
                    snprintf(exp, size, "FM11 READ REG(" _MAGENTA_("%02X") ")", cmd[1]);
                } else {
                    return PM3_ESOFT;
                }
                break;
            case FUDAN_NT082C_AUTH:
                if (cmdsize == 9) {
                    snprintf(exp, size, "FM11 AUTH");
                } else {
                    return PM3_ESOFT;
                }
                break;
            case FUDAN_NT082C_ACT_AUTH:
                if (cmdsize == 7) {
                    snprintf(exp, size, "FM11 ACT AUTH");
                } else {
                    return PM3_ESOFT;
                }
                break;
            case MIFARE_ULNANO_WRITESIG:
                snprintf(exp, size, "WRITE SIG");
                break;
            case MIFARE_ULNANO_LOCKSIG: {
                if (cmdsize > 1 && cmd[1] == 0)
                    snprintf(exp, size, "UNLOCK SIG");
                else if (cmdsize > 1 && cmd[1] == 2)
                    snprintf(exp, size, "LOCK SIG");
                else
                    snprintf(exp, size, "?");
                break;
            }
            case NTAG_I2C_FASTWRITE: {
                if (cmdsize == 69)
                    snprintf(exp, size, "FAST WRITE (" _MAGENTA_("%d-%d") ")", cmd[1], cmd[2]);
                else
                    snprintf(exp, size, "?");
                break;
            }
            default: {
                if ((cmd[0] & 0xF0) == 0xD0  && (cmdsize == 4 || cmdsize == 5)) {
                    snprintf(exp, size, "PPS - CID=%x", cmd[0] & 0x0F) ;
                } else if ((cmd[0] & 0xF0) == 0x60  && (cmdsize == 4)) {
                    MifareAuthState = masNt;
                    snprintf(exp, size, "AUTH-%02X(" _MAGENTA_("%d") ")", cmd[0], cmd[1]);
                } else {
                    return PM3_ESOFT;
                }
            }
        }

    } else {

        if (gs_mfuc_state == 1) {
            if ((cmd[0] == 0xAF) && (cmdsize == 11)) {
                // register RndB
                memcpy(gs_mfuc_authdata[0], &cmd[1], 8);
                gs_mfuc_state = 2;
            } else {
                gs_mfuc_state = 0;
            }
        }

        if (gs_mfuc_state == 3) {
            if ((cmd[0] == 0x00) && (cmdsize == 11)) {
                // register RndA'
                memcpy(gs_mfuc_authdata[2], &cmd[1], 8);
                if (trace_mfuc_try_default_3des_keys(&gs_mfuc_key, gs_mfuc_state, gs_mfuc_authdata) == PM3_SUCCESS) {
                    snprintf(exp, size, "AUTH-2 ANSW OK");
                    gs_mfuc_state = 0;
                    return PM3_SUCCESS;
                }
            }
            gs_mfuc_state = 0;
        }
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static const char *iso7816_ins_name(uint8_t ins) {
    switch (ins) {
        case ISO7816_READ_BINARY:
            return "READ BIN";
        case ISO7816_WRITE_BINARY:
            return "WRITE BIN";
        case ISO7816_UPDATE_BINARY:
            return "UPDATE BIN";
        case ISO7816_ERASE_BINARY:
            return "ERASE BIN";
        case ISO7816_READ_RECORDS:
            return "READ RECORDS";
        case ISO7816_WRITE_RECORDS:
            return "WRITE RECORDS";
        case ISO7816_APPEND_RECORD:
            return "APPEND RECORD";
        case ISO7816_UPDATE_RECORD:
            return "UPDATE RECORD";
        case ISO7816_GET_DATA:
            return "GET DATA";
        case ISO7816_PUT_DATA:
            return "PUT DATA";
        case ISO7816_SELECT_FILE:
            return "SELECT FILE";
        case ISO7816_VERIFY:
            return "VERIFY";
        case ISO7816_INTERNAL_AUTHENTICATION:
            return "INTERNAL AUTH";
        case ISO7816_EXTERNAL_AUTHENTICATION:
            return "EXTERNAL AUTH";
        case ISO7816_GET_CHALLENGE:
            return "GET CHALLENGE";
        case ISO7816_MANAGE_CHANNEL:
            return "MANAGE CHANNEL";
        case ISO7816_GET_RESPONSE:
            return "GET RESPONSE";
        default:
            return NULL;
    }
}

// ISO 7816-4 cases 1-4, short and extended
static bool iso7816_apdu_len_ok(const uint8_t *apdu, size_t n) {
    if (n == 4 || n == 5) {
        return true;
    }
    if (n < 6) {
        return false;
    }
    size_t lc = apdu[4];
    if (lc) {
        return (n == 5 + lc || n == 6 + lc);
    }
    if (n < 7) {
        return false;
    }
    if (n == 7) {
        return true;
    }
    lc = (apdu[5] << 8) | apdu[6];
    return (lc && (n == 7 + lc || n == 9 + lc));
}

// ISO 14443-4 I-block holding an APDU, only inside a session opened by RATS / ATS.
// PCB 000xCN1b: chaining 0x10, CID 0x08, NAD 0x04. CRC_A must hold.
// Returns the INF offset, 0 when the frame is not decoded as APDU.
static size_t iso14a4_apdu_frame(uint8_t *cmd, uint16_t cmdsize, bool is_response, bool *chained_first) {

    *chained_first = false;
    if (gs_14a4_active == false || cmdsize < 1) {
        return 0;
    }

    uint8_t pcb = cmd[0];
    if ((pcb & 0xE2) != 0x02) {
        return 0;
    }

    if (check_crc(CRC_14443_A, cmd, cmdsize) == false) {
        return 0;
    }

    bool *chain = &gs_14a4_chained[is_response ? 1 : 0];
    bool continuation = *chain;
    bool chaining = (pcb & 0x10);
    *chain = chaining;

    size_t hdr = 1 + ((pcb & 0x08) ? 1 : 0) + ((pcb & 0x04) ? 1 : 0);

    // response: SW1 SW2 only in the last block of a chain, and only to an APDU
    if (is_response) {
        if (chaining || gs_14a4_apdu_open == false || cmdsize < hdr + 2 + 2) {
            return 0;
        }
        gs_14a4_apdu_open = false;
        return hdr;
    }

    // command: header only in the first block of a chain
    if (continuation) {
        return 0;
    }
    gs_14a4_apdu_open = false;
    if (cmdsize < hdr + 4 + 2) {
        return 0;
    }

    // CLA FF and INS 6x / 9x are invalid
    uint8_t cla = cmd[hdr];
    uint8_t ins = cmd[hdr + 1];
    if (cla == 0xFF || (ins & 0xF0) == 0x60 || (ins & 0xF0) == 0x90) {
        return 0;
    }

    // Lc / Le must account for the whole INF, a chained block holds only part of it
    if (chaining == false && iso7816_apdu_len_ok(cmd + hdr, cmdsize - hdr - 2) == false) {
        return 0;
    }

    gs_14a4_apdu_open = true;
    *chained_first = chaining;
    return hdr;
}

// ISO14443-3 Annex C, Type A timeslot: no parity, CRC-B
void annotateIso14443aTimeslot(char *exp, size_t size, const uint8_t *cmd, uint16_t cmdsize, bool is_response) {

    gs_14a4_last_sw = false;

    if (is_response) {
        switch (gs_14a_ts_cmd) {
            case ISO14443A_CMD_OPTS:
                snprintf(exp, size, "ATQA_t");
                break;
            case ISO14443A_CMD_REQ_ID:
                snprintf(exp, size, "ATQ-ID");
                break;
            case ISO14443A_CMD_SEL_T:
                // ProxIC 13.8.1: an ATR in place of SAK_t
                snprintf(exp, size, (cmd[0] == 0x3B && cmdsize > 3) ? "ATR" : "SAK_t");
                break;
            case ISO14443A_CMD_HLTA_T:
                snprintf(exp, size, "HLTA_t ACK");
                break;
            case ICTEL_CMD_READ:
                if (cmdsize == 3) {
                    snprintf(exp, size, (cmd[0] == 0x12) ? "read refused" : "parameter error");
                }
                break;
            default:
                break;
        }
        gs_14a_ts_cmd = 0;
        return;
    }

    gs_14a_ts_cmd = 0;

    // CID_t 8-15 sets b6 of SEL_t and HLTA_t
    uint8_t cid = (cmd[0] & 0x07) | ((cmd[0] & 0x20) >> 2);

    if (cmd[0] == ISO14443A_CMD_REQ_ID && cmdsize == 5) {
        snprintf(exp, size, "REQ-ID");
        gs_14a_ts_cmd = ISO14443A_CMD_REQ_ID;
    } else if ((cmd[0] & 0xD8) == ISO14443A_CMD_SEL_T && cmdsize == 11) {
        snprintf(exp, size, "SEL_t CID %u", cid);
        gs_14a_ts_cmd = ISO14443A_CMD_SEL_T;
    } else if ((cmd[0] & 0xD8) == ISO14443A_CMD_HLTA_T && cmdsize == 3) {
        snprintf(exp, size, "HLTA_t CID %u", cid);
        gs_14a_ts_cmd = ISO14443A_CMD_HLTA_T;
    } else if ((cmd[0] & 0xF8) == ICTEL_CMD_READ && cmdsize == 5) {
        snprintf(exp, size, "READ BLOCK(%u) CID %u", cmd[1] >> 3, cmd[0] & 0x07);
        gs_14a_ts_cmd = ICTEL_CMD_READ;
    }
}

// "( text )" to "(text)", the annotation column is narrow
static void tighten_parens(char *s) {
    char *d = s;
    for (const char *p = s; *p; p++) {
        if (*p == ' ' && ((d > s && d[-1] == '(') || p[1] == ')')) {
            continue;
        }
        *d++ = *p;
    }
    *d = '\0';
}

void annotateIso14443a(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response) {

    gs_14a4_last_sw = false;

    // the ATS opens the session, a reader frame instead means the ATS was not captured
    if (gs_14a4_ats_pending) {
        gs_14a4_ats_pending = false;
        gs_14a4_active = true;
        if (is_response) {
            applyIso14443a(exp, size, cmd, cmdsize, is_response);
            return;
        }
    }

    if (gs_14a4_active && is_response == false && cmdsize >= 1 && (cmd[0] & 0xF7) == 0xC2) {
        snprintf(exp, size, "S-block DESELECT");
        iso14a4_reset();
        return;
    }

    bool chained_first = false;
    size_t hdr = iso14a4_apdu_frame(cmd, cmdsize, is_response, &chained_first);
    if (hdr) {
        if (is_response) {
            gs_14a4_last_sw = true;
            uint8_t sw1 = cmd[cmdsize - 4];
            uint8_t sw2 = cmd[cmdsize - 3];
            // only negative status, 9000 and 61xx are success
            if ((sw1 == 0x90 && sw2 == 0x00) == false && sw1 != 0x61) {
                snprintf(exp, size, "%s", GetAPDUCodeDescription(sw1, sw2));
                tighten_parens(exp);
            }
            return;
        }

        const char *name = iso7816_ins_name(cmd[hdr + 1]);
        if (name) {
            snprintf(exp, size, "%s%s", name, chained_first ? " (chained)" : "");
        } else {
            snprintf(exp, size, "APDU CLA %02X INS %02X%s", cmd[hdr], cmd[hdr + 1], chained_first ? " (chained)" : "");
        }
        return;
    }

    applyIso14443a(exp, size, cmd, cmdsize, is_response);
}

void annotateIclass(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool isResponse) {

    enum pico_state {PICO_NONE, PICO_SELECT, PICO_AUTH_EPURSE, PICO_AUTH_MACS };
    static enum pico_state curr_state = PICO_NONE;
    static uint8_t csn[8];
    static uint8_t epurse[8];
    static uint8_t rmac[4];
    static uint8_t tmac[4];

    if (cmdsize == 0) {
        return;
    }

    if (isResponse == false)  {
        uint8_t c = cmd[0] & 0x0F;
//        uint8_t parity = 0;
//        for (uint8_t i = 0; i < 7; i++) {
//            parity ^= (cmd[0] >> i) & 1;
//        }

        switch (c) {
            case ICLASS_CMD_HALT:
                snprintf(exp, size, "HALT");
                curr_state = PICO_NONE;
                break;
            case ICLASS_CMD_SELECT:
                snprintf(exp, size, "SELECT");
                curr_state = PICO_SELECT;
                break;
            case ICLASS_CMD_ACTALL:
                snprintf(exp, size, "ACTALL");
                curr_state = PICO_NONE;
                break;
            case ICLASS_CMD_DETECT:
                snprintf(exp, size, "DETECT");
                curr_state = PICO_NONE;
                break;
            case ICLASS_CMD_CHECK:
                curr_state = PICO_AUTH_MACS;
                if (cmdsize < 9) {
                    snprintf(exp, size, "CHECK");
                    break;
                }
                memcpy(rmac, cmd + 1, 4);
                memcpy(tmac, cmd + 5, 4);

                uint8_t key[8];
                if (check_known_default(csn, epurse, rmac, tmac, key)) {
                    snprintf(exp, size, "CHECK ( " _GREEN_("%s") " )", sprint_hex_inrow(key, 8));
                } else {
                    snprintf(exp, size, "CHECK");
                }

                break;
            case ICLASS_CMD_READ4:
                annotateCmdOperand(exp, size, "READ4", false, cmd, cmdsize);
                curr_state = PICO_NONE;
                break;
            case ICLASS_CMD_READ_OR_IDENTIFY: {

                if (cmdsize > 1) {
                    snprintf(exp, size, "READ(%d)", cmd[1]);
                } else {
                    snprintf(exp, size, "IDENTIFY");
                }
                curr_state = PICO_NONE;
                break;
            }
            case ICLASS_CMD_PAGESEL:
                annotateCmdOperand(exp, size, "PAGESEL", false, cmd, cmdsize);
                curr_state = PICO_NONE;
                break;
            case ICLASS_CMD_UPDATE:
                annotateCmdOperand(exp, size, "UPDATE", false, cmd, cmdsize);
                curr_state = PICO_NONE;
                break;
            case ICLASS_CMD_READCHECK:
                if (ICLASS_CREDIT(cmd[0])) {
                    annotateCmdOperand(exp, size, "READCHECK[Kc]", false, cmd, cmdsize);
                    curr_state = PICO_AUTH_EPURSE;
                } else {
                    annotateCmdOperand(exp, size, "READCHECK[Kd]", false, cmd, cmdsize);
                    curr_state = PICO_AUTH_EPURSE;
                }
                break;
            case ICLASS_CMD_ACT:
                snprintf(exp, size, "ACT");
                curr_state = PICO_NONE;
                break;
            default:
                snprintf(exp, size, "?");
                curr_state = PICO_NONE;
                break;
        }

    } else {

        if (curr_state == PICO_SELECT) {
            if (cmdsize >= 8) {
                memcpy(csn, cmd, 8);
            }
            curr_state = PICO_NONE;
        } else if (curr_state == PICO_AUTH_EPURSE) {
            if (cmdsize >= 8) {
                memcpy(epurse, cmd, 8);
            }
        } else if (curr_state == PICO_AUTH_MACS) {
            // the card answers a good CHECK with its 4-byte MAC
            if (cmdsize == 4) {
                snprintf(exp, size, _GREEN_("CHECK SUCCESS"));
            }
            curr_state = PICO_NONE;
        }
    }
    return;
}

void annotateIso15693(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {

    if (cmdsize >= 2) {
        switch (cmd[1]) {
            case ISO15693_INVENTORY:
                snprintf(exp, size, "INVENTORY");
                return;
            case ISO15693_STAYQUIET:
                snprintf(exp, size, "STAY_QUIET");
                return;
            case ISO15693_READBLOCK: {

                uint16_t block = 0;
                if (cmdsize == 5)
                    block = cmd[2];
                else if (cmdsize == 5 + 8) // with UID
                    block = cmd[2 + 8];
                else if ((cmd[0] & ISO15_REQ_PROTOCOL_EXT) && cmdsize == 6) // 2 byte block number
                    block = MemLeToUint2byte(cmd + 2);
                else if ((cmd[0] & ISO15_REQ_PROTOCOL_EXT) && cmdsize == 6 + 8) // with UID
                    block = MemLeToUint2byte(cmd + 2 + 8);

                snprintf(exp, size, "READBLOCK(%d)", block);
                return;
            }
            case ISO15693_WRITEBLOCK: {
                uint8_t block = 0;
                if (cmdsize == 9)
                    block = cmd[2];
                else if (cmdsize == 9 + 8) // with UID
                    block = cmd[2 + 8];
                snprintf(exp, size, "WRITEBLOCK(%d)", block);
                return;
            }
            case ISO15693_LOCKBLOCK:
                snprintf(exp, size, "LOCKBLOCK");
                return;
            case ISO15693_READ_MULTI_BLOCK:
                if (cmdsize == 6) {
                    snprintf(exp, size, "READ_MULTI_BLOCK(%d-%d)", cmd[2], (cmd[2] + cmd[3]));
                } else if (cmdsize == 6 + 8) { // with UID
                    snprintf(exp, size, "READ_MULTI_BLOCK(%d-%d)", cmd[10], (cmd[10] + cmd[11]));
                } else if ((cmd[0] & ISO15_REQ_PROTOCOL_EXT) && cmdsize == 7) { // 2 byte block number
                    uint16_t block = MemLeToUint2byte(cmd + 2);
                    snprintf(exp, size, "READ_MULTI_BLOCK(%d-%d)", block, block + cmd[4]);
                } else if ((cmd[0] & ISO15_REQ_PROTOCOL_EXT) && cmdsize == 7 + 8) { // with UID
                    uint16_t block = MemLeToUint2byte(cmd + 2 + 8);
                    snprintf(exp, size, "READ_MULTI_BLOCK(%d-%d)", block, block + cmd[12]);
                } else {
                    snprintf(exp, size, "READ_MULTI_BLOCK");
                }
                return;
            case ISO15693_WRITE_MULTI_BLOCK:
                snprintf(exp, size, "WRITE_MULTI_BLOCK");
                return;
            case ISO15693_SELECT:
                snprintf(exp, size, "SELECT");
                return;
            case ISO15693_RESET_TO_READY:
                snprintf(exp, size, "RESET_TO_READY");
                return;
            case ISO15693_WRITE_AFI:
                snprintf(exp, size, "WRITE_AFI");
                return;
            case ISO15693_LOCK_AFI:
                snprintf(exp, size, "LOCK_AFI");
                return;
            case ISO15693_WRITE_DSFID:
                snprintf(exp, size, "WRITE_DSFID");
                return;
            case ISO15693_LOCK_DSFID:
                snprintf(exp, size, "LOCK_DSFID");
                return;
            case ISO15693_GET_SYSTEM_INFO:
                snprintf(exp, size, "GET_SYSTEM_INFO");
                return;
            case ISO15693_READ_MULTI_SECSTATUS:
                snprintf(exp, size, "READ_MULTI_SECSTATUS");
                return;
            case ISO15693_EXT_READBLOCK: {
                uint16_t block = 0;
                if (cmdsize == 6)
                    block = MemLeToUint2byte(cmd + 2);
                else if (cmdsize == 6 + 8) // with UID
                    block = MemLeToUint2byte(cmd + 2 + 8);
                snprintf(exp, size, "EXT_READBLOCK(%d)", block);
                return;
            }
            case ISO15693_INVENTORY_READ:
                snprintf(exp, size, "INVENTORY_READ");
                return;
            case ISO15693_FAST_INVENTORY_READ:
                snprintf(exp, size, "FAST_INVENTORY_READ");
                return;
            case ISO15693_SET_EAS:
                snprintf(exp, size, "SET_EAS");
                return;
            case ISO15693_RESET_EAS:
                snprintf(exp, size, "RESET_EAS");
                return;
            case ISO15693_LOCK_EAS:
                snprintf(exp, size, "LOCK_EAS");
                return;
            case ISO15693_EAS_ALARM:
                snprintf(exp, size, "EAS_ALARM");
                return;
            case ISO15693_PASSWORD_PROTECT_EAS:
                snprintf(exp, size, "PASSWORD_PROTECT_EAS");
                return;
            case ISO15693_WRITE_EAS_ID:
                snprintf(exp, size, "WRITE_EAS_ID");
                return;
            case ISO15693_READ_EPC:
                snprintf(exp, size, "READ_EPC");
                return;
            case ISO15693_GET_NXP_SYSTEM_INFO:
                snprintf(exp, size, "GET_NXP_SYSTEM_INFO");
                return;
            case ISO15693_INVENTORY_PAGE_READ:
                snprintf(exp, size, "INVENTORY_PAGE_READ");
                return;
            case ISO15693_FAST_INVENTORY_PAGE_READ:
                snprintf(exp, size, "FAST_INVENTORY_PAGE_READ");
                return;
            case ISO15693_GET_RANDOM_NUMBER:
                snprintf(exp, size, "GET_RANDOM_NUMBER");
                return;
            case ISO15693_SET_PASSWORD:
                snprintf(exp, size, "SET_PASSWORD");
                return;
            case ISO15693_WRITE_PASSWORD:
                snprintf(exp, size, "WRITE_PASSWORD");
                return;
            case ISO15693_LOCK_PASSWORD:
                snprintf(exp, size, "LOCK_PASSWORD");
                return;
            case ISO15693_PROTECT_PAGE:
                snprintf(exp, size, "PROTECT_PAGE");
                return;
            case ISO15693_LOCK_PAGE_PROTECTION:
                snprintf(exp, size, "LOCK_PAGE_PROTECTION");
                return;
            case ISO15693_GET_MULTI_BLOCK_PROTECTION:
                snprintf(exp, size, "GET_MULTI_BLOCK_PROTECTION");
                return;
            case ISO15693_DESTROY:
                snprintf(exp, size, "DESTROY");
                return;
            case ISO15693_ENABLE_PRIVACY:
                snprintf(exp, size, "ENABLE_PRIVACY");
                return;
            case ISO15693_64BIT_PASSWORD_PROTECTION:
                snprintf(exp, size, "64BIT_PASSWORD_PROTECTION");
                return;
            case ISO15693_STAYQUIET_PERSISTENT:
                snprintf(exp, size, "STAYQUIET_PERSISTENT");
                return;
            case ISO15693_READ_SIGNATURE:
                snprintf(exp, size, "READ_SIGNATURE");
                return;
            case ISO15693_MAGIC_WRITE:
                snprintf(exp, size, "MAGIC_WRITEBLOCK");
                return;
            default:
                break;
        }

        if (cmd[1] > ISO15693_STAYQUIET && cmd[1] < ISO15693_READBLOCK) snprintf(exp, size, "Mandatory RFU");
        else if (cmd[1] > ISO15693_READ_MULTI_SECSTATUS && cmd[1] <= 0x9F) snprintf(exp, size, "Optional RFU");
        //    else if (cmd[1] >= 0xA0 && cmd[1] <= 0xDF) snprintf(exp, size, "Cust IC MFG dependent");
        else if (cmd[1] > ISO15693_READ_SIGNATURE && cmd[1] <= 0xDF) snprintf(exp, size, "Cust IC MFG dependent");
        else if (cmd[1] >= 0xE0) snprintf(exp, size, "Proprietary IC MFG dependent");
        else
            snprintf(exp, size, "?");
    }
}

void annotateTopaz(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {
    if (cmdsize == 0) {
        return;
    }
    switch (cmd[0]) {
        case TOPAZ_REQA:
            snprintf(exp, size, "REQA");
            break;
        case TOPAZ_WUPA:
            snprintf(exp, size, "WUPA");
            break;
        case TOPAZ_RID:
            snprintf(exp, size, "RID");
            break;
        case TOPAZ_RALL:
            snprintf(exp, size, "RALL");
            break;
        case TOPAZ_READ:
            snprintf(exp, size, "READ");
            break;
        case TOPAZ_WRITE_E:
            snprintf(exp, size, "WRITE-E");
            break;
        case TOPAZ_WRITE_NE:
            snprintf(exp, size, "WRITE-NE");
            break;
        case TOPAZ_RSEG:
            snprintf(exp, size, "RSEG");
            break;
        case TOPAZ_READ8:
            snprintf(exp, size, "READ8");
            break;
        case TOPAZ_WRITE_E8:
            snprintf(exp, size, "WRITE-E8");
            break;
        case TOPAZ_WRITE_NE8:
            snprintf(exp, size, "WRITE-NE8");
            break;
        default:
            snprintf(exp, size, "?");
            break;
    }
}

static bool annotateIso14443_s_r_block(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response, bool show_block_number);

// iso 7816-3
//
// contact tells the two framings apart: a contactless frame is always a block
// typed by its first byte, while a contact T=0 frame is a bare APDU and a T=1
// frame is NAD PCB LEN INF EDC. Without it a GSM APDU starting with CLA 'A0'
// matches the T=CL R-block test.
void annotateIso7816(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response, bool contact) {

    if (cmdsize < 2) {
        return;
    }

    if (is_response) {
        return;
    }

    // T=1 puts the block type in cmd[1], not cmd[0] as T=CL does. Match only
    // the one byte LRC length - a five byte APDU with P1 zero is otherwise
    // indistinguishable from a LEN=0 block with a CRC. NAD must be 0x00.
    if (contact) {

        if ((cmdsize >= 4) && (cmd[0] == 0x00) && ((int)cmdsize == (int)cmd[2] + 4)) {

            uint8_t pcb = cmd[1];

            // Length alone is not enough - "00 B2 01 0C 00" is a READ RECORD
            // that matches it. Require PCB and LEN to agree: an R-block carries
            // no INF, an S-block at most one byte.
            bool pcb_agrees = true;
            if ((pcb & 0xC0) == 0x80) {
                pcb_agrees = (cmd[2] == 0);              /* R */
            } else if ((pcb & 0xC0) == 0xC0) {
                pcb_agrees = (cmd[2] <= 1);              /* S */
            }

            if (pcb_agrees == false) {
                goto not_a_block;
            }

            if ((pcb & 0x80) == 0x00) {
                snprintf(exp, size, "I-block N(S)=%u%s", (pcb >> 6) & 1,
                         (pcb & 0x20) ? " chained" : "");
            } else if ((pcb & 0xC0) == 0x80) {
                snprintf(exp, size, "R-block N(R)=%u%s", (pcb >> 4) & 1,
                         (pcb & 0x0F) ? " error" : "");
            } else {
                switch (pcb & 0x3F) {
                    case 0x00:
                        snprintf(exp, size, "S-block RESYNCH req");
                        break;
                    case 0x20:
                        snprintf(exp, size, "S-block RESYNCH resp");
                        break;
                    case 0x01:
                        snprintf(exp, size, "S-block IFS req");
                        break;
                    case 0x21:
                        snprintf(exp, size, "S-block IFS resp");
                        break;
                    case 0x02:
                        snprintf(exp, size, "S-block ABORT req");
                        break;
                    case 0x22:
                        snprintf(exp, size, "S-block ABORT resp");
                        break;
                    case 0x03:
                        snprintf(exp, size, "S-block WTX req");
                        break;
                    case 0x23:
                        snprintf(exp, size, "S-block WTX resp");
                        break;
                    default:
                        snprintf(exp, size, "S-block");
                        break;
                }
            }
            return;
        }
not_a_block:
        ;   // a bare APDU then - decoded below with pos = 1
    }

    bool blocks = (contact == false);

    // S-block
    if (blocks && ((cmd[0] & 0xC0) == 0xC0) && ((cmdsize == 3) || (cmdsize == 4))) {
        annotateIso14443_s_r_block(exp, size, cmd, cmdsize, is_response, false);
    }
    // R-block (ack)
    else if (blocks && ((cmd[0] & 0xD0) == 0x80) && (cmdsize > 2)) {
        if ((cmd[0] & 0x10) == 0)
            snprintf(exp, size, "R-block ACK");
        else
            snprintf(exp, size, "R-block NACK");
    }
    // I-block, or a bare APDU when there is no block layer
    else {

        int pos = 0;
        if (blocks == false) {
            // CLA INS P1 P2 ...
            pos = 1;
        } else {
            switch (cmd[0]) {
                case 2:
                case 3:
                    pos = 2;
                    break;
                case 0:
                    pos = 1;
                    break;
                default:
                    pos = 3;
                    break;
            }
        }

        if (pos >= cmdsize) {
            return;
        }

        const char *name = iso7816_ins_name(cmd[pos]);
        if (name) {
            snprintf(exp, size, "%s", name);
        }
    }
}

static bool iso14443_4_get_i_block_inf(uint8_t *cmd, uint16_t cmdsize, bool is_response, const uint8_t **inf, size_t *inf_len) {
    (void)is_response;
    size_t frame_len = cmdsize;
    if (frame_len < 1 || (cmd[0] & 0xC0) != 0x00 || (cmd[0] & 0x02) != 0x02) {
        return false;
    }

    size_t pos = 1;
    if ((cmd[0] & 0x08) == 0x08) {
        pos++;
    }
    if ((cmd[0] & 0x04) == 0x04) {
        pos++;
    }
    if (pos >= frame_len) {
        return false;
    }

    *inf = cmd + pos;
    if (inf_len != NULL) {
        *inf_len = frame_len - pos;
    }
    return true;
}

static bool annotateIso14443_s_r_block(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response, bool show_block_number) {
    (void)is_response;
    size_t frame_len = cmdsize;
    if (frame_len < 1 || frame_len > 4) {
        return false;
    }

    if ((cmd[0] & 0xC0) == 0xC0) {
        switch (cmd[0] & 0x30) {
            case 0x00:
                snprintf(exp, size, "S-block DESELECT");
                break;
            case 0x30:
                snprintf(exp, size, "S-block WTX");
                break;
            default:
                snprintf(exp, size, "S-block");
                break;
        }
        return true;
    }

    if ((cmd[0] & 0xD0) == 0x80) {
        if (show_block_number) {
            snprintf(exp, size, (cmd[0] & 0x10) ? "R-block NACK(%d)" : "R-block ACK(%d)", cmd[0] & 0x01);
        } else {
            snprintf(exp, size, (cmd[0] & 0x10) ? "R-block NACK" : "R-block ACK");
        }
        return true;
    }

    return false;
}

static void calypso_sfi_file_ref(char *out, size_t out_len, uint8_t p2, uint8_t current_mask, uint8_t sfi_mask) {
    if (p2 == current_mask) {
        snprintf(out, out_len, "current EF");
    } else if ((p2 & 0x07) == sfi_mask && (p2 >> 3) != 0) {
        snprintf(out, out_len, "sfi=%u", p2 >> 3);
    } else {
        snprintf(out, out_len, "p2=%02X", p2);
    }
}

static void calypso_binary_ref(char *out, size_t out_len, uint8_t ins, uint8_t p1, uint8_t p2) {
    if (ins == CALYPSO_READ_BINARY || ins == CALYPSO_WRITE_BINARY || ins == CALYPSO_UPDATE_BINARY) {
        if ((p1 & 0x80) == 0x80) {
            snprintf(out, out_len, "sfi=%u, off=%u", p1 & 0x1F, p2);
        } else {
            snprintf(out, out_len, "off=%u", ((p1 & 0x7F) << 8) | p2);
        }
    } else if ((p2 & 0x80) == 0x80) {
        snprintf(out, out_len, "sfi=%u", p2 & 0x1F);
    } else if (p2 == 0x00) {
        snprintf(out, out_len, "current EF");
    } else {
        snprintf(out, out_len, "p2=%02X", p2);
    }
}

static bool annotateCalypsoApdu(char *exp, size_t size, const uint8_t *apdu, size_t apdu_len) {
    if (apdu_len < 4) {
        return false;
    }

    uint8_t decoded_data[1024] = {0};
    APDU_t decoded = {0};
    bool decoded_ok = false;
    if (apdu_len <= sizeof(decoded_data)) {
        memcpy(decoded_data, apdu, apdu_len);
        decoded_ok = APDUDecode(decoded_data, (int)apdu_len, &decoded) == 0;
        if (decoded_ok == false && apdu_len > 2) {
            decoded_ok = APDUDecode(decoded_data, (int)(apdu_len - 2), &decoded) == 0;
        }
    }

    uint8_t ins = decoded_ok ? decoded.ins : apdu[1];
    uint8_t p1 = decoded_ok ? decoded.p1 : apdu[2];
    uint8_t p2 = decoded_ok ? decoded.p2 : apdu[3];

    switch (ins) {
        case CALYPSO_SELECT: {
            if (decoded_ok && (p1 == 0x00 || p1 == 0x08 || p1 == 0x09)) {
                char ref[64] = "current DF"; // Select for empty LID implies current DF
                if (decoded.lc == 2) {
                    uint16_t fid = (decoded.data[0] << 8) | decoded.data[1];
                    if (fid == 0x3F00) {
                        snprintf(ref, sizeof(ref), "MF");
                    } else if (fid != 0x0000) {
                        snprintf(ref, sizeof(ref), p1 == 0x08 ? "path=%04X" : "lid=%04X", fid);
                    }
                } else if (decoded.lc > 0) {
                    snprintf(ref, sizeof(ref), p1 == 0x08 ? "path=%s" : "data=%s", sprint_hex_inrow(decoded.data, decoded.lc));
                }
                snprintf(exp, size, "SELECT FILE (%s)", ref);
            } else if (p1 == 0x04) {
                const char *mode = (p2 == 0x02 || p2 == 0x0E) ? "next" : "first";
                const char *fci = (p2 == 0x0C || p2 == 0x0E) ? "N" : "Y";
                if (decoded_ok && decoded.lc > 0) {
                    snprintf(exp, size, "SELECT APP (aid=%s, mode=%s, fci=%s)", sprint_hex_inrow(decoded.data, decoded.lc), mode, fci);
                } else {
                    snprintf(exp, size, "SELECT APP (mode=%s, fci=%s)", mode, fci);
                }
            } else if (p1 == 0x02 && (p2 == 0x00 || p2 == 0x02)) {
                snprintf(exp, size, p2 == 0x02 ? "SELECT FILE (next EF)" : "SELECT FILE (first EF)");
            } else if (p1 == 0x03) {
                snprintf(exp, size, "SELECT FILE (parent DF)");
            } else {
                snprintf(exp, size, "SELECT");
            }
            return true;
        }
        case CALYPSO_INVALIDATE:
            snprintf(exp, size, "INVALIDATE");
            return true;
        case CALYPSO_REHABILITATE:
            snprintf(exp, size, "REHABILITATE");
            return true;
        case CALYPSO_GET_DATA: {
            uint16_t tag = (p1 << 8) | p2;
            const char *name = CalypsoGetDataTagName(tag);
            if (name) {
                snprintf(exp, size, "GET DATA (tag=%04X - %s)", tag, name);
            } else {
                snprintf(exp, size, "GET DATA (tag=%04X)", tag);
            }
            return true;
        }
        case CALYPSO_APPEND_RECORD: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x00, 0x00);
            snprintf(exp, size, "APPEND RECORD (%s)", ref);
            return true;
        }
        case CALYPSO_DECREASE: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x00, 0x00);
            snprintf(exp, size, "DECREASE (%s, counter=%u)", ref, p1);
            return true;
        }
        case CALYPSO_DECREASE_MULTIPLE: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x00, 0x00);
            snprintf(exp, size, "DECREASE MULTIPLE (%s)", ref);
            return true;
        }
        case CALYPSO_INCREASE: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x00, 0x00);
            snprintf(exp, size, "INCREASE (%s, counter=%u)", ref, p1);
            return true;
        }
        case CALYPSO_INCREASE_MULTIPLE: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x00, 0x00);
            snprintf(exp, size, "INCREASE MULTIPLE (%s)", ref);
            return true;
        }
        case CALYPSO_READ_RECORD: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x04, 0x04);
            snprintf(exp, size, "READ RECORD (%s, rec=%u)", ref, p1);
            return true;
        }
        case CALYPSO_READ_RECORD_MULTIPLE: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x05, 0x05);
            snprintf(exp, size, "READ RECORDS (%s, rec=%u)", ref, p1);
            return true;
        }
        case CALYPSO_SEARCH_RECORD_MULTIPLE: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x07, 0x07);
            snprintf(exp, size, "SEARCH RECORD (%s, rec=%u)", ref, p1);
            return true;
        }
        case CALYPSO_READ_BINARY:
        case CALYPSO_READ_BINARY_EXTENDED: {
            char ref[20];
            calypso_binary_ref(ref, sizeof(ref), ins, p1, p2);
            snprintf(exp, size, "READ BINARY (%s)", ref);
            return true;
        }
        case CALYPSO_WRITE_BINARY: {
            char ref[20];
            calypso_binary_ref(ref, sizeof(ref), ins, p1, p2);
            snprintf(exp, size, "WRITE BINARY (%s)", ref);
            return true;
        }
        case CALYPSO_UPDATE_BINARY: {
            char ref[20];
            calypso_binary_ref(ref, sizeof(ref), ins, p1, p2);
            snprintf(exp, size, "UPDATE BINARY (%s)", ref);
            return true;
        }
        case CALYPSO_UPDATE_RECORD: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x04, 0x04);
            snprintf(exp, size, "UPDATE RECORD (%s, rec=%u)", ref, p1);
            return true;
        }
        case CALYPSO_WRITE_RECORD: {
            char ref[20];
            calypso_sfi_file_ref(ref, sizeof(ref), p2, 0x04, 0x04);
            snprintf(exp, size, "WRITE RECORD (%s, rec=%u)", ref, p1);
            return true;
        }
        case CALYPSO_GET_CHALLENGE:
            snprintf(exp, size, "GET CHALLENGE");
            return true;
        case CALYPSO_OPEN_SESSION:
            snprintf(exp, size, "OPEN SESSION");
            return true;
        case CALYPSO_CLOSE_SESSION:
            snprintf(exp, size, "CLOSE SESSION");
            return true;
        case CALYPSO_VERIFY_PIN:
            snprintf(exp, size, "VERIFY PIN");
            return true;
        case CALYPSO_RESET_RETRY_COUNTER:
            snprintf(exp, size, "RESET RETRY COUNTER");
            return true;
        case CALYPSO_CHANGE_PIN:
            if (p1 == 0x00 && (p2 == 0x04 || p2 == 0xFF)) {
                snprintf(exp, size, "CHANGE PIN");
            } else if (p1 == 0x00 && p2 >= 0x01 && p2 <= 0x03) {
                snprintf(exp, size, "CHANGE KEY");
            } else {
                snprintf(exp, size, "CHANGE PIN/KEY");
            }
            return true;
        case CALYPSO_SV_GET:
            snprintf(exp, size, "SV GET");
            return true;
        case CALYPSO_SV_DEBIT:
            snprintf(exp, size, "SV DEBIT (challenge=%02X%02X)", p1, p2);
            return true;
        case CALYPSO_SV_RELOAD:
            snprintf(exp, size, "SV RELOAD (challenge=%02X%02X)", p1, p2);
            return true;
        case CALYPSO_SV_UN_DEBIT:
            snprintf(exp, size, "SV UNDEBIT (challenge=%02X%02X)", p1, p2);
            return true;
        case CALYPSO_SAM_SV_DEBIT:
            snprintf(exp, size, "SAM SV DEBIT");
            return true;
        case CALYPSO_SAM_SV_RELOAD:
            snprintf(exp, size, "SAM SV RELOAD");
            return true;
        case CALYPSO_GET_RESPONSE:
            snprintf(exp, size, "GET RESPONSE");
            return true;
        default:
            return false;
    }
}

static bool annotateIso14443bPrime(char *exp, size_t size, const uint8_t *cmd, uint16_t cmdsize, bool is_response) {
    if (cmdsize < 2) {
        return false;
    }

    const uint8_t command = cmd[1];

    if (is_response) {
        switch (command) {
            case ISO14443B_PRIME_CMD_RR:
                if (cmdsize == 2 || cmdsize == 4) {
                    snprintf(exp, size, "RR");
                    return true;
                }
                return false;
            case ISO14443B_PRIME_CMD_REPGEN:
                if (cmdsize < 7) {
                    return false;
                }
                if ((cmd[6] & ISO14443B_PRIME_VERLOG_LONG_REPGEN) && cmdsize >= 8) {
                    snprintf(exp, size, "REPGEN(DIV=%s, VERLOG=%02X, CONFIG=%02X)",
                             sprint_hex_inrow(cmd + 2, ISO14B_PRIME_DIV_LEN), cmd[6], cmd[7]);
                } else {
                    snprintf(exp, size, "REPGEN(DIV=%s, VERLOG=%02X)",
                             sprint_hex_inrow(cmd + 2, ISO14B_PRIME_DIV_LEN), cmd[6]);
                }
                return true;
            default:
                return false;
        }
    }

    switch (command) {
        case ISO14443B_PRIME_CMD_APGEN:
            if (cmdsize < 3 || cmdsize > 6) {
                return false;
            }
            if (cmdsize == 4 || cmdsize == 6) {
                snprintf(exp, size, "APGEN(OccuPar=%02X, Config=%02X)", cmd[2], cmd[3]);
            } else {
                snprintf(exp, size, "APGEN(OccuPar=%02X)", cmd[2]);
            }
            return true;
        case ISO14443B_PRIME_CMD_ATTRIB:
            if (cmdsize != 6 && cmdsize != 8) {
                return false;
            }
            snprintf(exp, size, "ATTRIB(DIV=%s)", sprint_hex_inrow(cmd + 2, ISO14B_PRIME_DIV_LEN));
            return true;
        case ISO14443B_PRIME_CMD_DISC:
            if (cmdsize == 2 || cmdsize == 4) {
                snprintf(exp, size, "DISC");
                return true;
            }
            return false;
        default:
            return false;
    }
}

void annotateCalypso(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response) {
    if (cmdsize < 1) {
        return;
    }

    if (annotateIso14443bPrime(exp, size, cmd, cmdsize, is_response)) {
        return;
    }

    if (is_response) {
        return;
    }

    if (applyIso14443a(exp, size, cmd, cmdsize, false) == PM3_SUCCESS) {
        return;
    }

    if (cmd[0] == ISO14443B_REQB || cmd[0] == ISO14443B_ATTRIB || cmd[0] == ISO14443B_HALT) {
        annotateIso14443b(exp, size, cmd, cmdsize, false);
        return;
    }

    if (annotateIso14443_s_r_block(exp, size, cmd, cmdsize, false, false)) {
        return;
    }

    const uint8_t *inf = NULL;
    size_t inf_len = 0;
    if (iso14443_4_get_i_block_inf(cmd, cmdsize, false, &inf, &inf_len)) {
        annotateCalypsoApdu(exp, size, inf, inf_len);
    }
}

// MIFARE DESFire
void annotateMfDesfire(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {

    // it's basically a ISO14443a tag, so try annotation from there
    if (applyIso14443a(exp, size, cmd, cmdsize, false) != PM3_SUCCESS) {

        if (annotateIso14443_s_r_block(exp, size, cmd, cmdsize, false, true)) {
            return;
        }
        // I-block 000xCN1x
        else if ((cmdsize > 2) && ((cmd[0] & 0xC0) == 0x00)) {

            const uint8_t *inf = NULL;
            if (iso14443_4_get_i_block_inf(cmd, cmdsize, false, &inf, NULL) == false) {
                return;
            }

            int pos = inf - cmd;

            for (uint8_t i = 0; i < 2; i++, pos++) {
                if (pos >= cmdsize) {
                    break;
                }
                bool found_annotation = true;

                uint8_t *data = cmd + pos + 1;
                // if the byte prior to the command is 90 the command is wrapped, so data starts 3 bytes later
                if (i > 0 && cmd[pos - 1] == 0x90) {
                    data += 3;
                }
                uint16_t data_size = 0;
                if (cmdsize > (data - cmd)) {
                    data_size = cmdsize - (data - cmd);
                }

                switch (cmd[pos]) {
                    case MFDES_CREATE_APPLICATION:
                        if (data_size >= 3) {
                            snprintf(exp, size, "CREATE APPLICATION (" _CYAN_("aid %06x")")", MemLeToUint3byte(data));
                        } else {
                            snprintf(exp, size, "CREATE APPLICATION");
                        }
                        break;
                    case MFDES_DELETE_APPLICATION:
                        if (data_size >= 3) {
                            snprintf(exp, size, "DELETE APPLICATION (" _CYAN_("aid %06x")")", MemLeToUint3byte(data));
                        } else {
                            snprintf(exp, size, "DELETE APPLICATION");
                        }
                        break;
                    case MFDES_GET_APPLICATION_IDS:
                        snprintf(exp, size, "GET APPLICATION IDS");
                        break;
                    case MFDES_SELECT_APPLICATION:
                        if (data_size >= 3) {
                            snprintf(exp, size, "SELECT APPLICATION (" _CYAN_("aid %06x")")", MemLeToUint3byte(data));
                        } else {
                            snprintf(exp, size, "SELECT APPLICATION");
                        }
                        break;
                    case MFDES_FORMAT_PICC:
                        snprintf(exp, size, "FORMAT PICC");
                        break;
                    case MFDES_GET_VERSION:
                        snprintf(exp, size, "GET VERSION");
                        break;
                    case MFDES_READ_DATA:
                        if (data_size >= 7) {
                            snprintf(exp, size, "READ DATA (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "READ DATA");
                        }
                        break;
                    case MFDES_READ_DATA2: {
                        if (data_size >= 7) {
                            snprintf(exp, size, "READ DATA2 (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "READ DATA2");
                        }
                        break;
                    }
                    case MFDES_WRITE_DATA:
                        if (data_size >= 7) {
                            snprintf(exp, size, "WRITE DATA (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "WRITE DATA");
                        }
                        break;
                    case MFDES_WRITE_DATA2: {
                        if (data_size >= 7) {
                            snprintf(exp, size, "WRITE DATA_2 (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "WRITE DATA_2");
                        }
                        break;
                    }
                    case MFDES_GET_VALUE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "GET VALUE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "GET VALUE");
                        }
                        break;
                    case MFDES_CREDIT:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREDIT (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREDIT");
                        }
                        break;
                    case MFDES_DEBIT:
                        if (data_size >= 1) {
                            snprintf(exp, size, "DEBIT (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "DEBIT");
                        }
                        break;
                    case MFDES_LIMITED_CREDIT:
                        if (data_size >= 1) {
                            snprintf(exp, size, "LIMITED CREDIT (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "LIMITED CREDIT");
                        }
                        break;
                    case MFDES_WRITE_RECORD:
                        if (data_size >= 7) {
                            snprintf(exp, size, "WRITE RECORD (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "WRITE RECORD");
                        }
                        break;
                    case MFDES_WRITE_RECORD2: {
                        if (data_size >= 7) {
                            snprintf(exp, size, "WRITE RECORD_2 (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "WRITE RECORD_2");
                        }
                        break;
                    }
                    case MFDES_READ_RECORDS:
                        if (data_size >= 7) {
                            snprintf(exp, size, "READ RECORDS (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "READ RECORDS");
                        }
                        break;
                    case MFDES_READ_RECORDS2: {
                        if (data_size >= 7) {
                            snprintf(exp, size, "READ RECORDS_2 (fileId " _CYAN_("%02x")", offset %u, len %u)", data[0], MemLeToUint3byte(data + 1), MemLeToUint3byte(data + 4));
                        } else {
                            snprintf(exp, size, "READ RECORDS_2");
                        }
                        break;
                    }
                    case MFDES_CLEAR_RECORD_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CLEAR RECORD FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CLEAR RECORD FILE");
                        }
                        break;
                    case MFDES_UPDATE_RECORD: {
                        snprintf(exp, size, "UPDATE RECORD");
                        break;
                    }
                    case MFDES_UPDATE_RECORD2: {
                        snprintf(exp, size, "UPDATE RECORD_2");
                        break;
                    }
                    case MFDES_NOTIFY_TRANSACTION_SUCCESS:
                        snprintf(exp, size, "NOTIFY TRANSACTION SUCCESS (ECP)");
                        break;
                    case MFDES_COMMIT_TRANSACTION:
                        snprintf(exp, size, "COMMIT TRANSACTION");
                        break;
                    case MFDES_ABORT_TRANSACTION:
                        snprintf(exp, size, "ABORT TRANSACTION");
                        break;
                    case MFDES_GET_FREE_MEMORY:
                        snprintf(exp, size, "GET FREE MEMORY");
                        break;
                    case MFDES_GET_FILE_IDS:
                        snprintf(exp, size, "GET FILE IDS");
                        break;
                    case MFDES_GET_DF_NAMES:
                        snprintf(exp, size, "GET DF NAMES");
                        break;
                    case MFDES_GET_ISOFILE_IDS:
                        snprintf(exp, size, "GET ISOFILE IDS");
                        break;
                    case MFDES_GET_FILE_SETTINGS:
                        if (data_size >= 1) {
                            snprintf(exp, size, "GET FILE SETTINGS (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "GET FILE SETTINGS");
                        }
                        break;
                    case MFDES_CHANGE_FILE_SETTINGS:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CHANGE FILE SETTINGS (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CHANGE FILE SETTINGS");
                        }
                        break;
                    case MFDES_CREATE_STD_DATA_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREATE STD DATA FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREATE STD DATA FILE");
                        }
                        break;
                    case MFDES_CREATE_BACKUP_DATA_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREATE BACKUP DATA FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREATE BACKUP DATA FILE");
                        }
                        break;
                    case MFDES_CREATE_VALUE_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREATE VALUE FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREATE VALUE FILE");
                        }
                        break;
                    case MFDES_CREATE_LINEAR_RECORD_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREATE LINEAR RECORD FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREATE LINEAR RECORD FILE");
                        }
                        break;
                    case MFDES_CREATE_CYCLIC_RECORD_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREATE CYCLIC RECORD FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREATE CYCLIC RECORD FILE");
                        }
                        break;
                    case MFDES_CREATE_TRANS_MAC_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CREATE TRANSACTION MAC FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "CREATE TRANSACTION MAC FILE");
                        }
                        break;
                    case MFDES_DELETE_FILE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "DELETE FILE (fileId " _CYAN_("%02x")")", data[0]);
                        } else {
                            snprintf(exp, size, "DELETE FILE");
                        }
                        break;
                    case MFDES_AUTHENTICATE:
                        if (data_size >= 1) {
                            snprintf(exp, size, "AUTH NATIVE (keyNo " _CYAN_("%u")")", data[0]);
                        } else {
                            snprintf(exp, size, "AUTH NATIVE");
                        }
                        break;  // AUTHENTICATE_NATIVE
                    case MFDES_AUTHENTICATE_ISO:
                        if (data_size >= 1) {
                            snprintf(exp, size, "AUTH ISO (keyNo " _CYAN_("%u")")", data[0]);
                        } else {
                            snprintf(exp, size, "AUTH ISO");
                        }
                        break;  // AUTHENTICATE_STANDARD
                    case MFDES_AUTHENTICATE_AES:
                        if (data_size >= 1) {
                            snprintf(exp, size, "AUTH AES (keyNo " _CYAN_("%u")")", data[0]);
                        } else {
                            snprintf(exp, size, "AUTH AES");
                        }
                        break;
                    case MFDES_AUTHENTICATE_EV2F:
                        snprintf(exp, size, "AUTH EV2 First");
                        break;
                    case MFDES_AUTHENTICATE_EV2NF:
                        snprintf(exp, size, "AUTH EV2 Non First");
                        break;
                    case MFDES_CHANGE_KEY_SETTINGS:
                        snprintf(exp, size, "CHANGE KEY SETTINGS");
                        break;
                    case MFDES_GET_KEY_SETTINGS:
                        snprintf(exp, size, "GET KEY SETTINGS");
                        break;
                    case MFDES_CHANGE_KEY:
                        if (data_size >= 1) {
                            snprintf(exp, size, "CHANGE KEY (keyNo " _CYAN_("%u")")", (uint8_t)(data[0] & 0x3Fu));
                        } else {
                            snprintf(exp, size, "CHANGE KEY");
                        }
                        break;
                    case MFDES_GET_KEY_VERSION:
                        if (data_size >= 1) {
                            snprintf(exp, size, "GET KEY VERSION (keyNo " _CYAN_("%u")")", data[0]);
                        } else {
                            snprintf(exp, size, "GET KEY VERSION");
                        }
                        break;
                    case MFDES_ADDITIONAL_FRAME:
                        snprintf(exp, size, "AUTH FRAME / NEXT FRAME");
                        break;
                    case MFDES_READSIG:
                        snprintf(exp, size, "READ SIGNATURE");
                        break;
                    case MFDES_ROLL_KEY_SETTINGS:
                        snprintf(exp, size, "ROLL KEY SETTINGS");
                        break;
                    case MFDES_INIT_KEY_SETTINGS:
                        snprintf(exp, size, "INIT KEY SETTINGS");
                        break;
                    case MFDES_FINALIZE_KEY_SETTINGS:
                        snprintf(exp, size, "FINALIZE KEY SETTINGS");
                        break;
                    case MFDES_GET_DELEGATE_INFO:
                        snprintf(exp, size, "GET DELEGATE INFO");
                        break;
                    case MFDES_CHANGE_KEY_EV2:
                        snprintf(exp, size, "CHANGE KEY EV2");
                        break;
                    case MFDES_COMMIT_READER_ID:
                        snprintf(exp, size, "COMMIT READER ID");
                        break;
                    case MFDES_CREATE_DELEGATE_APP:
                        snprintf(exp, size, "CREATE DELEGATE APPLICATION");
                        break;
                    case MFDES_PREPARE_PC:
                        snprintf(exp, size, "PREPARE PROXIMITY CHECK");
                        break;
                    case MFDES_PROXIMITY_CHECK:
                        snprintf(exp, size, "PROXIMITY CHECK");
                        break;
                    case MFDES_VERIFY_PC:
                        snprintf(exp, size, "VERIFY PROXIMITY CHECK");
                        break;
                    default:
                        found_annotation = false;
                        break;
                }

                if (found_annotation) {
                    break;
                }
            }
        } else {
            // anything else
            snprintf(exp, size, "?");
        }
    }
}

// MIFARE Plus

// returns the message to print for a given opcode.
const char *mfpGetAnnotationForCode(uint8_t code) {
    struct mfp_code_msg {
        uint8_t code;
        const char *annotation;
    } messages[] = {
        { MFP_GETVERSION,           "GET VERSION"},
        { MFP_ADDITIONALFRAME,      "NEXT FRAME"},
        { MFP_AUTHENTICATENONFIRST, "FOLLOWING AUTH"},
        { MFP_AUTHENTICATECONTINUE, "SECOND AUTH STEP"},
        { MFP_RESETAUTH,            "RESET AUTH"},
        { MFP_COMMITPERSO,          "COMMIT PERSO"},
        { MFP_VCSUPPORTLASTISOL3,   "CHECK VIRTUAL CARD"},
        { MFP_ISOSELECT,            "SELECT VIRTUAL CARD"},
        { MFP_SETCONFIGSL1,         "SET CONFIG SL1"},
        { MFP_MF_PERSONALIZEUIDUSAGE, "PERSONALIZE UID USAGE"},
        { MFP_READ_SIG,             "READ SIGNATURE"},
        { MFDES_PREPARE_PC,         "PREPARE PROXIMITY CHECK"},
        { MFDES_PROXIMITY_CHECK,    "PROXIMITY CHECK"},
        { MFDES_VERIFY_PC,          "VERIFY PROXIMITY CHECK"},
        { MFDES_COMMIT_READER_ID,   "COMMIT READER ID"},
        { MFP_INCREMENTNOMAC,       "INCREMENT"},
        { MFP_INCREMENTMAC,         "INCREMENT"},
        { MFP_DECREMENTMAC,         "DECREMENT"},
        { MFP_DECREMENTNOMAC,       "DECREMENT"},
        { MFP_TRANSFERNOMAC,        "TRANSFER"},
        { MFP_TRANSFERMAC,          "TRANSFER"},
        { MFP_INCREMENTTRANSFERNOMAC, "INCREMENT, TRANSFER"},
        { MFP_INCREMENTTRANSFERMAC, "INCREMENT, TRANSFER"},
        { MFP_DECREMENTTRANSFERNOMAC, "DECREMENT, TRANSFER"},
        { MFP_DECREMENTTRANSFERMAC, "DECREMENT, TRANSFER"},
        { MFP_RESTORENOMAC,         "RESTORE"},
        { MFP_RESTOREMAC,           "RESTORE"},
        { 0, NULL}
    } ;

    for (struct mfp_code_msg *p = messages ; p->annotation != NULL ; p++) {
        if (p->code == code) {
            return p->annotation ;
        }
    }
    return NULL ;
}

const char *mfpGetEncryptedForCode(uint8_t code) {
    /*
    encrypted  |plain : bit 1
    30 A0 0000  32 A2   0010
    31 A1 0001  33 A3   0011
    34    0100  36      0110
    35    0101  37      0111
    */
    if ((code & 0x02) == 2) {
        return "PLAIN" ;
    }
    return "ENCRYPTED" ;
}

/*
    response       |command
    NOMAC   MAC     UnMACed   MACed
    30      31      34      30,A0
    32      33      35      31,A1
    A0      A1      36      32,A2
    A2      A3      37      33,A3
    bit 0 is response: NOMAC if 0, MAC if 1
    bit 2 is command: UNMACed if 1, MACed if 0
*/
const char *mfpGetResponseMacedForCode(uint8_t code) {
    if ((code & 0x01) == 0x00) {
        return "NoMAC" ;
    }
    return "MAC" ;
}

const char *mfpGetCommandMacedForCode(uint8_t code) {
    if ((code & 0x04) == 0x04) {
        return "UnMACed" ;
    }
    return "MACed" ;
}

void annotateMfPlus(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {

    // If we are in Mifare Classic Authenticated mode, all the work has already be done elsewhere
    if ((MifareAuthState != masNone) && (MifareAuthState != masError)) {
        return ;
    }

    // it's basically a ISO14443a tag, so try annotation from there
    if (applyIso14443a(exp, size, cmd, cmdsize, false) == PM3_SUCCESS) {
        return ;
    }

    // ok this part is copy paste from annotateMfDesfire, it seems to work for MIFARE Plus also
    if ((cmdsize > 2) && ((cmd[0] & 0xC0) == 0x00)) {

        const uint8_t *inf = NULL;
        if (iso14443_4_get_i_block_inf(cmd, cmdsize, false, &inf, NULL) == false) {
            return;
        }

        int pos = inf - cmd;

        for (uint8_t i = 0; i < 2; i++, pos++) {
            if (pos >= cmdsize) {
                break;
            }
            bool found_annotation = true;

            uint8_t *data = cmd + pos + 1;
            // if the byte prior to the command is 90 the command is wrapped, so data starts 3 bytes later
            if (i > 0 && cmd[pos - 1] == 0x90) {
                data += 3;
            }
            uint16_t data_size = 0;
            if (cmdsize > (data - cmd)) {
                data_size = cmdsize - (data - cmd);
            }
            uint8_t opcode = cmd[pos] ;
            switch (opcode) {
                case MFP_AUTHENTICATEFIRST:
                case MFP_AUTHENTICATEFIRST_VARIANT:
                    if (data_size > 1) {
                        // key : uint16_t uKeyNum = 0x4000 + sectorNum * 2 + (keyB ? 1 : 0);
                        uint16_t uKeyNum = MemLeToUint2byte(data);
                        switch (uKeyNum & 0xf000) {
                                const char *stringdata;
                            default:
                                stringdata = "FIRST AUTH (Keynr 0x%04X: Key not identified)";
                                snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                break;
                            case 0x4000:
                                snprintf(exp, size, "FIRST AUTH (Keynr 0x%04X: %c sector %d)", uKeyNum, uKeyNum & 0x0001 ? 'B' : 'A', (uKeyNum - 0x4000) / 2);
                                break;
                            case 0xA000: // There are virtual card encryption and MACing keys, but this is NOT their place!
                                stringdata = "FIRST AUTH(Keynr 0x%04X: Proximity Check Key)";
                                snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                break;
                            case 0x9000:
                                switch (uKeyNum & 0xf) {
                                    case 0x0:
                                        stringdata = "FIRST AUTH (Keynr 0x%04X: Card Master Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    case 0x1:
                                        stringdata = "FIRST AUTH (Keynr 0x%04X: Card Configuration Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    case 0x2:
                                        stringdata = "FIRST AUTH(Keynr 0x%04X: SL2 Switch Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    case 0x3:
                                        stringdata = "FIRST AUTH(Keynr 0x%04X: SL3 Switch Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    case 0x4:
                                        stringdata = "FIRST AUTH(Keynr 0x%04X: SL1 Additional Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    case 0x6:
                                        stringdata = "FIRST AUTH(Keynr 0x%04X: SL3 Sector Switch Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    case 0x7:
                                        stringdata = "FIRST AUTH(Keynr 0x%04X: SL1SL3Mix Sector Switch Key)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                    default:
                                        stringdata = "FIRST AUTH(Keynr 0x%04X: Management Key not identified)";
                                        snprintf(exp, strlen(stringdata) + 1, stringdata, uKeyNum);
                                        break;
                                }
                        }
                    } else {
                        snprintf(exp, size, "FIRST AUTH") ;
                    }
                    break;

                case MFP_WRITEPERSO:
                    if (data_size > 1) {
                        uint16_t uKeyNum = MemLeToUint2byte(data) ;
                        snprintf(exp, size, "WRITE PERSO (Addr 0x%04X)", uKeyNum);
                    } else {
                        snprintf(exp, size, "WRITE PERSO");
                    }
                    break;

                case MFP_READENCRYPTEDNOMAC_MACED:
                case MFP_READENCRYPTEDMAC_MACED:
                case MFP_READENCRYPTEDNOMAC_UNMACED:
                case MFP_READENCRYPTEDMAC_UNMACED:
                case MFP_READPLAINNOMAC_MACED:
                case MFP_READPLAINMAC_MACED:
                case MFP_READPLAINNOMAC_UNMACED:
                case MFP_READPLAINMAC_UNMACED: {
                    const char *encrypted = mfpGetEncryptedForCode(opcode) ;
                    const char *responseMaced = mfpGetResponseMacedForCode(opcode) ;
                    const char *commandMaced = mfpGetCommandMacedForCode(opcode) ;

                    if (data_size > 2) {
                        uint16_t uBlockNum = MemLeToUint2byte(data) ;
                        uint8_t uQty = data[2] ;
                        if (uQty > 1) {
                            snprintf(exp, size, "READ %s(%u-%i) %s_%s", encrypted, uBlockNum, uBlockNum + uQty - 1, responseMaced, commandMaced);
                        } else {
                            snprintf(exp, size, "READ %s(%u) %s_%s", encrypted, uBlockNum, responseMaced, commandMaced);
                        }
                    } else {
                        snprintf(exp, size, "READ %s %s_%s ?", encrypted, responseMaced, commandMaced);
                    }
                    break;
                }

                case MFP_WRITEPLAINNOMAC    :
                case MFP_WRITEPLAINMAC      :
                case MFP_WRITEENCRYPTEDNOMAC:
                case MFP_WRITEENCRYPTEDMAC  : {
                    const char *encrypted = mfpGetEncryptedForCode(opcode) ;
                    const char *responseMaced = mfpGetResponseMacedForCode(opcode) ;

                    if (data_size > 1) {
                        uint16_t uBlockNum = MemLeToUint2byte(data);
                        switch (uBlockNum & 0xF000) {
                                const char *stringdata;
                            default:
                                stringdata = "WRITE %s(%u) %s";
                                snprintf(exp, size, stringdata, encrypted, uBlockNum, responseMaced);
                                break;
                            case 0x4000:
                                snprintf(exp, size, "WRITE (Keynr 0x%04X: %c sector %d)", uBlockNum, uBlockNum & 0x0001 ? 'B' : 'A', (uBlockNum - 0x4000) / 2);
                                break;
                            case 0xA000: // There are virtual card encryption and MACing keys, but this is NOT their place!
                                stringdata = "WRITE(Keynr 0x%04X: Proximity Check Key)";
                                snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                break;
                            case 0xB000:
                            case 0x9000:
                                if ((uBlockNum & 0x2000) == 0x2000) {
                                    switch (uBlockNum & 0xf) {
                                        default:
                                            stringdata = "WRITE(Config %04X: Unidentified)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x0:
                                            stringdata = "WRITE(Config %04X: Config)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x1:
                                            stringdata = "WRITE(Config %04X: Virtual Card Installation ID)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x2:
                                            stringdata = "WRITE(Config %04X: ATS)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x3:
                                            stringdata = "WRITE(Config %04X: Field configuration)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                    }
                                } else {
                                    switch (uBlockNum & 0xf) {
                                        default:
                                            stringdata = "WRITE(Keynr 0x%04X: Management Key not identified)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x0:
                                            stringdata = "WRITE(Keynr 0x%04X: Card Master Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x1:
                                            stringdata = "WRITE(Keynr 0x%04X: Card Configuration Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x2:
                                            stringdata = "WRITE(Keynr 0x%04X: SL2 Switch Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x3:
                                            stringdata = "WRITE(Keynr 0x%04X: SL3 Switch Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x4:
                                            stringdata = "WRITE(Keynr 0x%04X: SL1 Additional Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x6:
                                            stringdata = "WRITE(Keynr 0x%04X: SL3 Sector Switch Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                        case 0x7:
                                            stringdata = "WRITE(Keynr 0x%04X: SL1SL3Mix Sector Switch Key)";
                                            snprintf(exp, strlen(stringdata) + 1, stringdata, uBlockNum);
                                            break;
                                    }
                                }
                        }
                    } else {
                        snprintf(exp, size, "WRITE %s %s ?", encrypted, responseMaced);
                    }
                    break;
                }

                case MFP_INCREMENTNOMAC        :
                case MFP_INCREMENTMAC          :
                case MFP_DECREMENTNOMAC        :
                case MFP_DECREMENTMAC          :
                case MFP_TRANSFERNOMAC         :
                case MFP_TRANSFERMAC           :
                case MFP_INCREMENTTRANSFERNOMAC:
                case MFP_INCREMENTTRANSFERMAC  :
                case MFP_DECREMENTTRANSFERNOMAC:
                case MFP_DECREMENTTRANSFERMAC  :
                case MFP_RESTORENOMAC          :
                case MFP_RESTOREMAC            : {
                    const char *responseMaced = mfpGetResponseMacedForCode(opcode) ;
                    const char *annotation = mfpGetAnnotationForCode(opcode) ;
                    if (annotation == NULL) {
                        //should not happen outside of default case: it means an entry is mising in mfpGetAnnotationForCode()
                        annotation = "?? MISSING OPCODE" ;
                    }

                    if (data_size > 1) {
                        uint16_t uBlockNum = MemLeToUint2byte(data) ;
                        snprintf(exp, size, "%s(%u) %s", annotation, uBlockNum, responseMaced);
                    } else {
                        snprintf(exp, size, "%s %s ?", annotation, responseMaced);
                    }
                    break;
                }

                default: {
                    // Messages for commands that do not need args are treated here
                    const char *annotation = mfpGetAnnotationForCode(opcode) ;
                    if (annotation != NULL) {
                        snprintf(exp, size, "%s", annotation) ;
                    } else {
                        found_annotation = false;
                    }
                    break;
                }
            }
            if (found_annotation) {
                break;
            }
        }
    } else {
        // anything else
        snprintf(exp, size, "?");
    }
}


/**
06 00 = INITIATE
0E xx = SELECT ID (xx = Chip-ID)
0B = Get UID
08 yy = Read Block (yy = block number)
09 yy dd dd dd dd = Write Block (yy = block number; dd dd dd dd = data to be written)
0C = Reset to Inventory
0F = Completion
0A 11 22 33 44 55 66 = Authenticate (11 22 33 44 55 66 = data to authenticate)
**/
// ASK CTS / C-ticket reader commands, opcode + CRC or opcode + 2 bytes + CRC
static bool annotateAskCts(char *exp, size_t size, const uint8_t *cmd, uint16_t cmdsize) {

    if ((cmdsize != 3 && cmdsize != 5) || check_crc(CRC_14443_B, cmd, cmdsize) == false) {
        return false;
    }

    uint8_t op = cmd[0] & ~ASK_BLOCK_ADDRESS_MASK;
    uint8_t addr = cmd[0] & ASK_BLOCK_ADDRESS_MASK;

    if (cmdsize == 3) {
        if (cmd[0] == ASK_REQT) {
            snprintf(exp, size, "CTS REQT");
        } else if (cmd[0] == ASK_DESACTIVATE) {
            snprintf(exp, size, "CTS DESACTIVATE");
        } else if (cmd[0] == (ASK_READ | 0x02)) {
            // same frame as an ISO 14443-4 S(DESELECT)
            snprintf(exp, size, "CTS READ(2) / S(DESELECT)");
        } else if (op == ASK_READ) {
            snprintf(exp, size, "CTS READ(%u)", addr);
        } else if (op == ASK_MULTREAD) {
            snprintf(exp, size, "CTS MULTIREAD(%u-%u)", addr, (addr + 3) & ASK_BLOCK_ADDRESS_MASK);
        } else {
            return false;
        }
        return true;
    }

    if (cmd[0] == ASK_IDENTIFY) {
        snprintf(exp, size, "CTS IDENTIFY(%02X%02X)", cmd[1], cmd[2]);
    } else if (cmd[0] == ASK_SELECT) {
        if (cmd[1] == 0xFF && cmd[2] == 0xFF) {
            snprintf(exp, size, "CTS SELECT ALL");
        } else {
            snprintf(exp, size, "CTS SELECT(%02X%02X)", cmd[1], cmd[2]);
        }
    } else if (op == ASK_WRITE) {
        snprintf(exp, size, "CTS WRITE(%u)", addr);
    } else if (op == ASK_UPDATE) {
        snprintf(exp, size, "CTS UPDATE(%u)", addr);
    } else {
        return false;
    }
    return true;
}

void annotateIso14443b(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response) {

    if (cmdsize == 0) {
        return;
    }

    if (annotateIso14443bPrime(exp, size, cmd, cmdsize, is_response)) {
        return;
    }

    if (is_response) {
        return;
    }

    if (annotateAskCts(exp, size, cmd, cmdsize)) {
        return;
    }

    // xerox anti collison loop / slot select for uid bytes...
    if (cmdsize == 1) {
        switch (cmd[0]) {
            case 0xB1:
                snprintf(exp, size, "Slot 0 ACK");
                return;
            case 0xB3:
                snprintf(exp, size, "Slot 1 ACK");
                return;
            case 0xB5:
                snprintf(exp, size, "Slot 2 ACK");
                return;
            case 0xB7:  {
                snprintf(exp, size, "Slot 3 ACK");
                return;
            }
            case 0xA1:
                snprintf(exp, size, "Slot 0 NACK");
                return;
            case 0xA3:
                snprintf(exp, size, "Slot 1 NACK");
                return;
            case 0xA5:
                snprintf(exp, size, "Slot 2 NACK");
                return;
            case 0xA7:  {
                snprintf(exp, size, "Slot 3 NACK");
                return;
            }
            default:
                break;
        }
    }

    switch (cmd[0]) {
        case ISO14443B_REQB : {

            if (cmdsize < 3) {
                snprintf(exp, size, "REQB");
                break;
            }

            switch (cmd[2] & 0x07) {
                case 0:
                    snprintf(exp, size, "1 slot ");
                    break;
                case 1:
                    snprintf(exp, size, "2 slots ");
                    break;
                case 2:
                    snprintf(exp, size, "4 slots ");
                    break;
                case 3:
                    snprintf(exp, size, "8 slots ");
                    break;
                default:
                    snprintf(exp, size, "16 slots ");
                    break;
            }
            size_t n = strlen(exp);
            if ((cmd[2] & 0x8))
                snprintf(exp + n, size - n, "WUPB");
            else
                snprintf(exp + n, size - n, "REQB");
            break;
        }
        case ISO14443B_ATTRIB:
            snprintf(exp, size, "ATTRIB");
            break;
        case ISO14443B_HALT:
            snprintf(exp, size, "HALT");
            break;
        case ISO14443B_INITIATE:
            snprintf(exp, size, "INITIATE");
            break;
        case ISO14443B_SELECT:
            annotateCmdOperand(exp, size, "SELECT", false, cmd, cmdsize);
            break;
        case ISO14443B_GET_UID:
            snprintf(exp, size, "GET UID");
            break;
        case ISO14443B_READ_BLK:
            annotateCmdOperand(exp, size, "READ_BLK", false, cmd, cmdsize);
            break;
        case ISO14443B_WRITE_BLK:
            annotateCmdOperand(exp, size, "WRITE_BLK", false, cmd, cmdsize);
            break;
        case ISO14443B_RESET:
            snprintf(exp, size, "RESET");
            break;
        case ISO14443B_COMPLETION:
            snprintf(exp, size, "COMPLETION");
            break;
        case ISO14443B_AUTHENTICATE:
            snprintf(exp, size, "AUTHENTICATE");
            break;
        case ISO14443B_PING:
            snprintf(exp, size, "PING");
            break;
        case ISO14443B_PONG:
            snprintf(exp, size, "PONG");
            break;
        case 0x02:
            if (cmdsize == 17 && cmd[1] == ISO14443B_XEROX_PWD) {
                snprintf(exp, size, "XEROX PWD");
                break;
            }
            if (cmdsize == 13 && cmd[1] == ISO14443B_XEROX_READ_BLK) {
                snprintf(exp, size, "XEROX READ_BLK(%u)", cmd[2 + 8]);
                break;
            }
            if (cmdsize == 13 && cmd[1] == ISO14443B_XEROX_EXT_READ_BLK) {
                snprintf(exp, size, "XEROX EXT_READ_BLK(%u)", cmd[2 + 8]);
                break;
            }
            // any other 02 frame, an I-block among them, is no Xerox WUP
            snprintf(exp, size, "?");
            break;

        case ISO14443B_XEROX_WUP1:
            if (cmdsize == 5) {
                snprintf(exp, size, "XEROX WUP1");
                break;
            }
        case ISO14443B_XEROX_WUP2:
            if (cmdsize == 5) {
                snprintf(exp, size, "XEROX WUP2");
                break;
            }
        default:
            if (annotateEcp(exp, size, cmd, cmdsize) == PM3_SUCCESS) {
                break;
            }
            snprintf(exp, size, "?");
            break;
    }
}

// CryptoRF which is based on ISO-14443B
void annotateCryptoRF(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {

    if (cmdsize == 0) {
        return;
    }

    switch (cmd[0]) {
        case CRYPTORF_SET_USER_ZONE:
            snprintf(exp, size, "SET USR ZONE");
            break;
        case CRYPTORF_READ_USER_ZONE:
            snprintf(exp, size, "READ USR ZONE");
            break;
        case CRYPTORF_WRITE_USER_ZONE:
            snprintf(exp, size, "WRITE USR ZONE");
            break;
        case CRYPTORF_WRITE_SYSTEM_ZONE:
            snprintf(exp, size, "WRITE SYSTEM ZONE");
            break;
        case CRYPTORF_READ_SYSTEM_ZONE:
            snprintf(exp, size, "READ SYSTEM ZONE");
            break;
        case CRYPTORF_VERIFY_CRYPTO:
            snprintf(exp, size, "VERIFY CRYPTO");
            break;
        case CRYPTORF_SEND_CHECKSUM:
            snprintf(exp, size, "SEND CHKSUM");
            break;
        case CRYPTORF_DESELECT:
            snprintf(exp, size, "DESELECT");
            break;
        case CRYPTORF_IDLE:
            snprintf(exp, size, "IDLE");
            break;
        case CRYPTORF_CHECK_PASSWORD:
            snprintf(exp, size, "CHECK PWD");
            break;
        default:
            snprintf(exp, size, "?");
            break;
    }
}

// the frame holds the bytes of apdu at pos
static bool seos_frame_matches_apdu(const uint8_t *cmd, uint16_t cmdsize, int pos, const char *apdu, size_t len) {
    return (((size_t)pos + len) <= cmdsize) && (memcmp(cmd + pos, apdu, len) == 0);
}

void annotateSeos(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool isResponse) {

    if (cmdsize == 0) {
        return;
    }

    if (cmd[0] == 0xFA && cmdsize == 5) {
        snprintf(exp, size, (isResponse) ? "BUSY" : "DONE?");
        return;
    }

    // it's basically a ISO14443a tag, so try annotation from there
    if (applyIso14443a(exp, size, cmd, cmdsize, isResponse) != PM3_SUCCESS) {

        annotateIso7816(exp, size, cmd, cmdsize, isResponse, false);

        int pos = 0;
        switch (cmd[0]) {
            case 0:
            case 2:
            case 3: {
                pos = 1;
                break;
            }
            default: {
                pos = 2;
                break;
            }
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x00\xA4\x04\x00", 4) && (cmdsize > pos + 4)) {
            uint8_t n = MIN(cmd[pos + 4], cmdsize - (pos + 5));
            snprintf(exp, size, "SELECT AID " _WHITE_("%s"), sprint_hex_inrow(cmd + pos + 4 + 1, n));
            // iceman:  add a lookup to known SEOS AID's
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x80\xA5\x00\x00", 4)) {
            snprintf(exp, size, "SELECT GDF");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x80\xA5\x04\x00", 4) && (cmdsize > pos + 6)) {
            uint8_t n = MIN(cmd[pos + 4 + 2], cmdsize - (pos + 7));
            snprintf(exp, size, "SELECT OID " _WHITE_("%s"), sprint_hex_inrow(cmd + pos + 4 + 2 + 1, n));
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x80\xA5\x07", 3) && (cmdsize > pos + 3)) {
            uint8_t ks = cmd[pos + 3];
            snprintf(exp, size, "SELECT GDF " _WHITE_("(") " key " _MAGENTA_("%02X") " )", ks);
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x00\x87\x00", 3) && (cmdsize > pos + 3)) {

            uint8_t ks = cmd[pos + 3];
            if (seos_frame_matches_apdu(cmd, cmdsize, pos + 3 + 1, "\x04\x7c\x02\x81\x00", 5)) {
                snprintf(exp, size, "GET CHALLENGE " _WHITE_("(") " key " _MAGENTA_("%02X") " )", ks);
                return;
            }

            if (seos_frame_matches_apdu(cmd, cmdsize, pos + 3 + 1, "\x2C\x7C\x2A\x82\x28", 5)) {
                snprintf(exp, size, "MUTUAL AUTHENTICATION " _WHITE_("(") " key " _MAGENTA_("%02X") " )", ks);
            }
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x0C\xCB\x3F\xFF", 4)) {
            snprintf(exp, size, "GET DATA");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x0C\xDB\x3F\xFF", 4)) {
            snprintf(exp, size, "UPDATE DATA");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x0C\xED\x06\x00", 4)) {
            snprintf(exp, size, "DELETE DATA");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x0C\x41\x0C\x03", 4)) {
            snprintf(exp, size, "CREATE ADF");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x00\xD4\x00\x00\x00", 5)) {
            snprintf(exp, size, "GET REMAINING CREDITS");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\x10\x00\x00\x00", 5)) {
            snprintf(exp, size, "GET APPLET INFO");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\xD3\x00\x00\x00", 5)) {
            snprintf(exp, size, "GET APPLET VERSION");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\xDA\x04", 3)) {
            snprintf(exp, size, "PUSH ENGINE ID");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\xDA\x05", 3)) {
            snprintf(exp, size, "PUSH USERNAME");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\xDA\x10\x00\x01\x01", 6)) {
            snprintf(exp, size, "FINAL PERSONALIZE");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\xDA\x25\x00\x02\x01", 6)) {
            snprintf(exp, size, "UNKNOWN OPCODE ( 0x25 )");
            return;
        }

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xA0\xCA\x00\x00\x00", 5)) {
            snprintf(exp, size, "GET DATA");
            return ;
        }

        //  CLA 0x90    Proprietary class - DESFire's "ISO 7816 wrap of native commands" indicator.
        //  Tells the card "the next byte is a DESFire native opcode, not an ISO 7816 standard INS."
        //  INS 0x5A    DESFire native opcode SelectApplication (3-byte AID).

        if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\x90\x5A\x00\x00", 4) && (cmdsize > pos + 7)) {
            snprintf(exp, size, "(desfire) SELECT AID " _CYAN_("%02X%02X%02X"), cmd[pos + 5], cmd[pos + 6], cmd[pos + 7]);
            return;
        }

        if (isResponse) {

            if (seos_frame_matches_apdu(cmd, cmdsize, pos, "\xCD\x02", 2) && (cmdsize > pos + 3)) {

                uint8_t ea = cmd[pos + 2];
                uint8_t ha = cmd[pos + 3];

                char eas[10] = {0};
                if (ea == SEOS_ENCRYPTION_2K3DES) {
                    strcat(eas, "2K3DES");
                } else if (ea == SEOS_ENCRYPTION_3K3DES) {
                    strcat(eas, "3K3DES");
                } else if (ea == SEOS_ENCRYPTION_AES) {
                    strcat(eas, "AES");
                }

                char has[10] = {0};
                if (ha == SEOS_HASHING_SHA1) {
                    strcat(has, "SHA1");
                } else if (ha == SEOS_HASHING_SHA256) {
                    strcat(has, "SHA256");
                }
                snprintf(exp, size, "%s / %s", eas, has);
                return;
            }
        }
    }
}

// LEGIC
// 1 = read
// 0 = write
// Quite simpel tag
void annotateLegic(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {
    if (cmdsize < 2) {
        return;
    }
    uint8_t bitsend = cmd[0];
    uint8_t cmdBit = (cmd[1] & 1);
    switch (bitsend) {
        case 7:
            snprintf(exp, size, "IV 0x%02X", cmd[1]);
            break;
        case 6: {
            switch (cmd[1]) {
                case LEGIC_MIM_22:
                    snprintf(exp, size, "MIM22");
                    break;
                case LEGIC_MIM_256:
                    snprintf(exp, size, "MIM256");
                    break;
                case LEGIC_MIM_1024:
                    snprintf(exp, size, "MIM1024");
                    break;
                case LEGIC_ACK_22:
                    snprintf(exp, size, "ACK 22");
                    break;
                case LEGIC_ACK_256:
                    snprintf(exp, size, "ACK 256/1024");
                    break;
            }
            break;
        }
        case 9:
        case 11: {

            if (cmdsize < 3) {
                break;
            }
            uint16_t address = (cmd[2] << 7) | cmd[1] >> 1;

            if (cmdBit == LEGIC_READ) {
                snprintf(exp, size, "READ Byte(%d)", address);
            }

            if (cmdBit == LEGIC_WRITE) {
                snprintf(exp, size, "WRITE Byte(%d)", address);
            }
            break;
        }
        case 21: {
            if ((cmdsize >= 4) && (cmdBit == LEGIC_WRITE)) {
                uint16_t address = ((cmd[2] << 7) | cmd[1] >> 1) & 0xFF;
                uint8_t val = (cmd[3] & 1) << 7 | cmd[2] >> 1;
                snprintf(exp, size, "WRITE Byte(%d) %02X", address, val);
            }
            break;
        }
        case 23: {
            if ((cmdsize >= 4) && (cmdBit == LEGIC_WRITE)) {
                uint16_t address = ((cmd[2] << 7) | cmd[1] >> 1) & 0x3FF;
                uint8_t val = (cmd[3] & 0x7) << 5 | cmd[2] >> 3;
                snprintf(exp, size, "WRITE Byte(%d) %02X", address, val);
            }
            break;
        }
        case 12:
        default: {
            break;
        }
    }
}

// SEAC read/write opcodes collide with FeliCa ones (0x03 = Request Service RES,
// 0x04 = Request Response), so the most recent poll decides which protocol is live.
static bool gs_felica_seac_session = false;

void annotateFelica_init(void) {
    gs_felica_seac_session = false;
}

// Request Service RES: LEN | 03 | IDm[8] | n | KeyVersion[2n]
static bool felica_is_request_service_res(const uint8_t *cmd, uint16_t cmdsize) {
    return cmdsize > 12 && cmd[2] == 11 + (2 * cmd[12]);
}

static bool annotateFelicaSeacBody(char *exp, size_t size, const uint8_t *cmd, uint16_t cmdsize, bool is_response) {
    const char *operation = NULL;
    uint8_t len = cmd[2];
    switch (cmd[3]) {
        case FELICA_SEAC_WRITE_CMD:
            if (is_response && gs_felica_seac_session == false && felica_is_request_service_res(cmd, cmdsize)) {
                return false;
            }
            operation = "WRITE";
            break;
        case FELICA_SEAC_READ_CMD:
            if (is_response == false && gs_felica_seac_session == false && len == 10) {
                return false;
            }
            operation = "READ";
            break;
        case FELICA_SEAC_EXTENDED_CMD:
            if (gs_felica_seac_session == false && cmdsize > 4 && cmd[4] == (FELICA_GET_FILESYSTEM_DATA_RES & 0xFF)) {
                return false;
            }
            operation = "EXTENDED RD/WR/FMT";
            break;
        default:
            return false;
    }

    snprintf(exp, size, "SEAC %s %s (%u B)", operation, is_response ? "RES" : "REQ", len >= 2 ? len - 2U : 0U);
    return true;
}

static bool annotateFelicaSeac(char *exp, size_t size, const uint8_t *cmd, uint16_t cmdsize, bool is_response) {
    if (annotateFelicaSeacBody(exp, size, cmd, cmdsize, is_response)) {
        return true;
    }

    if (cmdsize < 7 || cmd[4] != 0x01 || cmd[5] != 0x01 ||
            (cmd[6] != 0x01 && cmd[6] < 0x0F)) {
        return false;
    }

    // only polling/auth1/auth2 carry the 01 01 prefix, LEN must match their layout
    uint8_t len = cmd[2];
    const char *dir = is_response ? "RES" : "REQ";
    switch (cmd[3]) {
        case FELICA_SEAC_POLLING_CMD:
            if (is_response ? (len != 15) : (len != 5 && len != 6)) {
                return false;
            }
            if (is_response && cmdsize >= 17) {
                // CTX is the key version the reader hands its SAM for Auth1
                snprintf(exp, size, "SEAC POLLING RES (SELECTOR %02X, KEYVER %02X%02X)", cmd[6], cmd[15], cmd[16]);
            } else {
                snprintf(exp, size, "SEAC POLLING %s (SELECTOR %02X)", dir, cmd[6]);
            }
            break;
        case FELICA_SEAC_AUTHENTICATION1_CMD: {
            if (len != (is_response ? 22 : 21)) {
                return false;
            }
            // A SAM never issues an all-zero Challenge1a; the reader's presence
            // re-check sends exactly that and ignores the answer.
            static const uint8_t zero_challenge[8] = {0};
            if (is_response == false && cmdsize >= 23 && memcmp(cmd + 15, zero_challenge, sizeof(zero_challenge)) == 0) {
                snprintf(exp, size, "SEAC AUTHENTICATION1 REQ (SELECTOR %02X, PRESENCE PROBE)", cmd[6]);
            } else {
                snprintf(exp, size, "SEAC AUTHENTICATION1 %s (SELECTOR %02X)", dir, cmd[6]);
            }
            break;
        }
        case FELICA_SEAC_AUTHENTICATION2_CMD:
            if (len != 13) {
                return false;
            }
            snprintf(exp, size, "SEAC AUTHENTICATION2 %s (SELECTOR %02X)", dir, cmd[6]);
            break;
        default:
            return false;
    }

    gs_felica_seac_session = true;
    return true;
}

void annotateFelica(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize, bool is_response) {
    if (cmdsize < 4) {
        snprintf(exp, size, "?");
        return;
    }

    if (annotateFelicaSeac(exp, size, cmd, cmdsize, is_response)) {
        return;
    }

    uint16_t cmd_code = cmd[3];
    if (cmd_code >= 0xC0 && cmdsize > 4) {
        // Command codes >= 0xC0 include a second-byte subcommand/function code.
        cmd_code = (uint16_t)((cmd_code << 8) | cmd[4]);
    }

    switch (cmd_code) {
        case FELICA_POLLING_REQ: {
            gs_felica_seac_session = false;
            // Polling request code is byte 6 of the trace frame.
            if (cmdsize > 6) {
                if (cmd[6] == 0x01) {
                    snprintf(exp, size, "POLLING (SYSTEM CODE)");
                    break;
                }
                if (cmd[6] == 0x02) {
                    snprintf(exp, size, "POLLING (COMMUNICATION PERFORMANCE)");
                    break;
                }
            }
            snprintf(exp, size, "POLLING");
            break;
        }
        case FELICA_POLLING_RES:
            snprintf(exp, size, "POLLING RES");
            break;
        case FELICA_REQUEST_SERVICE_REQ:
            snprintf(exp, size, "REQUEST SERVICE");
            break;
        case FELICA_REQUEST_SERVICE_RES:
            snprintf(exp, size, "REQUEST SERVICE RES");
            break;
        case FELICA_REQUEST_RESPONSE_REQ:
            snprintf(exp, size, "REQUEST RESPONSE");
            break;
        case FELICA_REQUEST_RESPONSE_RES:
            snprintf(exp, size, "REQUEST RESPONSE RES");
            break;
        case FELICA_READ_WITHOUT_ENCRYPTION_REQ:
            snprintf(exp, size, "READ WITHOUT ENCRYPTION");
            break;
        case FELICA_READ_WITHOUT_ENCRYPTION_RES:
            snprintf(exp, size, "READ WITHOUT ENCRYPTION RES");
            break;
        case FELICA_WRITE_WITHOUT_ENCRYPTION_REQ:
            snprintf(exp, size, "WRITE WITHOUT ENCRYPTION");
            break;
        case FELICA_WRITE_WITHOUT_ENCRYPTION_RES:
            snprintf(exp, size, "WRITE WITHOUT ENCRYPTION RES");
            break;
        case FELICA_SEARCH_SERVICE_CODE_REQ:
            snprintf(exp, size, "SEARCH SERVICE CODE");
            break;
        case FELICA_SEARCH_SERVICE_CODE_RES:
            snprintf(exp, size, "SEARCH SERVICE CODE RES");
            break;
        case FELICA_REQUEST_SYSTEM_CODE_REQ:
            snprintf(exp, size, "REQUEST SYSTEM CODE");
            break;
        case FELICA_REQUEST_SYSTEM_CODE_RES:
            snprintf(exp, size, "REQUEST SYSTEM CODE RES");
            break;
        case FELICA_REQUEST_BLOCK_INFORMATION_REQ:
            snprintf(exp, size, "REQUEST BLOCK INFORMATION");
            break;
        case FELICA_REQUEST_BLOCK_INFORMATION_RES:
            snprintf(exp, size, "REQUEST BLOCK INFORMATION RES");
            break;
        case FELICA_AUTHENTICATION1_REQ:
            snprintf(exp, size, "AUTHENTICATION1");
            break;
        case FELICA_AUTHENTICATION1_RES:
            snprintf(exp, size, "AUTHENTICATION1 RES");
            break;
        case FELICA_AUTHENTICATION2_REQ:
            snprintf(exp, size, "AUTHENTICATION2");
            break;
        case FELICA_AUTHENTICATION2_RES:
            snprintf(exp, size, "AUTHENTICATION2 RES");
            break;
        case FELICA_READ_SECURE_REQ:
            snprintf(exp, size, "READ");
            break;
        case FELICA_READ_SECURE_RES:
            snprintf(exp, size, "READ RES");
            break;
        case FELICA_WRITE_SECURE_REQ:
            snprintf(exp, size, "WRITE");
            break;
        case FELICA_WRITE_SECURE_RES:
            snprintf(exp, size, "WRITE RES");
            break;
        case FELICA_REQUEST_CODE_LIST_REQ:
            snprintf(exp, size, "REQUEST CODE LIST");
            break;
        case FELICA_REQUEST_CODE_LIST_RES:
            snprintf(exp, size, "REQUEST CODE LIST RES");
            break;
        case FELICA_REQUEST_BLOCK_INFORMATION_EX_REQ:
            snprintf(exp, size, "REQUEST BLOCK INFORMATION EX");
            break;
        case FELICA_REQUEST_BLOCK_INFORMATION_EX_RES:
            snprintf(exp, size, "REQUEST BLOCK INFORMATION EX RES");
            break;
        case FELICA_SET_PARAMETER_REQ:
            snprintf(exp, size, "SET PARAMETER");
            break;
        case FELICA_SET_PARAMETER_RES:
            snprintf(exp, size, "SET PARAMETER RES");
            break;
        case FELICA_GET_CONTAINER_ISSUE_INFORMATION_REQ:
            snprintf(exp, size, "GET CONTAINER ISSUE INFORMATION");
            break;
        case FELICA_GET_CONTAINER_ISSUE_INFORMATION_RES:
            snprintf(exp, size, "GET CONTAINER ISSUE INFORMATION RES");
            break;
        case FELICA_GET_AREA_INFORMATION_REQ:
            snprintf(exp, size, "GET AREA INFORMATION");
            break;
        case FELICA_GET_AREA_INFORMATION_RES:
            snprintf(exp, size, "GET AREA INFORMATION RES");
            break;
        case FELICA_GET_NODE_PROPERTY_REQ:
            snprintf(exp, size, "GET NODE PROPERTY");
            break;
        case FELICA_GET_NODE_PROPERTY_RES:
            snprintf(exp, size, "GET NODE PROPERTY RES");
            break;
        case FELICA_GET_CONTAINER_PROPERTY_REQ:
            snprintf(exp, size, "GET CONTAINER PROPERTY");
            break;
        case FELICA_GET_CONTAINER_PROPERTY_RES:
            snprintf(exp, size, "GET CONTAINER PROPERTY RES");
            break;
        case FELICA_REQUEST_SERVICE_V2_REQ:
            snprintf(exp, size, "REQUEST SERVICE v2");
            break;
        case FELICA_REQUEST_SERVICE_V2_RES:
            snprintf(exp, size, "REQUEST SERVICE v2 RES");
            break;
        case FELICA_INTERNAL_AUTHENTICATE_AND_READ_REQ:
            snprintf(exp, size, "INTERNAL AUTHENTICATE AND READ");
            break;
        case FELICA_INTERNAL_AUTHENTICATE_AND_READ_RES:
            snprintf(exp, size, "INTERNAL AUTHENTICATE AND READ RES");
            break;
        case FELICA_EXTERNAL_AUTHENTICATE_AND_WRITE_REQ:
            snprintf(exp, size, "EXTERNAL AUTHENTICATE AND WRITE");
            break;
        case FELICA_EXTERNAL_AUTHENTICATE_AND_WRITE_RES:
            snprintf(exp, size, "EXTERNAL AUTHENTICATE AND WRITE RES");
            break;
        case FELICA_GET_SYSTEM_STATUS_REQ:
            snprintf(exp, size, "GET SYSTEM STATUS");
            break;
        case FELICA_GET_SYSTEM_STATUS_RES:
            snprintf(exp, size, "GET SYSTEM STATUS RES");
            break;
        case FELICA_REQUEST_PRODUCT_INFORMATION_REQ:
            snprintf(exp, size, "REQUEST PRODUCT INFORMATION");
            break;
        case FELICA_REQUEST_PRODUCT_INFORMATION_RES:
            snprintf(exp, size, "REQUEST PRODUCT INFORMATION RES");
            break;
        case FELICA_REQUEST_SPECIFICATION_VERSION_REQ:
            snprintf(exp, size, "REQUEST SPECIFICATION VERSION");
            break;
        case FELICA_REQUEST_SPECIFICATION_VERSION_RES:
            snprintf(exp, size, "REQUEST SPECIFICATION VERSION RES");
            break;
        case FELICA_RESET_MODE_REQ:
            snprintf(exp, size, "RESET MODE");
            break;
        case FELICA_RESET_MODE_RES:
            snprintf(exp, size, "RESET MODE RES");
            break;
        case FELICA_AUTHENTICATION1_V2_REQ:
            snprintf(exp, size, "AUTHENTICATION1 v2");
            break;
        case FELICA_AUTHENTICATION1_V2_RES:
            snprintf(exp, size, "AUTHENTICATION1 v2 RES");
            break;
        case FELICA_AUTHENTICATION2_V2_REQ:
            snprintf(exp, size, "AUTHENTICATION2 v2");
            break;
        case FELICA_AUTHENTICATION2_V2_RES:
            snprintf(exp, size, "AUTHENTICATION2 v2 RES");
            break;
        case FELICA_READ_SECURE_V2_REQ:
            snprintf(exp, size, "READ v2");
            break;
        case FELICA_READ_SECURE_V2_RES:
            snprintf(exp, size, "READ v2 RES");
            break;
        case FELICA_WRITE_SECURE_V2_REQ:
            snprintf(exp, size, "WRITE v2");
            break;
        case FELICA_WRITE_SECURE_V2_RES:
            snprintf(exp, size, "WRITE v2 RES");
            break;
        case FELICA_DELETE_KEY_REQ:
            snprintf(exp, size, "DELETE KEY");
            break;
        case FELICA_DELETE_KEY_RES:
            snprintf(exp, size, "DELETE KEY RES");
            break;
        case FELICA_NFC_DEP_ATR_REQ:
            snprintf(exp, size, "NFC-DEP ATR REQ");
            break;
        case FELICA_NFC_DEP_ATR_RES:
            snprintf(exp, size, "NFC-DEP ATR RES");
            break;
        case FELICA_NFC_DEP_PSL_REQ:
            snprintf(exp, size, "NFC-DEP PSL REQ");
            break;
        case FELICA_NFC_DEP_PSL_RES:
            snprintf(exp, size, "NFC-DEP PSL RES");
            break;
        case FELICA_NFC_DEP_DEP_REQ:
            snprintf(exp, size, "NFC-DEP DEP REQ");
            break;
        case FELICA_NFC_DEP_DEP_RES:
            snprintf(exp, size, "NFC-DEP DEP RES");
            break;
        case FELICA_NFC_DEP_DSL_REQ:
            snprintf(exp, size, "NFC-DEP DSL REQ");
            break;
        case FELICA_NFC_DEP_DSL_RES:
            snprintf(exp, size, "NFC-DEP DSL RES");
            break;
        case FELICA_NFC_DEP_RLS_REQ:
            snprintf(exp, size, "NFC-DEP RLS REQ");
            break;
        case FELICA_NFC_DEP_RLS_RES:
            snprintf(exp, size, "NFC-DEP RLS RES");
            break;
        case FELICA_ATTR_REQ:
            snprintf(exp, size, "ATTR");
            break;
        case FELICA_ATTR_RES:
            snprintf(exp, size, "ATTR RES");
            break;
        case FELICA_HLT_REQ:
            snprintf(exp, size, "HLT");
            break;
        case FELICA_HLT_RES:
            snprintf(exp, size, "HLT RES");
            break;
        case FELICA_WUP_REQ:
            snprintf(exp, size, "WUP");
            break;
        case FELICA_WUP_RES:
            snprintf(exp, size, "WUP RES");
            break;
        case FELICA_UPDATE_RANDOM_ID_REQ:
            snprintf(exp, size, "UPDATE RANDOM ID");
            break;
        case FELICA_UPDATE_RANDOM_ID_RES:
            snprintf(exp, size, "UPDATE RANDOM ID RES");
            break;
        case FELICA_REGISTER_AREA_V2_REQ:
            snprintf(exp, size, "REGISTER AREA v2");
            break;
        case FELICA_REGISTER_AREA_V2_RES:
            snprintf(exp, size, "REGISTER AREA v2 RES");
            break;
        case FELICA_REGISTER_SERVICE_V2_REQ:
            snprintf(exp, size, "REGISTER SERVICE v2");
            break;
        case FELICA_REGISTER_SERVICE_V2_RES:
            snprintf(exp, size, "REGISTER SERVICE v2 RES");
            break;
        case FELICA_REGISTER_ISSUE_ID_EX_V2_REQ:
            snprintf(exp, size, "REGISTER ISSUE ID EX v2");
            break;
        case FELICA_REGISTER_ISSUE_ID_EX_V2_RES:
            snprintf(exp, size, "REGISTER ISSUE ID EX v2 RES");
            break;
        case FELICA_REGISTER_ISSUE_ID_EX_REQ:
            snprintf(exp, size, "REGISTER ISSUE ID EX");
            break;
        case FELICA_REGISTER_ISSUE_ID_EX_RES:
            snprintf(exp, size, "REGISTER ISSUE ID EX RES");
            break;
        case FELICA_SEPARATE_SYSTEM_V2_REQ:
            snprintf(exp, size, "SEPARATE SYSTEM v2");
            break;
        case FELICA_SEPARATE_SYSTEM_V2_RES:
            snprintf(exp, size, "SEPARATE SYSTEM v2 RES");
            break;
        case FELICA_CHANGE_SYSTEM_BLOCK_V2_REQ:
            snprintf(exp, size, "CHANGE SYSTEM BLOCK v2");
            break;
        case FELICA_CHANGE_SYSTEM_BLOCK_V2_RES:
            snprintf(exp, size, "CHANGE SYSTEM BLOCK v2 RES");
            break;
        case FELICA_GET_CONTAINER_ID_REQ:
            snprintf(exp, size, "GET CONTAINER ID");
            break;
        case FELICA_GET_CONTAINER_ID_RES:
            snprintf(exp, size, "GET CONTAINER ID RES");
            break;
        case FELICA_SET_NODE_PROPERTY_REQ:
            snprintf(exp, size, "SET NODE PROPERTY");
            break;
        case FELICA_SET_NODE_PROPERTY_RES:
            snprintf(exp, size, "SET NODE PROPERTY RES");
            break;
        case FELICA_REGISTER_ISSUE_ID_REQ:
            snprintf(exp, size, "REGISTER ISSUE ID");
            break;
        case FELICA_REGISTER_ISSUE_ID_RES:
            snprintf(exp, size, "REGISTER ISSUE ID RES");
            break;
        case FELICA_REGISTER_AREA_REQ:
            snprintf(exp, size, "REGISTER AREA");
            break;
        case FELICA_REGISTER_AREA_RES:
            snprintf(exp, size, "REGISTER AREA RES");
            break;
        case FELICA_REGISTER_SERVICE_REQ:
            snprintf(exp, size, "REGISTER SERVICE");
            break;
        case FELICA_REGISTER_SERVICE_RES:
            snprintf(exp, size, "REGISTER SERVICE RES");
            break;
        case FELICA_SEPARATE_SYSTEM_REQ:
            snprintf(exp, size, "SEPARATE SYSTEM");
            break;
        case FELICA_SEPARATE_SYSTEM_RES:
            snprintf(exp, size, "SEPARATE SYSTEM RES");
            break;
        case FELICA_CHANGE_SYSTEM_BLOCK_REQ:
            snprintf(exp, size, "CHANGE SYSTEM BLOCK");
            break;
        case FELICA_CHANGE_SYSTEM_BLOCK_RES:
            snprintf(exp, size, "CHANGE SYSTEM BLOCK RES");
            break;
        case FELICA_REGISTER_MANUFACTURE_ID_REQ:
            snprintf(exp, size, "REGISTER MANUFACTURE ID");
            break;
        case FELICA_REGISTER_MANUFACTURE_ID_RES:
            snprintf(exp, size, "REGISTER MANUFACTURE ID RES");
            break;
        case FELICA_SELF_DIAGNOSIS_REQ:
            snprintf(exp, size, "SELF DIAGNOSIS");
            break;
        case FELICA_SELF_DIAGNOSIS_RES:
            snprintf(exp, size, "SELF DIAGNOSIS RES");
            break;
        case FELICA_CHANGE_ACTIVE_INTERFACE_REQ:
            snprintf(exp, size, "CHANGE ACTIVE INTERFACE");
            break;
        case FELICA_CHANGE_ACTIVE_INTERFACE_RES:
            snprintf(exp, size, "CHANGE ACTIVE INTERFACE RES");
            break;
        case FELICA_RESET_INTERFACE_REQ:
            snprintf(exp, size, "RESET INTERFACE");
            break;
        case FELICA_RESET_INTERFACE_RES:
            snprintf(exp, size, "RESET INTERFACE RES");
            break;
        case FELICA_PROPOSE_ADHOC_REQ:
            snprintf(exp, size, "PROPOSE ADHOC");
            break;
        case FELICA_PROPOSE_ADHOC_RES:
            snprintf(exp, size, "PROPOSE ADHOC RES");
            break;
        case FELICA_START_ADHOC_MODE_REQ:
            snprintf(exp, size, "START ADHOC MODE");
            break;
        case FELICA_START_ADHOC_MODE_RES:
            snprintf(exp, size, "START ADHOC MODE RES");
            break;
        case FELICA_FALP_TERMINATE_ADHOC:
            snprintf(exp, size, "FALP TERMINATE ADHOC");
            break;
        case FELICA_PUSH_REQ:
            snprintf(exp, size, "PUSH");
            break;
        case FELICA_PUSH_RES:
            snprintf(exp, size, "PUSH RES");
            break;
        case FELICA_FALP_TRANSMIT_DATA:
            snprintf(exp, size, "FALP TRANSMIT DATA");
            break;
        case FELICA_DCK_ENCAPSULATION_CAPDU_DATA:
            snprintf(exp, size, "DCK ENCAPSULATION CAPDU DATA");
            break;
        case FELICA_DCK_ENCAPSULATION_CAPDU_DATA_CHAINED:
            snprintf(exp, size, "DCK ENCAPSULATION CAPDU DATA CHAINED");
            break;
        case FELICA_DCK_ENCAPSULATION_RW_ACK:
            snprintf(exp, size, "DCK ENCAPSULATION R/W ACK");
            break;
        case FELICA_DCK_ENCAPSULATION_NACK:
            snprintf(exp, size, "DCK ENCAPSULATION NACK");
            break;
        case FELICA_DCK_ENCAPSULATION_RAPDU_DATA_RES:
            snprintf(exp, size, "DCK ENCAPSULATION RAPDU DATA RES");
            break;
        case FELICA_DCK_ENCAPSULATION_RAPDU_DATA_CHAINED_RES:
            snprintf(exp, size, "DCK ENCAPSULATION RAPDU DATA CHAINED RES");
            break;
        case FELICA_DCK_ENCAPSULATION_DEVICE_ACK_RES:
            snprintf(exp, size, "DCK ENCAPSULATION DEVICE ACK RES");
            break;
        case FELICA_DCK_ENCAPSULATION_NACK_RES:
            snprintf(exp, size, "DCK ENCAPSULATION NACK RES");
            break;
        case FELICA_SET_PRIVACY_FLAG_REQ:
            snprintf(exp, size, "SET PRIVACY FLAG");
            break;
        case FELICA_SET_PRIVACY_FLAG_RES:
            snprintf(exp, size, "SET PRIVACY FLAG RES");
            break;
        case FELICA_REQUEST_MASKED_CODE_LIST_REQ:
            snprintf(exp, size, "REQUEST MASKED CODE LIST");
            break;
        case FELICA_REQUEST_MASKED_CODE_LIST_RES:
            snprintf(exp, size, "REQUEST MASKED CODE LIST RES");
            break;
        case FELICA_TURN_OFF_RF_POWER_CMD:
            snprintf(exp, size, "TURN OFF RF POWER CMD");
            break;
        case FELICA_TURN_OFF_RF_POWER_RES:
            snprintf(exp, size, "TURN OFF RF POWER RES");
            break;
        case FELICA_SET_BAUD_RATE_CMD:
            snprintf(exp, size, "SET BAUD RATE CMD");
            break;
        case FELICA_SET_BAUD_RATE_RES:
            snprintf(exp, size, "SET BAUD RATE RES");
            break;
        case FELICA_ECHO_REQ:
            snprintf(exp, size, "ECHO");
            break;
        case FELICA_SET_RF_CHIP_REGISTER_CMD:
            snprintf(exp, size, "SET RF CHIP REGISTER CMD");
            break;
        case FELICA_SET_RF_CHIP_REGISTER_RES:
            snprintf(exp, size, "SET RF CHIP REGISTER RES");
            break;
        case FELICA_GET_RF_CHIP_REGISTER_CMD:
            snprintf(exp, size, "GET RF CHIP REGISTER CMD");
            break;
        case FELICA_GET_RF_CHIP_REGISTER_RES:
            snprintf(exp, size, "GET RF CHIP REGISTER RES");
            break;
        default                     :
            snprintf(exp, size, "?");
            break;
    }
}

void annotateLTO(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {
    if (cmdsize == 0) {
        return;
    }
    switch (cmd[0]) {
        case LTO_REQ_STANDARD:
            snprintf(exp, size, "REQ Standard");
            break;
        case LTO_SELECT:
            if (cmdsize > 1 && cmd[1] == 0x70)
                snprintf(exp, size, "SELECT_UID-2");
            else if (cmdsize > 1 && cmd[1] == 0x20)
                snprintf(exp, size, "SELECT");
            break;
        case LTO_REQ_ALL:
            snprintf(exp, size, "REQ All");
            break;
        case LTO_TEST_CMD_1:
            snprintf(exp, size, "TEST CMD 1");
            break;
        case LTO_TEST_CMD_2:
            snprintf(exp, size, "TEST CMD 2");
            break;
        case LTO_READWORD:
            snprintf(exp, size, "READWORD");
            break;
        case (LTO_READBLOCK & 0xF0):
            annotateCmdOperand(exp, size, "READBLOCK", false, cmd, cmdsize);
            break;
        case LTO_READBLOCK_CONT:
            snprintf(exp, size, "READBLOCK CONT");
            break;
        case LTO_WRITEWORD:
            snprintf(exp, size, "WRITEWORD");
            break;
        case (LTO_WRITEBLOCK & 0xF0):
            annotateCmdOperand(exp, size, "WRITEBLOCK", false, cmd, cmdsize);
            break;
        case LTO_HALT:
            snprintf(exp, size, "HALT");
            break;
        default:
            break;
    }
}

void annotateMifare(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize,
                    const uint8_t *parity, uint16_t paritysize, bool isResponse) {
    if (!isResponse && cmdsize == 1) {
        switch (cmd[0]) {
            case ISO14443A_CMD_WUPA:
            case ISO14443A_CMD_REQA:
                MifareAuthState = masNone;
                break;
            default:
                break;
        }
    }

    // get UID
    if (MifareAuthState == masNone) {
        if (isResponse && cmdsize == 5) {
            ClearAuthData();
            AuthData.uid = bytes_to_num(&cmd[0], 4);
        }
        if (cmdsize == 9 && cmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT && cmd[1] == 0x70) {
            ClearAuthData();
            AuthData.uid = bytes_to_num(&cmd[2], 4);
        }
        if (cmdsize == 9 && cmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT_2 && cmd[1] == 0x70) {
            ClearAuthData();
            AuthData.uid = bytes_to_num(&cmd[2], 4);
        }
        if (cmdsize == 9 && cmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT_3 && cmd[1] == 0x70) {
            ClearAuthData();
            AuthData.uid = bytes_to_num(&cmd[2], 4);
        }
    }

    switch (MifareAuthState) {
        case masNt:
            if (cmdsize == 4 && isResponse) {
                MifareAuthState = masNrAr;
                if (AuthData.first_auth) {
                    AuthData.nt = bytes_to_num(cmd, 4);
                    AuthData.nt_enc_par = 0;
                    if (validate_prng_nonce(AuthData.nt)) {
                        snprintf(exp, size, "AUTH: nt (lfsr16 index %i)", nonce_distance(0, AuthData.nt));
                    } else {
                        snprintf(exp, size, "AUTH: nt");
                    }
                } else {
                    AuthData.nt_enc = bytes_to_num(cmd, 4);
                    AuthData.nt_enc_par = parity[0] & 0xF0;
                    snprintf(exp, size, "AUTH: nt (enc)");
                }
                return;
            } else {
                MifareAuthState = masError;
            }
            break;
        case masNrAr:
            if (cmdsize == 8 && !isResponse) {
                snprintf(exp, size, "AUTH: nr ar (enc)");
                MifareAuthState = masAt;
                AuthData.nr_enc = bytes_to_num(cmd, 4);
                AuthData.nr_enc_par = parity[0] & 0xF0;
                AuthData.ar_enc = bytes_to_num(&cmd[4], 4);
                AuthData.ar_enc_par = parity[0] << 4;
                return;
            } else {
                MifareAuthState = masError;
            }
            break;
        case masAt:
            if (cmdsize == 4 && isResponse) {
                snprintf(exp, size, "AUTH: at (enc)");
                MifareAuthState = masAuthComplete;
                AuthData.at_enc = bytes_to_num(cmd, 4);
                AuthData.at_enc_par = parity[0] & 0xF0;
                return;
            } else {
                MifareAuthState = masError;
            }
            break;
        case masNone:
        case masError:
        case masAuthComplete:
        case masFirstData:
        case masData:
            break;
    }

    if ((MifareAuthState == masNone) || (MifareAuthState == masError)) {
        annotateIso14443a(exp, size, cmd, cmdsize, isResponse);
    }
}

static void mf_get_paritybinstr(char *s, uint32_t val, uint8_t par) {
    uint8_t foo[4] = {0, 0, 0, 0};
    num_to_bytes(val, sizeof(uint32_t), foo);
    for (uint8_t i = 0; i < 4; i++) {
        if (oddparity8(foo[i]) != ((par >> (7 - (i & 0x0007))) & 0x01))
            *(s++) = '1';
        else
            *(s++) = '0';
    }
    s[0] = '\0';
}

bool DecodeMifareData(uint8_t *cmd, uint16_t cmdsize, uint8_t *parity, bool isResponse, uint8_t *mfData, size_t *mfDataLen, const uint64_t *dicKeys, uint32_t dicKeysCount) {
    static struct Crypto1State *traceCrypto1;

    *mfDataLen = 0;

    if (MifareAuthState == masAuthComplete) {
        if (traceCrypto1) {
            crypto1_destroy(traceCrypto1);
            traceCrypto1 = NULL;
        }

        MifareAuthState = masFirstData;
        return false;
    }

    if (cmdsize > 32)
        return false;

    if (MifareAuthState == masFirstData) {
        static uint64_t mfLastKey;
        if (AuthData.first_auth) {
            AuthData.ks2 = AuthData.ar_enc ^ prng_successor(AuthData.nt, 64);
            AuthData.ks3 = AuthData.at_enc ^ prng_successor(AuthData.nt, 96);

            mfLastKey = GetCrypto1ProbableKey(&AuthData);
            PrintAndLogEx(NORMAL, "            |            |  *  |%49s " _GREEN_("%012" PRIX64) " prng %s |     |",
                          "key",
                          mfLastKey,
                          validate_prng_nonce(AuthData.nt) ? _GREEN_("WEAK") : _YELLOW_("HARD"));

            AuthData.first_auth = false;

            traceCrypto1 = lfsr_recovery64(AuthData.ks2, AuthData.ks3);
        } else {
            if (traceCrypto1) {
                crypto1_destroy(traceCrypto1);
                traceCrypto1 = NULL;
            }

            // check last used key
            if (mfLastKey) {
                if (NestedCheckKey(mfLastKey, &AuthData, cmd, cmdsize, parity)) {
                    PrintAndLogEx(NORMAL, "            |            |  *  |%60s " _GREEN_("%012" PRIX64) "|     |", "last used key", mfLastKey);
                    traceCrypto1 = lfsr_recovery64(AuthData.ks2, AuthData.ks3);
                };
            }

            // check default keys
            if (!traceCrypto1 && dicKeys != NULL && dicKeysCount > 0) {
                for (int i = 0; i < dicKeysCount; i++) {
                    if (NestedCheckKey(dicKeys[i], &AuthData, cmd, cmdsize, parity)) {
                        PrintAndLogEx(NORMAL, "            |            |  *  |%60s " _GREEN_("%012" PRIX64) "|     |", "key", dicKeys[i]);

                        mfLastKey = dicKeys[i];
                        traceCrypto1 = lfsr_recovery64(AuthData.ks2, AuthData.ks3);
                        break;
                    };
                }
            }

            // nested
            if (!traceCrypto1 && validate_prng_nonce(AuthData.nt)) {
                uint32_t ntx = prng_successor(AuthData.nt, 90);
                for (int i = 0; i < 16383; i++) {
                    ntx = prng_successor(ntx, 1);
                    if (NTParityChk(&AuthData, ntx)) {

                        uint32_t ks2 = AuthData.ar_enc ^ prng_successor(ntx, 64);
                        uint32_t ks3 = AuthData.at_enc ^ prng_successor(ntx, 96);
                        struct Crypto1State *pcs = lfsr_recovery64(ks2, ks3);
                        memcpy(mfData, cmd, cmdsize);
                        mf_crypto1_decrypt(pcs, mfData, cmdsize, 0);
                        crypto1_destroy(pcs);

                        if (CheckCrypto1Parity(cmd, cmdsize, mfData, parity) && check_crc(CRC_14443_A, mfData, cmdsize)) {
                            AuthData.ks2 = ks2;
                            AuthData.ks3 = ks3;
                            AuthData.nt = ntx;
                            mfLastKey = GetCrypto1ProbableKey(&AuthData);
                            PrintAndLogEx(NORMAL, "            |            |  *  | nested probable key: " _GREEN_("%012" PRIX64) "     ks2:%08x ks3:%08x |     |",
                                          mfLastKey,
                                          AuthData.ks2,
                                          AuthData.ks3);

                            traceCrypto1 = lfsr_recovery64(AuthData.ks2, AuthData.ks3);
                            break;
                        }
                    }
                }
            }

            //hardnested
            if (!traceCrypto1) {

                //PrintAndLogEx(NORMAL, "hardnested not implemented. uid:%x nt:%x ar_enc:%x at_enc:%x\n", AuthData.uid, AuthData.nt, AuthData.ar_enc, AuthData.at_enc);

                char snt[5] = {0, 0, 0, 0, 0};
                mf_get_paritybinstr(snt, AuthData.nt_enc, AuthData.nt_enc_par);
                char sar[5] = {0, 0, 0, 0, 0};
                mf_get_paritybinstr(sar, AuthData.ar_enc, AuthData.ar_enc_par);
                char sat[5] = {0, 0, 0, 0, 0};
                mf_get_paritybinstr(sat, AuthData.at_enc, AuthData.at_enc_par);

                PrintAndLogEx(NORMAL, "Nested authentication detected!");
                PrintAndLogEx(NORMAL, "tools/mfc/card_reader/mf_nonce_brute %x %x %s %x %x %s %x %s %s\n"
                              , AuthData.uid
                              , AuthData.nt_enc
                              , snt
                              , AuthData.nr_enc
                              , AuthData.ar_enc
                              , sar
                              , AuthData.at_enc
                              , sat
                              , sprint_hex_inrow(cmd, cmdsize)
                             );

                MifareAuthState = masError;

                /* TOO SLOW( needs to have more strong filter. with this filter - aprox 4 mln tests
                uint32_t t = msclock();
                uint32_t t1 = t;
                int n = 0;
                for (uint32_t i = 0; i < 0xFFFFFFFF; i++) {
                    if (NTParityChk(&AuthData, i)){

                        uint32_t ks2 = AuthData.ar_enc ^ prng_successor(i, 64);
                        uint32_t ks3 = AuthData.at_enc ^ prng_successor(i, 96);
                        struct Crypto1State *pcs = lfsr_recovery64(ks2, ks3);

                        n++;

                        if (!(n % 100000)) {
                            PrintAndLogEx(NORMAL, "delta=%d n=%d ks2=%x ks3=%x \n", msclock() - t1 , n, ks2, ks3);
                            t1 = msclock();
                        }

                    }
                }
                PrintAndLogEx(NORMAL, "delta=%d n=%d\n", msclock() - t, n);
                */
            }
        }
        MifareAuthState = masData;
    }

    if (MifareAuthState == masData && traceCrypto1) {
        memcpy(mfData, cmd, cmdsize);
        mf_crypto1_decrypt(traceCrypto1, mfData, cmdsize, 0);
        *mfDataLen = cmdsize;
    }

    return *mfDataLen > 0;
}

bool NTParityChk(AuthData_t *ad, uint32_t ntx) {
    if (
        (oddparity8(ntx >> 8 & 0xff) ^ (ntx & 0x01) ^ ((ad->nt_enc_par >> 5) & 0x01) ^ (ad->nt_enc & 0x01)) ||
        (oddparity8(ntx >> 16 & 0xff) ^ (ntx >> 8 & 0x01) ^ ((ad->nt_enc_par >> 6) & 0x01) ^ (ad->nt_enc >> 8 & 0x01)) ||
        (oddparity8(ntx >> 24 & 0xff) ^ (ntx >> 16 & 0x01) ^ ((ad->nt_enc_par >> 7) & 0x01) ^ (ad->nt_enc >> 16 & 0x01))
    )
        return false;

    uint32_t ar = prng_successor(ntx, 64);
    if (
        (oddparity8(ar >> 8 & 0xff) ^ (ar & 0x01) ^ ((ad->ar_enc_par >> 5) & 0x01) ^ (ad->ar_enc & 0x01)) ||
        (oddparity8(ar >> 16 & 0xff) ^ (ar >> 8 & 0x01) ^ ((ad->ar_enc_par >> 6) & 0x01) ^ (ad->ar_enc >> 8 & 0x01)) ||
        (oddparity8(ar >> 24 & 0xff) ^ (ar >> 16 & 0x01) ^ ((ad->ar_enc_par >> 7) & 0x01) ^ (ad->ar_enc >> 16 & 0x01))
    )
        return false;

    uint32_t at = prng_successor(ntx, 96);
    if (
        (oddparity8(ar & 0xff) ^ (at >> 24 & 0x01) ^ ((ad->ar_enc_par >> 4) & 0x01) ^ (ad->at_enc >> 24 & 0x01)) ||
        (oddparity8(at >> 8 & 0xff) ^ (at & 0x01) ^ ((ad->at_enc_par >> 5) & 0x01) ^ (ad->at_enc & 0x01)) ||
        (oddparity8(at >> 16 & 0xff) ^ (at >> 8 & 0x01) ^ ((ad->at_enc_par >> 6) & 0x01) ^ (ad->at_enc >> 8 & 0x01)) ||
        (oddparity8(at >> 24 & 0xff) ^ (at >> 16 & 0x01) ^ ((ad->at_enc_par >> 7) & 0x01) ^ (ad->at_enc >> 16 & 0x01))
    )
        return false;

    return true;
}

bool NestedCheckKey(uint64_t key, AuthData_t *ad, uint8_t *cmd, uint16_t cmdsize, uint8_t *parity) {
    uint8_t buf[32] = {0};
    struct Crypto1State *pcs;

    AuthData.ks2 = 0;
    AuthData.ks3 = 0;

    pcs = crypto1_create(key);
    uint32_t nt1 = crypto1_word(pcs, ad->nt_enc ^ ad->uid, 1) ^ ad->nt_enc;
    uint32_t ar = prng_successor(nt1, 64);
    uint32_t at = prng_successor(nt1, 96);

    crypto1_word(pcs, ad->nr_enc, 1);
//   uint32_t nr1 = crypto1_word(pcs, ad->nr_enc, 1) ^ ad->nr_enc;  // if needs deciphered nr
    uint32_t ar1 = crypto1_word(pcs, 0, 0) ^ ad->ar_enc;
    uint32_t at1 = crypto1_word(pcs, 0, 0) ^ ad->at_enc;

    if (!(ar == ar1 && at == at1 && NTParityChk(ad, nt1))) {
        crypto1_destroy(pcs);
        return false;
    }

    memcpy(buf, cmd, cmdsize);
    mf_crypto1_decrypt(pcs, buf, cmdsize, 0);
    crypto1_destroy(pcs);

    if (!CheckCrypto1Parity(cmd, cmdsize, buf, parity))
        return false;

    if (!check_crc(CRC_14443_A, buf, cmdsize))
        return false;

    AuthData.nt = nt1;
    AuthData.ks2 = AuthData.ar_enc ^ ar;
    AuthData.ks3 = AuthData.at_enc ^ at;
    return true;
}

bool CheckCrypto1Parity(const uint8_t *cmd_enc, uint16_t cmdsize, uint8_t *cmd, const uint8_t *parity_enc) {
    for (int i = 0; i < cmdsize - 1; i++) {
        if (oddparity8(cmd[i]) ^ (cmd[i + 1] & 0x01) ^ ((parity_enc[i / 8] >> (7 - i % 8)) & 0x01) ^ (cmd_enc[i + 1] & 0x01))
            return false;
    }
    return true;
}

// Another implementation of mfkey64 attack,  more "valid" than "probable"
//
uint64_t GetCrypto1ProbableKey(AuthData_t *ad) {
    struct Crypto1State *revstate = lfsr_recovery64(ad->ks2, ad->ks3);
    lfsr_rollback_word(revstate, 0, 0);
    lfsr_rollback_word(revstate, 0, 0);
    lfsr_rollback_word(revstate, ad->nr_enc, 1);
    lfsr_rollback_word(revstate, ad->uid ^ ad->nt, 0);
    uint64_t key = 0;
    crypto1_get_lfsr(revstate, &key);
    crypto1_destroy(revstate);
    return key;
}

// FMCOS 2.0
void annotateFMCOS20(char *exp, size_t size, uint8_t *cmd, uint16_t cmdsize) {

    if (cmdsize < 2)
        return;

    int pos = 0;
    switch (cmd[0]) {
        case 2:
        case 3:
            pos = 2;
            break;
        case 0:
            pos = 1;
            break;
        default:
            pos = 3;
            break;
    }

    if (pos >= cmdsize) {
        return;
    }
    // P1, 0xFF when the frame stops before it
    uint8_t p1 = (pos + 1 < cmdsize) ? cmd[pos + 1] : 0xFF;

    switch (cmd[pos]) {
        case FMCOS20_CMD_EXTERNAL_AUTHENTICATION:
            snprintf(exp, size, "EXT. AUTH");
            break;
        case FMCOS20_CMD_GET_CHALLENGE:
            snprintf(exp, size, "GET CHALLENGE");
            break;
        case FMCOS20_CMD_INTERNAL_AUTHENTICATION:
            snprintf(exp, size, "INT. AUTH");
            break;
        case FMCOS20_CMD_SELECT:
            snprintf(exp, size, "SELECT");
            break;
        case FMCOS20_CMD_VERIFY_PIN:
            snprintf(exp, size, "VERIFY PIN");
            break;
        case FMCOS20_CMD_READ_BINARY:
            snprintf(exp, size, "READ BINARY");
            break;
        case FMCOS20_CMD_READ_RECORD:
            snprintf(exp, size, "READ RECORD");
            break;
        case FMCOS20_CMD_UPDATE_BINARY:
            snprintf(exp, size, "UPDATE BINARY");
            break;
        case FMCOS20_CMD_UPDATE_RECORD:
            snprintf(exp, size, "UPDATE RECORD");
            break;
        case FMCOS20_CMD_APPEND_RECORD:
            snprintf(exp, size, "APPEND RECORD");
            break;
        case FMCOS20_CMD_ERASE_DF:
            snprintf(exp, size, "ERASE DF");
            break;
        case FMCOS20_CMD_WRITE_KEY:
            snprintf(exp, size, "WRITE KEY");
            break;
        case FMCOS20_CMD_CREATE_FILE:
            snprintf(exp, size, "CREATE FILE");
            break;
        case FMCOS20_CMD_CARD_BLOCK:
            snprintf(exp, size, "CARD BLOCK");
            break;
        case FMCOS20_CMD_APP_UNBLOCK:
            snprintf(exp, size, "APP UNBLOCK");
            break;
        case FMCOS20_CMD_APP_BLOCK:
            if (p1 == 0)
                snprintf(exp, size, "APP BLOCK (TEMP)");
            else if (p1 == 1)
                snprintf(exp, size, "APP BLOCK (PERM)");
            else
                snprintf(exp, size, "APP BLOCK");
            break;
        case FMCOS20_CMD_PIN_UNBLOCK:
            snprintf(exp, size, "PIN UNBLOCK");
            break;
        case FMCOS20_CMD_CHANGE_PIN:
            if (p1 == 0)
                snprintf(exp, size, "RESET PIN");
            else if (p1 == 1)
                snprintf(exp, size, "CHANGE PIN");
            break;
        case FMCOS20_CMD_INITIALIZE_TRANSACTION:
            if (p1 == 0)
                snprintf(exp, size, "INIT. TRANSACTION (CREDIT)");
            else if (p1 == 1)
                snprintf(exp, size, "INIT. TRANSACTION (PURCHASE)");
            else if (p1 == 2)
                snprintf(exp, size, "INIT. TRANSACTION (CASH WITHDRAW)");
            else if (p1 == 3)
                snprintf(exp, size, "INIT. TRANSACTION (CAPP PURCHASE)");
            else if (p1 == 4)
                snprintf(exp, size, "INIT. TRANSACTION (OVERDRAFT)");
            else if (p1 == 5)
                snprintf(exp, size, "INIT. TRANSACTION (WITHDRAW)");
            break;
        case FMCOS20_CMD_CREDIT_LOAD:
            snprintf(exp, size, "CREDIT LOAD");
            break;
        case FMCOS20_CMD_PURCHASE:
            if (p1 == 0)
                snprintf(exp, size, "PURCHASE");
            else if (p1 == 1)
                snprintf(exp, size, "CAPP PURCHASE / CASH WITHDRAW");
            else if (p1 == 3)
                snprintf(exp, size, "WITHDRAW");
            break;
        case FMCOS20_CMD_UPDATE_OVERDRAW_LIMIT:
            snprintf(exp, size, "UPDATE OVERDRAFT");
            break;
        case FMCOS20_CMD_GET_TRANSACTION_PROOF:
            snprintf(exp, size, "TRANSACTION RECORD");
            break;
        case FMCOS20_CMD_GET_BALANCE:
            snprintf(exp, size, "GET BALANCE");
            break;
        case FMCOS20_CMD_INITIALIZE_GREY_LOCK_UNLOCK:
            if (p1 == 8)
                snprintf(exp, size, "INIT. GRAY LOCK");
            else if (p1 == 9)
                snprintf(exp, size, "INIT. GRAY UNLOCK");
            break;
        case FMCOS20_CMD_GREY_LOCK_UNLOCK:
            if (p1 == 8)
                snprintf(exp, size, "GRAY LOCK");
            else if (p1 == 9)
                snprintf(exp, size, "GRAY UNLOCK");
            break;
        case FMCOS20_CMD_DEBIT_UNLOCK:
            snprintf(exp, size, "DEBIT UNLOCK");
            break;
        case FMCOS20_CMD_CALCULATE_ROM_CRC:
            snprintf(exp, size, "CALC. ROM CRC");
            break;
        case FMCOS20_CMD_GET_RESPONSE:
            snprintf(exp, size, "GET RESPONSE");
            break;
        case FMCOS20_CMD_UNBLOCK:
            snprintf(exp, size, "UNBLOCK");
            break;
        case FMCOS20_CMD_PULL:
            snprintf(exp, size, "PULL");
            break;
        case FMCOS20_CMD_CHARGE:
            snprintf(exp, size, "CHARGE");
            break;
        case FMCOS20_CMD_WRITE_EEPROM:
            snprintf(exp, size, "WRITE EEPROM");
            break;
        case FMCOS20_CMD_READ_EEPROM:
            snprintf(exp, size, "READ EEPROM");
            break;
        case FMCOS20_CMD_INITIALIZE_EEPROM:
            snprintf(exp, size, "INIT. EEPROM");
            break;
        case FMCOS20_CMD_READ_ROM:
            snprintf(exp, size, "READ ROM");
            break;
        default:
            //snprintf(exp, size, "?");
            break;
    }
}
