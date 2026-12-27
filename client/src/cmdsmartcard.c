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
// Proxmark3 RDV40 Smartcard module commands
//-----------------------------------------------------------------------------
#include "cmdsmartcard.h"
#include <ctype.h>
#include <string.h>
#include "cmdparser.h"          // command_t
#include "commonutil.h"         // ARRAYLEN
#include "iso7816/iso7816core.h"
#include "protocols.h"
#include "cmdtrace.h"
#include "proxmark3.h"
#include "comms.h"              // getfromdevice
#include "emv/emvcore.h"        // decodeTVL
#include "ui.h"
#include "util.h"
#include "fileutils.h"
#include "crc16.h"              // crc
#include "cliparser.h"          // cliparsing
#include "atrs.h"               // ATR lookup

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wswitch-enum"
#include "mbedtls/net_sockets.h"
#pragma GCC diagnostic pop

#include "mifare.h"
#include "util_posix.h"
#include "cmdhf14a.h"
#include "cmdhf14b.h"

static int CmdHelp(const char *Cmd);

static int smart_loadjson(const char *preferredName, json_t **root) {

    json_error_t error;

    if (preferredName == NULL) {
        return 1;
    }

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, ".json", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    int retval = PM3_SUCCESS;
    *root = json_load_file(path, 0, &error);
    if (!*root) {
        PrintAndLogEx(ERR, "json (%s) error on line %d: %s", path, error.line, error.text);
        retval = PM3_ESOFT;
        goto out;
    }

    if (!json_is_array(*root)) {
        PrintAndLogEx(ERR, "Invalid json (%s) format. root must be an array.", path);
        retval = PM3_ESOFT;
        goto out;
    }

    PrintAndLogEx(SUCCESS, "Loaded file (%s) OK.", path);
out:
    free(path);
    return retval;
}

static uint8_t GetATRTA1(const uint8_t *atr, size_t atrlen) {
    if (atrlen > 2) {
        uint8_t T0 = atr[1];
        if (T0 & 0x10)
            return atr[2];
    }

    return 0x11; // default value is 0x11, corresponding to fmax=5 MHz, Fi=372, Di=1.
}

static int DiArray[] = {
    0,  // b0000 RFU
    1,  // b0001
    2,
    4,
    8,
    16,
    32,  // b0110
    64,  // b0111. This was RFU in ISO/IEC 7816-3:1997 and former. Some card readers or drivers may erroneously reject cards using this value
    12,
    20,
    0,   // b1010 RFU
    0,
    0,   // ...
    0,
    0,
    0    // b1111 RFU
};

static int FiArray[] = {
    372,    // b0000 Historical note: in ISO/IEC 7816-3:1989, this was assigned to cards with internal clock
    372,    // b0001
    558,    // b0010
    744,    // b0011
    1116,   // b0100
    1488,   // b0101
    1860,   // b0110
    0,      // b0111 RFU
    0,      // b1000 RFU
    512,    // b1001
    768,    // b1010
    1024,   // b1011
    1536,   // b1100
    2048,   // b1101
    0,      // b1110 RFU
    0       // b1111 RFU
};

static float FArray[] = {
    4,    // b0000 Historical note: in ISO/IEC 7816-3:1989, this was assigned to cards with internal clock
    5,    // b0001
    6,    // b0010
    8,    // b0011
    12,   // b0100
    16,   // b0101
    20,   // b0110
    0,    // b0111 RFU
    0,    // b1000 RFU
    5,    // b1001
    7.5,  // b1010
    10,   // b1011
    15,   // b1100
    20,   // b1101
    0,    // b1110 RFU
    0     // b1111 RFU
};

static int GetATRDi(uint8_t *atr, size_t atrlen) {
    uint8_t TA1 = GetATRTA1(atr, atrlen);
    return DiArray[TA1 & 0x0F];  // The 4 low-order bits of TA1 (4th MSbit to 1st LSbit) encode Di
}

static int GetATRFi(uint8_t *atr, size_t atrlen) {
    uint8_t TA1 = GetATRTA1(atr, atrlen);
    return FiArray[TA1 >> 4];  // The 4 high-order bits of TA1 (8th MSbit to 5th LSbit) encode fmax and Fi
}

static float GetATRF(uint8_t *atr, size_t atrlen) {
    uint8_t TA1 = GetATRTA1(atr, atrlen);
    return FArray[TA1 >> 4];  // The 4 high-order bits of TA1 (8th MSbit to 5th LSbit) encode fmax and Fi
}

static void PrintATR(uint8_t *atr, size_t atrlen) {

    uint8_t T0 = atr[1];
    uint8_t K = T0 & 0x0F;
    uint8_t T1len = 0, TD1len = 0, TDilen = 0;
    bool protocol_T0_present = true;
    bool protocol_T15_present = false;

    if (T0 & 0x10) {
        PrintAndLogEx(INFO, "    - TA1 (Maximum clock frequency, proposed bit duration) [ 0x%02x ]", atr[2 + T1len]);
        T1len++;
    }

    if (T0 & 0x20) {
        PrintAndLogEx(INFO, "    - TB1 (Deprecated: VPP requirements) [ 0x%02x ]", atr[2 + T1len]);
        T1len++;
    }

    if (T0 & 0x40) {
        PrintAndLogEx(INFO, "    - TC1 (Extra delay between bytes required by card) [ 0x%02x ]", atr[2 + T1len]);
        T1len++;
    }

    if (T0 & 0x80) {
        uint8_t TD1 = atr[2 + T1len];
        PrintAndLogEx(INFO, "    - TD1 (First offered transmission protocol, presence of TA2..TD2) [ 0x%02x ] Protocol " _GREEN_("T%d"), TD1, TD1 & 0x0f);
        protocol_T0_present = false;
        if ((TD1 & 0x0f) == 0) {
            protocol_T0_present = true;
        }
        if ((TD1 & 0x0f) == 15) {
            protocol_T15_present = true;
        }

        T1len++;

        if (TD1 & 0x10) {
            PrintAndLogEx(INFO, "    - TA2 (Specific protocol and parameters to be used after the ATR) [ 0x%02x ]", atr[2 + T1len + TD1len]);
            TD1len++;
        }
        if (TD1 & 0x20) {
            PrintAndLogEx(INFO, "    - TB2 (Deprecated: VPP precise voltage requirement) [ 0x%02x ]", atr[2 + T1len + TD1len]);
            TD1len++;
        }
        if (TD1 & 0x40) {
            PrintAndLogEx(INFO, "    - TC2 (Maximum waiting time for protocol T=0) [ 0x%02x ]", atr[2 + T1len + TD1len]);
            TD1len++;
        }
        if (TD1 & 0x80) {
            uint8_t TDi = atr[2 + T1len + TD1len];
            PrintAndLogEx(INFO, "    - TD2 (A supported protocol or more global parameters, presence of TA3..TD3) [ 0x%02x ] Protocol " _GREEN_("T%d"), TDi, TDi & 0x0f);
            if ((TDi & 0x0f) == 0) {
                protocol_T0_present = true;
            }
            if ((TDi & 0x0f) == 15) {
                protocol_T15_present = true;
            }
            TD1len++;

            bool nextCycle = true;
            uint8_t vi = 3;
            while (nextCycle) {
                nextCycle = false;
                if (TDi & 0x10) {
                    PrintAndLogEx(INFO, "    - TA%d: 0x%02x", vi, atr[2 + T1len + TD1len + TDilen]);
                    TDilen++;
                }
                if (TDi & 0x20) {
                    PrintAndLogEx(INFO, "    - TB%d: 0x%02x", vi, atr[2 + T1len + TD1len + TDilen]);
                    TDilen++;
                }
                if (TDi & 0x40) {
                    PrintAndLogEx(INFO, "    - TC%d: 0x%02x", vi, atr[2 + T1len + TD1len + TDilen]);
                    TDilen++;
                }
                if (TDi & 0x80) {
                    TDi = atr[2 + T1len + TD1len + TDilen];
                    PrintAndLogEx(INFO, "    - TD%d [ 0x%02x ] Protocol T=%d", vi, TDi, TDi & 0x0f);
                    TDilen++;

                    nextCycle = true;
                    vi++;
                }
            }
        }
    }

    if (!protocol_T0_present || protocol_T15_present) { // there is CRC Check Byte TCK
        uint8_t vxor = 0;
        for (int i = 1; i < atrlen; i++)
            vxor ^= atr[i];

        if (vxor)
            PrintAndLogEx(WARNING, "Invalid check sum. Must be 0 got 0x%02X", vxor);
        else
            PrintAndLogEx(INFO, "Check sum OK.");
    }

    if (atr[0] != 0x3b)
        PrintAndLogEx(WARNING, "Not a direct convention [ 0x%02x ]", atr[0]);

    uint8_t calen = 2 + T1len + TD1len + TDilen + K;

    if (atrlen != calen && atrlen != calen + 1)  // may be CRC
        PrintAndLogEx(WARNING, "Invalid ATR length. len: %zu, T1len: %d, TD1len: %d, TDilen: %d, K: %d", atrlen, T1len, TD1len, TDilen, K);

    if (K > 0)
        PrintAndLogEx(DEBUG, "Historical bytes | len %02d | format %02x", K, atr[2 + T1len + TD1len + TDilen]);

    if (K > 1) {
        PrintAndLogEx(INFO, "    Historical bytes ( %u )", K);
        print_buffer(&atr[2 + T1len + TD1len + TDilen], K, 1);
    }
}

static int smart_wait(uint8_t *out, int maxoutlen, bool verbose) {
    int i = 4;
    uint32_t len;
    do {
        clearCommandBuffer();
        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_SMART_RAW, &resp, 1000)) {

            if (resp.status != PM3_SUCCESS) {
                if (verbose) PrintAndLogEx(WARNING, "smart card response status failed");
                return -3;
            }

            len = resp.length;
            if (len == 0) {
                if (verbose) PrintAndLogEx(WARNING, "smart card response failed");
                return -2;
            }

            if (len > maxoutlen) {
                if (verbose) PrintAndLogEx(ERR, "Response too large. Got %u, expected %d", len, maxoutlen);
                return -4;
            }

            memcpy(out, resp.data.asBytes, len);
            if (len >= 2) {
                if (verbose) {


                    if (out[len - 2] == 0x90 && out[len - 1] == 0x00)  {
                        PrintAndLogEx(SUCCESS, _GREEN_("%02X%02X") " | %s", out[len - 2], out[len - 1], GetAPDUCodeDescription(out[len - 2], out[len - 1]));
                    } else {
                        PrintAndLogEx(SUCCESS, "%02X%02X | %s", out[len - 2], out[len - 1], GetAPDUCodeDescription(out[len - 2], out[len - 1]));
                    }
                }
            } else {
                if (verbose) {
                    PrintAndLogEx(SUCCESS, " %d | %s", len, sprint_hex_inrow_ex(out,  len, 8));
                }
            }
            return len;
        }
    } while (i--);

    if (verbose) {
        PrintAndLogEx(WARNING, "smart card response timeout");
    }
    return -1;
}

// Class byte for a GET RESPONSE after 61xx / 9Fxx. No single rule works: a GSM
// SIM needs 'A0 C0' and rejects '00 C0', a HID iCLASS SE SAM is the other way
// round, and EMV fixes it at '00'. Try '00' first, then the command's own.
#define GETRESP_TRY_FIRST   0
#define GETRESP_TRY_RETRY   1

static uint8_t get_response_cla(uint8_t cla, int attempt) {
    if (attempt == GETRESP_TRY_FIRST) {
        // class '00', keeping only the logical channel bits
        return (uint8_t)(cla & 0x03);
    }
    return cla;
}

// 6D00 / 6E00: the card did not recognise the instruction or the class.
static bool getresp_class_rejected(const uint8_t *sw, int len) {
    if (len < 2) {
        return false;
    }
    return ((sw[len - 2] == 0x6D) || (sw[len - 2] == 0x6E));
}

// cla   - class byte of the command whose response we are fetching.
// proto - SC_RAW, SC_RAW_T0 or SC_RAW_T1, the protocol the GET RESPONSE must
//         go out on.  It has to match the command that produced the 61xx/9Fxx:
//         a bare APDU pushed onto a T=1 link is not a block and the card will
//         not answer it.
static int smart_responseEx(uint8_t *out, int maxoutlen, bool verbose, uint8_t cla, smartcard_command_t proto) {

    int datalen = smart_wait(out, maxoutlen, verbose);
    int totallen = datalen;
    bool needGetData = false;

    if (datalen < 2) {
        goto out;
    }

    if (out[datalen - 2] == 0x61 || out[datalen - 2] == 0x9F) {
        needGetData = true;
    }

    if (needGetData) {
        // Don't discard data we already received except the SW code.
        // If we only received 1 byte, this is the echo of INS, we discard it.
        totallen -= 2;
        if (totallen == 1) {
            totallen = 0;
        }
        int ofs = totallen;
        maxoutlen -= totallen;
        PrintAndLogEx(DEBUG, "Keeping data (%d bytes): %s", ofs, sprint_hex(out, ofs));

        int len = out[datalen - 1];
        if (len == 0 || len > MAX_APDU_SIZE) {
            // Cap the data length or the smartcard may send us a buffer we can't handle
            len = MAX_APDU_SIZE;
        }
        if (maxoutlen < len) {
            // We don't have enough buffer to hold the next part
            goto out;
        }

        if (verbose) PrintAndLogEx(INFO, "Requesting " _YELLOW_("0x%02X") " bytes response", len);

        // '00' first, then the command's own class if the card rejects it
        for (int attempt = GETRESP_TRY_FIRST; attempt <= GETRESP_TRY_RETRY; attempt++) {

            uint8_t cmd_getresp[] = {
                get_response_cla(cla, attempt), ISO7816_GET_RESPONSE, 0x00, 0x00, len
            };

            if (attempt == GETRESP_TRY_RETRY) {
                if (cmd_getresp[0] == get_response_cla(cla, GETRESP_TRY_FIRST)) {
                    break;              // the retry would send the same thing
                }
                if (verbose) {
                    PrintAndLogEx(INFO, "GetResponse refused, retrying with CLA %02X", cmd_getresp[0]);
                }
            }

            smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + sizeof(cmd_getresp));
            if (payload == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                goto out;
            }
            payload->flags = proto | SC_LOG;
            payload->len = sizeof(cmd_getresp);
            payload->wait_delay = 0;
            memcpy(payload->data, cmd_getresp, sizeof(cmd_getresp));

            clearCommandBuffer();
            SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + sizeof(cmd_getresp));
            free(payload);

            datalen = smart_wait(&out[ofs], maxoutlen, verbose);

            if (getresp_class_rejected(&out[ofs], datalen) == false) {
                break;
            }
        }

        if (datalen < 2) {
            goto out;
        }

        // Two valid shapes: len+2 is data plus SW, which SEND_T0 gives since
        // the module strips the procedure byte; len+2+1 still has it in front,
        // as the raw pass through leaves it.
        if (datalen == len + 2) {
            totallen += datalen;
        } else {
            // data with ACK
            if (datalen == len + 2 + 1) { // 2 - response, 1 - ACK
                if (out[ofs] != ISO7816_GET_RESPONSE) {
                    if (verbose) {
                        PrintAndLogEx(ERR, "GetResponse ACK error. len 0x%x | data[0] %02X", len, out[0]);
                    }
                    datalen = 0;
                    goto out;
                }

                datalen--;
                memmove(&out[ofs], &out[ofs + 1], datalen);
                totallen += datalen;
            } else {
                // wrong length
                if (verbose) {
                    // datalen - 3 goes negative when the card answered with a
                    // bare status word, and printing that as %02X rendered it
                    // as 0xFFFFFFFF.  Report what actually arrived instead.
                    PrintAndLogEx(WARNING, "GetResponse wrong length. Expected 0x%02X data bytes, got %d byte(s)", len, datalen);
                }
            }
        }
    }

out:
    return totallen;
}

static int smart_response(uint8_t *out, int maxoutlen, uint8_t cla, smartcard_command_t proto) {
    return smart_responseEx(out, maxoutlen, true, cla, proto);
}

static int CmdSmartRaw(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart raw",
                  "Sends raw bytes to card",
                  "smart raw --t0 -s -d 00a404000e315041592e5359532e4444463031   -> `1PAY.SYS.DDF01` PPSE directory with get ATR\n"
                  "smart raw --t0 -d 00a404000e325041592e5359532e4444463031      -> `2PAY.SYS.DDF01` PPSE directory\n"
                  "smart raw --t0 -t -d 00a4040007a0000000041010                 -> Mastercard\n"
                  "smart raw --t0 -t -d 00a4040007a0000000031010                 -> Visa\n"
                  "smart raw --t1 -s -d 00a404000e325041592e5359532e444446303100 -> PPSE over T=1\n"
                  "                                                                      (T=1 carries the whole APDU, so case 4 needs its Le)"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("r", NULL, "do not read response"),
        arg_lit0("a", NULL, "active smartcard without select (reset sc module)"),
        arg_lit0("s", NULL, "active smartcard with select (get ATR)"),
        arg_lit0("t", "tlv", "executes TLV decoder if it possible"),
        arg_lit0(NULL, "t0", "use protocol T=0"),
        arg_lit0(NULL, "t1", "use protocol T=1 (needs SIM module fw v4.51+)"),
        arg_int0(NULL, "timeout", "<ms>", "Timeout in MS waiting for SIM to respond. (def 337ms)"),
        arg_str1("d", "data", "<hex>", "bytes to send"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool reply = (arg_get_lit(ctx, 1) == false);
    bool active = arg_get_lit(ctx, 2);
    bool active_select = arg_get_lit(ctx, 3);
    bool decode_tlv = arg_get_lit(ctx, 4);
    bool use_t0 = arg_get_lit(ctx, 5);
    bool use_t1 = arg_get_lit(ctx, 6);
    int timeout = arg_get_int_def(ctx, 7, -1);

    int dlen = 0;
    uint8_t data[PM3_CMD_DATA_SIZE] = {0x00};
    int res = CLIParamHexToBuf(arg_get_str(ctx, 8), data, sizeof(data), &dlen);
    CLIParserFree(ctx);

    if (res) {
        PrintAndLogEx(FAILED, "Error parsing bytes");
        return PM3_EINVARG;
    }

    if (use_t0 && use_t1) {
        PrintAndLogEx(FAILED, "Choose either --t0 or --t1, not both");
        return PM3_EINVARG;
    }

    smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + dlen);
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    payload->len = dlen;
    memcpy(payload->data, data, dlen);

    payload->flags = SC_LOG;
    if (active || active_select) {

        payload->flags |= (SC_CONNECT | SC_CLEARLOG);
        if (active_select)
            payload->flags |= SC_SELECT;
    }

    payload->wait_delay = 0;
    if (timeout > -1) {
        payload->flags |= SC_WAIT;
        payload->wait_delay = timeout;
    }
    PrintAndLogEx(DEBUG, "SIM Card timeout... %u ms", payload->wait_delay);

    // The protocol the exchange runs on.  It is reused for any GET RESPONSE the
    // answer turns out to need, so the follow-up cannot end up on a different
    // one than the command it belongs to.
    smartcard_command_t proto = SC_RAW;
    if (use_t1) {
        proto = SC_RAW_T1;
    } else if (use_t0) {
        proto = SC_RAW_T0;
    }

    if (dlen > 0) {
        payload->flags |= proto;
    }

    uint8_t *buf = calloc(PM3_CMD_DATA_SIZE, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(payload);
        return PM3_EMALLOC;
    }

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + dlen);

    if (reply == false) {
        goto out;
    }

    // reading response from smart card
    int len = smart_response(buf, PM3_CMD_DATA_SIZE, (dlen > 0) ? data[0] : 0x00, proto);
    if (len < 0) {
        free(payload);
        free(buf);
        return PM3_ESOFT;
    }

    // 6Cxx says "wrong Le, use xx".  Test the status word where it actually
    // lives: buf[0] is only the SW when the answer is a bare status word, and
    // on a zero length answer it is whatever the previous exchange left behind.
    if (len >= 2 && dlen > 4 && buf[len - 2] == 0x6C) {

        // request more bytes to download
        data[4] = buf[len - 1];
        memcpy(payload->data, data, dlen);
        clearCommandBuffer();
        SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + dlen);

        len = smart_response(buf, PM3_CMD_DATA_SIZE, data[0], proto);

        data[4] = 0;
    }

    if (decode_tlv && len > 4) {
        TLVPrintFromBuffer(buf, len - 2);
    } else {
        if (len > 2) {
            PrintAndLogEx(INFO, "Response data:");
            PrintAndLogEx(INFO, " # | bytes                                           | ascii");
            PrintAndLogEx(INFO, "---+-------------------------------------------------+-----------------");
            print_hex_break(buf, len, 16);
        }
    }
    PrintAndLogEx(NORMAL, "");
out:
    free(payload);
    free(buf);
    return PM3_SUCCESS;
}

static int CmdSmartUpgrade(const char *Cmd) {
    PrintAndLogEx(INFO, "--------------------------------------------------------------------");
    PrintAndLogEx(WARNING, _RED_("WARNING") " - sim module firmware upgrade");
    PrintAndLogEx(WARNING, _RED_("A dangerous command, do wrong and you could brick the sim module"));
    PrintAndLogEx(INFO, "--------------------------------------------------------------------");
    PrintAndLogEx(NORMAL, "");

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart upgrade",
                  "Upgrade RDV4 sim module firmware",
                  "smart upgrade -f sim024.bin"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "Specify firmware file name"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    CLIParserFree(ctx);

    char *bin_extension = filename;
    char *dot_position = NULL;
    while ((dot_position = strchr(bin_extension, '.')) != NULL) {
        bin_extension = dot_position + 1;
    }

    // generate filename for the related SHA512 hash file
    char sha512filename[FILE_PATH_SIZE] = {'\0'};
    if (!strcmp(bin_extension, "BIN") || !strcmp(bin_extension, "bin")) {
        memcpy(sha512filename, filename, strlen(filename) - strlen("bin"));
        strcat(sha512filename, "sha512.txt");
    } else {
        PrintAndLogEx(FAILED, "Filename extension of firmware upgrade file must be .BIN");
        return PM3_ESOFT;
    }

    PrintAndLogEx(INFO, "firmware file       " _YELLOW_("%s"), filename);

    // load firmware file
    size_t firmware_size = 0;
    uint8_t *firmware = NULL;
    if (loadFile_safe(filename, "", (void **)&firmware, &firmware_size) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Firmware file " _YELLOW_("%s") " not found or locked.", filename);
        return PM3_EFILE;
    }

    int res = checkFileSHA512(sha512filename, firmware, firmware_size);
    if (res != PM3_SUCCESS) {
        free(firmware);
        return res;
    }

    PrintAndLogEx(INFO, _GREEN_("Don\'t turn off your PM3!"));
    PrintAndLogEx(SUCCESS, "Sim module firmware uploading to PM3...");

    PacketResponseNG resp;

    //Send to device
    uint32_t index = 0;
    uint32_t bytes_sent = 0;
    uint32_t bytes_remaining = firmware_size;

    while (bytes_remaining > 0) {

        smart_card_upload_t upload;

        uint32_t bytes_in_packet = MIN(sizeof(upload.data), bytes_remaining);

        upload.idx = index + bytes_sent;
        upload.bytes_in_packet = bytes_in_packet;
        memcpy(upload.data, firmware + bytes_sent, bytes_in_packet);

        uint8_t a = 0, b = 0;
        compute_crc(CRC_14443_A, upload.data, bytes_in_packet, &a, &b);
        upload.crc = (a << 8 | b);

        clearCommandBuffer();
        SendCommandNG(CMD_SMART_UPLOAD, (uint8_t *)&upload, sizeof(upload));
        if (WaitForResponseTimeout(CMD_SMART_UPLOAD, &resp, 2000) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            free(firmware);
            return PM3_ETIMEOUT;
        }

        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "uploading to device failed");
            free(firmware);
            return resp.status;
        }
        bytes_remaining -= bytes_in_packet;
        bytes_sent += bytes_in_packet;
        PrintAndLogEx(INPLACE, "%d bytes sent", bytes_sent);
    }
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Sim module firmware updating...");

    // trigger the firmware upgrade
    clearCommandBuffer();
    smart_card_upgrade_t payload;
    payload.fw_size = firmware_size;

    uint8_t a = 0, b = 0;
    compute_crc(CRC_14443_A, firmware, firmware_size, &a, &b);
    payload.crc = (a << 8 | b);

    free(firmware);
    SendCommandNG(CMD_SMART_UPGRADE, (uint8_t *)&payload, sizeof(payload));
    if (WaitForResponseTimeout(CMD_SMART_UPGRADE, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Sim module firmware upgrade " _GREEN_("successful"));
        PrintAndLogEx(HINT, "Hint: Run `" _YELLOW_("hw status") "` to validate the fw version ");
    } else {
        PrintAndLogEx(FAILED, "Sim module firmware upgrade " _RED_("failed"));
    }
    return PM3_SUCCESS;
}

static int CmdSmartInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart info",
                  "Extract more detailed information from smart card.",
                  "smart info -v"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_ATR, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_ATR, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "smart card timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "no ATR - check the card is present and seated");
        if (verbose) {
            PrintAndLogEx(INFO, "module returned status %d", resp.status);
        }
        return PM3_ESOFT;
    }

    smart_card_atr_t card;
    memcpy(&card, (smart_card_atr_t *)resp.data.asBytes, sizeof(smart_card_atr_t));

    // print header
    PrintAndLogEx(INFO, "--- " _CYAN_("Smartcard Information") " ---------");
    PrintAndLogEx(INFO, "ISO7816-3 ATR... %s", sprint_hex(card.atr, card.atr_len));
    // convert bytes to str.
    char *hexstr = calloc((card.atr_len << 1) + 1, sizeof(uint8_t));
    if (hexstr == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    hex_to_buffer((uint8_t *)hexstr, card.atr, card.atr_len, (card.atr_len << 1), 0, 0, true);
    PrintAndLogEx(INFO, "Fingerprint..... %s", getAtrInfo(hexstr));
    free(hexstr);

    // print ATR
    PrintAndLogEx(INFO, "ATR");
    PrintATR(card.atr, card.atr_len);

    // print D/F (brom byte TA1 or defaults)
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "D/F (TA1)");
    int Di = GetATRDi(card.atr, card.atr_len);
    int Fi = GetATRFi(card.atr, card.atr_len);
    float F = GetATRF(card.atr, card.atr_len);
    if (GetATRTA1(card.atr, card.atr_len) == 0x11)
        PrintAndLogEx(INFO, "Using default values...");

    PrintAndLogEx(INFO, "\t- Di %d", Di);
    PrintAndLogEx(INFO, "\t- Fi %d", Fi);
    PrintAndLogEx(INFO, "\t- F  %.1f MHz", F);

    if (Di && Fi) {
        PrintAndLogEx(INFO, "\t- Cycles/ETU %d", Fi / Di);
        PrintAndLogEx(INFO, "\t- %.1f bits/sec at 4 MHz", (float)4000000 / (Fi / Di));
        PrintAndLogEx(INFO, "\t- %.1f bits/sec at Fmax (%.1fMHz)", (F * 1000000) / (Fi / Di), F);
    } else {
        PrintAndLogEx(WARNING, "\t- Di or Fi is RFU.");
    };

    return PM3_SUCCESS;
}

static int CmdSmartReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart reader",
                  "Act as a smart card reader.",
                  "smart reader"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_ATR, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_ATR, &resp, 2500) == false) {
        if (verbose) {
            PrintAndLogEx(WARNING, "smart card select failed");
        }
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        if (verbose) {
            PrintAndLogEx(WARNING, "smart card select failed");
        }
        return PM3_ESOFT;
    }
    smart_card_atr_t *card = (smart_card_atr_t *)resp.data.asBytes;
    PrintAndLogEx(INFO, "ISO7816-3 ATR... %s", sprint_hex(card->atr, card->atr_len));

    // convert bytes to str.
    char *hexstr = calloc((card->atr_len << 1) + 1, sizeof(uint8_t));
    if (hexstr == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    hex_to_buffer((uint8_t *)hexstr, card->atr, card->atr_len, (card->atr_len << 1), 0, 0, true);
    PrintAndLogEx(INFO, "Fingerprint..... %s", getAtrInfo(hexstr));
    free(hexstr);
    return PM3_SUCCESS;
}

// ISO/IEC 7816-3 tables 7 and 8, so the negotiated rate can be printed back.
static const uint16_t pps_fi_table[16] = {
    372,  372,  558,  744, 1116, 1488, 1860,    0,
    0,  512,  768, 1024, 1536, 2048,    0,    0
};
static const uint8_t pps_di_table[16] = {
    0,    1,    2,    4,    8,   16,   32,   64,
    12,   20,    0,    0,    0,    0,    0,    0
};

static int CmdSmartPPS(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart pps",
                  "Run an ISO 7816-3 protocol and parameter selection exchange.\n""\n"
                  "With neither --t0 nor --t1 the card keeps the protocol its ATR\n"
                  "says it runs, so --ta1 on its own changes the rate and nothing else.\n"
                  "The card is reset and its ATR read first, because PPS is only\n"
                  "legal in the window straight after the ATR.\n"
                  "\n"
                  "Note `smart raw --t1` already switches a card to T=1 by itself when\n"
                  "the ATR offers it; this is for negotiating Fi/Di explicitly.\n"
                  "Needs SIM module firmware v4.51 or newer.\n"
                  "\n"
                  "A negotiated rate is remembered against this card's ATR and put\n"
                  "back after every later ATR, so it survives resets and reconnects.\n"
                  "A different card drops it, and `--ta1 11` forgets it.\n"
                  "\n"
                  "A protocol change is not remembered: it applies until the next\n"
                  "reset only, so it cannot silently break commands that build for\n"
                  "the other protocol.",
                  "smart pps --ta1 93           -> rate only, framing left alone\n"
                  "smart pps --ta1 11           -> back to the default rate\n"
                  "smart pps --t1               -> select T=1\n"
                  "smart pps --t0               -> select T=0\n"
                  "smart pps --t1 --ta1 96      -> select T=1 and F=512 / D=32"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "t0", "select protocol T=0"),
        arg_lit0(NULL, "t1", "select protocol T=1"),
        arg_str0(NULL, "ta1", "<hex>", "also negotiate this TA1 (FI << 4 | DI)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool use_t0 = arg_get_lit(ctx, 1);
    bool use_t1 = arg_get_lit(ctx, 2);

    int ta1len = 0;
    uint8_t ta1[1] = {0};
    int res = CLIParamHexToBuf(arg_get_str(ctx, 3), ta1, sizeof(ta1), &ta1len);
    CLIParserFree(ctx);

    if (res) {
        PrintAndLogEx(FAILED, "Error parsing TA1");
        return PM3_EINVARG;
    }

    if (use_t0 && use_t1) {
        PrintAndLogEx(FAILED, "Choose either --t0 or --t1, not both");
        return PM3_EINVARG;
    }

    smart_card_pps_t payload = {
        // Neither flag: negotiate the rate and leave the framing alone. The
        // device resolves this to whatever the card's ATR says it runs.
        .protocol = use_t0 ? 0 : (use_t1 ? 1 : SC_PPS_PROTO_CARD_DEFAULT),
        .ta1 = (ta1len > 0) ? ta1[0] : 0x11,
        .use_ta1 = (ta1len > 0) ? 1 : 0,
    };

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_PPS, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_PPS, &resp, 4000) == false) {
        PrintAndLogEx(WARNING, "smart card timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS || resp.length < 3) {
        PrintAndLogEx(FAILED, "PPS exchange failed");
        return PM3_ESOFT;
    }

    const uint8_t *r = resp.data.asBytes;
    bool ok = (r[0] != 0);
    uint8_t proto = r[1];
    uint8_t got_ta1 = r[2];

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("PPS") " ---------------------------");
    PrintAndLogEx(INFO, "Result.......... %s", ok ? _GREEN_("accepted") : _RED_("refused"));
    PrintAndLogEx(INFO, "Protocol........ T=%u", proto);
    PrintAndLogEx(INFO, "TA1............. 0x%02X", got_ta1);

    uint16_t fi = pps_fi_table[(got_ta1 >> 4) & 0x0F];
    uint8_t di = pps_di_table[got_ta1 & 0x0F];
    if (fi && di) {
        PrintAndLogEx(INFO, "  Fi / Di....... %u / %u", fi, di);
        PrintAndLogEx(INFO, "  Cycles/ETU.... %u", fi / di);
        PrintAndLogEx(INFO, "  bits/sec ..... %u at 4 MHz", 4000000U / (fi / di));
    } else {
        PrintAndLogEx(INFO, "  Fi / Di....... " _YELLOW_("RFU"));
    }
    PrintAndLogEx(NORMAL, "");

    if (ok == false) {
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static int CmdSmartSetClock(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart setclock",
                  "Set clock speed for smart card interface.",
                  "smart setclock --4mhz\n"
                  "smart setclock --16mhz"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "16mhz", "16 MHz clock speed"),
        arg_lit0(NULL, "8mhz", "8 MHz clock speed"),
        arg_lit0(NULL, "4mhz", "4 MHz clock speed"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    bool c16 = arg_get_lit(ctx, 1);
    bool c8 = arg_get_lit(ctx, 2);
    bool c4 = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if ((c16 + c8 + c4) > 1) {
        PrintAndLogEx(WARNING, "Only one clock speed can be used at a time");
        return PM3_EINVARG;
    }

    smart_card_setclock_t payload;

    if (c16)
        payload.new_clk = 0;
    else if (c8)
        payload.new_clk = 1;
    else if (c4)
        payload.new_clk = 2;

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_SETCLOCK, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_SETCLOCK, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "smart card select failed");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "smart card set clock failed");
        return PM3_ESOFT;
    }

    switch (payload.new_clk) {
        case 0:
            PrintAndLogEx(SUCCESS, "Clock changed to " _GREEN_("16") " MHz giving " _GREEN_("10800") " baudrate");
            break;
        case 1:
            PrintAndLogEx(SUCCESS, "Clock changed to " _GREEN_("8") " MHz giving " _GREEN_("21600") " baudrate");
            break;
        case 2:
            PrintAndLogEx(SUCCESS, "Clock changed to " _GREEN_("4") " MHz giving " _GREEN_("86400") " baudrate");
            break;
        default:
            break;
    }
    return PM3_SUCCESS;
}

static int CmdSmartList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "smart", "7816");
}

static void smart_brute_prim(void) {

    uint8_t *buf = calloc(PM3_CMD_DATA_SIZE, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return;
    }

    uint8_t get_card_data[] = {
        0x80, 0xCA, 0x9F, 0x13, 0x00,
        0x80, 0xCA, 0x9F, 0x17, 0x00,
        0x80, 0xCA, 0x9F, 0x36, 0x00,
        0x80, 0xCA, 0x9F, 0x4f, 0x00
    };

    PrintAndLogEx(INFO, "Reading primitives");

    for (int i = 0; i < ARRAYLEN(get_card_data); i += 5) {

        smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + 5);
        if (payload == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            free(buf);
            return;
        }
        payload->flags = SC_RAW_T0;
        payload->len = 5;
        payload->wait_delay = 0;
        memcpy(payload->data, get_card_data + i, 5);

        clearCommandBuffer();
        SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + 5);
        free(payload);

        int len = smart_responseEx(buf, PM3_CMD_DATA_SIZE, false, get_card_data[i], SC_RAW);
        if (len > 2) {
            PrintAndLogEx(SUCCESS, "\tHEX  %d |: %s", len, sprint_hex(buf, len));
        }
    }
    free(buf);
}

static int smart_brute_sfi(bool decodeTLV) {

    uint8_t *buf = calloc(PM3_CMD_DATA_SIZE, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return 1;
    }

    int len;
    // READ RECORD
    uint8_t READ_RECORD[] = {0x00, 0xB2, 0x00, 0x00, 0x00};
    PrintAndLogEx(INFO, "Start SFI brute forcing");

    for (uint8_t sfi = 1; sfi <= 31; sfi++) {

        PrintAndLogEx(NORMAL, "." NOLF);

        for (uint16_t rec = 1; rec <= 255; rec++) {

            if (kbd_enter_pressed()) {
                PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
                free(buf);
                return 1;
            }

            READ_RECORD[2] = rec;
            READ_RECORD[3] = (sfi << 3) | 4;

            smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) +  sizeof(READ_RECORD));
            if (payload == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                free(buf);
                return 1;
            }
            payload->flags = SC_RAW_T0;
            payload->len = sizeof(READ_RECORD);
            payload->wait_delay = 0;
            memcpy(payload->data, READ_RECORD, sizeof(READ_RECORD));

            clearCommandBuffer();
            SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) +  sizeof(READ_RECORD));

            len = smart_responseEx(buf, PM3_CMD_DATA_SIZE, false, READ_RECORD[0], SC_RAW);

            if (len >= 2 && buf[len - 2] == 0x6C) {
                READ_RECORD[4] = buf[len - 1];

                memcpy(payload->data, READ_RECORD, sizeof(READ_RECORD));
                clearCommandBuffer();
                SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) +  sizeof(READ_RECORD));
                len = smart_responseEx(buf, PM3_CMD_DATA_SIZE, false, READ_RECORD[0], SC_RAW);

                READ_RECORD[4] = 0;
            }

            free(payload);

            if (len > 4) {

                PrintAndLogEx(SUCCESS, "\n\t file %02d, record %02d found", sfi, rec);

                uint8_t modifier = (buf[0] == 0xC0) ? 1 : 0;

                if (decodeTLV) {
                    if (!TLVPrintFromBuffer(buf + modifier, len - 2 - modifier)) {
                        PrintAndLogEx(SUCCESS, "\tHEX: %s", sprint_hex(buf, len));
                    }
                }
            }
            memset(buf, 0x00, PM3_CMD_DATA_SIZE);
        }
    }
    free(buf);
    return 0;
}

static void smart_brute_options(bool decodeTLV) {

    uint8_t *buf = calloc(PM3_CMD_DATA_SIZE, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return;
    }

    // Get processing options command
    uint8_t GET_PROCESSING_OPTIONS[] = {0x80, 0xA8, 0x00, 0x00, 0x02, 0x83, 0x00, 0x00};

    smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + sizeof(GET_PROCESSING_OPTIONS));
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(buf);
        return;
    }
    payload->flags = SC_RAW_T0;
    payload->len = sizeof(GET_PROCESSING_OPTIONS);
    memcpy(payload->data, GET_PROCESSING_OPTIONS, sizeof(GET_PROCESSING_OPTIONS));

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + sizeof(GET_PROCESSING_OPTIONS));
    free(payload);

    int len = smart_responseEx(buf, PM3_CMD_DATA_SIZE, false, GET_PROCESSING_OPTIONS[0], SC_RAW);
    if (len > 4) {
        PrintAndLogEx(SUCCESS, "Got processing options");
        if (decodeTLV) {
            TLVPrintFromBuffer(buf, len - 2);
        }
    } else {
        PrintAndLogEx(FAILED, "Getting processing options failed");
    }

    free(buf);
}

static int CmdSmartBruteforceSFI(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart brute",
                  "Tries to bruteforce SFI, using a known list of AID's",
                  "smart brute -t"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("t", "tlv", "executes TLV decoder if it possible"),
//        arg_lit0("0", NULL, "use protocol T=0"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool decode_tlv = arg_get_lit(ctx, 1);
//    bool use_t0 = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    const char *SELECT = "00a40400%02zu%s";

//  uint8_t GENERATE_AC[] = {0x80, 0xAE};
//  uint8_t GET_CHALLENGE[] = {0x00, 0x84, 0x00};
//  uint8_t GET_DATA[] = {0x80, 0xCA, 0x00, 0x00, 0x00};
//  uint8_t SELECT[] = {0x00, 0xA4, 0x04, 0x00};
//  uint8_t UNBLOCK_PIN[] = {0x84, 0x24, 0x00, 0x00, 0x00};
//  uint8_t VERIFY[] = {0x00, 0x20, 0x00, 0x80};

    PrintAndLogEx(INFO, "Importing AID list");
    json_t *root = NULL;
    smart_loadjson("aidlist", &root);

    uint8_t *buf = calloc(PM3_CMD_DATA_SIZE, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    PrintAndLogEx(INFO, "Selecting card");
    if (!smart_select(false, NULL)) {
        free(buf);
        return PM3_ESOFT;
    }

    char *caid = NULL;

    for (int i = 0; i < json_array_size(root); i++) {

        PrintAndLogEx(NORMAL, "+" NOLF);

        if (caid)
            free(caid);

        json_t *data, *jaid;

        data = json_array_get(root, i);
        if (json_is_object(data) == false) {
            PrintAndLogEx(ERR, "\ndata %d is not an object\n", i + 1);
            json_decref(root);
            free(buf);
            return PM3_ESOFT;
        }

        jaid = json_object_get(data, "AID");
        if (json_is_string(jaid) == false) {
            PrintAndLogEx(ERR, "\nAID data [%d] is not a string", i + 1);
            json_decref(root);
            free(buf);
            return PM3_ESOFT;
        }

        const char *aid = json_string_value(jaid);
        if (aid == false) {
            continue;
        }

        size_t aidlen = strlen(aid);
        caid = calloc(8 + 2 + aidlen + 1, sizeof(uint8_t));
        if (caid == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            json_decref(root);
            free(buf);
            return PM3_EMALLOC;
        }
        snprintf(caid, 8 + 2 + aidlen + 1, SELECT, aidlen >> 1, aid);

        int hexlen = 0;
        uint8_t cmddata[PM3_CMD_DATA_SIZE];
        int res = param_gethex_to_eol(caid, 0, cmddata, sizeof(cmddata), &hexlen);
        if (res) {
            continue;
        }

        smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + hexlen);
        if (payload == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            json_decref(root);
            free(buf);
            free(caid);
            return PM3_EMALLOC;
        }

        payload->flags = SC_RAW_T0;
        payload->len = hexlen;
        payload->wait_delay = 0;
        memcpy(payload->data, cmddata, hexlen);
        clearCommandBuffer();
        SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + hexlen);
        free(payload);

        int len = smart_responseEx(buf, PM3_CMD_DATA_SIZE, false, (hexlen > 0) ? cmddata[0] : 0x00, SC_RAW);
        if (len < 3) {
            continue;
        }

        json_t *jvendor, *jname;
        jvendor = json_object_get(data, "Vendor");
        if (json_is_string(jvendor) == false) {
            PrintAndLogEx(ERR, "Vendor data [%d] is not a string", i + 1);
            continue;
        }

        const char *vendor = json_string_value(jvendor);
        if (vendor == NULL) {
            continue;
        }

        jname = json_object_get(data, "Name");
        if (json_is_string(jname) == false) {
            PrintAndLogEx(ERR, "Name data [%d] is not a string", i + 1);
            continue;
        }

        const char *name = json_string_value(jname);
        if (name == NULL) {
            continue;
        }

        PrintAndLogEx(SUCCESS, "\nAID %s | %s | %s", aid, vendor, name);

        smart_brute_options(decode_tlv);

        smart_brute_prim();

        smart_brute_sfi(decode_tlv);

        PrintAndLogEx(SUCCESS, "\nSFI brute force done\n");
    }

    if (caid) {
        free(caid);
    }

    free(buf);
    json_decref(root);

    PrintAndLogEx(SUCCESS, "\nSearch completed.");
    return PM3_SUCCESS;
}

// 2 byte length + up to 0xFFFF payload
#define VPCD_FRAME_SIZE (2 + 0xFFFF)
#define VPCD_CTRL_ATR    0x04
#define VPCD_PRESENCE_MS 300
#define VPCD_R_NAK       0xB2

// read exactly len bytes from the vpcd socket
static int vpcd_recv(mbedtls_net_context *ctx, uint8_t *buf, int len) {
    int got = 0;
    while (got < len) {
        int res = mbedtls_net_recv_timeout(ctx, buf + got, len - got, 1000);
        if (res == MBEDTLS_ERR_SSL_WANT_READ) {
            continue;
        }

        if (res <= 0) {
            return res;
        }
        got += res;
    }
    return got;
}

// VID / PID the reader enumerates with when none is given
#define SMART_CCID_VID          0x9AC4
#define SMART_CCID_PID_BASE     0x4C00

static bool smart_ccid_name_ok(const char *s) {
    for (; *s; s++) {
        if ((*s < 0x20) || (*s > 0x7E)) {
            return false;
        }
    }
    return true;
}

static int CmdSmartCCID(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart ccid",
                  "Re-enumerate the Proxmark3 as a USB CCID smart card reader. The card in the\n"
                  "SIM slot is the card in slot 0, so PC/SC applications talk to it directly.\n"
                  "The client loses the device. Press the button to bring it back, then\n"
                  "`smart list` shows the exchanges.\n"
                  "\n"
                  "PC/SC names the reader after the manufacturer and product strings.\n"
                  "Without --pid one is derived from them, so a renamed reader enumerates\n"
                  "as a new device instead of showing a name the OS cached.\n"
                  "\n"
                  "Windows binds any CCID device. On Linux and macOS the CCID driver\n"
                  "(libccid) only binds VID:PIDs listed in its Info.plist, so add this\n"
                  "reader's VID:PID there and restart pcscd.\n"
                  "\n"
                  "By default the card is treated as a HID SAM: T=1 profile and a warm-up\n"
                  "on power on, and Grace commands restored after Windows' usbccid driver\n"
                  "rewrites them. --generic serves any contact card as it is.",
                  "smart ccid\n"
                  "smart ccid -m ACS -p \"ACR39U ICC Reader\"   -> named like an ACR39U\n"
                  "smart ccid --generic                       -> any contact card\n"
                  "./pm3 -c \"smart ccid -m ACS -p 'ACR39U ICC Reader'\""
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("m", "manuf", "<str>", "manufacturer string (def: Proxmark3)"),
        arg_str0("p", "product", "<str>", "product string (def: SAM Reader)"),
        arg_str0(NULL, "vid", "<hex>", "USB vendor id, 2 bytes (def: 9AC4)"),
        arg_str0(NULL, "pid", "<hex>", "USB product id, 2 bytes (def: derived from the names)"),
        arg_lit0(NULL, "generic", "plain contact card, no SAM handling"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    smart_card_ccid_t payload;
    memset(&payload, 0, sizeof(payload));

    int mlen = 0, plen = 0;
    int res = CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)payload.manufacturer, sizeof(payload.manufacturer), &mlen);
    res |= CLIParamStrToBuf(arg_get_str(ctx, 2), (uint8_t *)payload.product, sizeof(payload.product), &plen);

    uint32_t vid = 0, pid = 0;
    int vres = arg_get_u32_hexstr_def_nlen(ctx, 3, SMART_CCID_VID, &vid, 2, true);
    int pres = arg_get_u32_hexstr_def_nlen(ctx, 4, 0, &pid, 2, true);
    bool generic = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (res) {
        return PM3_EINVARG;
    }

    if ((vres == 0) || (vres == 2) || (pres == 0) || (pres == 2)) {
        PrintAndLogEx(FAILED, "VID and PID take 2 hex bytes");
        return PM3_EINVARG;
    }

    if (mlen == 0) {
        strcpy(payload.manufacturer, "Proxmark3");
    }
    if (plen == 0) {
        strcpy(payload.product, "SAM Reader");
    }

    if ((smart_ccid_name_ok(payload.manufacturer) == false) || (smart_ccid_name_ok(payload.product) == false)) {
        PrintAndLogEx(FAILED, "Names take printable ASCII only");
        return PM3_EINVARG;
    }

    if (vid == 0) {
        PrintAndLogEx(FAILED, "VID can't be 0000");
        return PM3_EINVARG;
    }

    if (pres == 3) {
        uint8_t names[2 * SC_CCID_NAME_MAX];
        size_t mn = strlen(payload.manufacturer) + 1;   // the NUL separates the two
        size_t pn = strlen(payload.product);
        memcpy(names, payload.manufacturer, mn);
        memcpy(names + mn, payload.product, pn);
        pid = SMART_CCID_PID_BASE | (crc16_xmodem(names, mn + pn) & 0xFF);
    }

    payload.vid = (uint16_t)vid;
    payload.pid = (uint16_t)pid;
    payload.flags = generic ? 0 : SC_CCID_FLAG_SAM;

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_CCID, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_CCID, &resp, 2000) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Device refused to switch ( " _RED_("%d") " )", resp.status);
        return resp.status;
    }

    PrintAndLogEx(SUCCESS, "Proxmark3 is now a CCID reader: " _GREEN_("%s %s") " ( %04X:%04X )",
                  payload.manufacturer, payload.product, payload.vid, payload.pid);
    PrintAndLogEx(INFO, "Card mode....... %s", generic ? "generic" : "HID SAM");
    PrintAndLogEx(HINT, "Press the " _YELLOW_("button") " on the device to return it to normal");
    return PM3_SUCCESS;
}

// ISO-DEP R(NAK): any answer means the card is still in the field
static bool vpcd_nak(bool iso14b, uint8_t pcb) {
    if (iso14b) {
        uint8_t buf[sizeof(iso14b_raw_cmd_t) + 1] = {0};
        iso14b_raw_cmd_t *packet = (iso14b_raw_cmd_t *)buf;
        packet->flags = (ISO14B_RAW | ISO14B_APPEND_CRC);
        packet->rawlen = 1;
        packet->raw[0] = pcb;

        clearCommandBuffer();
        SendCommandNG(CMD_HF_ISO14443B_COMMAND, buf, sizeof(buf));

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_ISO14443B_COMMAND, &resp, 1000) == false) {
            return false;
        }
        return (resp.status == PM3_SUCCESS && resp.length > 0);
    }

    clearCommandBuffer();
    SendIso14aReader(ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT, &pcb, 1);

    PacketResponseNG resp;
    uint16_t len = 0;
    if (WaitForIso14aReply(&resp, 1000, &len, NULL) == false) {
        return false;
    }
    return (len > 0);
}

static bool vpcd_isodep_alive(bool iso14b, uint8_t *nak_pcb) {
    if (vpcd_nak(iso14b, *nak_pcb)) {
        return true;
    }

    // Block number may have drifted after chaining; try the other PCB once
    *nak_pcb ^= 0x01;
    return vpcd_nak(iso14b, *nak_pcb);
}

static bool vpcd_contact_alive(void) {
    // Case-1 GET RESPONSE. A powered card answers with a status word.
    uint8_t cmd[] = {0x00, 0xC0, 0x00, 0x00};
    smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + sizeof(cmd));
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return false;
    }

    payload->flags = (GetSmartcardProtocolT1() ? SC_RAW_T1 : SC_RAW_T0) | SC_WAIT;
    payload->wait_delay = 400;
    payload->len = sizeof(cmd);
    memcpy(payload->data, cmd, sizeof(cmd));

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + sizeof(cmd));
    free(payload);

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_RAW, &resp, 500) == false) {
        return false;
    }
    return (resp.status == PM3_SUCCESS && resp.length >= 2);
}

static bool vpcd_card_alive(Iso7816CommandChannel card_type, isodep_state_t cl_proto, uint8_t *nak_pcb) {
    if (card_type == CC_CONTACT) {
        return vpcd_contact_alive();
    }
    if (cl_proto == ISODEP_NFCA) {
        return vpcd_isodep_alive(false, nak_pcb);
    }
    if (cl_proto == ISODEP_NFCB) {
        return vpcd_isodep_alive(true, nak_pcb);
    }
    return false;
}

static void vpcd_drop_card(mbedtls_net_context *netCtx, bool *have_card, bool *field_activated) {
    *have_card = false;
    *field_activated = false;
    mbedtls_net_close(netCtx);
    DropField();
    PrintAndLogEx(INFO, "Card removed");
}

static int CmdPCSC(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "smart pcsc",
                  "Make pm3 available to host OS smartcard driver via vpcd to enable use with other software such as GlobalPlatform Pro",
                  "Requires the virtual smartcard daemon to be installed and running\n"
                  "  see https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html\n"
                  "note:\n"
                  "  `-v` shows APDU transactions between OS and card\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "host", "<str>", "vpcd socket host (default: localhost)"),
        arg_str0("p", "port", "<int>", "vpcd socket port (default: 35963)"),
        arg_lit0("v", "verbose", "display APDU transactions between OS and card"),
        arg_lit0("a", NULL, "use ISO 14443A contactless interface"),
        arg_lit0("b", NULL, "use ISO 14443B contactless interface"),
//        arg_lit0("v", NULL, "use ISO 15693 contactless interface"),
        arg_lit0("c", NULL, "use ISO 7816 contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t host[100] = {0};
    int hostLen = sizeof(host) - 1; // CLIGetStrWithReturn does not guarantee string to be null-terminated
    CLIGetStrWithReturn(ctx, 1, host, &hostLen);
    if (hostLen == 0) {
        strcpy((char *) host, "localhost");
    }

    uint8_t port[7] = {0};
    int portLen = sizeof(port) - 1; // CLIGetStrWithReturn does not guarantee string to be null-terminated
    CLIGetStrWithReturn(ctx, 2, port, &portLen);
    if (portLen == 0) {
        strcpy((char *) port, "35963");
    }

    bool verbose = arg_get_lit(ctx, 3);
    bool use14a = arg_get_lit(ctx, 4);
    bool use14b = arg_get_lit(ctx, 5);
//    bool use15 = arg_get_lit(ctx, 6);
    bool use_contact = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    mbedtls_net_context netCtx;
    mbedtls_net_init(&netCtx);

    PrintAndLogEx(INFO, "Relaying PM3 to host OS pcsc daemon");
    PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");

    uint8_t *cmdbuf = calloc(VPCD_FRAME_SIZE, sizeof(uint8_t));
    uint8_t *resbuf = calloc(VPCD_FRAME_SIZE, sizeof(uint8_t));
    if (cmdbuf == NULL || resbuf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(cmdbuf);
        free(resbuf);
        return PM3_EMALLOC;
    }

    iso14a_card_select_t card14a;
    iso14b_card_select_t card14b;
    smart_card_atr_t card;

    bool have_card = false;
    Iso7816CommandChannel card_type = CC_CONTACT;
    isodep_state_t cl_proto = ISODEP_INACTIVE;
    bool field_activated = false;
    uint64_t last_presence = 0;
    uint8_t nak_pcb = VPCD_R_NAK;

    // main loop
    do {

        if (have_card) {
            int bytes_read = mbedtls_net_recv_timeout(&netCtx, cmdbuf, 1, 100);

            if (bytes_read == MBEDTLS_ERR_SSL_TIMEOUT || bytes_read == MBEDTLS_ERR_SSL_WANT_READ) {
                if ((msclock() - last_presence) >= VPCD_PRESENCE_MS) {
                    last_presence = msclock();
                    if (vpcd_card_alive(card_type, cl_proto, &nak_pcb) == false) {
                        vpcd_drop_card(&netCtx, &have_card, &field_activated);
                    }
                }
                continue;
            }

            if (bytes_read > 0) {

                // rest of the length, then the payload
                bool len_ok = (vpcd_recv(&netCtx, cmdbuf + 1, 1) == 1);
                int frame_len = (cmdbuf[0] << 8) + cmdbuf[1];

                if (len_ok == false || vpcd_recv(&netCtx, cmdbuf + 2, frame_len) != frame_len) {
                    PrintAndLogEx(WARNING, "vpcd frame incomplete, reconnecting");
                    have_card = false;
                    mbedtls_net_close(&netCtx);
                    continue;
                }

                if (frame_len == 1 && cmdbuf[2] == VPCD_CTRL_ATR) { // vpcd GET ATR
                    uint8_t atr[256] = {0};
                    int atrLen = 0;

                    last_presence = msclock();
                    if (vpcd_card_alive(card_type, cl_proto, &nak_pcb) == false) {
                        vpcd_drop_card(&netCtx, &have_card, &field_activated);
                        continue;
                    }

                    switch (card_type) {
                        case CC_CONTACT: {
                            memcpy(atr, card.atr, card.atr_len);
                            atrLen = card.atr_len;
                            break;
                        }
                        case CC_CONTACTLESS: {

                            if (cl_proto == ISODEP_NFCA) {
                                atsToEmulatedAtr(card14a.ats, atr, &atrLen);
                            }
                            if (cl_proto == ISODEP_NFCB) {
                                atqbToEmulatedAtr(card14b.atqb, card14b.cid, atr, &atrLen);
                            }
                            if (cl_proto == ISODEP_NFCV) {
                                // Not implemented
                            }
                            break;
                        }
                        default: {
                            break;
                        }
                    }

                    // ISO 7816-3 specifies that ATRs can be 2 to 33 bytes long
                    // but some custom cards may support up to 256 bytes long ATRs
                    uint8_t res[2 + 256] = {0};
                    res[1] = atrLen;
                    memcpy(res + 2, atr, atrLen);
                    mbedtls_net_send(&netCtx, res, 2 + atrLen);

                } else if (frame_len > 1) { // vpcd APDU

                    uint8_t *apduRes = resbuf + 2;
                    int apduResLen = 0;

                    if (verbose) {
                        PrintAndLogEx(INFO, ">> %s", sprint_hex(cmdbuf + 2, frame_len));
                    }

                    switch (card_type) {
                        case CC_CONTACT: {
                            // T=0 carries short APDUs only, 67 00 lets the host fall back to chaining
                            APDU_t apdu;
                            if ((GetSmartcardProtocolT1() == false) &&
                                    ((APDUDecode(cmdbuf + 2, frame_len, &apdu) != 0) || apdu.extended_apdu)) {

                                if (verbose) {
                                    PrintAndLogEx(INFO, "<< 67 00 ( not a short APDU )");
                                }

                                uint8_t wrong_len[] = {0x00, 0x02, 0x67, 0x00};
                                mbedtls_net_send(&netCtx, wrong_len, sizeof(wrong_len));
                                continue;
                            }

                            if (ExchangeAPDUSC(false, cmdbuf + 2, frame_len, !field_activated, true, apduRes, VPCD_FRAME_SIZE - 2, &apduResLen) != PM3_SUCCESS) {
                                vpcd_drop_card(&netCtx, &have_card, &field_activated);
                                continue;
                            }
                            break;
                        }
                        case CC_CONTACTLESS: {

                            if (cl_proto == ISODEP_NFCA) {
                                if (ExchangeAPDU14a(cmdbuf + 2, frame_len, !field_activated, true, apduRes, VPCD_FRAME_SIZE - 2, &apduResLen) != PM3_SUCCESS) {
                                    vpcd_drop_card(&netCtx, &have_card, &field_activated);
                                    continue;
                                }
                                nak_pcb ^= 0x01;
                            }
                            if (cl_proto == ISODEP_NFCB) {

                                if (exchange_14b_apdu(cmdbuf + 2, frame_len, !field_activated, true, apduRes, VPCD_FRAME_SIZE - 2, &apduResLen, 0))   {
                                    vpcd_drop_card(&netCtx, &have_card, &field_activated);
                                    continue;
                                }
                                nak_pcb ^= 0x01;
                            }
                            if (cl_proto == ISODEP_NFCV) {
                                // Not implemented
                            }
                            break;
                        }

                        default: {
                            break;
                        }
                    }

                    field_activated = true;

                    if (verbose) {
                        PrintAndLogEx(INFO, "<< %s", sprint_hex(apduRes, apduResLen));
                    }

                    resbuf[0] = (apduResLen >> 8) & 0xFF;
                    resbuf[1] = apduResLen & 0xFF;
                    mbedtls_net_send(&netCtx, resbuf, 2 + apduResLen);
                }
            } else {
                // 0 = vpcd closed the socket, < 0 = socket error
                PrintAndLogEx(WARNING, "vpcd connection lost, reconnecting");
                have_card = false;
                mbedtls_net_close(&netCtx);
            }
        } else {

            if (use14a && IfPm3Iso14443a() && SelectCard14443A_4(false, false, &card14a) == PM3_SUCCESS) {
                have_card = true;
                card_type = CC_CONTACTLESS;
                cl_proto = ISODEP_NFCA;
            }

            if (use14b && IfPm3Iso14443b() && select_card_14443b_4(false, &card14b) == PM3_SUCCESS) {
                have_card = true;
                card_type = CC_CONTACTLESS;
                cl_proto = ISODEP_NFCB;
            }

            // ISO 15.

            if (use_contact && IfPm3Iso14443() && smart_select(false, &card)) {
                have_card = true;
                card_type = CC_CONTACT;
            }

            if (have_card) {
                field_activated = false;
                last_presence = msclock();
                nak_pcb = VPCD_R_NAK;
                if (mbedtls_net_connect(&netCtx, (char *) host, (char *) port, MBEDTLS_NET_PROTO_TCP)) {
                    PrintAndLogEx(FAILED, "Failed to connect to vpcd socket. Ensure you have vpcd installed and running");
                    mbedtls_net_close(&netCtx);
                    mbedtls_net_free(&netCtx);
                    DropField();
                    free(cmdbuf);
                    free(resbuf);
                    return PM3_EINVARG;
                }
            }
            msleep(300);
        }

    } while (kbd_enter_pressed() == false);

    mbedtls_net_close(&netCtx);
    mbedtls_net_free(&netCtx);
    DropField();
    free(cmdbuf);
    free(resbuf);

    return PM3_SUCCESS;
}

static command_t CommandTable[] = {
    {"----------", CmdHelp,               IfPm3Iso14443a,  "------------------- " _CYAN_("General") " -------------------"},
    {"help",       CmdHelp,               AlwaysAvailable, "This help"},
    {"list",       CmdSmartList,          AlwaysAvailable, "List ISO 7816 history"},
    {"----------", CmdHelp,               IfPm3Iso14443a,  "------------------- " _CYAN_("Operations") " -------------------"},
    {"brute",      CmdSmartBruteforceSFI, IfPm3Smartcard,  "Bruteforce SFI"},
    {"ccid",       CmdSmartCCID,          IfPm3Smartcard,  "Turn pm3 into a USB CCID reader for the SIM slot"},
    {"info",       CmdSmartInfo,          IfPm3Smartcard,  "Tag information"},
    {"pcsc",       CmdPCSC,               AlwaysAvailable, "Turn pm3 into pcsc reader and relay to host OS via vpcd"},
    {"pps",        CmdSmartPPS,           IfPm3Smartcard,  "Run an ISO 7816-3 PPS exchange"},
    {"reader",     CmdSmartReader,        IfPm3Smartcard,  "Act like an IS07816 reader"},
    {"raw",        CmdSmartRaw,           IfPm3Smartcard,  "Send raw hex data to tag"},
    {"upgrade",    CmdSmartUpgrade,       IfPm3,           "Upgrade sim module firmware"},
    {"setclock",   CmdSmartSetClock,      IfPm3Smartcard,  "Set clock speed"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdSmartcard(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

// Protocol the contact exchanges ask for. T=0 by default; the ARM redirects a
// card offering no T=0 by itself, so this is for one that offers both.
static smartcard_command_t s_sc_protocol = SC_RAW_T0;

void SetSmartcardProtocolT1(bool use_t1) {
    s_sc_protocol = use_t1 ? SC_RAW_T1 : SC_RAW_T0;
}

bool GetSmartcardProtocolT1(void) {
    return (s_sc_protocol == SC_RAW_T1);
}

int ExchangeAPDUSC(bool verbose, uint8_t *datain, int datainlen, bool activateCard, bool leaveSignalON, uint8_t *dataout, int maxdataoutlen, int *dataoutlen) {

    *dataoutlen = 0;

    smart_card_raw_t *payload = calloc(1, sizeof(smart_card_raw_t) + datainlen);
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    payload->flags = (s_sc_protocol | SC_LOG);
    if (activateCard) {
        payload->flags |= (SC_SELECT | SC_CONNECT);
    }
    payload->len = datainlen;
    payload->wait_delay = 0;
    memcpy(payload->data, datain, datainlen);

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + datainlen);

    int len = smart_responseEx(dataout, maxdataoutlen, verbose, (datainlen > 0) ? datain[0] : 0x00, s_sc_protocol);
    if (len < 0) {
        free(payload);
        return PM3_ESOFT;
    }

    // retry
    if (len > 1 && dataout[len - 2] == 0x6c && datainlen > 4) {

        payload->flags = s_sc_protocol;
        payload->len = 5;
        // transfer length via T=0
        datain[4] = dataout[len - 1];
        memcpy(payload->data, datain, 5);
        clearCommandBuffer();
        SendCommandNG(CMD_SMART_RAW, (uint8_t *)payload, sizeof(smart_card_raw_t) + 5);
        datain[4] = 0;
        len = smart_responseEx(dataout, maxdataoutlen, verbose, datain[0], s_sc_protocol);
        if (len < 0) {
            free(payload);
            return PM3_ESOFT;
        }
    }

    free(payload);
    *dataoutlen = len;
    return PM3_SUCCESS;
}

bool smart_select(bool verbose, smart_card_atr_t *atr) {
    if (atr) {
        memset(atr, 0, sizeof(smart_card_atr_t));
    }

    clearCommandBuffer();
    SendCommandNG(CMD_SMART_ATR, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_SMART_ATR, &resp, 2500) == false) {
        if (verbose) PrintAndLogEx(WARNING, "smart card select timeout");
        return false;
    }

    if (resp.status != PM3_SUCCESS) {
        if (verbose) PrintAndLogEx(WARNING, "smart card select failed");
        return false;
    }

    smart_card_atr_t card;
    memcpy(&card, (smart_card_atr_t *)resp.data.asBytes, sizeof(smart_card_atr_t));

    if (atr) {
        memcpy(atr, &card, sizeof(smart_card_atr_t));
    }

    if (verbose)
        PrintAndLogEx(INFO, "ISO7816-3 ATR : %s", sprint_hex(card.atr, card.atr_len));

    return true;
}
