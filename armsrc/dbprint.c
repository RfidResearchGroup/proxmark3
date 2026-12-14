//-----------------------------------------------------------------------------
// Copyright (C) Jonathan Westhues, Mar 2006
// Copyright (C) Gerhard de Koning Gans, Sep 2007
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

#include "dbprint.h"
#include "string.h"
#include "cmd.h"
#include "printf.h"
#include "logtext.h"

#define DEBUG 1
#define DEBUG_MAX_MSG_SIZE  200
//=============================================================================
// Debug print functions, to go out over USB, to the usual PC-side client.
//=============================================================================

// .logtext is laid out but never flashed: a string's offset in it finds the string in .logblob
extern const char __logtext_start[];
extern const uint8_t __logblob_start[], __logblob_end[];

typedef struct {
    uint16_t flag;
    uint8_t buf[DEBUG_MAX_MSG_SIZE];
} PACKED dbg_msg_t;

static void logtext_load(const char *text, char *out, size_t outsz) {
    uint32_t off = (uintptr_t)text - (uintptr_t)__logtext_start;
    if (logtext_get(__logblob_start, __logblob_end - __logblob_start, off, out, outsz) < 0) {
        // only a first stage link, which is never flashed, lacks the blob
        out[0] = '?';
        out[1] = 0;
    }
}

void DbpStringEx(uint32_t flags, const char *src, size_t srclen) {
#if DEBUG
    dbg_msg_t data;
    data.flag = flags;
    uint16_t len = MIN(srclen, sizeof(data.buf));
    memcpy(data.buf, src, len);
    reply_ng(CMD_DEBUG_PRINT_STRING, PM3_SUCCESS, (uint8_t *)&data, sizeof(data.flag) + len);
#endif
}

void DbpLogtext(const char *text) {
#if DEBUG
    dbg_msg_t data;
    data.flag = FLAG_LOG;
    logtext_load(text, (char *)data.buf, sizeof(data.buf));
    reply_ng(CMD_DEBUG_PRINT_STRING, PM3_SUCCESS, (uint8_t *)&data, sizeof(data.flag) + strlen((char *)data.buf));
#endif
}

static void dbg_vprintf(uint32_t flags, const char *text, va_list ap) {
    char fmt[DEBUG_MAX_MSG_SIZE];
    logtext_load(text, fmt, sizeof(fmt));

    // should probably limit size here; oh well, let's just use a big buffer
    dbg_msg_t data;
    memset(&data, 0, sizeof(data));
    data.flag = flags;
    kvsprintf(fmt, (char *)data.buf, 10, ap);
    reply_ng(CMD_DEBUG_PRINT_STRING, PM3_SUCCESS, (uint8_t *)&data, sizeof(data.flag) + strlen((char *)data.buf));
}

void DbprintfExLogtext(uint32_t flags, const char *text, ...) {
#if DEBUG
    va_list ap;
    va_start(ap, text);
    dbg_vprintf(flags, text, ap);
    va_end(ap);
#endif
}

void DbprintfLogtext(const char *text, ...) {
#if DEBUG
    va_list ap;
    va_start(ap, text);
    dbg_vprintf(FLAG_LOG, text, ap);
    va_end(ap);
#endif
}

// prints HEX & ASCII
void Dbhexdump(int len, const uint8_t *d, bool bAsci) {
#if DEBUG
    while (len > 0) {

        int l = (len > 16) ? 16 : len;

        if (bAsci) {
            char ascii[17];

            memcpy(ascii, d, l);
            ascii[l] = 0;

            // filter safe ascii
            for (int i = 0; i < l; i++) {
                if (ascii[i] < 32 || ascii[i] > 126) {
                    ascii[i] = '.';
                }
            }

            Dbprintf("%-8s %*D", ascii, l, d, " ");
        } else {
            Dbprintf("%*D", l, d, " ");
        }

        len -= 16;
        d += 16;
    }
#endif
}
void print_result(const char *name, const uint8_t *d, size_t n) {

    const uint8_t *p = d;
    uint16_t tmp = n & 0xFFF0;

    for (; p - d < tmp; p += 16) {
        Dbprintf("[%s: %02d/%02d] %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                 name,
                 p - d,
                 n,
                 p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]
                );
    }

    if (n % 16 != 0) {
        char s[46] = {0};
        char *sp = s;
        for (; p - d < n; p++) {
            sprintf(sp, "%02x ", p[0]);
            sp += 3;
        }
        Dbprintf("[%s: %02d/%02d] %s", name, p - d, n, s);
    }
}

// Prints message and hexdump
void print_dbg(const char *msg, const uint8_t *d, uint16_t n) {
    if (g_dbglevel == DBG_DEBUG) {
        print_result(msg, d, n);
    }
}

/* useful when debugging new protocol implementations like FeliCa
void PrintToSendBuffer(void) {
    DbpString("Printing ToSendBuffer:");
    Dbhexdump(ToSendMax, ToSend, 0);
}
*/
