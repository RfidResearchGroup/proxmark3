//-----------------------------------------------------------------------------
// Copyright (C) Jonathan Westhues, Aug 2005
// Copyright (C) Gerhard de Koning Gans, April 2008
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

#ifndef __DBPRINT_H
#define __DBPRINT_H

#include "common.h"
#include "ansi.h"

void DbpStringEx(uint32_t flags, const char *src, size_t srclen);
void Dbhexdump(int len, const uint8_t *d, bool bAsci);
void print_result(const char *name, const uint8_t *d, size_t n);
void print_dbg(const char *msg, const uint8_t *d, uint16_t n);
//void PrintToSendBuffer(void);

// Log text stays out of flash: each string goes to .logtext, which the build compresses
// into .logblob (common/logtext.h). Only string literals fit, DbpStringEx() sends runtime text.
void DbpLogtext(const char *text);
void DbprintfLogtext(const char *text, ...);
void DbprintfExLogtext(uint32_t flags, const char *text, ...);

#define LOGTEXT(s) (__extension__ ({ static const char _logtext[] __attribute__((section(".logtext"))) = "" s ""; _logtext; }))

#define DbpString(s)            DbpLogtext(LOGTEXT(s))
#define Dbprintf(...)           DbprintfLogtext(LOGTEXT(LOGTEXT_FIRST(__VA_ARGS__)) LOGTEXT_REST(__VA_ARGS__))
#define DbprintfEx(flags, ...)  DbprintfExLogtext(flags, LOGTEXT(LOGTEXT_FIRST(__VA_ARGS__)) LOGTEXT_REST(__VA_ARGS__))

// Splits off the format in plain C99, where a call without arguments has an empty variadic part.
// Takes up to 40 arguments.
#define LOGTEXT_FIRST(...)              LOGTEXT_FIRST_(__VA_ARGS__, 0)
#define LOGTEXT_FIRST_(first, ...)      first
#define LOGTEXT_REST(...)               LOGTEXT_REST_(LOGTEXT_NUM(__VA_ARGS__), __VA_ARGS__)
#define LOGTEXT_REST_(n, ...)           LOGTEXT_REST__(n, __VA_ARGS__)
#define LOGTEXT_REST__(n, ...)          LOGTEXT_REST_##n(__VA_ARGS__)
#define LOGTEXT_REST_ONE(first)
#define LOGTEXT_REST_MORE(first, ...)   , __VA_ARGS__
#define LOGTEXT_NUM(...) LOGTEXT_SEL(__VA_ARGS__, \
    MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, \
    MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, \
    MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, \
    MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, MORE, ONE, 0)
#define LOGTEXT_SEL(_1, _2, _3, _4, _5, _6, _7, _8, _9, _10, \
    _11, _12, _13, _14, _15, _16, _17, _18, _19, _20, \
    _21, _22, _23, _24, _25, _26, _27, _28, _29, _30, \
    _31, _32, _33, _34, _35, _36, _37, _38, _39, _40, n, ...) n

#endif
