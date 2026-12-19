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
// BMW / MINI vehicle key service data parser for Hitag PRO dumps
//
// Ported from the keyreader project (MIT OR Apache-2.0, src/keydata.rs); field
// layout verified against the Anatel (DE) KeyReader Plus and BMW AOS.  Offsets and
// a few inferred fields are documented in keyreader/PROTOCOL.md.
//-----------------------------------------------------------------------------

#ifndef PARSEBMWKEY_H__
#define PARSEBMWKEY_H__

#include "common.h"

// header 00 09 xx, a valid VIN at offset 4
bool is_valid_bmw_key(const uint8_t *data, size_t datalen);

// decode the record at data and print it with PrintAndLogEx
int bmw_key_parser_parse(const uint8_t *data, size_t datalen);

// offline self test, prints "BMW key selftest ( ok )"
int bmw_key_selftest(void);

#endif
