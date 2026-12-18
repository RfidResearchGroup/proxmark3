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
// China CPU card parsers: T-Union, City Union, Beijing, Wuhan Tong, Shenzhen Tong
//
// Layout from Metrodroid (GPLv3), transit/china.
//-----------------------------------------------------------------------------

#ifndef PARSECHINA_H__
#define PARSECHINA_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_tunion_card(const transit_china_card_t *card);
int tunion_parser_parse(const transit_china_card_t *card);
int tunion_selftest(void);

bool is_valid_cityunion_card(const transit_china_card_t *card);
int cityunion_parser_parse(const transit_china_card_t *card);
int cityunion_selftest(void);

bool is_valid_beijing_card(const transit_china_card_t *card);
int beijing_parser_parse(const transit_china_card_t *card);
int beijing_selftest(void);

bool is_valid_wuhantong_card(const transit_china_card_t *card);
int wuhantong_parser_parse(const transit_china_card_t *card);
int wuhantong_selftest(void);

bool is_valid_szt_cpu_card(const transit_china_card_t *card);
int szt_cpu_parser_parse(const transit_china_card_t *card);
int szt_cpu_selftest(void);

#endif
