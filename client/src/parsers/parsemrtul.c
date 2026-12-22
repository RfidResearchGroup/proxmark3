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
// MRT Ultralight serial-only parser
//-----------------------------------------------------------------------------

#include "parsemrtul.h"

#include <stdio.h>

#include "commonutil.h"         // MemBeToUint4byte
#include "parsetransit.h"
#include "ui.h"                 // PrintAndLogEx

#define MRT_UL_PAGE_SIZE        4
#define MRT_UL_MIN_LEN          (16 * MRT_UL_PAGE_SIZE)
#define MRT_UL_OTP              0x204F2400
#define MRT_UL_SERIAL_PAGE      15

bool is_valid_mrt_ul_card(const uint8_t *data, size_t datalen) {
    return data != NULL && datalen >= MRT_UL_MIN_LEN && MemBeToUint4byte(data + (3 * MRT_UL_PAGE_SIZE)) == MRT_UL_OTP;
}

static void mrt_ul_serial_str(const uint8_t *data, char *out, size_t outlen) {
    char d[16];
    snprintf(d, sizeof(d), "%012u", (unsigned)MemBeToUint4byte(data + (MRT_UL_SERIAL_PAGE * MRT_UL_PAGE_SIZE)));
    snprintf(out, outlen, "0001 %.4s %.4s %.4s", d, d + 4, d + 8);
}

int mrt_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_mrt_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    char buf[32];
    transit_print_header("MRT Ultralight");
    mrt_ul_serial_str(data, buf, sizeof(buf));
    transit_print_kv("Serial", _YELLOW_("%s"), buf);
    // pages 0..15 never change, the rest is password protected
    transit_print_kv("Trip data", "%s", "locked, not readable without the password");
    return PM3_SUCCESS;
}

int mrt_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing MRT Ultralight decode");

    uint8_t data[16 * MRT_UL_PAGE_SIZE] = { 0 };
    data[12] = 0x20;
    data[13] = 0x4F;
    data[14] = 0x24;
    // serial 123456789
    data[60] = 0x07;
    data[61] = 0x5B;
    data[62] = 0xCD;
    data[63] = 0x15;

    bool ok = transit_check("detected", is_valid_mrt_ul_card(data, sizeof(data)), true);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "MRT Ultralight", TRANSIT_ID_POSSIBLE);
    char buf[32];
    mrt_ul_serial_str(data, buf, sizeof(buf));
    ok &= transit_check_str("serial", buf, "0001 0001 2345 6789");
    if (ok) {
        ok &= (mrt_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }

    data[15] = 0x01;
    ok &= transit_check("other OTP rejected", is_valid_mrt_ul_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("not identified", data, sizeof(data), "MRT Ultralight", TRANSIT_ID_NONE);

    return transit_selftest_result("MRT Ultralight", ok);
}
