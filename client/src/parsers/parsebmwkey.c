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

#include "parsebmwkey.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "parsetransit.h"       // transit_print_*, transit_check*, transit_selftest_result
#include "pm3_cmd.h"            // PM3_SUCCESS, PM3_EINVARG
#include "ui.h"                 // PrintAndLogEx

#define BMW_KEY_VIN_OFFSET      4
#define BMW_KEY_VIN_LEN         17
#define BMW_KEY_SERVICE_HDR     64      // table header; byte 65 = item count
#define BMW_KEY_SERVICE_FIRST   74      // first service record
#define BMW_KEY_SERVICE_LEN     10      // bytes per service record
#define BMW_KEY_SERVICE_MAX     31      // records we keep; real tables are small
#define BMW_KEY_CC_ACTIVE       215     // count of active Check Control messages
#define BMW_KEY_CC_OFFSET       216     // Check Control history
#define BMW_KEY_CC_SLOTS        10      // 4-byte slots, most recent first
#define BMW_KEY_ISTEP_OFFSET    480     // three 8-byte I-steps: current, last, factory

// 0-9 / A-Z without I, O, Q
static bool bmw_key_is_vin(const uint8_t *p) {
    for (int i = 0; i < BMW_KEY_VIN_LEN; i++) {
        if ((isdigit(p[i]) || isupper(p[i])) == false || p[i] == 'I' || p[i] == 'O' || p[i] == 'Q') {
            return false;
        }
    }
    return true;
}

// header 00 09 xx, VIN at offset 4
bool is_valid_bmw_key(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < BMW_KEY_VIN_OFFSET + BMW_KEY_VIN_LEN) {
        return false;
    }
    return data[0] == 0x00 && data[1] == 0x09 && bmw_key_is_vin(data + BMW_KEY_VIN_OFFSET);
}

// Record length from the 3-byte header, as the vendor's UtilsDAO.calculateArrayLength
// (keyreader/src/keydata.rs, dump_len).  544 for the BMW service records seen so far.
static size_t bmw_key_dump_len(uint8_t h0, uint8_t h1, uint8_t h2) {
    if (h0 == 19) {
        return 30;
    }
    if (h0 == 0) {
        if (h1 >= 3 && h1 <= 5) {
            return 64;
        }
        if (h1 == 1 && h2 == 4) {
            return 280;
        }
        if ((h1 == 6 && h2 == 1) || ((h1 == 7 || h1 == 8) && (h2 == 1 || h2 == 2))) {
            return 256;
        }
        if ((h1 == 7 || h1 == 8) && h2 == 6) {
            return 512;
        }
    }
    return 544;
}

//-----------------------------------------------------------------------------
// Decoded record.  Decoding is split from printing so the self test can check
// the field getters directly.
//-----------------------------------------------------------------------------

typedef struct {
    uint8_t id;
    bool active;
    bool has_remaining;
    int32_t remaining_km;       // may be negative when overdue (assumed, not yet seen)
    bool has_due;
    uint16_t due_year;
    uint8_t due_month;
    uint8_t service_count;      // times the service was performed
} bmw_service_t;

typedef struct {
    uint16_t id;
    uint32_t mileage_km;        // 8 km resolution
    bool active;
} bmw_cc_t;

typedef struct {
    bool valid;
    char series[5];             // 4 ASCII + NUL, e.g. "F056"
    uint8_t year;
    uint8_t month;
    uint16_t number;
} bmw_istep_t;

typedef struct {
    size_t reclen;              // min(header length, datalen)

    char vin[BMW_KEY_VIN_LEN + 1];      // "" if not a valid VIN

    bool has_mileage;
    uint32_t mileage_km;

    bool has_time;
    uint16_t year;
    uint8_t month, day, hour, minute;

    bool has_isteps;
    bmw_istep_t isteps[3];              // current, last, factory

    uint8_t service_count;
    bmw_service_t services[BMW_KEY_SERVICE_MAX];

    uint8_t cc_count;
    bmw_cc_t cc[BMW_KEY_CC_SLOTS];
} bmw_key_t;

// read range [off, off + len) only when it is inside the record
static bool bmw_key_in(const bmw_key_t *k, size_t off, size_t len) {
    return off + len <= k->reclen;
}

// series[4] year month number(BE u16), series must be ASCII alphanumeric
static bool bmw_key_parse_istep(const uint8_t *b, bmw_istep_t *out) {
    for (int i = 0; i < 4; i++) {
        if (isalnum(b[i]) == false) {
            return false;
        }
        out->series[i] = (char)b[i];
    }
    out->series[4] = '\0';
    out->year = b[4];
    out->month = b[5];
    out->number = (uint16_t)((b[6] << 8) | b[7]);
    out->valid = true;
    return true;
}

// record layout, see keyreader/PROTOCOL.md:
// flags id distance(i8) flags|count ? flags|year month<<4 ? ? ?
static void bmw_key_parse_service(const uint8_t *r, bmw_service_t *out) {
    memset(out, 0, sizeof(*out));
    out->id = r[1];
    out->active = (r[0] & 0x80) != 0;
    out->service_count = r[3] & 0x1f;

    // bits 4..5 of byte 0 scale the distance: 0 none, 1 x100, 2 x1000, 3 x10000 km
    int32_t scale = 0;
    switch ((r[0] >> 4) & 0x03) {
        case 1:
            scale = 100;
            break;
        case 2:
            scale = 1000;
            break;
        case 3:
            scale = 10000;
            break;
        default:
            scale = 0;
            break;
    }
    if (scale != 0 && out->active && r[2] != 0x80) {
        out->has_remaining = true;
        out->remaining_km = (int32_t)(int8_t)r[2] * scale;
    }

    uint16_t year = (uint16_t)(2000 + (r[5] & 0x1f));
    uint8_t month = (uint8_t)(r[6] >> 4);
    if (out->active && year != 2000 && month >= 1 && month <= 12) {
        out->has_due = true;
        out->due_year = year;
        out->due_month = month;
    }
}

// Fill out from the record.  Fields outside the record length stay unset.
static bool bmw_key_decode(const uint8_t *data, size_t datalen, bmw_key_t *out) {
    if (is_valid_bmw_key(data, datalen) == false) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    size_t declared = bmw_key_dump_len(data[0], data[1], data[2]);
    out->reclen = (declared < datalen) ? declared : datalen;

    memcpy(out->vin, data + BMW_KEY_VIN_OFFSET, BMW_KEY_VIN_LEN);
    out->vin[BMW_KEY_VIN_LEN] = '\0';

    // mileage: BE u24 km at offset 40
    if (bmw_key_in(out, 40, 3)) {
        out->has_mileage = true;
        out->mileage_km = ((uint32_t)data[40] << 16) | ((uint32_t)data[41] << 8) | data[42];
    }

    // last written by car, UTC: minute hour day month year(BE u16) at offset 48
    if (bmw_key_in(out, 48, 6)) {
        uint8_t minute = data[48], hour = data[49], day = data[50], month = data[51];
        uint16_t year = (uint16_t)((data[52] << 8) | data[53]);
        if (month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour < 24 && minute < 60) {
            out->has_time = true;
            out->minute = minute;
            out->hour = hour;
            out->day = day;
            out->month = month;
            out->year = year;
        }
    }

    // I-steps: three 8-byte entries at offset 480
    if (bmw_key_in(out, BMW_KEY_ISTEP_OFFSET, 24)) {
        bool all = true;
        for (int i = 0; i < 3; i++) {
            all &= bmw_key_parse_istep(data + BMW_KEY_ISTEP_OFFSET + 8 * i, &out->isteps[i]);
        }
        out->has_isteps = all;
    }

    // service (CBS) items: count at byte 65, records from 74
    if (bmw_key_in(out, BMW_KEY_SERVICE_HDR, 2)) {
        uint8_t count = data[BMW_KEY_SERVICE_HDR + 1];
        if (count <= BMW_KEY_SERVICE_MAX &&
                bmw_key_in(out, BMW_KEY_SERVICE_FIRST, (size_t)count * BMW_KEY_SERVICE_LEN)) {
            out->service_count = count;
            for (uint8_t i = 0; i < count; i++) {
                bmw_key_parse_service(data + BMW_KEY_SERVICE_FIRST + i * BMW_KEY_SERVICE_LEN, &out->services[i]);
            }
        }
    }

    // Check Control history: 10 slots of id(BE u16) mileage/8(BE u16), empty slots zeroed
    if (bmw_key_in(out, BMW_KEY_CC_ACTIVE, 1) && bmw_key_in(out, BMW_KEY_CC_OFFSET, BMW_KEY_CC_SLOTS * 4)) {
        uint8_t active = data[BMW_KEY_CC_ACTIVE];
        uint8_t kept = 0;
        for (int i = 0; i < BMW_KEY_CC_SLOTS; i++) {
            const uint8_t *s = data + BMW_KEY_CC_OFFSET + i * 4;
            if (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0) {
                continue;
            }
            out->cc[kept].id = (uint16_t)((s[0] << 8) | s[1]);
            out->cc[kept].mileage_km = (uint32_t)((s[2] << 8) | s[3]) * 8;
            out->cc[kept].active = (kept < active);
            kept++;
        }
        out->cc_count = kept;
    }

    return true;
}

//-----------------------------------------------------------------------------
// Name tables, IDs seen in BMW AOS (keyreader/src/keydata.rs)
//-----------------------------------------------------------------------------

static const char *bmw_key_service_name(uint8_t id) {
    switch (id) {
        case 1:
            return "Engine oil";
        case 2:
            return "Front brakes";
        case 3:
            return "Brake fluid";
        case 6:
            return "Rear brakes";
        case 32:
            return "Statutory vehicle inspection";
        case 34:
            return "Air filter element";
        case 48:
            return "Rear differential service";
        case 60:
            return "Bonnet gas struts check";
        case 100:
            return "Vehicle check";
        case 119:
            return "Microfilter";
        case 118:
        case 121:
            return "Spark plugs";
        default:
            return NULL;
    }
}

static const char *bmw_key_cc_desc(uint16_t id) {
    switch (id) {
        case 2:
            return "Active cruise control deactivated";
        case 27:
            return "Engine oil at minimum, top up";
        case 35:
            return "Driving stability restricted";
        case 139:
            return "Tyre pressure loss front left, stop carefully";
        case 143:
            return "Tyre pressure loss front right, stop carefully";
        case 147:
            return "Tyre pressure loss, stop carefully";
        case 195:
            return "Parking assistance unavailable";
        case 203:
            return "Transmission in N";
        case 208:
            return "Comfort Access restricted";
        case 257:
            return "Engine temperature, adapt driving style";
        case 299:
            return "Emergency call system failure";
        case 415:
            return "Energy-saving mode active";
        case 451:
            return "Parking assistant failure";
        case 557:
            return "Secure vehicle against rolling away";
        case 811:
            return "Bonnet open, stop carefully";
        case 816:
            return "Front right lighting faulty";
        case 955:
            return "Check tyre pressure when convenient";
        case 957:
            return "Tyre pressure low, reinflate";
        case 987:
            return "Diagnostic mode active";
        case 2039:
            return "Low fuel level, drive power reduced";
        case 2067:
            return "Driver assistance adapted for trailer";
        case 2255:
            return "Tailgate open";
        case 2278:
            return "Traffic jam, form an emergency lane";
        case 2288:
            return "Unlocking only possible when stationary";
        default:
            return NULL;
    }
}

//-----------------------------------------------------------------------------
// Printing
//-----------------------------------------------------------------------------

static void bmw_key_istep_str(const bmw_istep_t *s, char *out, size_t outlen) {
    snprintf(out, outlen, "%s-%02u-%02u-%03u", s->series, s->year, s->month, s->number);
}

static void bmw_key_print(const bmw_key_t *k) {
    transit_print_kv("VIN", "%s", k->vin);

    if (k->has_mileage) {
        transit_print_kv("Mileage", "%u km", k->mileage_km);
    } else {
        transit_print_kv("Mileage", TRANSIT_NA);
    }

    if (k->has_time) {
        transit_print_kv("Written", "%04u-%02u-%02u %02u:%02u UTC", k->year, k->month, k->day, k->hour, k->minute);
    }

    if (k->has_isteps) {
        char cur[24], last[24], fac[24];
        bmw_key_istep_str(&k->isteps[0], cur, sizeof(cur));
        bmw_key_istep_str(&k->isteps[1], last, sizeof(last));
        bmw_key_istep_str(&k->isteps[2], fac, sizeof(fac));
        transit_print_kv("I-steps", "current %s, last %s, factory %s", cur, last, fac);
    }

    if (k->service_count > 0) {
        transit_print_section("Service items");
        for (uint8_t i = 0; i < k->service_count; i++) {
            const bmw_service_t *s = &k->services[i];
            const char *name = bmw_key_service_name(s->id);
            char detail[64];
            int n = 0;
            detail[0] = '\0';
            if (s->active == false) {
                snprintf(detail, sizeof(detail), "inactive");
            } else {
                if (s->has_remaining) {
                    n += snprintf(detail + n, sizeof(detail) - n, "%d km", s->remaining_km);
                }
                if (s->has_due) {
                    n += snprintf(detail + n, sizeof(detail) - n, "%sdue %02u/%04u", n ? ", " : "", s->due_month, s->due_year);
                }
                if (s->service_count > 0) {
                    n += snprintf(detail + n, sizeof(detail) - n, "%sdone %ux", n ? ", " : "", s->service_count);
                }
                if (n == 0) {
                    snprintf(detail, sizeof(detail), "active");
                }
            }
            if (name != NULL) {
                PrintAndLogEx(INFO, " %3u  %-28s  %s", s->id, name, detail);
            } else {
                PrintAndLogEx(INFO, " %3u  %-28s  %s", s->id, "(unknown service)", detail);
            }
        }
    }

    if (k->cc_count > 0) {
        transit_print_section("Check Control history");
        for (uint8_t i = 0; i < k->cc_count; i++) {
            const bmw_cc_t *c = &k->cc[i];
            const char *desc = bmw_key_cc_desc(c->id);
            PrintAndLogEx(INFO, " %4u%s  %-46s  %u km",
                          c->id, c->active ? _GREEN_("*") : " ",
                          desc ? desc : "(unknown)", c->mileage_km);
        }
    }
}

int bmw_key_parser_parse(const uint8_t *data, size_t datalen) {
    bmw_key_t k;
    if (bmw_key_decode(data, datalen, &k) == false) {
        return PM3_EINVARG;
    }
    bmw_key_print(&k);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test, modelled on sonicare_selftest()
//-----------------------------------------------------------------------------

// The layout A fixture record (recordings/analysis/proxmark/mkfixture.py), fake VIN.
static void bmw_key_sample(uint8_t *k) {
    memset(k, 0, 544);
    k[0] = 0x00;
    k[1] = 0x09;
    k[2] = 0x0d;
    k[3] = 0xff;
    memcpy(k + 4, "WBATEST0000000001", 17);
    k[40] = 0x00;
    k[41] = 0x30;
    k[42] = 0x39;                                // 12345 km
    k[48] = 30;
    k[49] = 12;
    k[50] = 15;
    k[51] = 6;
    k[52] = 0x07;
    k[53] = 0xea;                                // 2026-06-15 12:30 UTC
    k[64] = 0xC5;
    k[65] = 2;                                   // CBS header, 2 items
    // oil (id 1), 15 000 km, due 06/2027, done 3x
    memcpy(k + 74, "\xA0\x01\x0F\x03\x00\x1B\x60\x00\x18\x00", 10);
    // vehicle check (id 100), no distance, due 03/2027
    memcpy(k + 84, "\x80\x64\x80\x01\x00\x1B\x30\x00\x00\x00", 10);
    k[216] = 0x03;
    k[217] = 0xBD;                               // Check Control 957
    k[218] = 0x05;
    k[219] = 0xDC;                               // 12000 / 8
    for (int i = 0; i < 3; i++) {
        memcpy(k + BMW_KEY_ISTEP_OFFSET + 8 * i, "F056\x16\x0B\x02\x08", 8); // F056-22-11-520
    }
}

int bmw_key_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing BMW key decode");

    uint8_t data[544];
    bmw_key_sample(data);

    bmw_key_t k;
    bool ok = transit_check("detected", is_valid_bmw_key(data, sizeof(data)), 1);
    ok &= transit_check("decoded", bmw_key_decode(data, sizeof(data), &k), 1);
    ok &= transit_check("record length", k.reclen, 544);
    ok &= transit_check_str("VIN", k.vin, "WBATEST0000000001");
    ok &= transit_check("mileage", k.mileage_km, 12345);
    ok &= transit_check("written year", k.year, 2026);
    ok &= transit_check("written month", k.month, 6);
    ok &= transit_check("written day", k.day, 15);
    ok &= transit_check("written hour", k.hour, 12);
    ok &= transit_check("written minute", k.minute, 30);

    char istep[24];
    bmw_key_istep_str(&k.isteps[0], istep, sizeof(istep));
    ok &= transit_check_str("I-step current", istep, "F056-22-11-520");

    ok &= transit_check("service items", k.service_count, 2);
    ok &= transit_check("service 0 id", k.services[0].id, 1);
    ok &= transit_check("service 0 km", (uint64_t)(uint32_t)k.services[0].remaining_km, 15000);
    ok &= transit_check("service 0 due year", k.services[0].due_year, 2027);
    ok &= transit_check("service 0 due month", k.services[0].due_month, 6);
    ok &= transit_check("service 0 done", k.services[0].service_count, 3);
    ok &= transit_check("service 1 id", k.services[1].id, 100);
    ok &= transit_check("service 1 has km", k.services[1].has_remaining, 0);

    ok &= transit_check("check control count", k.cc_count, 1);
    ok &= transit_check("check control id", k.cc[0].id, 957);
    ok &= transit_check("check control km", k.cc[0].mileage_km, 12000);

    // rejections
    uint8_t bad[544];
    bmw_key_sample(bad);
    bad[1] = 0x08;                                       // header 00 08
    ok &= transit_check("wrong header rejected", is_valid_bmw_key(bad, sizeof(bad)), 0);
    bmw_key_sample(bad);
    bad[4 + 3] = 'I';                                    // VIN with 'I'
    ok &= transit_check("bad VIN rejected", is_valid_bmw_key(bad, sizeof(bad)), 0);
    ok &= transit_check("short buffer rejected", is_valid_bmw_key(data, 20), 0);

    return transit_selftest_result("BMW key", ok);
}
