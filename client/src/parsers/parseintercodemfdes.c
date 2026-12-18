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
// Intercode style MIFARE DESFire cards: Adelaide metroCARD and Abu Dhabi Hafilat
// Adelaide route and Hafilat operator names from resources/stations/*.json, Metrodroid
// data/adelaide and data/hafilat (GPLv3).
//-----------------------------------------------------------------------------

#include "parseintercodemfdes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsecalypso.h"
#include "parseintercode.h"

#define IMD_PROVIDER_PURSE      1

//-----------------------------------------------------------------------------
// Hafilat trip, it leaves Intercode after the route variant
//-----------------------------------------------------------------------------

static const en1545_field_t hf_t_data[] = {
    EN1545_INT("EventFirstStampDate", 14),
    EN1545_INT("EventFirstStampTime", 11),
    EN1545_INT("EventDataSimulation", 1),
    EN1545_INT("EventDataTrip", 2),
    EN1545_INT("EventDataRouteDirection", 2),
};

static const en1545_field_t hf_t_bm[] = {
    EN1545_INT("EventDisplayData", 8),
    EN1545_INT("EventNetworkId", 24),
    EN1545_INT("EventCode", 8),
    EN1545_INT("EventResult", 8),
    EN1545_INT("EventServiceProvider", 8),
    EN1545_INT("EventNotOkCounter", 8),
    EN1545_INT("EventSerialNumber", 24),
    EN1545_INT("EventDestination", 16),
    EN1545_INT("EventLocationId", 16),
    EN1545_INT("EventLocationGate", 8),
    EN1545_INT("EventDevice", 16),
    EN1545_INT("EventRouteNumber", 16),
    EN1545_INT("EventRouteVariant", 8),
    EN1545_INT("EventVehicleId", 16),
    EN1545_INT("EventVehiculeClass", 8),
    EN1545_INT("B", 24),
    EN1545_INT("NeverSeen16", 8),
    EN1545_INT("NeverSeen17", 8),
    EN1545_INT("NeverSeen18", 8),
    EN1545_INT("EventContractPointer", 5),
    EN1545_INT("NeverSeen20", 8),
    EN1545_INT("NeverSeen21", 8),
    EN1545_INT("NeverSeen22", 8),
    EN1545_INT("NeverSeen23", 8),
    EN1545_INT("NeverSeen24", 8),
    EN1545_INT("C", 8),
    EN1545_INT("NeverSeen26", 8),
    EN1545_INT("EventAuthenticator", 16),
    EN1545_BITMAP(hf_t_data),
};

static const en1545_field_t hf_t_fields[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
    EN1545_BITMAP(hf_t_bm),
};

static const en1545_field_t hafilat_trip = EN1545_CONTAINER(hf_t_fields);

//-----------------------------------------------------------------------------
// Systems, from Metrodroid AdelaideLookup and HafilatLookup
//-----------------------------------------------------------------------------

typedef struct {
    const char *title;
    uint32_t aid;
    const en1545_field_t *trip;
    const uint8_t *log_fids;
    uint8_t log_count;
    const char *currency;
    const char *(*tariff_str)(uint64_t tariff);
    void (*serial_str)(char *out, size_t outlen, uint64_t serial);
    const char *lines;          // resources/stations table or NULL
    const char *operators;
} imd_system_t;

static const char *adelaide_tariff_str(uint64_t tariff) {
    switch (tariff) {
        case 0x804:
            return "Regular";
        case 0x808:
            return "Concession";
        default:
            return NULL;
    }
}

static const char *hafilat_tariff_str(uint64_t tariff) {
    return (tariff == 0x2710) ? "Regular" : NULL;
}

// 15 digits as 3 4 4 4
static void adelaide_serial_str(char *out, size_t outlen, uint64_t serial) {
    char d[24];
    snprintf(d, sizeof(d), "%015" PRIu64, serial % (uint64_t)1000000000000000);
    snprintf(out, outlen, "01-%.3s %.4s %.4s %.4s", d, d + 3, d + 7, d + 11);
}

static void hafilat_serial_str(char *out, size_t outlen, uint64_t serial) {
    snprintf(out, outlen, "01-%015" PRIu64, serial);
}

// 3..6 log, 9..B special events
static const uint8_t adelaide_logs[] = {0x03, 0x04, 0x05, 0x06, 0x09, 0x0A, 0x0B};
static const uint8_t hafilat_logs[] = {0x03, 0x04, 0x05, 0x06};
static const uint8_t imd_contract_fids[] = {0x10, 0x11, 0x12, 0x13};

static const imd_system_t imd_adelaide = {
    "metroCARD (Adelaide)", ADELAIDE_AID, &intercode_event, adelaide_logs, ARRAYLEN(adelaide_logs),
    "AUD", adelaide_tariff_str, adelaide_serial_str, "adelaide_lines", NULL
};

static const imd_system_t imd_hafilat = {
    "Hafilat (Abu Dhabi)", HAFILAT_AID, &hafilat_trip, hafilat_logs, ARRAYLEN(hafilat_logs),
    "AED", hafilat_tariff_str, hafilat_serial_str, NULL, "hafilat_operators"
};

//-----------------------------------------------------------------------------
// Dump access
//-----------------------------------------------------------------------------

// first record of a record file, whole data file otherwise
static const desfire_dump_file_t *imd_find_file(const desfire_dump_app_t *app, uint8_t fid) {
    const desfire_dump_file_t *f = transit_mfdes_file(app, fid);
    return (f != NULL && f->read_ok && f->data != NULL && f->datalen > 0) ? f : NULL;
}

// UID bytes 1..6, little endian
static bool imd_serial(const desfire_dump_t *dump, uint64_t *serial) {
    const uint8_t *uid = NULL;
    if (dump->card_info.uidlen == 7) {
        uid = dump->card_info.uid;
    } else if (dump->versionprodlen >= 7) {
        uid = dump->versionprod;
    }
    if (uid == NULL) {
        return false;
    }
    *serial = 0;
    for (int i = 6; i >= 1; i--) {
        *serial = (*serial << 8) | uid[i];
    }
    return true;
}

//-----------------------------------------------------------------------------
// Print
//-----------------------------------------------------------------------------

static bool imd_is_purse(const imd_system_t *sys, const en1545_parsed_t *c) {
    return en1545_get_or(c, "ContractProvider", 0, 0) == IMD_PROVIDER_PURSE &&
           sys->tariff_str(en1545_get_or(c, "ContractTariff", 0, 0)) != NULL;
}

static void imd_print_contract(const imd_system_t *sys, const char *label, const en1545_parsed_t *c) {
    uint64_t tariff = en1545_get_or(c, "ContractTariff", 0, 0);
    const char *name = sys->tariff_str(tariff);
    if (name != NULL) {
        transit_print_kv(label, _YELLOW_("%s") " ( %04" PRIX64 " ), provider %" PRIu64, name, tariff, en1545_get_or(c, "ContractProvider", 0, 0));
    } else {
        transit_print_kv(label, "tariff " _YELLOW_("%04" PRIX64) ", provider %" PRIu64, tariff, en1545_get_or(c, "ContractProvider", 0, 0));
    }

    char buf[32];
    uint64_t v;
    if (en1545_get(c, "ContractSerialNumber", 0, &v)) {
        transit_print_kv("  Serial", "%" PRIX64, v);
    }
    if (en1545_get(c, "ContractStartDate", 0, &v)) {
        en1545_date_str(buf, sizeof(buf), v);
        transit_print_kv("  Valid from", "%s", buf);
    }
    if (en1545_get(c, "ContractEndDate", 0, &v)) {
        en1545_date_str(buf, sizeof(buf), v);
        transit_print_kv("  Valid until", _YELLOW_("%s"), buf);
    }
    if (en1545_get(c, "ContractSaleDate", 0, &v)) {
        en1545_date_str(buf, sizeof(buf), v);
        transit_print_kv("  Sold", "%s, device %" PRIu64 ", agent %" PRIu64, buf,
                         en1545_get_or(c, "ContractSaleDevice", 0, 0), en1545_get_or(c, "ContractSaleAgent", 0, 0));
    }
    if (en1545_get(c, "ContractPriceAmount", 0, &v)) {
        transit_money_str(buf, sizeof(buf), (int64_t)v, 2, sys->currency);
        transit_print_kv("  Price", "%s", buf);
    }
    if (en1545_get(c, "ContractStatus", 0, &v) && v != 0) {
        transit_print_kv("  Status", "%02" PRIX64, v);
    }
}

// Name from a resources/stations table, NULL if none
static const char *imd_name(const char *table, uint32_t id) {
    if (table == NULL) {
        return NULL;
    }
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", id);
    return transit_station_field(table, sid, "name");
}

static void imd_print_trip(const imd_system_t *sys, uint8_t n, const en1545_parsed_t *e) {
    char when[32];
    char label[16];
    uint64_t code = en1545_get_or(e, "EventCode", 0, 0);
    en1545_datetime_str(when, sizeof(when), en1545_get_or(e, "EventDate", 0, 0), en1545_get_or(e, "EventTime", 0, 0));
    uint64_t provider = en1545_get_or(e, "EventServiceProvider", 0, 0);
    const char *op = imd_name(sys->operators, (uint32_t)provider);
    snprintf(label, sizeof(label), "Event %u", n);
    transit_print_kv(label, _YELLOW_("%s") "  %s %s, provider %" PRIu64 "%s%s%s", when, calypso_transport_str((uint8_t)(code >> 4)),
                     calypso_event_action_str(code & 0x0F), provider, op ? " ( " : "", op ? op : "", op ? " )" : "");

    uint64_t v;
    if (en1545_get(e, "EventLocationId", 0, &v)) {
        transit_print_kv("  Location", "%" PRIu64, v);
    }
    // route 0 is none
    // Metrodroid key transport << 24 | provider << 16 | route
    if (en1545_get(e, "EventRouteNumber", 0, &v) && v != 0) {
        const char *line = imd_name(sys->lines, (uint32_t)(((code >> 4) << 24) | (provider << 16) | v));
        transit_print_kv("  Route", "%" PRIu64 "%s%s%s", v, line ? " ( " : "", line ? line : "", line ? " )" : "");
    }
    if (en1545_get(e, "EventVehicleId", 0, &v)) {
        transit_print_kv("  Vehicle", "%" PRIu64, v);
    }
    if (en1545_get(e, "EventContractPointer", 0, &v)) {
        transit_print_kv("  Contract", "%" PRIu64, v);
    }
    if (en1545_get(e, "EventResult", 0, &v) && v != 0) {
        transit_print_kv("  Result", "%02" PRIX64, v);
    }
    if (en1545_get(e, "EventPriceAmount", 0, &v)) {
        char buf[32];
        transit_money_str(buf, sizeof(buf), (int64_t)v, 2, sys->currency);
        transit_print_kv("  Price", "%s", buf);
    }
}

static int imd_parse(const imd_system_t *sys, const desfire_dump_t *dump) {
    const desfire_dump_app_t *app = transit_mfdes_app(dump, sys->aid);
    if (app == NULL) {
        return PM3_EINVARG;
    }

    transit_print_header(sys->title);

    char buf[40];
    uint64_t serial;
    if (imd_serial(dump, &serial)) {
        sys->serial_str(buf, sizeof(buf), serial);
        transit_print_kv("Card number", _YELLOW_("%s"), buf);
    }

    const desfire_dump_file_t *f = imd_find_file(app, INTERCODE_MFDES_FID_ENV);
    if (f == NULL) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "`");
        return PM3_SUCCESS;
    }
    en1545_parsed_t env;
    (void)en1545_parse(f->data, f->datalen, 0, &calypso_intercode_env, &env);
    transit_print_kv("Network", "%06" PRIX64, en1545_get_or(&env, "EnvNetworkId", 0, 0));
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    transit_print_kv("Valid until", "%s", buf);

    // purse first, then the other contracts
    for (uint8_t pass = 0; pass < 2; pass++) {
        uint8_t n = 1;
        for (uint8_t i = 0; i < ARRAYLEN(imd_contract_fids); i++) {
            f = imd_find_file(app, imd_contract_fids[i]);
            if (f == NULL || transit_bits_be(f->data, f->datalen, 0, 7) == 0) {
                continue;
            }
            en1545_parsed_t c;
            (void)en1545_parse(f->data, f->datalen, 0, &intercode_contract_46, &c);
            bool purse = imd_is_purse(sys, &c);
            if (purse && pass == 0) {
                imd_print_contract(sys, "Purse", &c);
            } else if (purse == false && pass == 1) {
                char label[16];
                snprintf(label, sizeof(label), "Contract %u", n++);
                imd_print_contract(sys, label, &c);
            }
        }
    }

    uint8_t n = 1;
    for (uint8_t i = 0; i < sys->log_count; i++) {
        f = imd_find_file(app, sys->log_fids[i]);
        if (f == NULL || transit_bits_be(f->data, f->datalen, 0, 14) == 0) {
            continue;
        }
        en1545_parsed_t e;
        (void)en1545_parse(f->data, f->datalen, 0, sys->trip, &e);
        imd_print_trip(sys, n++, &e);
    }
    return PM3_SUCCESS;
}

bool is_valid_adelaide_card(const desfire_dump_t *dump) {
    return transit_mfdes_app(dump, ADELAIDE_AID) != NULL;
}

transit_id_t adelaide_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, ADELAIDE_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int adelaide_parser_parse(const desfire_dump_t *dump) {
    return imd_parse(&imd_adelaide, dump);
}

bool is_valid_hafilat_card(const desfire_dump_t *dump) {
    return transit_mfdes_app(dump, HAFILAT_AID) != NULL;
}

transit_id_t hafilat_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, HAFILAT_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int hafilat_parser_parse(const desfire_dump_t *dump) {
    return imd_parse(&imd_hafilat, dump);
}

//-----------------------------------------------------------------------------
// Self tests
//-----------------------------------------------------------------------------

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t off;
} imd_writer_t;

static void imd_put(imd_writer_t *w, uint8_t bits, uint64_t v) {
    transit_set_bits_be(w->buf, w->len, w->off, bits, v);
    w->off += bits;
}

#define IMD_REC_LEN             32

// env: network, valid to 2030-12-31
static void imd_build_env(uint8_t *buf, uint32_t net) {
    imd_writer_t w = { buf, IMD_REC_LEN, 0 };
    imd_put(&w, 6, 1);
    imd_put(&w, 7, 0x05);
    imd_put(&w, 24, net);
    imd_put(&w, 14, (uint64_t)(transit_days_from_civil(2030, 12, 31) - TRANSIT_DAYS_TO_1997));
}

// contract type 46: provider, tariff, serial, dates, sold 2024-02-01 at device 77
static void imd_build_contract(uint8_t *buf, uint8_t provider, uint16_t tariff, uint32_t serial) {
    imd_writer_t w = { buf, IMD_REC_LEN, 0 };
    imd_put(&w, 7, 0x57);
    imd_put(&w, 8, provider);
    imd_put(&w, 16, tariff);
    imd_put(&w, 32, serial);
    imd_put(&w, 2, 0x03);
    imd_put(&w, 14, (uint64_t)(transit_days_from_civil(2024, 2, 1) - TRANSIT_DAYS_TO_1997));
    imd_put(&w, 14, (uint64_t)(transit_days_from_civil(2025, 1, 31) - TRANSIT_DAYS_TO_1997));
    // extra: sale part only
    imd_put(&w, 17, 1u << 3);
    imd_put(&w, 14, (uint64_t)(transit_days_from_civil(2024, 2, 1) - TRANSIT_DAYS_TO_1997));
    imd_put(&w, 16, 77);
    imd_put(&w, 8, 5);
}

// event 2024-03-05 17:42: code, provider, location, route
static void imd_build_trip(uint8_t *buf, uint8_t nbits, uint8_t route_bit, uint8_t code, uint16_t location, uint16_t route) {
    imd_writer_t w = { buf, IMD_REC_LEN, 0 };
    imd_put(&w, 14, (uint64_t)(transit_days_from_civil(2024, 3, 5) - TRANSIT_DAYS_TO_1997));
    imd_put(&w, 11, (17 * 60) + 42);
    imd_put(&w, nbits, (1u << 2) | (1u << 4) | (1u << 8) | (1u << route_bit));
    imd_put(&w, 8, code);
    imd_put(&w, 8, 1);
    imd_put(&w, 16, location);
    imd_put(&w, 16, route);
}

static bool imd_selftest(const imd_system_t *sys, const char *name, uint16_t purse_tariff, uint8_t trip_bits) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing %s decode", name);

    static uint8_t env[IMD_REC_LEN], purse[IMD_REC_LEN], sub[IMD_REC_LEN], trip[IMD_REC_LEN];
    memset(env, 0, sizeof(env));
    memset(purse, 0, sizeof(purse));
    memset(sub, 0, sizeof(sub));
    memset(trip, 0, sizeof(trip));
    imd_build_env(env, 0x123456);
    imd_build_contract(purse, IMD_PROVIDER_PURSE, purse_tariff, 0xABCDEF);
    imd_build_contract(sub, 2, 0x1234, 42);
    // bus validation at location 300, route 25
    imd_build_trip(trip, trip_bits, 11, 0x11, 300, 25);

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return false;
    }
    static const uint8_t uid[] = {0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    memcpy(dump->card_info.uid, uid, sizeof(uid));
    dump->card_info.uidlen = sizeof(uid);
    dump->appcount = 1;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = sys->aid;
    uint8_t *data[] = {env, purse, sub, trip};
    uint8_t fids[] = {INTERCODE_MFDES_FID_ENV, 0x11, 0x10, 0x03};
    app->filecount = ARRAYLEN(fids);
    for (uint8_t i = 0; i < ARRAYLEN(fids); i++) {
        app->files[i].num = fids[i];
        app->files[i].read_ok = true;
        app->files[i].data = data[i];
        app->files[i].datalen = IMD_REC_LEN;
    }

    bool ok = true;
    ok &= transit_check("detect", transit_mfdes_app(dump, sys->aid) != NULL, true);
    ok &= transit_mfdes_check_identify("identify", dump, name, TRANSIT_ID_MATCH);

    uint64_t serial = 0;
    ok &= transit_check("serial", imd_serial(dump, &serial), true);
    ok &= transit_check("serial value", serial, 0x060504030201ULL);

    en1545_parsed_t p;
    (void)en1545_parse(env, sizeof(env), 0, &calypso_intercode_env, &p);
    ok &= transit_check("env network", en1545_get_or(&p, "EnvNetworkId", 0, 0), 0x123456);

    (void)en1545_parse(purse, sizeof(purse), 0, &intercode_contract_46, &p);
    ok &= transit_check("purse", imd_is_purse(sys, &p), true);
    ok &= transit_check("purse serial", en1545_get_or(&p, "ContractSerialNumber", 0, 0), 0xABCDEF);
    ok &= transit_check("sale device", en1545_get_or(&p, "ContractSaleDevice", 0, 0), 77);
    (void)en1545_parse(sub, sizeof(sub), 0, &intercode_contract_46, &p);
    ok &= transit_check("not a purse", imd_is_purse(sys, &p), false);

    (void)en1545_parse(trip, sizeof(trip), 0, sys->trip, &p);
    char buf[32];
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&p, "EventDate", 0, 0), en1545_get_or(&p, "EventTime", 0, 0));
    ok &= transit_check_str("trip time", buf, "2024-03-05 17:42");
    ok &= transit_check("trip code", en1545_get_or(&p, "EventCode", 0, 0), 0x11);
    ok &= transit_check("trip location", en1545_get_or(&p, "EventLocationId", 0, 0), 300);
    ok &= transit_check("trip route", en1545_get_or(&p, "EventRouteNumber", 0, 0), 25);
    if (sys->lines != NULL) {
        ok &= transit_check_str("line name", imd_name(sys->lines, 0x01010001), "100");
    }
    if (sys->operators != NULL) {
        ok &= transit_check_str("operator name", imd_name(sys->operators, 11), "Bus");
    }

    if (ok) {
        ok &= (imd_parse(sys, dump) == PM3_SUCCESS);
    }
    app->aid = 0xF21190;
    ok &= transit_mfdes_check_identify("other AID", dump, name, TRANSIT_ID_NONE);
    free(dump);
    return ok;
}

int adelaide_selftest(void) {
    return transit_selftest_result("metroCARD", imd_selftest(&imd_adelaide, "metroCARD", 0x804, 28));
}

int hafilat_selftest(void) {
    return transit_selftest_result("Hafilat", imd_selftest(&imd_hafilat, "Hafilat", 0x2710, 29));
}
