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
// Lisboa Viva (Lisbon, Portugal) Calypso parser
// Station names from resources/stations/lisboaviva.json, Metrodroid
// data/lisboa_viva (GPLv3, Opendatasoft data under ODbL).
//-----------------------------------------------------------------------------

#include "parselisboaviva.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsecalypso.h"

// Event times are seconds since 1997-01-01, Lisbon local time
#define LV_SECS_TO_1997         ((int64_t)TRANSIT_DAYS_TO_1997 * 86400)

#define LV_PERIOD_DAYS          0x109
#define LV_PERIOD_MONTHS        0x10A

#define LV_AGENCY_CARRIS        1
#define LV_AGENCY_METRO         2
#define LV_AGENCY_CP            3
#define LV_AGENCY_MTS           16
#define LV_AGENCY_INTERAGENCY   31
#define LV_TARIFF_ZAPPING       33592
#define LV_ROUTE_CASCAIS_SADO   40960

//-----------------------------------------------------------------------------
// Layouts
//-----------------------------------------------------------------------------

// one record, birth date is BCD
static const en1545_field_t lv_env_fields[] = {
    EN1545_INT("EnvUnknownA", 13),
    EN1545_INT("EnvNetworkCountry", 12),
    EN1545_INT("EnvUnknownB", 5),
    EN1545_INT("CardSerialPrefix", 8),
    EN1545_INT("EnvCardSerial", 24),
    EN1545_INT("EnvApplicationIssueDate", 14),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("EnvUnknownC", 15),
    EN1545_INT("HolderBirthDate", 32),
    EN1545_INT("EnvUnknownD", 95),
};

static const en1545_field_t lisboaviva_env = EN1545_CONTAINER(lv_env_fields);

static const en1545_field_t lv_c_fields[] = {
    EN1545_INT("ContractProvider", 7),
    EN1545_INT("ContractTariff", 16),
    EN1545_INT("ContractUnknownA", 2),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractSaleAgent", 5),
    EN1545_INT("ContractUnknownB", 19),
    EN1545_INT("ContractPeriodUnits", 16),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractPeriod", 7),
    EN1545_INT("ContractUnknownC", 38),
};

static const en1545_field_t lisboaviva_contract = EN1545_CONTAINER(lv_c_fields);

static const en1545_field_t lv_e_fields[] = {
    EN1545_INT("EventDateTime", 30),
    EN1545_INT("EventUnknownA", 3),
    EN1545_INT("EventFirstStampDateTime", 30),
    EN1545_INT("EventUnknownB", 5),
    EN1545_INT("ContractsUsedBitmap", 4),
    EN1545_INT("EventUnknownC", 29),
    EN1545_INT("Transition", 3),
    EN1545_INT("EventServiceProvider", 5),
    EN1545_INT("EventVehicleId", 16),
    EN1545_INT("EventUnknownD", 4),
    EN1545_INT("EventDeviceId", 16),
    EN1545_INT("EventRouteNumber", 16),
    EN1545_INT("EventLocationId", 8),
    EN1545_INT("EventUnknownE", 63),
};

static const en1545_field_t lisboaviva_event = EN1545_CONTAINER(lv_e_fields);

//-----------------------------------------------------------------------------
// Lookups, from Metrodroid data/lisboa_viva and LisboaVivaLookup
//-----------------------------------------------------------------------------

static const char *lv_agency_str(uint64_t agency) {
    switch (agency) {
        case 1:
            return "Carris";
        case 2:
            return "Metro Lisboa";
        case 3:
            return "CP";
        case 4:
            return "Transtejo";
        case 5:
            return "Transportes Sul do Tejo";
        case 6:
            return "Rodoviaria de Lisboa";
        case 7:
            return "Solfusa";
        case 8:
            return "Transportes Colectivos do Barreiro";
        case 9:
            return "Vimeca";
        case 13:
            return "Barraqueiro";
        case 15:
            return "Fertagus";
        case 16:
            return "Metro Transportes do Sul";
        case LV_AGENCY_INTERAGENCY:
            return "Interagency";
        default:
            return "unknown";
    }
}

typedef struct {
    uint32_t id;                // agency << 16 | route
    const char *name;
} lv_name_t;

static const lv_name_t lv_lines[] = {
    {0x021001, "Blue"},
    {0x022002, "Yellow"},
    {0x023003, "Green"},
    {0x024004, "Red"},
    {0x031000, "Sintra - Azambuja"},
    {0x03A000, "Sado / Cascais"},
    {0x042000, "Cais do Sodre - Cacilhas"},
    {0x070000, "Terreiro do Paco - Barreiro"},
    {0x0F0000, "Lisboa - Setubal"},
    {0x100001, "1"},
    {0x100002, "2"},
    {0x100003, "3"},
};

typedef struct {
    uint8_t agency;
    uint16_t tariff;
    const char *name;
} lv_tariff_t;

static const lv_tariff_t lv_tariffs[] = {
    {15, 73, "Palmela to Lisbon"},
    {15, 193, "Fogueteiro to Lisbon"},
    {15, 217, "Pragal to Lisbon"},
    {16, 5, "MTS subscription (passe)"},
    {30, 113, "Metro / RL 12"},
    {30, 316, "Red A1"},
    {30, 454, "Metro line CP - Rio de Mouro/Melecas"},
    {30, 720, "Navegante urbano"},
    {30, 725, "Navegante rede"},
    {30, 733, "Navegante SL TCB Barreiro"},
    {30, 1088, "Fertagus Palmela to Lisbon + Metropolitan Area"},
    {LV_AGENCY_INTERAGENCY, 906, "Navegante Lisbon"},
    {LV_AGENCY_INTERAGENCY, LV_TARIFF_ZAPPING, "Zapping"},
};

static const char *lv_tariff_str(uint64_t agency, uint64_t tariff) {
    for (size_t i = 0; i < ARRAYLEN(lv_tariffs); i++) {
        if (lv_tariffs[i].agency == agency && lv_tariffs[i].tariff == tariff) {
            return lv_tariffs[i].name;
        }
    }
    return NULL;
}

static uint32_t lv_munge_route(uint64_t agency, uint64_t route) {
    if (agency == LV_AGENCY_MTS) {
        return (uint32_t)(route & 0xF);
    }
    if (agency == LV_AGENCY_CP && route != LV_ROUTE_CASCAIS_SADO) {
        return 0x1000;
    }
    return (uint32_t)route;
}

static void lv_route_str(char *out, size_t outlen, uint64_t agency, uint64_t route) {
    if (agency == LV_AGENCY_CARRIS) {
        snprintf(out, outlen, "%" PRIu64, route & 0xFFF);
        return;
    }
    uint32_t munged = lv_munge_route(agency, route);
    uint32_t id = (uint32_t)(agency << 16) | munged;
    for (size_t i = 0; i < ARRAYLEN(lv_lines); i++) {
        if (lv_lines[i].id == id) {
            snprintf(out, outlen, "%s ( %u )", lv_lines[i].name, munged);
            return;
        }
    }
    snprintf(out, outlen, "%u", munged);
}

// Metrodroid key: agency << 24 | munged route << 8 | station, metro station >> 2
static const char *lv_station_name(uint64_t agency, uint64_t route, uint64_t station) {
    uint32_t st = (uint32_t)((agency == LV_AGENCY_METRO) ? (station >> 2) : station);
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", (uint32_t)(agency << 24) | (lv_munge_route(agency, route) << 8) | st);
    return transit_station_field("lisboaviva", sid, "name");
}

static const char *lv_transition_str(uint64_t t) {
    switch (t) {
        case 1:
            return "tap on";
        case 3:
            return "transfer";
        case 4:
            return "tap off";
        default:
            return "event";
    }
}

//-----------------------------------------------------------------------------
// Helpers
//-----------------------------------------------------------------------------

static void lv_secs_str(char *out, size_t outlen, uint64_t secs) {
    if (secs == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, (int64_t)secs + LV_SECS_TO_1997);
}

// Last valid day, from the period when it has known units, else the end date
static uint64_t lv_valid_to(const en1545_parsed_t *c) {
    uint64_t start = en1545_get_or(c, "ContractStartDate", 0, 0);
    uint64_t period = en1545_get_or(c, "ContractPeriod", 0, 0);
    uint64_t units = en1545_get_or(c, "ContractPeriodUnits", 0, 0);
    if (start != 0 && units == LV_PERIOD_DAYS && period != 0) {
        return start + period - 1;
    }
    if (start != 0 && units == LV_PERIOD_MONTHS) {
        int y;
        unsigned m, d;
        transit_civil_from_days((int32_t)start + TRANSIT_DAYS_TO_1997, &y, &m, &d);
        int ym = (y * 12) + (int)(m - 1) + (int)period;
        return (uint64_t)(transit_days_from_civil(ym / 12, (unsigned)(ym % 12) + 1, 1) - TRANSIT_DAYS_TO_1997 - 1);
    }
    return en1545_get_or(c, "ContractEndDate", 0, 0);
}

// Card number, 3 digit prefix and 9 digit serial
static void lv_card_number(const transit_calypso_card_t *card, char *out, size_t outlen) {
    snprintf(out, outlen, "%03" PRIu64 " %09" PRIu64,
             transit_bits_be(card->env.data, card->env.len, 30, 8), transit_bits_be(card->env.data, card->env.len, 38, 24));
}

// ID file record 1, Latin-1 text padded with zeros or spaces, to UTF-8
static void lv_holder_name(const transit_calypso_record_t *rec, char *out, size_t outlen) {
    size_t n = 0;
    size_t last = 0;
    for (size_t i = 0; i < rec->len && n + 3 < outlen; i++) {
        uint8_t c = rec->data[i];
        if (c == 0) {
            break;
        }
        if (c < 0x20 || c == 0x7F) {
            c = '?';
        }
        if (c < 0x80) {
            out[n++] = (char)c;
        } else {
            out[n++] = (char)(0xC0 | (c >> 6));
            out[n++] = (char)(0x80 | (c & 0x3F));
        }
        if (c != ' ') {
            last = n;
        }
    }
    out[last] = '\0';
}

//-----------------------------------------------------------------------------
// Printing
//-----------------------------------------------------------------------------

static void lv_print_contract(const transit_calypso_card_t *card, uint8_t recno) {
    en1545_parsed_t c;
    const transit_calypso_record_t *rec = &card->contracts[recno - 1];
    (void)en1545_parse(rec->data, rec->len, 0, &lisboaviva_contract, &c);

    char label[24];
    char buf[48];
    char buf2[32];

    uint64_t agency = en1545_get_or(&c, "ContractProvider", 0, 0);
    uint64_t tariff = en1545_get_or(&c, "ContractTariff", 0, 0);
    const char *name = lv_tariff_str(agency, tariff);
    snprintf(label, sizeof(label), "Contract %u", recno);
    if (name != NULL) {
        transit_print_kv(label, _YELLOW_("%s") " ( tariff %" PRIu64 " ), %s ( %" PRIu64 " )", name, tariff, lv_agency_str(agency), agency);
    } else {
        transit_print_kv(label, "tariff " _YELLOW_("%" PRIu64) ", %s ( %" PRIu64 " )", tariff, lv_agency_str(agency), agency);
    }

    en1545_date_str(buf, sizeof(buf), en1545_get_or(&c, "ContractStartDate", 0, 0));
    en1545_date_str(buf2, sizeof(buf2), lv_valid_to(&c));
    transit_print_kv("  Validity", _YELLOW_("%s") " .. " _YELLOW_("%s"), buf, buf2);

    uint64_t period = en1545_get_or(&c, "ContractPeriod", 0, 0);
    uint64_t units = en1545_get_or(&c, "ContractPeriodUnits", 0, 0);
    if (units == LV_PERIOD_DAYS) {
        transit_print_kv("  Period", "%" PRIu64 " days", period);
    } else if (units == LV_PERIOD_MONTHS) {
        transit_print_kv("  Period", "%" PRIu64 " months", period);
    } else {
        transit_print_kv("  Period", "unknown %" PRIX64 "/%" PRIX64, period, units);
    }
    transit_print_kv("  Sale agent", "%" PRIu64, en1545_get_or(&c, "ContractSaleAgent", 0, 0));

    // Zapping is a stored value in the contract counter
    uint32_t ctr;
    if (calypso_contract_counter(card, recno, &ctr)) {
        if (tariff == LV_TARIFF_ZAPPING && agency == LV_AGENCY_INTERAGENCY) {
            transit_money_str(buf, sizeof(buf), ctr, 2, "EUR");
            transit_print_kv("  Balance", _GREEN_("%s"), buf);
        } else {
            transit_print_kv("  Counter", "%u", ctr);
        }
    }
}

static void lv_print_event(const transit_calypso_card_t *card, uint8_t n) {
    en1545_parsed_t e;
    (void)en1545_parse(card->events[n].data, card->events[n].len, 0, &lisboaviva_event, &e);

    char when[32];
    char label[16];
    lv_secs_str(when, sizeof(when), en1545_get_or(&e, "EventDateTime", 0, 0));
    snprintf(label, sizeof(label), "Event %u", n + 1);

    uint64_t agency = en1545_get_or(&e, "EventServiceProvider", 0, 0);
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s ( %" PRIu64 " )", when,
                     lv_transition_str(en1545_get_or(&e, "Transition", 0, 0)), lv_agency_str(agency), agency);

    char buf[48];
    uint64_t route = en1545_get_or(&e, "EventRouteNumber", 0, 0);
    if (route != 0) {
        lv_route_str(buf, sizeof(buf), agency, route);
        transit_print_kv("  Route", "%s", buf);
    }
    uint64_t v = en1545_get_or(&e, "EventLocationId", 0, 0);
    if (v != 0) {
        const char *name = lv_station_name(agency, route, v);
        if (name != NULL) {
            transit_print_kv("  Station", "%s ( %" PRIu64 " )", name, v);
        } else {
            transit_print_kv("  Station", "%" PRIu64, v);
        }
    }
    transit_print_kv("  Vehicle", "%" PRIu64 ", device %" PRIu64,
                     en1545_get_or(&e, "EventVehicleId", 0, 0), en1545_get_or(&e, "EventDeviceId", 0, 0));
    transit_print_kv("  Contracts", "%" PRIX64, en1545_get_or(&e, "ContractsUsedBitmap", 0, 0));

    uint64_t first = en1545_get_or(&e, "EventFirstStampDateTime", 0, 0);
    if (first != 0) {
        lv_secs_str(when, sizeof(when), first);
        transit_print_kv("  First stamp", "%s", when);
    }
}

bool is_valid_lisboaviva_card(const transit_calypso_card_t *card) {
    if (card == NULL || card->env.len < 4) {
        return false;
    }
    return transit_bits_be(card->env.data, card->env.len, 13, 12) == LISBOAVIVA_COUNTRY_PORTUGAL;
}

int lisboaviva_parser_parse(const transit_calypso_card_t *card) {
    if (is_valid_lisboaviva_card(card) == false) {
        return PM3_EINVARG;
    }

    en1545_parsed_t env;
    (void)en1545_parse(card->env.data, card->env.len, 0, &lisboaviva_env, &env);

    transit_print_header("Lisboa Viva (Lisbon)");

    char buf[64];
    lv_card_number(card, buf, sizeof(buf));
    transit_print_kv("Card number", _YELLOW_("%s"), buf);
    if (card->icc.len >= 20) {
        transit_print_kv("Engraved no.", "%u", (uint32_t)transit_bits_be(card->icc.data, card->icc.len, 128, 32));
    }
    calypso_print_serial(card, false);

    lv_holder_name(&card->id, buf, sizeof(buf));
    if (buf[0] != '\0') {
        transit_print_kv("Holder name", _YELLOW_("%s"), buf);
    }
    uint64_t v = en1545_get_or(&env, "HolderBirthDate", 0, 0);
    if (v != 0) {
        calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)v);
        transit_print_kv("Birth date", _YELLOW_("%s"), buf);
    }
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationIssueDate", 0, 0));
    transit_print_kv("Issued", "%s", buf);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    transit_print_kv("Valid until", _YELLOW_("%s"), buf);

    for (uint8_t i = 0; i < card->contract_count && i < TRANSIT_CALYPSO_MAX_CONTRACTS; i++) {
        if (calypso_record_empty(&card->contracts[i]) == false) {
            lv_print_contract(card, i + 1);
        }
    }
    for (uint8_t i = 0; i < card->event_count && i < TRANSIT_CALYPSO_MAX_EVENTS; i++) {
        if (calypso_record_empty(&card->events[i]) == false) {
            lv_print_event(card, i);
        }
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test, records built from the layouts above
//-----------------------------------------------------------------------------

int lisboaviva_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Lisboa Viva decode");

    transit_calypso_card_t card;
    memset(&card, 0, sizeof(card));

    // env: card 001 001234567, issued 2022-09-01, valid to 2027-09-01, born 1975-05-04
    card.env.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.env.data, card.env.len, 13, 12, LISBOAVIVA_COUNTRY_PORTUGAL);
    transit_set_bits_be(card.env.data, card.env.len, 30, 8, 1);
    transit_set_bits_be(card.env.data, card.env.len, 38, 24, 1234567);
    int32_t issued = transit_days_from_civil(2022, 9, 1) - TRANSIT_DAYS_TO_1997;
    int32_t until = transit_days_from_civil(2027, 9, 1) - TRANSIT_DAYS_TO_1997;
    transit_set_bits_be(card.env.data, card.env.len, 62, 14, (uint64_t)issued);
    transit_set_bits_be(card.env.data, card.env.len, 76, 14, (uint64_t)until);
    transit_set_bits_be(card.env.data, card.env.len, 105, 32, 0x19750504);

    // engraved number 87654321 in ICC bytes 16..19
    card.icc.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.icc.data, card.icc.len, 128, 32, 87654321);

    // holder name, Latin-1 with a c cedilla, space padded
    static const char name[] = "JOAO GON\xE7" "ALVES";
    card.id.len = TRANSIT_CALYPSO_REC_LEN;
    memset(card.id.data, ' ', card.id.len);
    memcpy(card.id.data, name, sizeof(name) - 1);

    // contract 1: Navegante Lisbon, 1 month from 2024-03-01
    int32_t start = transit_days_from_civil(2024, 3, 1) - TRANSIT_DAYS_TO_1997;
    transit_calypso_record_t *c = &card.contracts[0];
    c->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c->data, c->len, 0, 7, LV_AGENCY_INTERAGENCY);
    transit_set_bits_be(c->data, c->len, 7, 16, 906);
    transit_set_bits_be(c->data, c->len, 25, 14, (uint64_t)start);
    transit_set_bits_be(c->data, c->len, 39, 5, 12);
    transit_set_bits_be(c->data, c->len, 63, 16, LV_PERIOD_MONTHS);
    transit_set_bits_be(c->data, c->len, 93, 7, 1);

    // contract 2: Zapping with 12.40 EUR
    transit_calypso_record_t *c2 = &card.contracts[1];
    c2->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c2->data, c2->len, 0, 7, LV_AGENCY_INTERAGENCY);
    transit_set_bits_be(c2->data, c2->len, 7, 16, LV_TARIFF_ZAPPING);
    transit_set_bits_be(c2->data, c2->len, 25, 14, (uint64_t)start);
    transit_set_bits_be(c2->data, c2->len, 63, 16, LV_PERIOD_DAYS);
    transit_set_bits_be(c2->data, c2->len, 93, 7, 30);
    card.contract_count = 2;

    card.counters.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.counters.data, card.counters.len, 24, 24, 1240);

    // event: Metro tap on, Blue line, 2024-03-15 08:30:00
    uint64_t secs = ((uint64_t)(transit_days_from_civil(2024, 3, 15) - TRANSIT_DAYS_TO_1997) * 86400) + (8 * 3600) + (30 * 60);
    transit_calypso_record_t *e = &card.events[0];
    e->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(e->data, e->len, 0, 30, secs);
    transit_set_bits_be(e->data, e->len, 33, 30, secs);
    transit_set_bits_be(e->data, e->len, 68, 4, 0x1);
    transit_set_bits_be(e->data, e->len, 101, 3, 1);
    transit_set_bits_be(e->data, e->len, 104, 5, 2);
    transit_set_bits_be(e->data, e->len, 109, 16, 4711);
    transit_set_bits_be(e->data, e->len, 129, 16, 321);
    transit_set_bits_be(e->data, e->len, 145, 16, 0x1001);
    transit_set_bits_be(e->data, e->len, 161, 8, 52);
    card.event_count = 1;

    bool ok = true;
    ok &= transit_check("detect", is_valid_lisboaviva_card(&card), true);
    ok &= transit_calypso_check_identify("identify", &card, "Lisboa Viva", TRANSIT_ID_MATCH);
    ok &= transit_calypso_check_identify("not Intercode", &card, "Intercode", TRANSIT_ID_NONE);

    char buf[64];
    lv_card_number(&card, buf, sizeof(buf));
    ok &= transit_check_str("card number", buf, "001 001234567");
    lv_holder_name(&card.id, buf, sizeof(buf));
    ok &= transit_check_str("holder name", buf, "JOAO GON\xC3\xA7" "ALVES");

    en1545_parsed_t env;
    (void)en1545_parse(card.env.data, card.env.len, 0, &lisboaviva_env, &env);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    ok &= transit_check_str("env validity end", buf, "2027-09-01");
    calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)en1545_get_or(&env, "HolderBirthDate", 0, 0));
    ok &= transit_check_str("birth date", buf, "1975-05-04");

    en1545_parsed_t cp;
    (void)en1545_parse(c->data, c->len, 0, &lisboaviva_contract, &cp);
    ok &= transit_check_str("tariff name", lv_tariff_str(en1545_get_or(&cp, "ContractProvider", 0, 0),
                                                         en1545_get_or(&cp, "ContractTariff", 0, 0)), "Navegante Lisbon");
    en1545_date_str(buf, sizeof(buf), lv_valid_to(&cp));
    ok &= transit_check_str("1 month to", buf, "2024-03-31");
    ok &= transit_check("sale agent", en1545_get_or(&cp, "ContractSaleAgent", 0, 0), 12);

    (void)en1545_parse(c2->data, c2->len, 0, &lisboaviva_contract, &cp);
    en1545_date_str(buf, sizeof(buf), lv_valid_to(&cp));
    ok &= transit_check_str("30 days to", buf, "2024-03-30");

    uint32_t ctr = 0;
    ok &= transit_check("zapping counter", calypso_contract_counter(&card, 2, &ctr), true);
    ok &= transit_check("zapping cents", ctr, 1240);

    en1545_parsed_t ep;
    (void)en1545_parse(e->data, e->len, 0, &lisboaviva_event, &ep);
    lv_secs_str(buf, sizeof(buf), en1545_get_or(&ep, "EventDateTime", 0, 0));
    ok &= transit_check_str("event time", buf, "2024-03-15 08:30:00");
    ok &= transit_check("event transition", en1545_get_or(&ep, "Transition", 0, 0), 1);
    ok &= transit_check("event agency", en1545_get_or(&ep, "EventServiceProvider", 0, 0), 2);
    ok &= transit_check("event vehicle", en1545_get_or(&ep, "EventVehicleId", 0, 0), 4711);
    ok &= transit_check("event device", en1545_get_or(&ep, "EventDeviceId", 0, 0), 321);
    ok &= transit_check("event station", en1545_get_or(&ep, "EventLocationId", 0, 0), 52);
    ok &= transit_check_str("station name", lv_station_name(2, 4097, 52), "MARQU\xC3\x8A" "S DE POMBAL");
    ok &= transit_check_str("CP station", lv_station_name(LV_AGENCY_CP, 1, 0x28), "Amadora");
    lv_route_str(buf, sizeof(buf), 2, en1545_get_or(&ep, "EventRouteNumber", 0, 0));
    ok &= transit_check_str("event route", buf, "Blue ( 4097 )");
    lv_route_str(buf, sizeof(buf), LV_AGENCY_CP, 1234);
    ok &= transit_check_str("CP route", buf, "Sintra - Azambuja ( 4096 )");
    lv_route_str(buf, sizeof(buf), LV_AGENCY_CARRIS, 0x1758);
    ok &= transit_check_str("Carris route", buf, "1880");

    // a Navigo environment must not match
    transit_calypso_card_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.env.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(fr.env.data, fr.env.len, 0, 6, 1);
    transit_set_bits_be(fr.env.data, fr.env.len, 6, 7, 0x01);
    transit_set_bits_be(fr.env.data, fr.env.len, 13, 24, 0x250901);
    ok &= transit_check("rejects Navigo env", is_valid_lisboaviva_card(&fr), false);
    ok &= transit_calypso_check_identify("not identified", &fr, "Lisboa Viva", TRANSIT_ID_NONE);

    if (ok) {
        ok &= (lisboaviva_parser_parse(&card) == PM3_SUCCESS);
    }
    return transit_selftest_result("Lisboa Viva", ok);
}
