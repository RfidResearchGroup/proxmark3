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
// Venezia Unica (Venice, Italy) parser, Calypso card and Ultralight ticket
//-----------------------------------------------------------------------------

#include "parsevenezia.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsecalypso.h"

#define VENEZIA_PROFILE_NORMAL  117

#define VENEZIA_UL_PAGE         4
#define VENEZIA_UL_MIN_LEN      (16 * VENEZIA_UL_PAGE)
#define VENEZIA_UL_HEAD_OFF     (4 * VENEZIA_UL_PAGE)
#define VENEZIA_UL_BLOCK_LEN    16

//-----------------------------------------------------------------------------
// Calypso layouts, dates and times are packed, Rome local time
//-----------------------------------------------------------------------------

static const en1545_field_t vz_env_fields[] = {
    EN1545_INT("EnvUnknownA", 49),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("HolderProfileNumber", 8),
    EN1545_INT("EnvUnknownB", 2),
    EN1545_INT("HolderProfileDate", 14),
};

static const en1545_field_t venezia_env = EN1545_CONTAINER(vz_env_fields);

static const en1545_field_t vz_c_fields[] = {
    EN1545_INT("ContractUnknownA", 6),
    EN1545_INT("ContractTariff", 16),
    EN1545_INT("IdCounter", 8),
    EN1545_INT("ContractUnknownB", 82),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleTime", 11),
};

static const en1545_field_t venezia_contract = EN1545_CONTAINER(vz_c_fields);

static const en1545_field_t vz_e_list[] = {
    EN1545_INT("ContractsUnknownA", 1),
    EN1545_INT("ContractsTariff", 16),
    EN1545_INT("ContractsUnknownB", 1),
};

// four contract slots, then the event
static const en1545_field_t vz_e_fields[] = {
    EN1545_CONTAINER(vz_e_list),
    EN1545_CONTAINER(vz_e_list),
    EN1545_CONTAINER(vz_e_list),
    EN1545_CONTAINER(vz_e_list),
    EN1545_INT("EventUnknownA", 1),
    EN1545_INT("EventContractTariff", 16),
    EN1545_INT("EventUnknownB", 4),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventFirstStampTime", 11),
    EN1545_INT("EventTime", 11),
    EN1545_INT("EventUnknownC", 9),
    EN1545_INT("TransportType", 4),
    EN1545_INT("Y", 14),
    EN1545_INT("Z", 16),
    EN1545_INT("EventUnknownE", 18),
    EN1545_INT("PreviousZ", 16),
    EN1545_INT("EventUnknownF", 26),
};

static const en1545_field_t venezia_event = EN1545_CONTAINER(vz_e_fields);

//-----------------------------------------------------------------------------
// Ultralight layouts
//-----------------------------------------------------------------------------

// pages 4..7
static const en1545_field_t vz_ul_head_fields[] = {
    EN1545_INT("ContractUnknownA", 32),
    EN1545_INT("TripFormat", 4),
    EN1545_INT("ContractTariff", 16),
    EN1545_INT("ContractUnknownB", 44),
    EN1545_INT("ContractAuthenticator", 32),
};

static const en1545_field_t venezia_ul_head = EN1545_CONTAINER(vz_ul_head_fields);

// pages 8..11 and 12..15, trip format 1
static const en1545_field_t vz_ul_t1_fields[] = {
    EN1545_INT("A", 11),
    EN1545_INT("EventTime", 11),
    EN1545_INT("Y", 14),
    EN1545_INT("B", 2),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventFirstStampTime", 11),
    EN1545_INT("Z", 16),
    EN1545_INT("C", 17),
    EN1545_INT("EventAuthenticator", 32),
};

// trip format 2, the only other one seen
static const en1545_field_t vz_ul_t2_fields[] = {
    EN1545_INT("A", 8),
    EN1545_INT("EventTime", 11),
    EN1545_INT("Y", 14),
    EN1545_INT("B", 2),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventFirstStampTime", 11),
    EN1545_INT("D", 2),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTime", 11),
    EN1545_INT("TransportType", 4),
    EN1545_INT("F", 5),
    EN1545_INT("EventAuthenticator", 32),
};

static const en1545_field_t venezia_ul_trip1 = EN1545_CONTAINER(vz_ul_t1_fields);
static const en1545_field_t venezia_ul_trip2 = EN1545_CONTAINER(vz_ul_t2_fields);

//-----------------------------------------------------------------------------
// Lookups, from Metrodroid VeneziaLookup
//-----------------------------------------------------------------------------

static const char *venezia_tariff_str(uint64_t tariff) {
    switch (tariff) {
        case 11105:
            return "24-hour ticket";
        case 11209:
            return "75-minute Rete Unica";
        case 11210:
            return "100-minute Rete Unica";
        case 12101:
            return "75-minute bus ticket";
        case 12106:
            return "Airport bus ticket";
        case 11400:
            return "Carnet Traghetto";
        default:
            return NULL;
    }
}

// transport type 1 bus, 5 ferry, else a Y of 1000 is a ferry
static const char *venezia_mode_str(const en1545_parsed_t *e) {
    uint64_t v;
    if (en1545_get(e, "TransportType", 0, &v)) {
        if (v == 1) {
            return "bus";
        }
        if (v == 5) {
            return "ferry";
        }
    }
    return (en1545_get_or(e, "Y", 0, 0) == 1000) ? "ferry" : "bus";
}

static void venezia_tariff_line(char *out, size_t outlen, uint64_t tariff) {
    const char *name = venezia_tariff_str(tariff);
    if (name != NULL) {
        snprintf(out, outlen, _YELLOW_("%s") " ( %" PRIu64 " )", name, tariff);
    } else {
        snprintf(out, outlen, "tariff " _YELLOW_("%" PRIu64), tariff);
    }
}

//-----------------------------------------------------------------------------
// Calypso
//-----------------------------------------------------------------------------

static bool venezia_contract_used(const transit_calypso_record_t *rec) {
    return rec->len >= 3 && transit_bits_be(rec->data, rec->len, 0, 22) != 0;
}

static bool venezia_event_used(const transit_calypso_record_t *rec) {
    return rec->len > 9 && transit_is_zero(rec->data + 9, rec->len - 9) == false;
}

static void venezia_print_contract(const transit_calypso_card_t *card, uint8_t recno) {
    en1545_parsed_t c;
    const transit_calypso_record_t *rec = &card->contracts[recno - 1];
    (void)en1545_parse(rec->data, rec->len, 0, &venezia_contract, &c);

    char label[24];
    char buf[64];
    snprintf(label, sizeof(label), "Contract %u", recno);
    venezia_tariff_line(buf, sizeof(buf), en1545_get_or(&c, "ContractTariff", 0, 0));
    transit_print_kv(label, "%s, id counter %" PRIu64, buf, en1545_get_or(&c, "IdCounter", 0, 0));

    en1545_datetime_packed_str(buf, sizeof(buf), en1545_get_or(&c, "ContractSaleDate", 0, 0), en1545_get_or(&c, "ContractSaleTime", 0, 0));
    transit_print_kv("  Sold", "%s", buf);

    // counter holds trips in its upper 16 bits
    uint32_t ctr;
    if (calypso_contract_counter(card, recno, &ctr)) {
        transit_print_kv("  Trips left", _GREEN_("%u") " ( counter %06X )", ctr / 256, ctr);
    }
}

static void venezia_print_event(const transit_calypso_card_t *card, uint8_t n) {
    en1545_parsed_t e;
    (void)en1545_parse(card->events[n].data, card->events[n].len, 0, &venezia_event, &e);

    char label[16];
    char when[32];
    char buf[64];
    uint64_t date = en1545_get_or(&e, "EventDate", 0, 0);
    en1545_datetime_packed_str(when, sizeof(when), date, en1545_get_or(&e, "EventTime", 0, 0));
    snprintf(label, sizeof(label), "Event %u", n + 1);
    venezia_tariff_line(buf, sizeof(buf), en1545_get_or(&e, "EventContractTariff", 0, 0));
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s", when, venezia_mode_str(&e), buf);

    en1545_datetime_packed_str(when, sizeof(when), date, en1545_get_or(&e, "EventFirstStampTime", 0, 0));
    transit_print_kv("  First stamp", "%s", when);
    transit_print_kv("  Y / Z", "%" PRIu64 " / %" PRIu64 ", previous Z %" PRIu64, en1545_get_or(&e, "Y", 0, 0),
                     en1545_get_or(&e, "Z", 0, 0), en1545_get_or(&e, "PreviousZ", 0, 0));
}

bool is_valid_venezia_card(const transit_calypso_card_t *card) {
    if (card == NULL || card->env.len < 4) {
        return false;
    }
    return transit_bits_be(card->env.data, card->env.len, 0, 32) == VENEZIA_ENV_MAGIC;
}

int venezia_parser_parse(const transit_calypso_card_t *card) {
    if (is_valid_venezia_card(card) == false) {
        return PM3_EINVARG;
    }

    en1545_parsed_t env;
    (void)en1545_parse(card->env.data, card->env.len, 0, &venezia_env, &env);

    transit_print_header("Venezia Unica (Venice)");

    // card number from ICC bytes 9..12
    if (card->icc.len >= 13) {
        transit_print_kv("Card number", _YELLOW_("%u"), (uint32_t)transit_bits_be(card->icc.data, card->icc.len, 72, 32));
    }
    calypso_print_serial(card, false);

    char buf[32];
    en1545_date_packed_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    transit_print_kv("Valid until", _YELLOW_("%s"), buf);
    uint64_t profile = en1545_get_or(&env, "HolderProfileNumber", 0, 0);
    transit_print_kv("Profile", "%s ( %" PRIu64 " )", (profile == VENEZIA_PROFILE_NORMAL) ? "normal, out of region" : "unknown", profile);
    en1545_date_packed_str(buf, sizeof(buf), en1545_get_or(&env, "HolderProfileDate", 0, 0));
    transit_print_kv("Profile until", "%s", buf);

    for (uint8_t i = 0; i < card->contract_count && i < TRANSIT_CALYPSO_MAX_CONTRACTS; i++) {
        if (venezia_contract_used(&card->contracts[i])) {
            venezia_print_contract(card, i + 1);
        }
    }
    for (uint8_t i = 0; i < card->event_count && i < TRANSIT_CALYPSO_MAX_EVENTS; i++) {
        if (venezia_event_used(&card->events[i])) {
            venezia_print_event(card, i);
        }
    }
    return PM3_SUCCESS;
}

int venezia_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Venezia Unica decode");

    transit_calypso_card_t card;
    memset(&card, 0, sizeof(card));

    // env: valid to 2026-12-31, profile 117 to 2025-06-30
    card.env.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.env.data, card.env.len, 0, 32, VENEZIA_ENV_MAGIC);
    transit_set_bits_be(card.env.data, card.env.len, 49, 14, (26u << 9) | (12u << 5) | 31);
    transit_set_bits_be(card.env.data, card.env.len, 63, 8, VENEZIA_PROFILE_NORMAL);
    transit_set_bits_be(card.env.data, card.env.len, 73, 14, (25u << 9) | (6u << 5) | 30);

    card.icc.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.icc.data, card.icc.len, 72, 32, 305419896);

    // contract: 75-minute Rete Unica sold 2024-05-10 09:15, 5 trips left
    transit_calypso_record_t *c = &card.contracts[0];
    c->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c->data, c->len, 6, 16, 11209);
    transit_set_bits_be(c->data, c->len, 22, 8, 3);
    transit_set_bits_be(c->data, c->len, 112, 14, (24u << 9) | (5u << 5) | 10);
    transit_set_bits_be(c->data, c->len, 126, 11, (9u << 6) | 15);
    // an empty one
    card.contracts[1].len = TRANSIT_CALYPSO_REC_LEN;
    card.contract_count = 2;

    card.counters.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.counters.data, card.counters.len, 0, 24, 5 * 256);

    // event: ferry, 2024-05-11 10:20, first stamp 10:05, Y 1000, Z 42
    transit_calypso_record_t *e = &card.events[0];
    e->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(e->data, e->len, 1, 16, 11209);
    transit_set_bits_be(e->data, e->len, 73, 16, 11209);
    transit_set_bits_be(e->data, e->len, 93, 14, (24u << 9) | (5u << 5) | 11);
    transit_set_bits_be(e->data, e->len, 107, 11, (10u << 6) | 5);
    transit_set_bits_be(e->data, e->len, 118, 11, (10u << 6) | 20);
    transit_set_bits_be(e->data, e->len, 138, 4, 5);
    transit_set_bits_be(e->data, e->len, 142, 14, 1000);
    transit_set_bits_be(e->data, e->len, 156, 16, 42);
    card.event_count = 1;

    bool ok = true;
    ok &= transit_check("detect", is_valid_venezia_card(&card), true);
    ok &= transit_calypso_check_identify("identify", &card, "Venezia Unica", TRANSIT_ID_MATCH);
    ok &= transit_calypso_check_identify("not Lisboa Viva", &card, "Lisboa Viva", TRANSIT_ID_NONE);

    char buf[48];
    en1545_parsed_t env;
    (void)en1545_parse(card.env.data, card.env.len, 0, &venezia_env, &env);
    en1545_date_packed_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    ok &= transit_check_str("env validity end", buf, "2026-12-31");
    ok &= transit_check("profile", en1545_get_or(&env, "HolderProfileNumber", 0, 0), VENEZIA_PROFILE_NORMAL);

    ok &= transit_check("contract used", venezia_contract_used(c), true);
    ok &= transit_check("empty contract", venezia_contract_used(&card.contracts[1]), false);
    en1545_parsed_t cp;
    (void)en1545_parse(c->data, c->len, 0, &venezia_contract, &cp);
    ok &= transit_check("contract tariff", en1545_get_or(&cp, "ContractTariff", 0, 0), 11209);
    en1545_datetime_packed_str(buf, sizeof(buf), en1545_get_or(&cp, "ContractSaleDate", 0, 0), en1545_get_or(&cp, "ContractSaleTime", 0, 0));
    ok &= transit_check_str("contract sold", buf, "2024-05-10 09:15");

    en1545_parsed_t ep;
    (void)en1545_parse(e->data, e->len, 0, &venezia_event, &ep);
    en1545_datetime_packed_str(buf, sizeof(buf), en1545_get_or(&ep, "EventDate", 0, 0), en1545_get_or(&ep, "EventTime", 0, 0));
    ok &= transit_check_str("event time", buf, "2024-05-11 10:20");
    ok &= transit_check_str("event mode", venezia_mode_str(&ep), "ferry");
    ok &= transit_check("event Z", en1545_get_or(&ep, "Z", 0, 0), 42);
    ok &= transit_check("event contract 1", en1545_get_or(&ep, "ContractsTariff", 0, 0), 11209);

    if (ok) {
        ok &= (venezia_parser_parse(&card) == PM3_SUCCESS);
    }
    return transit_selftest_result("Venezia Unica", ok);
}

//-----------------------------------------------------------------------------
// Ultralight
//-----------------------------------------------------------------------------

static const uint16_t venezia_ul_magics[] = {0x30DE, 0x3186, 0x4CA8, 0x6221};

// page 0 bytes 0..2 and page 1, little endian
static uint64_t venezia_ul_serial(const uint8_t *data) {
    uint64_t v = 0;
    for (int i = 6; i >= 0; i--) {
        v = (v << 8) | data[(i < 3) ? i : i + 1];
    }
    return v;
}

static bool venezia_ul_trip_used(const uint8_t *block) {
    return transit_is_zero(block + 1, 11) == false;
}

static void venezia_ul_parse_trip(const uint8_t *block, uint64_t format, en1545_parsed_t *t) {
    (void)en1545_parse(block, VENEZIA_UL_BLOCK_LEN, 0, (format == 1) ? &venezia_ul_trip1 : &venezia_ul_trip2, t);
}

bool is_valid_venezia_ul_card(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < VENEZIA_UL_MIN_LEN) {
        return false;
    }
    uint16_t magic = (uint16_t)((data[3 * VENEZIA_UL_PAGE] << 8) | data[(3 * VENEZIA_UL_PAGE) + 1]);
    for (size_t i = 0; i < ARRAYLEN(venezia_ul_magics); i++) {
        if (venezia_ul_magics[i] == magic) {
            return true;
        }
    }
    return false;
}

int venezia_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_venezia_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    en1545_parsed_t head;
    (void)en1545_parse(data + VENEZIA_UL_HEAD_OFF, VENEZIA_UL_BLOCK_LEN, 0, &venezia_ul_head, &head);
    uint64_t format = en1545_get_or(&head, "TripFormat", 0, 0);

    transit_print_header("Venezia Unica ticket (Venice)");
    transit_print_kv("Serial", _YELLOW_("%" PRIu64), venezia_ul_serial(data));

    char buf[64];
    venezia_tariff_line(buf, sizeof(buf), en1545_get_or(&head, "ContractTariff", 0, 0));
    transit_print_kv("Product", "%s", buf);
    transit_print_kv("Trip format", "%" PRIu64, format);
    uint16_t otp = (uint16_t)((data[(3 * VENEZIA_UL_PAGE) + 2] << 8) | data[(3 * VENEZIA_UL_PAGE) + 3]);
    transit_print_kv("State", "%s ( OTP %04X )", (otp == 0) ? "not used yet" : "started", otp);
    transit_print_kv("Authenticator", "%08" PRIX64, en1545_get_or(&head, "ContractAuthenticator", 0, 0));

    // validity end comes with the latest trip
    uint64_t best_date = 0, best_time = 0, end_date = 0, end_time = 0;
    for (uint8_t i = 0; i < 2; i++) {
        const uint8_t *block = data + ((8 + (i * 4)) * VENEZIA_UL_PAGE);
        if (venezia_ul_trip_used(block) == false) {
            continue;
        }
        en1545_parsed_t t;
        venezia_ul_parse_trip(block, format, &t);
        uint64_t d = en1545_get_or(&t, "EventDate", 0, 0);
        uint64_t tm = en1545_get_or(&t, "EventTime", 0, 0);

        char label[16];
        char when[32];
        snprintf(label, sizeof(label), "Trip %u", i + 1);
        en1545_datetime_packed_str(when, sizeof(when), d, tm);
        transit_print_kv(label, _YELLOW_("%s") "  %s", when, venezia_mode_str(&t));
        en1545_datetime_packed_str(when, sizeof(when), d, en1545_get_or(&t, "EventFirstStampTime", 0, 0));
        transit_print_kv("  First stamp", "%s", when);
        transit_print_kv("  Y / Z", "%" PRIu64 " / %" PRIu64, en1545_get_or(&t, "Y", 0, 0), en1545_get_or(&t, "Z", 0, 0));

        if ((d << 11 | tm) >= (best_date << 11 | best_time) && en1545_get(&t, "ContractEndDate", 0, NULL)) {
            best_date = d;
            best_time = tm;
            end_date = en1545_get_or(&t, "ContractEndDate", 0, 0);
            end_time = en1545_get_or(&t, "ContractEndTime", 0, 0);
        }
    }
    if (end_date != 0) {
        en1545_datetime_packed_str(buf, sizeof(buf), end_date, end_time);
        transit_print_kv("Valid until", _YELLOW_("%s"), buf);
    }
    return PM3_SUCCESS;
}

int venezia_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Venezia Unica Ultralight decode");

    uint8_t data[VENEZIA_UL_MIN_LEN] = {0};
    static const uint8_t uid[] = {0x04, 0x11, 0x22, 0x00, 0x33, 0x44, 0x55, 0x66};
    memcpy(data, uid, sizeof(uid));
    data[12] = 0x30;
    data[13] = 0xDE;
    data[15] = 0x01;

    // head: trip format 2, airport bus ticket
    uint8_t *head = data + VENEZIA_UL_HEAD_OFF;
    transit_set_bits_be(head, VENEZIA_UL_BLOCK_LEN, 32, 4, 2);
    transit_set_bits_be(head, VENEZIA_UL_BLOCK_LEN, 36, 16, 12106);

    // trip 1: bus, 2024-05-11 10:20, valid until 2024-05-11 11:35
    uint8_t *t = data + (8 * VENEZIA_UL_PAGE);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 8, 11, (10u << 6) | 20);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 19, 14, 7);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 35, 14, (24u << 9) | (5u << 5) | 11);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 49, 11, (10u << 6) | 20);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 62, 14, (24u << 9) | (5u << 5) | 11);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 76, 11, (11u << 6) | 35);
    transit_set_bits_be(t, VENEZIA_UL_BLOCK_LEN, 87, 4, 1);

    bool ok = true;
    ok &= transit_check("detect", is_valid_venezia_ul_card(data, sizeof(data)), true);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "Venezia Unica", TRANSIT_ID_POSSIBLE);
    ok &= transit_check("serial", venezia_ul_serial(data), 28804199028494596ULL);

    en1545_parsed_t h;
    (void)en1545_parse(head, VENEZIA_UL_BLOCK_LEN, 0, &venezia_ul_head, &h);
    ok &= transit_check("trip format", en1545_get_or(&h, "TripFormat", 0, 0), 2);
    ok &= transit_check_str("product", venezia_tariff_str(en1545_get_or(&h, "ContractTariff", 0, 0)), "Airport bus ticket");

    ok &= transit_check("trip 1 used", venezia_ul_trip_used(t), true);
    ok &= transit_check("trip 2 unused", venezia_ul_trip_used(data + (12 * VENEZIA_UL_PAGE)), false);
    en1545_parsed_t tp;
    venezia_ul_parse_trip(t, 2, &tp);
    char buf[32];
    en1545_datetime_packed_str(buf, sizeof(buf), en1545_get_or(&tp, "EventDate", 0, 0), en1545_get_or(&tp, "EventTime", 0, 0));
    ok &= transit_check_str("trip time", buf, "2024-05-11 10:20");
    en1545_datetime_packed_str(buf, sizeof(buf), en1545_get_or(&tp, "ContractEndDate", 0, 0), en1545_get_or(&tp, "ContractEndTime", 0, 0));
    ok &= transit_check_str("valid until", buf, "2024-05-11 11:35");
    ok &= transit_check_str("trip mode", venezia_mode_str(&tp), "bus");

    // other magic does not match
    data[13] = 0xDF;
    ok &= transit_check("rejects other", is_valid_venezia_ul_card(data, sizeof(data)), false);
    data[13] = 0xDE;

    if (ok) {
        ok &= (venezia_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Venezia Unica Ultralight", ok);
}
