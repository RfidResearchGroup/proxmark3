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
// Pisa Carta Mobile (Italy) parser, Calypso card and Ultralight ticket
//-----------------------------------------------------------------------------

#include "parsepisa.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                 // PrintAndLogEx
#include "parsecalypso.h"

#define PISA_SECS_TO_1997       ((int64_t)TRANSIT_DAYS_TO_1997 * 86400)

#define PISA_REC_LEN            48

#define PISA_UL_PAGE            4
#define PISA_UL_MIN_LEN         (16 * PISA_UL_PAGE)
#define PISA_UL_BLOCK_LEN       16

//-----------------------------------------------------------------------------
// Calypso layouts, Rome local time
//-----------------------------------------------------------------------------

// remainder zero filled
static const en1545_field_t pi_env_fields[] = {
    EN1545_INT("EnvVersionNumber", 5),
    EN1545_INT("EnvNetworkId", 24),
    EN1545_INT("EnvUnknownA", 44),
    EN1545_INT("EnvApplicationIssueDate", 14),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("HolderBirthDate", 32),
};

static const en1545_field_t pisa_env = EN1545_CONTAINER(pi_env_fields);

static const en1545_field_t pi_c_fields[] = {
    EN1545_INT("ContractUnknownA", 21),
    EN1545_INT("ContractTariff", 16),
    EN1545_INT("ContractUnknownB", 92),
    EN1545_INT("ContractSaleDate", 14),
};

static const en1545_field_t pisa_contract = EN1545_CONTAINER(pi_c_fields);

// 48 byte record
static const en1545_field_t pi_e_fields[] = {
    EN1545_INT("EventUnknownA", 71),
    EN1545_INT("EventDateTime", 30),
    EN1545_INT("EventUnknownB", 82),
    EN1545_INT("EventFirstStampDateTime", 30),
    EN1545_INT("ValueA", 16),
    EN1545_INT("EventUnknownC", 92),
    EN1545_INT("ValueB", 16),
    EN1545_INT("EventUnknownD", 47),
};

static const en1545_field_t pisa_event = EN1545_CONTAINER(pi_e_fields);

static const en1545_field_t pi_se_fields[] = {
    EN1545_INT("EventUnknownA", 13),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
};

static const en1545_field_t pisa_special_event = EN1545_CONTAINER(pi_se_fields);

// pages 8..11 and 12..15
static const en1545_field_t pi_ul_t_fields[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
    EN1545_INT("EventUnknownA", 18),
    EN1545_INT("ValueB", 16),
    EN1545_INT("ValueA", 16),
    EN1545_INT("EventUnknownB", 37),
    EN1545_INT("EventAuthenticator", 16),
};

static const en1545_field_t pisa_ul_trip = EN1545_CONTAINER(pi_ul_t_fields);

//-----------------------------------------------------------------------------
// Lookups, from Metrodroid PisaLookup
//-----------------------------------------------------------------------------

static const char *pisa_tariff_str(uint64_t tariff) {
    switch (tariff) {
        case 316:
            return "Yearly subscription Pisa";
        case 317:
            return "Monthly subscription Pisa";
        case 322:
            return "Pack of 10 tickets for 70 minutes";
        case 385:
            return "Trimestrial subscription Pisa";
        default:
            return NULL;
    }
}

// subscriptions have no trip counter
static bool pisa_tariff_uses_counter(uint64_t tariff) {
    return tariff != 316 && tariff != 317 && tariff != 385;
}

static void pisa_datetime_str(char *out, size_t outlen, uint64_t secs) {
    if (secs == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, (int64_t)secs + PISA_SECS_TO_1997);
}

//-----------------------------------------------------------------------------
// Calypso
//-----------------------------------------------------------------------------

static bool pisa_contract_used(const transit_calypso_record_t *rec) {
    if (rec->len < 3) {
        return false;
    }
    bool all_ff = true;
    for (uint8_t i = 0; i < rec->len; i++) {
        if (rec->data[i] != 0xFF) {
            all_ff = false;
            break;
        }
    }
    return all_ff == false && transit_bits_be(rec->data, rec->len, 0, 22) != 0;
}

// serial is the second environment record in ASCII
static bool pisa_serial_str(const transit_calypso_card_t *card, char *out, size_t outlen) {
    size_t n = 0;
    for (uint8_t i = 0; i < card->env2.len && n + 1 < outlen; i++) {
        uint8_t c = card->env2.data[i];
        if (c == 0x00 || c == 0xFF) {
            break;
        }
        out[n++] = (c >= 0x20 && c < 0x7F) ? (char)c : '.';
    }
    out[n] = '\0';
    return n > 0;
}

static void pisa_print_contract(const transit_calypso_card_t *card, uint8_t recno) {
    en1545_parsed_t c;
    const transit_calypso_record_t *rec = &card->contracts[recno - 1];
    (void)en1545_parse(rec->data, rec->len, 0, &pisa_contract, &c);

    char label[24];
    char buf[32];
    uint64_t tariff = en1545_get_or(&c, "ContractTariff", 0, 0);
    const char *name = pisa_tariff_str(tariff);
    snprintf(label, sizeof(label), "Contract %u", recno);
    if (name != NULL) {
        transit_print_kv(label, _YELLOW_("%s") " ( %" PRIu64 " )", name, tariff);
    } else {
        transit_print_kv(label, "tariff " _YELLOW_("%" PRIu64), tariff);
    }

    en1545_date_str(buf, sizeof(buf), en1545_get_or(&c, "ContractSaleDate", 0, 0));
    transit_print_kv("  Sold", "%s", buf);

    uint32_t ctr;
    if (pisa_tariff_uses_counter(tariff) && calypso_contract_counter(card, recno, &ctr)) {
        transit_print_kv("  Trips left", _GREEN_("%u"), ctr);
    }
}

static void pisa_print_event(const transit_calypso_card_t *card, uint8_t n) {
    en1545_parsed_t e;
    (void)en1545_parse(card->events[n].data, card->events[n].len, 0, &pisa_event, &e);

    char label[16];
    char when[32];
    snprintf(label, sizeof(label), "Event %u", n + 1);
    pisa_datetime_str(when, sizeof(when), en1545_get_or(&e, "EventDateTime", 0, 0));
    transit_print_kv(label, _YELLOW_("%s"), when);
    pisa_datetime_str(when, sizeof(when), en1545_get_or(&e, "EventFirstStampDateTime", 0, 0));
    transit_print_kv("  First stamp", "%s", when);
    uint64_t b;
    if (en1545_get(&e, "ValueB", 0, &b)) {
        transit_print_kv("  Value A / B", "%" PRIu64 " / %" PRIu64, en1545_get_or(&e, "ValueA", 0, 0), b);
    } else {
        transit_print_kv("  Value A", "%" PRIu64, en1545_get_or(&e, "ValueA", 0, 0));
    }
}

static void pisa_print_special_event(const transit_calypso_card_t *card, uint8_t n) {
    en1545_parsed_t e;
    (void)en1545_parse(card->special_events[n].data, card->special_events[n].len, 0, &pisa_special_event, &e);

    char label[20];
    char when[32];
    snprintf(label, sizeof(label), "Special %u", n + 1);
    en1545_datetime_str(when, sizeof(when), en1545_get_or(&e, "EventDate", 0, 0), en1545_get_or(&e, "EventTime", 0, 0));
    transit_print_kv(label, _YELLOW_("%s"), when);
}

bool is_valid_pisa_card(const transit_calypso_card_t *card) {
    if (card == NULL || card->env.len < 4) {
        return false;
    }
    return transit_bits_be(card->env.data, card->env.len, 5, 24) == PISA_NETWORK_ID;
}

int pisa_parser_parse(const transit_calypso_card_t *card) {
    if (is_valid_pisa_card(card) == false) {
        return PM3_EINVARG;
    }

    en1545_parsed_t env;
    (void)en1545_parse(card->env.data, card->env.len, 0, &pisa_env, &env);

    transit_print_header("Carta Mobile (Pisa)");

    char buf[TRANSIT_CALYPSO_REC_MAX + 1];
    if (pisa_serial_str(card, buf, sizeof(buf))) {
        transit_print_kv("Card number", _YELLOW_("%s"), buf);
    }
    calypso_print_serial(card, false);

    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationIssueDate", 0, 0));
    transit_print_kv("Issued", "%s", buf);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    transit_print_kv("Valid until", _YELLOW_("%s"), buf);
    calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)en1545_get_or(&env, "HolderBirthDate", 0, 0));
    transit_print_kv("Birth date", "%s", buf);

    for (uint8_t i = 0; i < card->contract_count && i < TRANSIT_CALYPSO_MAX_CONTRACTS; i++) {
        if (pisa_contract_used(&card->contracts[i])) {
            pisa_print_contract(card, i + 1);
        }
    }
    for (uint8_t i = 0; i < card->event_count && i < TRANSIT_CALYPSO_MAX_EVENTS; i++) {
        if (calypso_record_empty(&card->events[i]) == false) {
            pisa_print_event(card, i);
        }
    }
    for (uint8_t i = 0; i < card->special_event_count && i < TRANSIT_CALYPSO_MAX_EVENTS; i++) {
        if (calypso_record_empty(&card->special_events[i]) == false) {
            pisa_print_special_event(card, i);
        }
    }
    return PM3_SUCCESS;
}

int pisa_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Pisa Carta Mobile decode");

    transit_calypso_card_t card;
    memset(&card, 0, sizeof(card));

    // env: issued 2023-09-01, valid to 2028-08-31, born 1990-04-12
    int32_t issued = transit_days_from_civil(2023, 9, 1) - TRANSIT_DAYS_TO_1997;
    int32_t until = transit_days_from_civil(2028, 8, 31) - TRANSIT_DAYS_TO_1997;
    card.env.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.env.data, card.env.len, 0, 5, 1);
    transit_set_bits_be(card.env.data, card.env.len, 5, 24, PISA_NETWORK_ID);
    transit_set_bits_be(card.env.data, card.env.len, 73, 14, (uint64_t)issued);
    transit_set_bits_be(card.env.data, card.env.len, 87, 14, (uint64_t)until);
    transit_set_bits_be(card.env.data, card.env.len, 101, 32, 0x19900412);

    static const char serial[] = "PI0012345678";
    card.env2.len = TRANSIT_CALYPSO_REC_LEN;
    memcpy(card.env2.data, serial, sizeof(serial) - 1);

    // contract 1: 10 tickets sold 2024-03-01, 7 left. contract 2: monthly, no counter
    int32_t sold = transit_days_from_civil(2024, 3, 1) - TRANSIT_DAYS_TO_1997;
    transit_calypso_record_t *c = &card.contracts[0];
    c->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c->data, c->len, 0, 21, 0x1234);
    transit_set_bits_be(c->data, c->len, 21, 16, 322);
    transit_set_bits_be(c->data, c->len, 129, 14, (uint64_t)sold);
    transit_calypso_record_t *c2 = &card.contracts[1];
    c2->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c2->data, c2->len, 0, 21, 0x1234);
    transit_set_bits_be(c2->data, c2->len, 21, 16, 317);
    transit_set_bits_be(c2->data, c2->len, 129, 14, (uint64_t)sold);
    // unused, all FF
    card.contracts[2].len = TRANSIT_CALYPSO_REC_LEN;
    memset(card.contracts[2].data, 0xFF, TRANSIT_CALYPSO_REC_LEN);
    card.contract_count = 3;

    card.counters.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.counters.data, card.counters.len, 0, 24, 7);

    // event 2024-03-15 08:30:00, first stamp 08:10:00
    uint64_t day = (uint64_t)(transit_days_from_civil(2024, 3, 15) - TRANSIT_DAYS_TO_1997) * 86400;
    transit_calypso_record_t *e = &card.events[0];
    e->len = PISA_REC_LEN;
    transit_set_bits_be(e->data, e->len, 71, 30, day + (8 * 3600) + (30 * 60));
    transit_set_bits_be(e->data, e->len, 183, 30, day + (8 * 3600) + (10 * 60));
    transit_set_bits_be(e->data, e->len, 213, 16, 42);
    transit_set_bits_be(e->data, e->len, 321, 16, 7);
    card.event_count = 1;

    // special event 2024-03-16 12:05
    transit_calypso_record_t *se = &card.special_events[0];
    se->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(se->data, se->len, 13, 14, (uint64_t)(transit_days_from_civil(2024, 3, 16) - TRANSIT_DAYS_TO_1997));
    transit_set_bits_be(se->data, se->len, 27, 11, (12 * 60) + 5);
    card.special_event_count = 1;

    bool ok = true;
    ok &= transit_check("detect", is_valid_pisa_card(&card), true);
    ok &= transit_calypso_check_identify("identify", &card, "Pisa Carta Mobile", TRANSIT_ID_MATCH);
    ok &= transit_calypso_check_identify("not Venezia Unica", &card, "Venezia Unica", TRANSIT_ID_NONE);

    char buf[48];
    ok &= transit_check("serial", pisa_serial_str(&card, buf, sizeof(buf)), true);
    ok &= transit_check_str("serial text", buf, serial);

    en1545_parsed_t env;
    (void)en1545_parse(card.env.data, card.env.len, 0, &pisa_env, &env);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    ok &= transit_check_str("env validity end", buf, "2028-08-31");
    calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)en1545_get_or(&env, "HolderBirthDate", 0, 0));
    ok &= transit_check_str("birth date", buf, "1990-04-12");

    ok &= transit_check("contract used", pisa_contract_used(c), true);
    ok &= transit_check("all FF contract", pisa_contract_used(&card.contracts[2]), false);
    en1545_parsed_t cp;
    (void)en1545_parse(c->data, c->len, 0, &pisa_contract, &cp);
    ok &= transit_check("contract tariff", en1545_get_or(&cp, "ContractTariff", 0, 0), 322);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&cp, "ContractSaleDate", 0, 0));
    ok &= transit_check_str("contract sold", buf, "2024-03-01");
    ok &= transit_check("carnet counts", pisa_tariff_uses_counter(322), true);
    ok &= transit_check("monthly no counter", pisa_tariff_uses_counter(317), false);

    en1545_parsed_t ep;
    (void)en1545_parse(e->data, e->len, 0, &pisa_event, &ep);
    pisa_datetime_str(buf, sizeof(buf), en1545_get_or(&ep, "EventDateTime", 0, 0));
    ok &= transit_check_str("event time", buf, "2024-03-15 08:30:00");
    pisa_datetime_str(buf, sizeof(buf), en1545_get_or(&ep, "EventFirstStampDateTime", 0, 0));
    ok &= transit_check_str("event first stamp", buf, "2024-03-15 08:10:00");
    ok &= transit_check("event value A", en1545_get_or(&ep, "ValueA", 0, 0), 42);
    ok &= transit_check("event value B", en1545_get_or(&ep, "ValueB", 0, 0), 7);
    // a 29 byte record ends before value B
    (void)en1545_parse(e->data, TRANSIT_CALYPSO_REC_LEN, 0, &pisa_event, &ep);
    ok &= transit_check("short record, no B", en1545_get(&ep, "ValueB", 0, NULL), false);

    en1545_parsed_t sp;
    (void)en1545_parse(se->data, se->len, 0, &pisa_special_event, &sp);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&sp, "EventDate", 0, 0), en1545_get_or(&sp, "EventTime", 0, 0));
    ok &= transit_check_str("special event", buf, "2024-03-16 12:05");

    if (ok) {
        ok &= (pisa_parser_parse(&card) == PM3_SUCCESS);
    }
    return transit_selftest_result("Pisa Carta Mobile", ok);
}

//-----------------------------------------------------------------------------
// Ultralight
//-----------------------------------------------------------------------------

static bool pisa_ul_trip_used(const uint8_t *block) {
    return transit_is_zero(block, 4) == false;
}

bool is_valid_pisa_ul_card(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < PISA_UL_MIN_LEN) {
        return false;
    }
    return transit_bits_be(data + (4 * PISA_UL_PAGE), 3, 0, 24) == PISA_NETWORK_ID;
}

int pisa_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_pisa_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("Pisa Ultralight ticket");
    transit_print_kv("A", "%u", data[(4 * PISA_UL_PAGE) + 3]);
    transit_print_kv("B", "%016" PRIX64, transit_bits_be(data + (6 * PISA_UL_PAGE), 8, 0, 64));

    for (uint8_t i = 0; i < 2; i++) {
        const uint8_t *block = data + ((8 + (i * 4)) * PISA_UL_PAGE);
        if (pisa_ul_trip_used(block) == false) {
            continue;
        }
        en1545_parsed_t t;
        (void)en1545_parse(block, PISA_UL_BLOCK_LEN, 0, &pisa_ul_trip, &t);

        char label[16];
        char when[32];
        snprintf(label, sizeof(label), "Trip %u", i + 1);
        en1545_datetime_str(when, sizeof(when), en1545_get_or(&t, "EventDate", 0, 0), en1545_get_or(&t, "EventTime", 0, 0));
        transit_print_kv(label, _YELLOW_("%s"), when);
        transit_print_kv("  Value A / B", "%" PRIu64 " / %" PRIu64, en1545_get_or(&t, "ValueA", 0, 0), en1545_get_or(&t, "ValueB", 0, 0));
        transit_print_kv("  Auth", "%04" PRIX64, en1545_get_or(&t, "EventAuthenticator", 0, 0));
    }
    return PM3_SUCCESS;
}

int pisa_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Pisa Ultralight decode");

    uint8_t data[PISA_UL_MIN_LEN] = {0};
    static const uint8_t uid[] = {0x04, 0x11, 0x22, 0x00, 0x33, 0x44, 0x55, 0x66};
    memcpy(data, uid, sizeof(uid));

    uint8_t *p4 = data + (4 * PISA_UL_PAGE);
    p4[0] = 0x38;
    p4[1] = 0x01;
    p4[2] = 0x00;
    p4[3] = 0x07;
    static const uint8_t b[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    memcpy(data + (6 * PISA_UL_PAGE), b, sizeof(b));

    // trip 1: 2024-05-11 10:20, value A 3, value B 9, auth BEEF
    uint8_t *t = data + (8 * PISA_UL_PAGE);
    transit_set_bits_be(t, PISA_UL_BLOCK_LEN, 0, 14, (uint64_t)(transit_days_from_civil(2024, 5, 11) - TRANSIT_DAYS_TO_1997));
    transit_set_bits_be(t, PISA_UL_BLOCK_LEN, 14, 11, (10 * 60) + 20);
    transit_set_bits_be(t, PISA_UL_BLOCK_LEN, 43, 16, 9);
    transit_set_bits_be(t, PISA_UL_BLOCK_LEN, 59, 16, 3);
    transit_set_bits_be(t, PISA_UL_BLOCK_LEN, 112, 16, 0xBEEF);

    bool ok = true;
    ok &= transit_check("detect", is_valid_pisa_ul_card(data, sizeof(data)), true);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "Pisa Carta Mobile", TRANSIT_ID_POSSIBLE);
    ok &= transit_check("trip 1 used", pisa_ul_trip_used(t), true);
    ok &= transit_check("trip 2 unused", pisa_ul_trip_used(data + (12 * PISA_UL_PAGE)), false);

    en1545_parsed_t tp;
    (void)en1545_parse(t, PISA_UL_BLOCK_LEN, 0, &pisa_ul_trip, &tp);
    char buf[32];
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&tp, "EventDate", 0, 0), en1545_get_or(&tp, "EventTime", 0, 0));
    ok &= transit_check_str("trip time", buf, "2024-05-11 10:20");
    ok &= transit_check("trip value A", en1545_get_or(&tp, "ValueA", 0, 0), 3);
    ok &= transit_check("trip value B", en1545_get_or(&tp, "ValueB", 0, 0), 9);
    ok &= transit_check("trip auth", en1545_get_or(&tp, "EventAuthenticator", 0, 0), 0xBEEF);

    p4[2] = 0x01;
    ok &= transit_check("rejects other", is_valid_pisa_ul_card(data, sizeof(data)), false);
    p4[2] = 0x00;

    if (ok) {
        ok &= (pisa_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Pisa Ultralight", ok);
}
