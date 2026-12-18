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
// MOBIB (Brussels, Belgium) Calypso parser
// Station names from resources/stations/mobib.json, Metrodroid data/mobib
// (GPLv3, STIB/MIVB and MOBIB Extractor data), see its NOTICE.
//-----------------------------------------------------------------------------

#include "parsemobib.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsecalypso.h"

#define MOBIB_EXT_HOLDER_LEN    (2 * TRANSIT_CALYPSO_REC_MAX)
#define MOBIB_EXT_NAME_OFF      205
#define MOBIB_EXT_NAME_BITS     259

// tariff bits 10..12, 4 = the counter is not a trip count
#define MOBIB_COUNTER_USE_NONE  4

#define MOBIB_PROVIDER_BUS      0x0F
#define MOBIB_PROVIDER_TRAM     0x16

//-----------------------------------------------------------------------------
// Layouts, picked by the 6 bit version in front of each record
//-----------------------------------------------------------------------------

// version 0..2
static const en1545_field_t mb_env_v2_fields[] = {
    EN1545_INT("EnvVersionNumber", 6),
    EN1545_INT("EnvUnknownA", 7),
    EN1545_INT("EnvNetworkId", 24),
    EN1545_INT("EnvUnknownB", 9),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("EnvUnknownC", 6),
    EN1545_INT("HolderBirthDate", 32),
    EN1545_INT("EnvCardSerial", 76),
    EN1545_INT("EnvUnknownD", 5),
    EN1545_INT("HolderIntPostalCode", 14),
    EN1545_INT("EnvUnknownE", 34),
};

// version 3 and up
static const en1545_field_t mb_env_v3_fields[] = {
    EN1545_INT("EnvVersionNumber", 6),
    EN1545_INT("EnvUnknownA", 7),
    EN1545_INT("EnvNetworkId", 24),
    EN1545_INT("EnvUnknownB", 5),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("EnvUnknownC", 10),
    EN1545_INT("HolderBirthDate", 32),
    EN1545_INT("EnvCardSerial", 76),
    EN1545_INT("EnvUnknownD", 5),
    EN1545_INT("HolderIntPostalCode", 14),
    EN1545_INT("EnvUnknownE", 34),
};

static const en1545_field_t mobib_env_v2 = EN1545_CONTAINER(mb_env_v2_fields);
static const en1545_field_t mobib_env_v3 = EN1545_CONTAINER(mb_env_v3_fields);

// records 1 and 2 of 3F1C back to back, name in 5 bit letters
static const en1545_field_t mb_ext_fields[] = {
    EN1545_INT("ExtHolderUnknownA", 18),
    EN1545_INT("ExtHolderCardSerial", 76),
    EN1545_INT("ExtHolderUnknownB", 16),
    EN1545_INT("ExtHolderUnknownC", 58),
    EN1545_INT("ExtHolderDateOfBirth", 32),
    EN1545_INT("ExtHolderGender", 2),
    EN1545_INT("ExtHolderUnknownD", 3),
    EN1545_INT("ExtHolderName", MOBIB_EXT_NAME_BITS),
};

static const en1545_field_t mobib_ext_holder = EN1545_CONTAINER(mb_ext_fields);

// version 0..3
static const en1545_field_t mb_c_v3_fields[] = {
    EN1545_INT("ContractVersion", 6),
    EN1545_INT("ContractUnknownB", 21),
    EN1545_INT("ContractTariff", 14),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractUnknownC", 48),
    EN1545_INT("ContractPriceAmount", 16),
    EN1545_INT("ContractUnknownD", 113),
};

static const en1545_field_t mb_c_duration[] = {
    EN1545_INT("ContractDurationUnits", 2),
    EN1545_INT("ContractDuration", 8),
};

static const en1545_field_t mb_c_bitmap[] = {
    EN1545_INT("ContractNeverSeen0", 5),
    EN1545_INT("ContractNeverSeen1", 5),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_CONTAINER(mb_c_duration),
    EN1545_INT("ContractNeverSeen4", 8),
};

// version 4 and up
static const en1545_field_t mb_c_v4_fields[] = {
    EN1545_INT("ContractVersion", 6),
    EN1545_INT("ContractUnknownA", 19),
    EN1545_INT("ContractTariff", 14),
    EN1545_INT("ContractUnknownB", 50),
    EN1545_INT("ContractPriceAmount", 16),
    EN1545_INT("ContractUnknownC", 6),
    EN1545_BITMAP(mb_c_bitmap),
    EN1545_INT("ContractUnknownD", 24),
};

static const en1545_field_t mobib_contract_v3 = EN1545_CONTAINER(mb_c_v3_fields);
static const en1545_field_t mobib_contract_v4 = EN1545_CONTAINER(mb_c_v4_fields);

// version 0..2, times are Brussels local
static const en1545_field_t mb_e_v2_fields[] = {
    EN1545_INT("EventVersion", 6),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
    EN1545_INT("EventUnknownB", 21),
    EN1545_INT("EventPassengerCount", 5),
    EN1545_INT("EventUnknownC", 14),
    EN1545_INT("EventLocationIdBus", 12),
    EN1545_INT("EventRouteNumber", 16),
    EN1545_INT("EventServiceProvider", 5),
    EN1545_INT("EventLocationId", 17),
    EN1545_INT("EventUnknownE", 10),
    EN1545_INT("EventUnknownF", 7),
    EN1545_INT("EventSerialNumber", 24),
    EN1545_INT("EventTransferNumber", 24),
    EN1545_INT("EventFirstStampDate", 14),
    EN1545_INT("EventFirstStampTime", 11),
    EN1545_INT("EventUnknownG", 21),
};

static const en1545_field_t mb_e_bus[] = {
    EN1545_INT("EventUnknownB2", 4),
    EN1545_INT("EventLocationIdBus", 12),
};

static const en1545_field_t mb_e_place[] = {
    EN1545_INT("EventServiceProvider", 5),
    EN1545_INT("EventLocationId", 17),
    EN1545_INT("EventUnknownE1", 10),
};

static const en1545_field_t mb_e_loc[] = {
    EN1545_CONTAINER(mb_e_bus),
    EN1545_INT("EventRouteNumber", 16),
    EN1545_INT("EventNeverSeen2", 16),
    EN1545_INT("EventNeverSeen3", 16),
    EN1545_CONTAINER(mb_e_place),
};

static const en1545_field_t mb_e_first[] = {
    EN1545_INT("EventFirstStampDate", 14),
    EN1545_INT("EventFirstStampTime", 11),
};

static const en1545_field_t mb_e_ext[] = {
    EN1545_INT("EventSerialNumber", 24),
    EN1545_INT("EventUnknownF", 16),
    EN1545_INT("EventTransferNumber", 8),
    EN1545_INT("EventNeverSeenA3", 16),
    EN1545_CONTAINER(mb_e_first),
    EN1545_INT("EventNeverSeenA5", 16),
};

// version 3 and up
static const en1545_field_t mb_e_v3_fields[] = {
    EN1545_INT("EventVersion", 6),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
    EN1545_INT("EventUnknownB1", 31),
    EN1545_BITMAP(mb_e_loc),
    EN1545_BITMAP(mb_e_ext),
    EN1545_INT("EventUnknownG", 21),
};

static const en1545_field_t mobib_event_v2 = EN1545_CONTAINER(mb_e_v2_fields);
static const en1545_field_t mobib_event_v3 = EN1545_CONTAINER(mb_e_v3_fields);

//-----------------------------------------------------------------------------
// Helpers
//-----------------------------------------------------------------------------

static uint8_t mobib_version(const transit_calypso_record_t *rec) {
    return (uint8_t)transit_bits_be(rec->data, rec->len, 0, 6);
}

static void mobib_parse_env(const transit_calypso_card_t *card, en1545_parsed_t *env) {
    const en1545_field_t *f = (mobib_version(&card->env) <= 2) ? &mobib_env_v2 : &mobib_env_v3;
    (void)en1545_parse(card->env.data, card->env.len, 0, f, env);
}

static void mobib_parse_contract(const transit_calypso_record_t *rec, en1545_parsed_t *c) {
    const en1545_field_t *f = (mobib_version(rec) <= 3) ? &mobib_contract_v3 : &mobib_contract_v4;
    (void)en1545_parse(rec->data, rec->len, 0, f, c);
}

static void mobib_parse_event(const transit_calypso_record_t *rec, en1545_parsed_t *e) {
    const en1545_field_t *f = (mobib_version(rec) <= 2) ? &mobib_event_v2 : &mobib_event_v3;
    (void)en1545_parse(rec->data, rec->len, 0, f, e);
}

// Number printed on the card, BCD from environment bit 98: 6 / 12 / 1 digits
static bool mobib_card_number(const transit_calypso_card_t *card, char *out, size_t outlen) {
    if (card->env.len < 22) {
        return false;
    }
    const uint8_t *d = card->env.data;
    size_t n = card->env.len;
    snprintf(out, outlen, "%06" PRIX64 " / %012" PRIX64 " / %" PRIX64,
             transit_bits_be(d, n, 98, 24), transit_bits_be(d, n, 122, 48), transit_bits_be(d, n, 170, 4));
    return true;
}

// Both 3F1C records back to back, returns the length, 0 when not read
static size_t mobib_holder_ext(const transit_calypso_card_t *card, uint8_t *out) {
    size_t len = 0;
    for (uint8_t i = 0; i < ARRAYLEN(card->holder_ext); i++) {
        memcpy(out + len, card->holder_ext[i].data, card->holder_ext[i].len);
        len += card->holder_ext[i].len;
    }
    return len;
}

// Agencies from Metrodroid data/mobib/operators.csv
static const char *mobib_provider_str(uint64_t provider) {
    switch (provider) {
        case 0x00:
            return "Metro";
        case 0x06:
            return "Tramway";
        case 0x07:
            return "Premetro";
        case MOBIB_PROVIDER_BUS:
            return "Bus";
        case MOBIB_PROVIDER_TRAM:
            return "Tram";
        default:
            return "unknown";
    }
}

// Metrodroid key: provider << 22, then bus/tram route << 13 | stop or the station
static const char *mobib_station_name(uint64_t provider, uint64_t route, uint64_t loc) {
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", (uint32_t)((provider << 22) | (route << 13) | loc));
    return transit_station_field("mobib", sid, "name");
}

static void mobib_print_place(const char *label, const char *name, uint64_t v) {
    if (name != NULL) {
        transit_print_kv(label, "%s ( %" PRIu64 " )", name, v);
    } else {
        transit_print_kv(label, "%" PRIu64, v);
    }
}

static const char *mobib_tariff_str(uint64_t tariff) {
    switch (tariff) {
        case 0x2801:
            return "Jump 1 trip";
        case 0x2803:
            return "Jump 10 trips";
        case 0x0805:
            return "Single fare bus airport";
        case 0x303D:
            return "Jump 24h + Bus Airport";
        default:
            return NULL;
    }
}

static uint8_t mobib_counter_use(uint64_t tariff) {
    return (uint8_t)((tariff >> 10) & 0x7);
}

// Purchase day, bits 2..15 of the purse load log, 0 when not read
static uint64_t mobib_purchase_date(const transit_calypso_card_t *card) {
    if (card->ep_load_log.len < 2) {
        return 0;
    }
    return transit_bits_be(card->ep_load_log.data, card->ep_load_log.len, 2, 14);
}

// Highest event serial, the card's transaction counter
static uint64_t mobib_transaction_count(const transit_calypso_card_t *card) {
    uint64_t max = 0;
    for (uint8_t i = 0; i < card->event_count && i < TRANSIT_CALYPSO_MAX_EVENTS; i++) {
        if (calypso_record_empty(&card->events[i])) {
            continue;
        }
        en1545_parsed_t e;
        mobib_parse_event(&card->events[i], &e);
        uint64_t v = en1545_get_or(&e, "EventSerialNumber", 0, 0);
        if (v > max) {
            max = v;
        }
    }
    return max;
}

//-----------------------------------------------------------------------------
// Printing
//-----------------------------------------------------------------------------

static void mobib_print_env(const transit_calypso_card_t *card) {
    en1545_parsed_t env;
    mobib_parse_env(card, &env);

    char buf[32];
    transit_print_kv("Env version", "%" PRIu64, en1545_get_or(&env, "EnvVersionNumber", 0, 0));
    transit_print_kv("Network", "%06" PRIX64, en1545_get_or(&env, "EnvNetworkId", 0, 0));
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    transit_print_kv("Valid until", _YELLOW_("%s"), buf);

    uint64_t v = en1545_get_or(&env, "HolderBirthDate", 0, 0);
    if (v != 0) {
        calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)v);
        transit_print_kv("Env birth date", _YELLOW_("%s"), buf);
    }

    v = en1545_get_or(&env, "HolderIntPostalCode", 0, 0);
    if (v != 0) {
        transit_print_kv("Postal code", "%" PRIu64, v);
    }
}

static void mobib_print_holder(const transit_calypso_card_t *card) {
    uint8_t ext[MOBIB_EXT_HOLDER_LEN];
    size_t len = mobib_holder_ext(card, ext);
    if (len == 0) {
        return;
    }

    en1545_parsed_t h;
    (void)en1545_parse(ext, len, 0, &mobib_ext_holder, &h);

    uint64_t gender = en1545_get_or(&h, "ExtHolderGender", 0, 0);
    transit_print_kv("Card type", "%s", (gender != 0) ? "personal" : "anonymous");

    // anonymous cards keep other data in the name bits
    if (gender == 0) {
        return;
    }

    char name[64];
    (void)en1545_get_string(&h, ext, len, "ExtHolderName", 0, name, sizeof(name));
    transit_print_kv("Holder name", _YELLOW_("%s"), name);
    if (gender == 1) {
        transit_print_kv("Gender", "male");
    } else if (gender == 2) {
        transit_print_kv("Gender", "female");
    } else {
        transit_print_kv("Gender", "%" PRIX64, gender);
    }

    uint64_t dob = en1545_get_or(&h, "ExtHolderDateOfBirth", 0, 0);
    if (dob != 0) {
        char buf[32];
        calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)dob);
        transit_print_kv("Birth date", _YELLOW_("%s"), buf);
    }
}

static void mobib_print_contract(const transit_calypso_card_t *card, uint8_t recno) {
    en1545_parsed_t c;
    mobib_parse_contract(&card->contracts[recno - 1], &c);

    char label[24];
    char buf[32];
    uint64_t v;

    uint64_t tariff = en1545_get_or(&c, "ContractTariff", 0, 0);
    const char *name = mobib_tariff_str(tariff);
    snprintf(label, sizeof(label), "Contract %u", recno);
    transit_print_kv(label, "tariff " _YELLOW_("%04" PRIX64) "%s%s%s", tariff,
                     (name != NULL) ? " ( " : "", (name != NULL) ? name : "", (name != NULL) ? " )" : "");

    en1545_date_str(buf, sizeof(buf), en1545_get_or(&c, "ContractSaleDate", 0, 0));
    transit_print_kv("  Sold", "%s", buf);

    transit_money_str(buf, sizeof(buf), (int64_t)en1545_get_or(&c, "ContractPriceAmount", 0, 0), 2, "EUR");
    transit_print_kv("  Price", "%s", buf);

    if (en1545_get(&c, "ContractDuration", 0, &v)) {
        transit_print_kv("  Duration", "%" PRIu64 " ( units %" PRIu64 " )", v, en1545_get_or(&c, "ContractDurationUnits", 0, 0));
    }

    uint32_t ctr;
    if (calypso_contract_counter(card, recno, &ctr) && mobib_counter_use(tariff) != MOBIB_COUNTER_USE_NONE) {
        transit_print_kv("  Trips left", _GREEN_("%u"), ctr);
    }
}

static void mobib_print_event(const transit_calypso_card_t *card, uint8_t n) {
    en1545_parsed_t e;
    mobib_parse_event(&card->events[n], &e);

    char when[32];
    char label[16];
    en1545_datetime_str(when, sizeof(when), en1545_get_or(&e, "EventDate", 0, 0), en1545_get_or(&e, "EventTime", 0, 0));
    snprintf(label, sizeof(label), "Event %u", n + 1);

    uint64_t provider = 0;
    bool has_provider = en1545_get(&e, "EventServiceProvider", 0, &provider);
    transit_print_kv(label, _YELLOW_("%s") "  %s, transaction %" PRIu64, when,
                     has_provider ? mobib_provider_str(provider) : TRANSIT_NA, en1545_get_or(&e, "EventSerialNumber", 0, 0));

    uint64_t v;
    if (provider == MOBIB_PROVIDER_BUS || provider == MOBIB_PROVIDER_TRAM) {
        uint64_t route = 0;
        if (en1545_get(&e, "EventRouteNumber", 0, &route)) {
            transit_print_kv("  Route", "%" PRIu64, route);
        }
        if (en1545_get(&e, "EventLocationIdBus", 0, &v)) {
            mobib_print_place("  Stop", mobib_station_name(provider, route, v), v);
        }
    } else if (en1545_get(&e, "EventLocationId", 0, &v)) {
        mobib_print_place("  Station", mobib_station_name(provider, 0, v), v);
    }

    if (en1545_get(&e, "EventPassengerCount", 0, &v) && v != 0) {
        transit_print_kv("  Passengers", "%" PRIu64, v);
    }

    uint64_t first_date = en1545_get_or(&e, "EventFirstStampDate", 0, 0);
    if (first_date != 0) {
        en1545_datetime_str(when, sizeof(when), first_date, en1545_get_or(&e, "EventFirstStampTime", 0, 0));
        transit_print_kv("  First stamp", "%s", when);
    }
}

bool is_valid_mobib_card(const transit_calypso_card_t *card) {
    if (card == NULL || card->env.len < 5) {
        return false;
    }
    return transit_bits_be(card->env.data, card->env.len, 13, 24) == MOBIB_NETWORK_ID;
}

int mobib_parser_parse(const transit_calypso_card_t *card) {
    if (is_valid_mobib_card(card) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("MOBIB (Brussels)");

    char num[40];
    if (mobib_card_number(card, num, sizeof(num))) {
        transit_print_kv("Card number", _YELLOW_("%s"), num);
    }
    calypso_print_serial(card, false);
    mobib_print_env(card);

    uint64_t purchased = mobib_purchase_date(card);
    if (purchased != 0) {
        char buf[32];
        en1545_date_str(buf, sizeof(buf), purchased);
        transit_print_kv("Purchased", "%s", buf);
    }
    mobib_print_holder(card);
    transit_print_kv("Transactions", "%" PRIu64, mobib_transaction_count(card));

    for (uint8_t i = 0; i < card->contract_count && i < TRANSIT_CALYPSO_MAX_CONTRACTS; i++) {
        if (calypso_record_empty(&card->contracts[i]) == false) {
            mobib_print_contract(card, i + 1);
        }
    }
    for (uint8_t i = 0; i < card->event_count && i < TRANSIT_CALYPSO_MAX_EVENTS; i++) {
        if (calypso_record_empty(&card->events[i]) == false) {
            mobib_print_event(card, i);
        }
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test, environment and holder records from Metrodroid's mobib_blank
// test card, contracts and events built from the layouts above
//-----------------------------------------------------------------------------

static const uint8_t mobib_test_env[TRANSIT_CALYPSO_REC_LEN] = {
    0x0C, 0x38, 0x2B, 0x00, 0x08, 0xBA, 0xA1, 0x2A, 0x40, 0x00, 0x00, 0x00, 0x18, 0xE5, 0x94, 0xC0,
    0x15, 0x91, 0x19, 0x16, 0x66, 0x64, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static const uint8_t mobib_test_ext1[TRANSIT_CALYPSO_REC_LEN] = {
    0x04, 0x00, 0x98, 0xE5, 0x94, 0xC0, 0x15, 0x91, 0x19, 0x16, 0x66, 0x67, 0xAA, 0x10, 0x00, 0x08,
    0x06, 0x00, 0x81, 0x7A, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x17, 0x36, 0x61, 0xA4
};

static const uint8_t mobib_test_ext2[TRANSIT_CALYPSO_REC_LEN] = {
    0xC5, 0x18, 0x00, 0x53, 0x10, 0x86, 0x21, 0x52, 0x94, 0xA4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

static void mobib_test_record(transit_calypso_record_t *rec, const uint8_t *data) {
    rec->len = TRANSIT_CALYPSO_REC_LEN;
    memcpy(rec->data, data, TRANSIT_CALYPSO_REC_LEN);
}

// Writes the holder name in 5 bit letters across both 3F1C records
static void mobib_test_name(transit_calypso_card_t *card, const char *name) {
    uint8_t ext[MOBIB_EXT_HOLDER_LEN];
    size_t len = mobib_holder_ext(card, ext);
    for (size_t i = 0; i < MOBIB_EXT_NAME_BITS / 5; i++) {
        uint8_t c = (i < strlen(name) && name[i] != ' ') ? (uint8_t)(name[i] - 'A' + 1) : 0;
        transit_set_bits_be(ext, len, MOBIB_EXT_NAME_OFF + (i * 5), 5, c);
    }
    memcpy(card->holder_ext[0].data, ext, TRANSIT_CALYPSO_REC_LEN);
    memcpy(card->holder_ext[1].data, ext + TRANSIT_CALYPSO_REC_LEN, TRANSIT_CALYPSO_REC_LEN);
}

int mobib_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing MOBIB decode");

    transit_calypso_card_t card;
    memset(&card, 0, sizeof(card));
    mobib_test_record(&card.env, mobib_test_env);
    mobib_test_record(&card.holder_ext[0], mobib_test_ext1);
    mobib_test_record(&card.holder_ext[1], mobib_test_ext2);

    bool ok = true;
    ok &= transit_check("detect", is_valid_mobib_card(&card), true);
    ok &= transit_calypso_check_identify("identify", &card, "MOBIB", TRANSIT_ID_MATCH);
    ok &= transit_calypso_check_identify("not Intercode", &card, "Intercode", TRANSIT_ID_NONE);

    // values Metrodroid shows for this card
    char buf[64];
    ok &= transit_check("card number", mobib_card_number(&card, buf, sizeof(buf)), true);
    ok &= transit_check_str("card number text", buf, "639653 / 005644645999 / 9");

    en1545_parsed_t env;
    mobib_parse_env(&card, &env);
    ok &= transit_check("env version", en1545_get_or(&env, "EnvVersionNumber", 0, 0), 3);
    ok &= transit_check("env network", en1545_get_or(&env, "EnvNetworkId", 0, 0), MOBIB_NETWORK_ID);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env, "EnvApplicationValidityEndDate", 0, 0));
    ok &= transit_check_str("env validity end", buf, "2038-02-04");

    uint8_t ext[MOBIB_EXT_HOLDER_LEN];
    en1545_parsed_t h;
    (void)en1545_parse(ext, mobib_holder_ext(&card, ext), 0, &mobib_ext_holder, &h);
    ok &= transit_check("anonymous", en1545_get_or(&h, "ExtHolderGender", 0, 0), 0);

    // personal: female, born 1990-01-31
    transit_set_bits_be(card.holder_ext[0].data, TRANSIT_CALYPSO_REC_LEN, 168, 32, 0x19900131);
    transit_set_bits_be(card.holder_ext[0].data, TRANSIT_CALYPSO_REC_LEN, 200, 2, 2);
    mobib_test_name(&card, "DUPONT MARIE");
    size_t len = mobib_holder_ext(&card, ext);
    (void)en1545_parse(ext, len, 0, &mobib_ext_holder, &h);
    ok &= transit_check("gender", en1545_get_or(&h, "ExtHolderGender", 0, 0), 2);
    calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)en1545_get_or(&h, "ExtHolderDateOfBirth", 0, 0));
    ok &= transit_check_str("holder birth date", buf, "1990-01-31");
    ok &= transit_check("holder name read", en1545_get_string(&h, ext, len, "ExtHolderName", 0, buf, sizeof(buf)), true);
    ok &= transit_check_str("holder name", buf, "DUPONT MARIE");

    // contract v4: Jump 10 trips, 14.00 EUR, sold 2024-03-01, duration 30, 7 trips left
    int32_t sold = transit_days_from_civil(2024, 3, 1) - TRANSIT_DAYS_TO_1997;
    transit_calypso_record_t *c = &card.contracts[0];
    c->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c->data, c->len, 0, 6, 4);
    transit_set_bits_be(c->data, c->len, 25, 14, 0x2803);
    transit_set_bits_be(c->data, c->len, 89, 16, 1400);
    transit_set_bits_be(c->data, c->len, 111, 5, 0x0C);
    transit_set_bits_be(c->data, c->len, 116, 14, (uint64_t)sold);
    transit_set_bits_be(c->data, c->len, 130, 2, 1);
    transit_set_bits_be(c->data, c->len, 132, 8, 30);

    // contract v1: airport bus
    transit_calypso_record_t *c2 = &card.contracts[1];
    c2->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(c2->data, c2->len, 0, 6, 1);
    transit_set_bits_be(c2->data, c2->len, 27, 14, 0x0805);
    transit_set_bits_be(c2->data, c2->len, 41, 14, (uint64_t)sold);
    transit_set_bits_be(c2->data, c2->len, 103, 16, 700);
    card.contract_count = 2;

    card.counters.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(card.counters.data, card.counters.len, 0, 24, 7);

    // purse load log record 1 of the blank card: no purchase date
    static const uint8_t blank_load_log[] = {0x00, 0x00, 0x00, 0x73};
    card.ep_load_log.len = TRANSIT_CALYPSO_REC_LEN;
    memcpy(card.ep_load_log.data, blank_load_log, sizeof(blank_load_log));
    ok &= transit_check("blank no purchase", mobib_purchase_date(&card), 0);
    // bought 2024-02-20
    int32_t bought = transit_days_from_civil(2024, 2, 20) - TRANSIT_DAYS_TO_1997;
    transit_set_bits_be(card.ep_load_log.data, card.ep_load_log.len, 2, 14, (uint64_t)bought);
    en1545_date_str(buf, sizeof(buf), mobib_purchase_date(&card));
    ok &= transit_check_str("purchase date", buf, "2024-02-20");

    // event v3: bus 71, stop 1234, at 2024-03-15 08:05, transaction 42
    int32_t day = transit_days_from_civil(2024, 3, 15) - TRANSIT_DAYS_TO_1997;
    transit_calypso_record_t *e = &card.events[0];
    e->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(e->data, e->len, 0, 6, 3);
    transit_set_bits_be(e->data, e->len, 6, 14, (uint64_t)day);
    transit_set_bits_be(e->data, e->len, 20, 11, (8 * 60) + 5);
    size_t off = 62;
    transit_set_bits_be(e->data, e->len, off, 5, 0x13);         // bus stop, route, place
    off += 5 + 4;
    transit_set_bits_be(e->data, e->len, off, 12, 1234);
    off += 12;
    transit_set_bits_be(e->data, e->len, off, 16, 71);
    off += 16;
    transit_set_bits_be(e->data, e->len, off, 5, MOBIB_PROVIDER_BUS);
    off += 5 + 17 + 10;
    transit_set_bits_be(e->data, e->len, off, 6, 0x11);         // serial, first stamp
    off += 6;
    transit_set_bits_be(e->data, e->len, off, 24, 42);
    off += 24;
    transit_set_bits_be(e->data, e->len, off, 14, (uint64_t)day);
    off += 14;
    transit_set_bits_be(e->data, e->len, off, 11, (7 * 60) + 50);

    // event v2: metro station 4711, transaction 41
    transit_calypso_record_t *e2 = &card.events[1];
    e2->len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(e2->data, e2->len, 0, 6, 2);
    transit_set_bits_be(e2->data, e2->len, 6, 14, (uint64_t)day);
    transit_set_bits_be(e2->data, e2->len, 20, 11, (7 * 60) + 50);
    transit_set_bits_be(e2->data, e2->len, 52, 5, 1);
    transit_set_bits_be(e2->data, e2->len, 104, 17, 4711);
    transit_set_bits_be(e2->data, e2->len, 138, 24, 41);
    card.event_count = 2;

    en1545_parsed_t cp;
    mobib_parse_contract(c, &cp);
    ok &= transit_check("contract tariff", en1545_get_or(&cp, "ContractTariff", 0, 0), 0x2803);
    ok &= transit_check("contract price", en1545_get_or(&cp, "ContractPriceAmount", 0, 0), 1400);
    ok &= transit_check("contract duration", en1545_get_or(&cp, "ContractDuration", 0, 0), 30);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&cp, "ContractSaleDate", 0, 0));
    ok &= transit_check_str("contract sold", buf, "2024-03-01");
    ok &= transit_check("trip counter", mobib_counter_use(0x2803) != MOBIB_COUNTER_USE_NONE, true);
    ok &= transit_check("24h no counter", mobib_counter_use(0x303D), MOBIB_COUNTER_USE_NONE);

    mobib_parse_contract(c2, &cp);
    ok &= transit_check("v1 tariff", en1545_get_or(&cp, "ContractTariff", 0, 0), 0x0805);
    ok &= transit_check("v1 price", en1545_get_or(&cp, "ContractPriceAmount", 0, 0), 700);

    en1545_parsed_t ep;
    mobib_parse_event(e, &ep);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&ep, "EventDate", 0, 0), en1545_get_or(&ep, "EventTime", 0, 0));
    ok &= transit_check_str("event time", buf, "2024-03-15 08:05");
    ok &= transit_check("event provider", en1545_get_or(&ep, "EventServiceProvider", 0, 0), MOBIB_PROVIDER_BUS);
    ok &= transit_check("event route", en1545_get_or(&ep, "EventRouteNumber", 0, 0), 71);
    ok &= transit_check("event stop", en1545_get_or(&ep, "EventLocationIdBus", 0, 0), 1234);
    ok &= transit_check("event serial", en1545_get_or(&ep, "EventSerialNumber", 0, 0), 42);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&ep, "EventFirstStampDate", 0, 0), en1545_get_or(&ep, "EventFirstStampTime", 0, 0));
    ok &= transit_check_str("event first stamp", buf, "2024-03-15 07:50");

    mobib_parse_event(e2, &ep);
    ok &= transit_check("v2 passengers", en1545_get_or(&ep, "EventPassengerCount", 0, 0), 1);
    ok &= transit_check("v2 station", en1545_get_or(&ep, "EventLocationId", 0, 0), 4711);
    ok &= transit_check("v2 serial", en1545_get_or(&ep, "EventSerialNumber", 0, 0), 41);
    ok &= transit_check("transactions", mobib_transaction_count(&card), 42);
    ok &= transit_check_str("metro station", mobib_station_name(0, 0, 14658), "DE BROUCKERE");
    ok &= transit_check_str("bus stop", mobib_station_name(MOBIB_PROVIDER_BUS, 14, 1016), "WILLEBROEK");

    // a Navigo environment must not match
    transit_calypso_card_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.env.len = TRANSIT_CALYPSO_REC_LEN;
    transit_set_bits_be(fr.env.data, fr.env.len, 0, 6, 1);
    transit_set_bits_be(fr.env.data, fr.env.len, 6, 7, 0x01);
    transit_set_bits_be(fr.env.data, fr.env.len, 13, 24, 0x250901);
    ok &= transit_check("rejects Navigo env", is_valid_mobib_card(&fr), false);
    ok &= transit_calypso_check_identify("not identified", &fr, "MOBIB", TRANSIT_ID_NONE);

    if (ok) {
        ok &= (mobib_parser_parse(&card) == PM3_SUCCESS);
    }
    return transit_selftest_result("MOBIB", ok);
}
