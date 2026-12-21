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
// EN 1545 structure walker and Calypso helpers shared by the Calypso parsers
//-----------------------------------------------------------------------------

#include "parsecalypso.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemBeToUint4byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

//-----------------------------------------------------------------------------
// Walker
//-----------------------------------------------------------------------------

static void en1545_store(en1545_parsed_t *out, const char *name, uint8_t idx, size_t off, uint16_t bits, uint64_t value) {
    if (out->count >= EN1545_MAX_VALUES) {
        return;
    }
    en1545_value_t *v = &out->v[out->count++];
    v->name = name;
    v->idx = idx;
    v->off = (uint16_t)off;
    v->bits = bits;
    v->value = value;
}

static size_t en1545_walk(const uint8_t *buf, size_t buflen, size_t off, const en1545_field_t *f, uint8_t idx, en1545_parsed_t *out) {
    size_t total = buflen * 8;

    switch (f->kind) {
        case EN1545_K_INT: {
            if (f->bits > 0 && off + f->bits <= total) {
                uint64_t v = (f->bits <= 64) ? transit_bits_be(buf, buflen, off, (uint8_t)f->bits) : 0;
                en1545_store(out, f->name, idx, off, f->bits, v);
            }
            return off + f->bits;
        }
        case EN1545_K_BITMAP:
        case EN1545_K_BITMAP_REV: {
            if (off + f->nsub > total) {
                return off + f->nsub;
            }
            uint64_t mask = transit_bits_be(buf, buflen, off, f->nsub);
            off += f->nsub;
            if (f->infix != NULL) {
                off = en1545_walk(buf, buflen, off, f->infix, idx, out);
            }
            for (uint8_t i = 0; i < f->nsub; i++) {
                uint8_t bit = (f->kind == EN1545_K_BITMAP_REV) ? (f->nsub - 1 - i) : i;
                if ((mask >> bit) & 1) {
                    off = en1545_walk(buf, buflen, off, &f->sub[i], idx, out);
                }
            }
            return off;
        }
        case EN1545_K_CONTAINER: {
            for (uint8_t i = 0; i < f->nsub; i++) {
                off = en1545_walk(buf, buflen, off, &f->sub[i], idx, out);
            }
            return off;
        }
        case EN1545_K_REPEAT: {
            if (off + f->bits > total) {
                return off + f->bits;
            }
            uint64_t cnt = transit_bits_be(buf, buflen, off, (uint8_t)f->bits);
            off += f->bits;
            for (uint64_t i = 0; i < cnt && off < total; i++) {
                off = en1545_walk(buf, buflen, off, f->sub, (uint8_t)i, out);
            }
            return off;
        }
    }
    return off;
}

size_t en1545_parse(const uint8_t *buf, size_t buflen, size_t off, const en1545_field_t *f, en1545_parsed_t *out) {
    memset(out, 0, sizeof(*out));
    if (buf == NULL || f == NULL) {
        return off;
    }
    return en1545_walk(buf, buflen, off, f, 0, out);
}

bool en1545_get(const en1545_parsed_t *p, const char *name, uint8_t idx, uint64_t *value) {
    for (uint8_t i = 0; i < p->count; i++) {
        if (p->v[i].idx == idx && strcmp(p->v[i].name, name) == 0) {
            if (value != NULL) {
                *value = p->v[i].value;
            }
            return true;
        }
    }
    return false;
}

uint64_t en1545_get_or(const en1545_parsed_t *p, const char *name, uint8_t idx, uint64_t def) {
    uint64_t v = def;
    (void)en1545_get(p, name, idx, &v);
    return v;
}

// leading and trailing blanks dropped, as Metrodroid En1545FixedString
bool en1545_get_string(const en1545_parsed_t *p, const uint8_t *buf, size_t buflen, const char *name, uint8_t idx,
                       char *out, size_t outlen) {
    if (outlen == 0) {
        return false;
    }
    out[0] = '\0';
    for (uint8_t i = 0; i < p->count; i++) {
        const en1545_value_t *v = &p->v[i];
        if (v->idx != idx || strcmp(v->name, name) != 0) {
            continue;
        }
        size_t n = 0;
        size_t last = 0;
        size_t end = (size_t)v->off + v->bits;
        for (size_t off = v->off; off + 5 <= end && off + 5 <= buflen * 8 && n + 1 < outlen; off += 5) {
            uint8_t c = (uint8_t)transit_bits_be(buf, buflen, off, 5);
            if (c == 0 || c == 31) {
                if (n != 0) {
                    out[n++] = ' ';
                }
            } else {
                out[n++] = (char)('A' + c - 1);
                last = n;
            }
        }
        out[last] = '\0';
        return true;
    }
    return false;
}

void en1545_date_str(char *out, size_t outlen, uint64_t days) {
    if (days == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_date_str(out, outlen, (int32_t)days + TRANSIT_DAYS_TO_1997);
}

void en1545_datetime_str(char *out, size_t outlen, uint64_t days, uint64_t minutes) {
    if (days == 0 && minutes == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    char d[16];
    transit_date_str(d, sizeof(d), (int32_t)days + TRANSIT_DAYS_TO_1997);
    snprintf(out, outlen, "%s %02u:%02u", d, (unsigned)((minutes / 60) % 24), (unsigned)(minutes % 60));
}

void en1545_date_packed_str(char *out, size_t outlen, uint64_t date) {
    if (date == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    snprintf(out, outlen, "%04u-%02u-%02u", (unsigned)(date >> 9) + 2000, (unsigned)((date >> 5) & 0xF), (unsigned)(date & 0x1F));
}

void en1545_datetime_packed_str(char *out, size_t outlen, uint64_t date, uint64_t time) {
    if (date == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    char d[16];
    en1545_date_packed_str(d, sizeof(d), date);
    snprintf(out, outlen, "%s %02u:%02u", d, (unsigned)(time >> 6), (unsigned)(time & 0x3F));
}

void calypso_bcd_date_str(char *out, size_t outlen, uint32_t bcd) {
    if (bcd == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    int cc = transit_bcd((uint8_t)(bcd >> 24));
    int yy = transit_bcd((uint8_t)(bcd >> 16));
    int mm = transit_bcd((uint8_t)(bcd >> 8));
    int dd = transit_bcd((uint8_t)bcd);
    if (cc < 0 || yy < 0 || mm < 1 || mm > 12 || dd < 1 || dd > 31) {
        snprintf(out, outlen, "%08X", bcd);
        return;
    }
    snprintf(out, outlen, "%02d%02d-%02d-%02d", cc, yy, mm, dd);
}

//-----------------------------------------------------------------------------
// Intercode ticketing environment and holder
//-----------------------------------------------------------------------------

static const en1545_field_t env_data[] = {
    EN1545_INT("EnvCardStatus", 1),
    EN1545_INT("EnvExtra", 0),
};

static const en1545_field_t env_bitmap[] = {
    EN1545_INT("EnvNetworkId", 24),
    EN1545_INT("EnvApplicationIssuerId", 8),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("EnvPayMethod", 11),
    EN1545_INT("EnvAuthenticator", 16),
    EN1545_INT("EnvSelectList", 32),
    EN1545_CONTAINER(env_data),
};

static const en1545_field_t env_fields[] = {
    EN1545_INT("EnvVersionNumber", 6),
    EN1545_BITMAP(env_bitmap),
};

const en1545_field_t calypso_intercode_env = EN1545_CONTAINER(env_fields);

static const en1545_field_t holder_name[] = {
    EN1545_INT("HolderSurname", 85),
    EN1545_INT("HolderForename", 85),
};

// birth date is BCD
static const en1545_field_t holder_birth[] = {
    EN1545_INT("HolderBirthDate", 32),
    EN1545_INT("HolderBirthPlace", 115),
};

static const en1545_field_t holder_profile[] = {
    EN1545_INT("HolderProfileNetworkId", 24),
    EN1545_INT("HolderProfileNumber", 8),
    EN1545_INT("HolderProfileDate", 14),
};

static const en1545_field_t holder_profile_bm[] = {
    EN1545_BITMAP(holder_profile),
};

static const en1545_field_t holder_data[] = {
    EN1545_INT("HolderDataCardStatus", 4),
    EN1545_INT("HolderDataTeleReglement", 4),
    EN1545_INT("HolderDataResidence", 17),
    EN1545_INT("HolderDataCommercialID", 6),
    EN1545_INT("HolderDataWorkPlace", 17),
    EN1545_INT("HolderDataStudyPlace", 17),
    EN1545_INT("HolderDataSaleDevice", 16),
    EN1545_INT("HolderDataAuthenticator", 16),
    EN1545_INT("HolderDataProfileStart1", 14),
    EN1545_INT("HolderDataProfileStart2", 14),
    EN1545_INT("HolderDataProfileStart3", 14),
    EN1545_INT("HolderDataProfileStart4", 14),
};

static const en1545_field_t holder_bitmap[] = {
    EN1545_BITMAP(holder_name),
    EN1545_BITMAP(holder_birth),
    EN1545_INT("HolderBirthName", 85),
    EN1545_INT("HolderIdNumber", 32),
    EN1545_INT("HolderCountryAlpha", 24),
    EN1545_INT("HolderCompany", 32),
    EN1545_REPEAT(2, holder_profile_bm),
    EN1545_BITMAP(holder_data),
};

static const en1545_field_t env_holder_fields[] = {
    EN1545_CONTAINER(env_fields),
    EN1545_BITMAP(holder_bitmap),
};

const en1545_field_t calypso_intercode_env_holder = EN1545_CONTAINER(env_holder_fields);

//-----------------------------------------------------------------------------
// Calypso helpers
//-----------------------------------------------------------------------------

uint32_t calypso_intercode_network(const transit_calypso_card_t *card) {
    if (card == NULL || card->env.len < 5) {
        return 0;
    }
    // version 6 bits and a 7 bit bitmap whose lowest bit is the network id
    if ((transit_bits_be(card->env.data, card->env.len, 6, 7) & 1) == 0) {
        return 0;
    }
    return (uint32_t)transit_bits_be(card->env.data, card->env.len, 13, 24);
}

size_t calypso_env_concat(const transit_calypso_card_t *card, uint8_t *out) {
    memcpy(out, card->env.data, card->env.len);
    memcpy(out + card->env.len, card->env2.data, card->env2.len);
    return (size_t)card->env.len + card->env2.len;
}

bool calypso_record_empty(const transit_calypso_record_t *rec) {
    return (rec == NULL || rec->len == 0 || transit_is_zero(rec->data, rec->len));
}

bool calypso_contract_counter(const transit_calypso_card_t *card, uint8_t recno, uint32_t *value) {
    if (card == NULL || recno == 0 || recno > 4) {
        return false;
    }
    // counters file 2069 holds three bytes per contract
    if (card->counters.len >= (recno * 3)) {
        *value = (uint32_t)transit_bits_be(card->counters.data, card->counters.len, (recno - 1) * 24, 24);
        return true;
    }
    const transit_calypso_record_t *own = &card->contract_counters[recno - 1];
    if (own->len >= 3) {
        *value = (uint32_t)transit_bits_be(own->data, own->len, 0, 24);
        return true;
    }
    return false;
}

const char *calypso_transport_str(uint8_t transport) {
    static const char *names[] = {
        "unspecified", "urban bus", "interurban bus", "metro", "tram", "train",
        "ferry", "toll", "parking", "taxi", "high speed train", "rural bus",
        "express train", "para transit", "self drive", "coach"
    };
    return (transport < ARRAYLEN(names)) ? names[transport] : "other";
}

const char *calypso_event_action_str(uint8_t action) {
    switch (action) {
        case 0x1:
            return "entry";
        case 0x2:
            return "exit";
        case 0x3:
            return "validation";
        case 0x4:
            return "inspection";
        case 0x5:
            return "test validation";
        case 0x6:
            return "entry (interchange)";
        case 0x7:
            return "exit (interchange)";
        case 0x9:
            return "validation cancelled";
        case 0xA:
            return "entry (public road)";
        case 0xB:
            return "exit (public road)";
        case 0xD:
            return "distribution";
        case 0xF:
            return "invalidation";
        default:
            return "unknown";
    }
}

bool calypso_icc_card_number(const transit_calypso_card_t *card, char *out, size_t outlen) {
    if (card == NULL || card->icc.len < 20) {
        return false;
    }
    const uint8_t *d = card->icc.data;

    // OuRA! prints ten hex digits from byte 20, skipping the first nibble
    if (calypso_intercode_network(card) == 0x250502 && card->icc.len >= 26) {
        char hex[13];
        snprintf(hex, sizeof(hex), "%s", sprint_hex_inrow(d + 20, 6));
        snprintf(out, outlen, "%.10s", hex + 1);
        return true;
    }

    uint32_t num = MemBeToUint4byte(d + 16);
    if (num == 0) {
        num = MemBeToUint4byte(d);
    }
    if (num == 0) {
        return false;
    }
    snprintf(out, outlen, "%u", num);
    return true;
}

void calypso_print_serial(const transit_calypso_card_t *card, bool use_icc) {
    char num[16];
    if (use_icc && calypso_icc_card_number(card, num, sizeof(num))) {
        transit_print_kv("Card number", _YELLOW_("%s"), num);
        return;
    }
    if (card->has_serial == false) {
        return;
    }
    transit_print_kv("Serial", _YELLOW_("%s") "  ( %u )", sprint_hex_inrow(card->serial, sizeof(card->serial)),
                     (uint32_t)transit_bits_be(card->serial, sizeof(card->serial), 32, 32));
}

//-----------------------------------------------------------------------------
// Walker self test
//-----------------------------------------------------------------------------

static const en1545_field_t st_rep_item[] = {
    EN1545_INT("A", 4),
    EN1545_INT("B", 3),
};

static const en1545_field_t st_rep_bm[] = {
    EN1545_BITMAP(st_rep_item),
};

static const en1545_field_t st_fields[] = {
    EN1545_INT("Head", 5),
    EN1545_REPEAT(2, st_rep_bm),
    EN1545_INT("Wide", 100),
    EN1545_INT("Tail", 8),
};

static const en1545_field_t st_struct = EN1545_CONTAINER(st_fields);

static const en1545_field_t st_infix_fields[] = {
    EN1545_INT("Infix", 4),
};

static const en1545_field_t st_infix = EN1545_CONTAINER(st_infix_fields);

static const en1545_field_t st_rev_bm[] = {
    EN1545_INT("First", 4),
    EN1545_INT("Second", 4),
    EN1545_INT("Third", 4),
};

static const en1545_field_t st_rev = EN1545_BITMAP_REV_INFIX(st_infix, st_rev_bm);

bool en1545_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing EN 1545 walker");

    // Head=0x15, two repeats: (A=0x9) and (B=0x5), wide field skipped, Tail=0xC3
    uint8_t buf[20] = {0};
    size_t off = 0;
    transit_set_bits_be(buf, sizeof(buf), off, 5, 0x15);
    off += 5;
    transit_set_bits_be(buf, sizeof(buf), off, 2, 2);
    off += 2;
    transit_set_bits_be(buf, sizeof(buf), off, 2, 0x1);     // bitmap: A only
    off += 2;
    transit_set_bits_be(buf, sizeof(buf), off, 4, 0x9);
    off += 4;
    transit_set_bits_be(buf, sizeof(buf), off, 2, 0x2);     // bitmap: B only
    off += 2;
    transit_set_bits_be(buf, sizeof(buf), off, 3, 0x5);
    off += 3 + 100;
    transit_set_bits_be(buf, sizeof(buf), off, 8, 0xC3);
    off += 8;

    en1545_parsed_t p;
    size_t end = en1545_parse(buf, sizeof(buf), 0, &st_struct, &p);

    bool ok = true;
    ok &= transit_check("walker end offset", end, off);
    ok &= transit_check("Head", en1545_get_or(&p, "Head", 0, 0xFF), 0x15);
    ok &= transit_check("repeat 0 A", en1545_get_or(&p, "A", 0, 0xFF), 0x9);
    ok &= transit_check("repeat 0 has no B", en1545_get(&p, "B", 0, NULL), false);
    ok &= transit_check("repeat 1 B", en1545_get_or(&p, "B", 1, 0xFF), 0x5);
    ok &= transit_check("wide field marked", en1545_get(&p, "Wide", 0, NULL), true);
    ok &= transit_check("Tail", en1545_get_or(&p, "Tail", 0, 0xFF), 0xC3);

    // truncated: tail no longer fits and must not be stored
    (void)en1545_parse(buf, 15, 0, &st_struct, &p);
    ok &= transit_check("truncated tail dropped", en1545_get(&p, "Tail", 0, NULL), false);

    // reversed bitmap 101: First and Third, after the infix
    uint8_t rbuf[2] = {0};
    transit_set_bits_be(rbuf, sizeof(rbuf), 0, 3, 0x5);
    transit_set_bits_be(rbuf, sizeof(rbuf), 3, 4, 0xA);
    transit_set_bits_be(rbuf, sizeof(rbuf), 7, 4, 0x3);
    transit_set_bits_be(rbuf, sizeof(rbuf), 11, 4, 0xC);
    end = en1545_parse(rbuf, sizeof(rbuf), 0, &st_rev, &p);
    ok &= transit_check("reversed end offset", end, 15);
    ok &= transit_check("infix", en1545_get_or(&p, "Infix", 0, 0xFF), 0xA);
    ok &= transit_check("reversed first", en1545_get_or(&p, "First", 0, 0xFF), 0x3);
    ok &= transit_check("reversed no second", en1545_get(&p, "Second", 0, NULL), false);
    ok &= transit_check("reversed third", en1545_get_or(&p, "Third", 0, 0xFF), 0xC);
    return ok;
}
