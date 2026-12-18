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
// HSL (Helsinki) and Waltti (Finland) parser for MIFARE DESFire dumps
// Waltti region names from resources/stations/waltti_regions.json, Metrodroid
// data/waltti (GPLv3).
//-----------------------------------------------------------------------------

#include "parsehsl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsecalypso.h"

#define HSL_LOG_LEN             12
#define HSL_MAX_TRIPS           16

#define HSL_UL_PAGE_SIZE        4
#define HSL_UL_MIN_LEN          (16 * HSL_UL_PAGE_SIZE)
#define HSL_UL_ARVO_OFF         (4 * HSL_UL_PAGE_SIZE + 7)
#define HSL_UL_ARVO_LEN         41
#define HSL_UL_EMBED_BITS       264
#define HSL_UL_CITY_TAMPERE     1

typedef enum {
    HSL_V1,
    HSL_V2,
    HSL_WALTTI,
} hsl_variant_t;

//-----------------------------------------------------------------------------
// Layouts
//-----------------------------------------------------------------------------

static const en1545_field_t hsl_log_v1_f[] = {
    EN1545_INT("IsArvo", 1),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("TransferEndDate", 14),
    EN1545_INT("TransferEndTimeLocal", 11),
    EN1545_INT("EventPriceAmount", 14),
    EN1545_INT("EventPassengerCount", 5),
    EN1545_INT("RemainingValue", 20),
};

static const en1545_field_t hsl_log_v2_f[] = {
    EN1545_INT("IsArvo", 1),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("TransferEndDate", 14),
    EN1545_INT("TransferEndTimeLocal", 11),
    EN1545_INT("EventPriceAmount", 14),
    EN1545_INT("EventPassengerCount", 6),
    EN1545_INT("RemainingValue", 20),
};

static const en1545_field_t hsl_refill_f[] = {
    EN1545_INT("CurrentValue", 20),
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("EventPriceAmount", 20),
    EN1545_INT("LoadingOrganisationID", 14),
    EN1545_INT("EventDeviceId", 14),
};

static const en1545_field_t hsl_embed_v1_f[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("EventVehicleId", 14),
    EN1545_INT("BoardingLocationNumberType", 2),
    EN1545_INT("BoardingLocationNumber", 14),
    EN1545_INT("BoardingDirection", 1),
    EN1545_INT("EventBoardingArea", 4),
    EN1545_INT("reserved", 4),
};

static const en1545_field_t hsl_embed_v2_f[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("EventVehicleId", 14),
    EN1545_INT("BoardingLocationNumberType", 2),
    EN1545_INT("BoardingLocationNumber", 14),
    EN1545_INT("BoardingDirection", 1),
    EN1545_INT("EventBoardingAreaType", 2),
    EN1545_INT("EventBoardingArea", 6),
};

static const en1545_field_t hsl_embed_waltti_arvo_f[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("EventVehicleId", 14),
    EN1545_INT("BoardingDirection", 1),
    EN1545_INT("EventBoardingWalttiZone", 4),
};

static const en1545_field_t hsl_embed_waltti_kausi_f[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTimeLocal", 11),
    EN1545_INT("EventVehicleId", 14),
    EN1545_INT("EventBoardingWalttiRegion", 8),
    EN1545_INT("BoardingDirection", 1),
    EN1545_INT("EventBoardingWalttiZone", 4),
};

static const en1545_field_t hsl_arvo_v1_f[] = {
    EN1545_INT("ProductCode", 14),
    EN1545_INT("Child", 1),
    EN1545_INT("LanguageCode", 2),
    EN1545_INT("ContractPeriodUnits", 2),
    EN1545_INT("ContractPeriod", 8),
    EN1545_INT("ContractAreaType", 1),
    EN1545_INT("ContractArea", 4),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleHour", 5),
    EN1545_INT("SaleDeviceType", 3),
    EN1545_INT("ContractSaleDevice", 14),
    EN1545_INT("ContractPriceAmount", 14),
    EN1545_INT("ContractPassengerTotal", 5),
    EN1545_INT("SaleStatus", 1),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractStartTimeLocal", 11),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTimeLocal", 11),
    EN1545_INT("reservedA", 5),
    EN1545_INT("ValidityStatus", 1),
};

static const en1545_field_t hsl_arvo_v2_f[] = {
    EN1545_INT("ProductCodeType", 1),
    EN1545_INT("ProductCode", 14),
    EN1545_INT("ProductCodeGroup", 14),
    EN1545_INT("CustomerProfile", 5),
    EN1545_INT("CustomerProfileGroup", 5),
    EN1545_INT("LanguageCode", 2),
    EN1545_INT("ContractPeriodUnits", 2),
    EN1545_INT("ContractPeriod", 8),
    EN1545_INT("ValidityLengthTypeGroup", 2),
    EN1545_INT("ValidityLengthGroup", 8),
    EN1545_INT("ContractAreaType", 2),
    EN1545_INT("ContractArea", 6),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleHour", 5),
    EN1545_INT("SaleDeviceType", 3),
    EN1545_INT("ContractSaleDevice", 14),
    EN1545_INT("ContractPriceAmount", 14),
    EN1545_INT("TicketFareGroup", 14),
    EN1545_INT("ContractPassengerTotal", 6),
    EN1545_INT("ExtraZone", 1),
    EN1545_INT("PeriodPassValidityArea", 6),
    EN1545_INT("ExtensionProductCode", 14),
    EN1545_INT("Extension1ValidityArea", 6),
    EN1545_INT("Extension1Fare", 14),
    EN1545_INT("Extension2ValidityArea", 6),
    EN1545_INT("Extension2Fare", 14),
    EN1545_INT("SaleStatus", 1),
    EN1545_INT("reservedA", 4),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractStartTimeLocal", 11),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTimeLocal", 11),
    EN1545_INT("ValidityEndDateGroup", 14),
    EN1545_INT("ValidityEndTimeGroup", 11),
    EN1545_INT("reservedB", 5),
    EN1545_INT("ValidityStatus", 1),
};

static const en1545_field_t hsl_arvo_waltti_f[] = {
    EN1545_INT("ContractWalttiRegion", 8),
    EN1545_INT("ProductCode", 14),
    EN1545_INT("CustomerProfile", 5),
    EN1545_INT("CustomerProfileGroup", 5),
    EN1545_INT("LanguageCode", 2),
    EN1545_INT("ContractPeriodUnits", 2),
    EN1545_INT("ContractPeriod", 8),
    EN1545_INT("ContractWalttiZone", 6),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleHour", 5),
    EN1545_INT("SaleDeviceType", 3),
    EN1545_INT("ContractSaleDevice", 14),
    EN1545_INT("ContractPriceAmount", 14),
    EN1545_INT("ContractPassengerTotal", 6),
    EN1545_INT("SaleStatus", 1),
    EN1545_INT("ContractUnknownA", 5),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractStartTimeLocal", 11),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTimeLocal", 11),
    EN1545_INT("reservedA", 5),
    EN1545_INT("ValidityStatus", 1),
};

static const en1545_field_t hsl_kausi_product_v1_f[] = {
    EN1545_INT("ProductCode1", 14),
    EN1545_INT("ContractAreaType", 1),
    EN1545_INT("ContractArea", 4),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("reservedA", 1),
};

static const en1545_field_t hsl_kausi_product_v2_f[] = {
    EN1545_INT("ProductCodeType1", 1),
    EN1545_INT("ProductCode1", 14),
    EN1545_INT("ContractAreaType", 2),
    EN1545_INT("ContractArea", 6),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("reserved", 5),
};

static const en1545_field_t hsl_kausi_product_waltti_f[] = {
    EN1545_INT("ContractWalttiRegion", 8),
    EN1545_INT("ProductCodeType1", 4),
    EN1545_INT("ProductCode1", 14),
    EN1545_INT("Invoicable", 1),
    EN1545_INT("ContractWalttiZone", 6),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("reservedA", 1),
};

static const en1545_field_t hsl_kausi_load_v1_f[] = {
    EN1545_INT("ProductCode", 14),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleTimeLocal", 11),
    EN1545_INT("ContractPeriodDays", 9),
    EN1545_INT("ContractPriceAmount", 20),
    EN1545_INT("LoadingOrganisationID", 14),
    EN1545_INT("ContractSaleDevice", 14),
};

static const en1545_field_t hsl_kausi_load_v2_f[] = {
    EN1545_INT("ProductCodeType", 1),
    EN1545_INT("ProductCode", 14),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleTimeLocal", 11),
    EN1545_INT("ContractPeriodDays", 9),
    EN1545_INT("ContractPriceAmount", 20),
    EN1545_INT("LoadingOrganisationID", 14),
    EN1545_INT("ContractSaleDevice", 13),
};

static const en1545_field_t hsl_kausi_load_waltti_f[] = {
    EN1545_INT("ProductCode", 14),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleTimeLocal", 11),
    EN1545_INT("ContractPeriodDays", 9),
    EN1545_INT("ContractPriceAmount", 20),
    EN1545_INT("LoadingOrganisationID", 14),
    EN1545_INT("ContractSaleDevice", 13),
    EN1545_INT("LoadedPass", 1),
};

static const en1545_field_t hsl_arvo_v1_ul_f[] = {
    EN1545_INT("ProductCode", 14),
    EN1545_INT("Child", 1),
    EN1545_INT("LanguageCode", 2),
    EN1545_INT("ContractPeriodUnits", 2),
    EN1545_INT("ContractPeriod", 8),
    EN1545_INT("ContractAreaType", 1),
    EN1545_INT("ContractArea", 4),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleHour", 5),
    EN1545_INT("SaleDeviceType", 3),
    EN1545_INT("ContractSaleDevice", 14),
    EN1545_INT("ContractPriceAmount", 14),
    EN1545_INT("ContractPassengerTotal", 5),
    EN1545_INT("SaleStatus", 1),
    EN1545_INT("Seal1", 48),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractStartTimeLocal", 11),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTimeLocal", 11),
    EN1545_INT("reservedA", 5),
    EN1545_INT("ValidityStatus", 1),
};

static const en1545_field_t hsl_arvo_v2_ul_f[] = {
    EN1545_INT("ProductCode", 10),
    EN1545_INT("Child", 1),
    EN1545_INT("LanguageCode", 2),
    EN1545_INT("ContractPeriodUnits", 2),
    EN1545_INT("ContractPeriod", 8),
    EN1545_INT("ContractAreaType", 2),
    EN1545_INT("ContractArea", 6),
    EN1545_INT("ContractSaleDate", 14),
    EN1545_INT("ContractSaleHour", 5),
    EN1545_INT("SaleDeviceType", 3),
    EN1545_INT("ContractSaleDevice", 14),
    EN1545_INT("ContractPriceAmount", 15),
    EN1545_INT("ContractPassengerTotal", 6),
    EN1545_INT("Seal1", 48),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractStartTimeLocal", 11),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTimeLocal", 11),
};

static const en1545_field_t hsl_log_v1 = EN1545_CONTAINER(hsl_log_v1_f);
static const en1545_field_t hsl_arvo_v1_ul = EN1545_CONTAINER(hsl_arvo_v1_ul_f);
static const en1545_field_t hsl_arvo_v2_ul = EN1545_CONTAINER(hsl_arvo_v2_ul_f);
static const en1545_field_t hsl_log_v2 = EN1545_CONTAINER(hsl_log_v2_f);
static const en1545_field_t hsl_refill = EN1545_CONTAINER(hsl_refill_f);
static const en1545_field_t hsl_embed_v1 = EN1545_CONTAINER(hsl_embed_v1_f);
static const en1545_field_t hsl_embed_v2 = EN1545_CONTAINER(hsl_embed_v2_f);
static const en1545_field_t hsl_embed_waltti_arvo = EN1545_CONTAINER(hsl_embed_waltti_arvo_f);
static const en1545_field_t hsl_embed_waltti_kausi = EN1545_CONTAINER(hsl_embed_waltti_kausi_f);
static const en1545_field_t hsl_arvo_v1 = EN1545_CONTAINER(hsl_arvo_v1_f);
static const en1545_field_t hsl_arvo_v2 = EN1545_CONTAINER(hsl_arvo_v2_f);
static const en1545_field_t hsl_arvo_waltti = EN1545_CONTAINER(hsl_arvo_waltti_f);
static const en1545_field_t hsl_kausi_product_v1 = EN1545_CONTAINER(hsl_kausi_product_v1_f);
static const en1545_field_t hsl_kausi_product_v2 = EN1545_CONTAINER(hsl_kausi_product_v2_f);
static const en1545_field_t hsl_kausi_product_waltti = EN1545_CONTAINER(hsl_kausi_product_waltti_f);
static const en1545_field_t hsl_kausi_load_v1 = EN1545_CONTAINER(hsl_kausi_load_v1_f);
static const en1545_field_t hsl_kausi_load_v2 = EN1545_CONTAINER(hsl_kausi_load_v2_f);
static const en1545_field_t hsl_kausi_load_waltti = EN1545_CONTAINER(hsl_kausi_load_waltti_f);

// per variant: embedded trip offsets in arvo and kausi, kausi load offset, product size
typedef struct {
    const char *title;
    uint32_t aid;
    const en1545_field_t *log;
    const en1545_field_t *arvo;
    size_t arvo_embed;
    const en1545_field_t *arvo_embed_f;
    const en1545_field_t *kausi_product;
    const en1545_field_t *kausi_load;
    size_t kausi_load_off;
    size_t kausi_embed;
    const en1545_field_t *kausi_embed_f;
    uint8_t product_len;
} hsl_system_t;

static const hsl_system_t hsl_systems[] = {
    {"HSL (Helsinki)", HSL_AID_V1, &hsl_log_v1, &hsl_arvo_v1, 144, &hsl_embed_v1, &hsl_kausi_product_v1, &hsl_kausi_load_v1, 96, 192, &hsl_embed_v1, 6},
    {"HSL (Helsinki)", HSL_AID_V2, &hsl_log_v2, &hsl_arvo_v2, 286, &hsl_embed_v2, &hsl_kausi_product_v2, &hsl_kausi_load_v2, 112, 208, &hsl_embed_v2, 7},
    {"Waltti (Finland)", HSL_AID_WALTTI, &hsl_log_v1, &hsl_arvo_waltti, 168, &hsl_embed_waltti_arvo, &hsl_kausi_product_waltti, &hsl_kausi_load_waltti, 160, 280, &hsl_embed_waltti_kausi, 10},
};

//-----------------------------------------------------------------------------
// Lookups, from Metrodroid HSLLookup
//-----------------------------------------------------------------------------

static const struct {
    uint8_t type;
    uint8_t value;
    const char *name;
} hsl_areas[] = {
    {0, 1, "Helsinki"}, {0, 2, "Espoo"}, {0, 4, "Vantaa"}, {0, 5, "Region (Helsinki+Espoo-Vantaa)"},
    {0, 6, "Kirkkonummi-Siuntio"}, {0, 7, "Vihti"}, {0, 8, "Nurmijarvi"}, {0, 9, "Kerava-Sipoo-Tuusula"},
    {0, 10, "Sipoo"}, {0, 14, "Surrounding country 2 (ESP+VAN+KIR+KER+SIP)"},
    {0, 15, "Surrounding country 3 (HEL+ESP+VAN+KIR+KER+SIP)"},
    {1, 1, "Bus"}, {1, 2, "Bus 2"}, {1, 3, "Bus 3"}, {1, 4, "Bus 4"}, {1, 5, "Tram"}, {1, 6, "Metro"},
    {1, 7, "Train"}, {1, 8, "Ferry"}, {1, 9, "U-line"},
};

static void hsl_zones_str(char *out, size_t outlen, uint8_t from, uint8_t to) {
    char z[12] = {0};
    uint8_t n = 0;
    for (uint8_t c = from; c <= to && n < sizeof(z) - 1; c++) {
        z[n++] = (char)('A' + c);
    }
    snprintf(out, outlen, "%s %s", (n == 1) ? "zone" : "zones", z);
}

// Validity area of a ticket, or the zone a trip started in; false when not set
static bool hsl_area_str(char *out, size_t outlen, uint64_t type, uint64_t value, bool validity) {
    if (type <= 1 && value == 0) {
        return false;
    }
    if (type == 2) {
        uint8_t to = value & 7;
        if (validity) {
            hsl_zones_str(out, outlen, (uint8_t)(value >> 3), to);
        } else {
            snprintf(out, outlen, "Zone %c", 'A' + to);
        }
        return true;
    }
    for (size_t i = 0; i < ARRAYLEN(hsl_areas); i++) {
        if (hsl_areas[i].type == type && hsl_areas[i].value == value) {
            snprintf(out, outlen, "%s", hsl_areas[i].name);
            return true;
        }
    }
    snprintf(out, outlen, "area %u/%u", (unsigned)type, (unsigned)value);
    return true;
}

// Waltti zone 1..10 is one zone, higher values name a range of zones
static bool hsl_waltti_area_str(char *out, size_t outlen, uint64_t region, uint64_t zone, bool validity) {
    if (zone == 0) {
        return false;
    }
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", (unsigned)region);
    const char *name = transit_station_field("waltti_regions", sid, "name");
    char reg[48];
    snprintf(reg, sizeof(reg), "region %u%s%s%s", (unsigned)region, name ? " ( " : "", name ? name : "", name ? " )" : "");
    if (validity == false && zone <= 10) {
        snprintf(out, outlen, "%s, zone %c", reg, (char)('A' + zone - 1));
        return true;
    }
    uint8_t start = 0, end = 0;
    if (zone <= 10) {
        start = end = (uint8_t)zone;
    } else {
        uint64_t idx = 11;
        for (uint8_t s = 1; s <= 10 && start == 0; s++) {
            for (uint8_t e = s + 1; e <= 10; e++, idx++) {
                if (idx == zone) {
                    start = s;
                    end = e;
                    break;
                }
            }
        }
    }
    if (start == 0) {
        snprintf(out, outlen, "%s, zone %u", reg, (unsigned)zone);
    } else {
        snprintf(out, outlen, "%s, zones %c - %c", reg, (char)('A' + start - 1), (char)('A' + end - 1));
    }
    return true;
}

// Tampere Ultralight packs a zone range in area type 0
static bool hsl_parsed_area_str(char *out, size_t outlen, const en1545_parsed_t *p, const char *prefix, bool validity, uint64_t waltti_region,
                                uint8_t ul_city) {
    char n_type[40], n_area[40], n_zone[40], n_region[40];
    snprintf(n_type, sizeof(n_type), "%sAreaType", prefix);
    snprintf(n_area, sizeof(n_area), "%sArea", prefix);
    snprintf(n_zone, sizeof(n_zone), "%sWalttiZone", prefix);
    snprintf(n_region, sizeof(n_region), "%sWalttiRegion", prefix);
    uint64_t zone;
    if (en1545_get(p, n_area, 0, NULL) == false && en1545_get(p, n_zone, 0, &zone)) {
        return hsl_waltti_area_str(out, outlen, en1545_get_or(p, n_region, 0, waltti_region), zone, validity);
    }
    uint64_t type = en1545_get_or(p, n_type, 0, 0);
    if (ul_city == HSL_UL_CITY_TAMPERE && type == 0) {
        uint64_t value = en1545_get_or(p, n_area, 0, 0);
        if (validity) {
            hsl_zones_str(out, outlen, (uint8_t)(value % 6), (uint8_t)(value / 6));
        } else {
            snprintf(out, outlen, "Zone %c", (char)('A' + (value % 6)));
        }
        return true;
    }
    return hsl_area_str(out, outlen, en1545_get_or(p, n_type, 0, 0), en1545_get_or(p, n_area, 0, 0), validity);
}

static const char *hsl_language_str(uint64_t v) {
    switch (v) {
        case 0:
            return "Finnish";
        case 1:
            return "Swedish";
        case 2:
            return "English";
        default:
            return "unknown";
    }
}

static void hsl_period_str(char *out, size_t outlen, uint64_t units, uint64_t period) {
    static const char *const u[] = { "minute", "hour", "day", "calendar day" };
    snprintf(out, outlen, "%u %s%s", (unsigned)period, u[units & 3], (period == 1) ? "" : "s");
}

// Trip mode from the boarding location number
static const char *hsl_mode_str(uint64_t loc) {
    if (loc == 1300) {
        return "metro";
    }
    if (loc == 1019) {
        return "ferry";
    }
    if (loc >= 1000 && loc <= 1010) {
        return "tram";
    }
    if (loc >= 3000 && loc <= 3999) {
        return "train";
    }
    return "bus";
}

//-----------------------------------------------------------------------------
// Card
//-----------------------------------------------------------------------------

static const hsl_system_t *hsl_find_system(const desfire_dump_t *dump) {
    for (size_t i = 0; i < ARRAYLEN(hsl_systems); i++) {
        if (transit_mfdes_app(dump, hsl_systems[i].aid) != NULL) {
            return &hsl_systems[i];
        }
    }
    return NULL;
}

transit_id_t hsl_identify(const transit_mfdes_info_t *info) {
    for (size_t i = 0; i < ARRAYLEN(hsl_systems); i++) {
        if (transit_mfdes_info_has_aid(info, hsl_systems[i].aid)) {
            return TRANSIT_ID_MATCH;
        }
    }
    return TRANSIT_ID_NONE;
}

bool is_valid_hsl_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return hsl_identify(&info) == TRANSIT_ID_MATCH;
}

// hex digits 2..19 grouped 6 4 4 4
static void hsl_serial_str(char *out, size_t outlen, const uint8_t *d) {
    char hex[24];
    snprintf(hex, sizeof(hex), "%s", sprint_hex_inrow(d, 10));
    snprintf(out, outlen, "%.6s %.4s %.4s %.4s", hex + 2, hex + 8, hex + 12, hex + 16);
}

typedef struct {
    uint32_t when;              // days since 1997 * 1440 + minutes
    bool has_log;
    en1545_parsed_t log;
    bool has_embed;
    en1545_parsed_t embed;
    uint64_t waltti_region;
    uint8_t ul_city;
} hsl_trip_t;

static uint32_t hsl_when(const en1545_parsed_t *p) {
    return (uint32_t)(en1545_get_or(p, "EventDate", 0, 0) * 1440 + en1545_get_or(p, "EventTimeLocal", 0, 0));
}

static void hsl_add_embed(hsl_trip_t *trips, uint8_t *n, const en1545_parsed_t *e, uint64_t waltti_region) {
    uint32_t w = hsl_when(e);
    if (en1545_get_or(e, "EventDate", 0, 0) == 0) {
        return;
    }
    for (uint8_t i = 0; i < *n; i++) {
        if (trips[i].when == w && trips[i].has_embed == false) {
            trips[i].embed = *e;
            trips[i].has_embed = true;
            trips[i].waltti_region = waltti_region;
            return;
        }
    }
    if (*n < HSL_MAX_TRIPS) {
        hsl_trip_t *t = &trips[(*n)++];
        t->when = w;
        t->embed = *e;
        t->has_embed = true;
        t->waltti_region = waltti_region;
    }
}

static void hsl_print_trip(const char *label, const hsl_trip_t *t) {
    char when[32], buf[64], line[200];
    const en1545_parsed_t *p = t->has_log ? &t->log : &t->embed;
    en1545_datetime_str(when, sizeof(when), en1545_get_or(p, "EventDate", 0, 0), en1545_get_or(p, "EventTimeLocal", 0, 0));
    size_t o = 0;
    line[0] = '\0';

    if (t->has_embed) {
        uint64_t loc;
        if (en1545_get(&t->embed, "BoardingLocationNumber", 0, &loc)) {
            o += snprintf(line + o, sizeof(line) - o, "%s %u", hsl_mode_str(loc), (unsigned)(loc % 1000));
        } else {
            o += snprintf(line + o, sizeof(line) - o, "bus");
        }
        if (hsl_parsed_area_str(buf, sizeof(buf), &t->embed, "EventBoarding", false, t->waltti_region, t->ul_city)) {
            o += snprintf(line + o, sizeof(line) - o, ", %s", buf);
        }
        o += snprintf(line + o, sizeof(line) - o, ", vehicle %u", (unsigned)en1545_get_or(&t->embed, "EventVehicleId", 0, 0));
    }
    if (t->has_log && o < sizeof(line)) {
        transit_money_str(buf, sizeof(buf), -(int64_t)en1545_get_or(&t->log, "EventPriceAmount", 0, 0), 2, "EUR");
        o += snprintf(line + o, sizeof(line) - o, "%s%s, %u pax", (o != 0) ? ", " : "", buf,
                      (unsigned)en1545_get_or(&t->log, "EventPassengerCount", 0, 0));
        if (en1545_get_or(&t->log, "IsArvo", 0, 0) != 0 && o < sizeof(line)) {
            uint32_t end = (uint32_t)(en1545_get_or(&t->log, "TransferEndDate", 0, 0) * 1440 + en1545_get_or(&t->log, "TransferEndTimeLocal", 0, 0));
            o += snprintf(line + o, sizeof(line) - o, ", value ticket %d mins", (int)end - (int)t->when);
        }
        if (o < sizeof(line)) {
            transit_money_str(buf, sizeof(buf), (int64_t)en1545_get_or(&t->log, "RemainingValue", 0, 0), 2, "EUR");
            snprintf(line + o, sizeof(line) - o, ", balance %s", buf);
        }
    }
    transit_print_kv(label, _YELLOW_("%s") "  %s", when, line);
}

static void hsl_print_arvo(const en1545_parsed_t *a, bool v1, uint8_t ul_city) {
    char buf[64], buf2[32];
    if (hsl_parsed_area_str(buf, sizeof(buf), a, "Contract", true, 0, ul_city) == false) {
        snprintf(buf, sizeof(buf), "%s", "no area");
    }
    transit_print_kv("eTicket", _YELLOW_("%s"), buf);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(a, "ContractStartDate", 0, 0), en1545_get_or(a, "ContractStartTimeLocal", 0, 0));
    en1545_datetime_str(buf2, sizeof(buf2), en1545_get_or(a, "ContractEndDate", 0, 0), en1545_get_or(a, "ContractEndTimeLocal", 0, 0));
    transit_print_kv("Valid", "%s to %s", buf, buf2);
    hsl_period_str(buf, sizeof(buf), en1545_get_or(a, "ContractPeriodUnits", 0, 0), en1545_get_or(a, "ContractPeriod", 0, 0));
    transit_print_kv("Period", "%s", buf);
    transit_money_str(buf, sizeof(buf), (int64_t)en1545_get_or(a, "ContractPriceAmount", 0, 0), 2, "EUR");
    transit_print_kv("Price", "%s, %u passenger(s)", buf, (unsigned)en1545_get_or(a, "ContractPassengerTotal", 0, 0));
    uint64_t v;
    if (v1) {
        transit_print_kv("Profile", "%s", en1545_get_or(a, "Child", 0, 0) ? "Child" : "Adult");
    } else if (en1545_get(a, "CustomerProfile", 0, &v)) {
        if (v == 1) {
            transit_print_kv("Profile", "Adult");
        } else {
            transit_print_kv("Profile", "%u", (unsigned)v);
        }
    }
    transit_print_kv("Language", "%s", hsl_language_str(en1545_get_or(a, "LanguageCode", 0, 0)));
    en1545_date_str(buf, sizeof(buf), en1545_get_or(a, "ContractSaleDate", 0, 0));
    transit_print_kv("Purchased", "%s, hour %02u, device %u / %u", buf, (unsigned)en1545_get_or(a, "ContractSaleHour", 0, 0),
                     (unsigned)en1545_get_or(a, "SaleDeviceType", 0, 0), (unsigned)en1545_get_or(a, "ContractSaleDevice", 0, 0));
}

static void hsl_print_kausi(const en1545_parsed_t *prod, const en1545_parsed_t *load) {
    char buf[64], buf2[32];
    if (prod == NULL || hsl_parsed_area_str(buf, sizeof(buf), prod, "Contract", true, 0, 0) == false) {
        snprintf(buf, sizeof(buf), "%s", "no area");
    }
    transit_print_kv("PeriodPass", _YELLOW_("%s"), buf);
    if (prod != NULL) {
        en1545_date_str(buf, sizeof(buf), en1545_get_or(prod, "ContractStartDate", 0, 0));
        en1545_date_str(buf2, sizeof(buf2), en1545_get_or(prod, "ContractEndDate", 0, 0));
        transit_print_kv("Valid", "%s to %s, %u calendar days", buf, buf2, (unsigned)en1545_get_or(load, "ContractPeriodDays", 0, 0));
    }
    transit_money_str(buf, sizeof(buf), (int64_t)en1545_get_or(load, "ContractPriceAmount", 0, 0), 2, "EUR");
    transit_print_kv("Price", "%s", buf);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(load, "ContractSaleDate", 0, 0), en1545_get_or(load, "ContractSaleTimeLocal", 0, 0));
    transit_print_kv("Purchased", "%s, device %u, organisation %u", buf, (unsigned)en1545_get_or(load, "ContractSaleDevice", 0, 0),
                     (unsigned)en1545_get_or(load, "LoadingOrganisationID", 0, 0));
}

int hsl_parser_parse(const desfire_dump_t *dump) {
    const hsl_system_t *sys = hsl_find_system(dump);
    if (sys == NULL) {
        return PM3_EINVARG;
    }

    hsl_trip_t *trips = calloc(HSL_MAX_TRIPS, sizeof(hsl_trip_t));
    en1545_parsed_t *p = calloc(3, sizeof(en1545_parsed_t));
    if (trips == NULL || p == NULL) {
        free(trips);
        free(p);
        return PM3_EMALLOC;
    }
    char buf[64];
    uint32_t len = 0;

    transit_print_header(sys->title);
    const uint8_t *info = transit_mfdes_file_data(dump, sys->aid, HSL_FID_INFO, 11, NULL);
    if (info != NULL) {
        hsl_serial_str(buf, sizeof(buf), info);
        transit_print_kv("Serial", _YELLOW_("%s"), buf);
        transit_print_kv("Application", "version %u, key version %u, platform %u, security level %u",
                         info[0] >> 4, info[0] & 0x0F, (unsigned)transit_bits_be(info, 11, 80, 3), (unsigned)transit_bits_be(info, 11, 83, 1));
    }

    const uint8_t *purse = transit_mfdes_file_data(dump, sys->aid, HSL_FID_PURSE, 13, NULL);
    if (purse != NULL) {
        transit_money_str(buf, sizeof(buf), (int64_t)transit_bits_be(purse, 13, 0, 20), 2, "EUR");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
        en1545_parse(purse, 13, 0, &hsl_refill, &p[0]);
        if (en1545_get_or(&p[0], "EventDate", 0, 0) != 0) {
            char when[32];
            en1545_datetime_str(when, sizeof(when), en1545_get_or(&p[0], "EventDate", 0, 0), en1545_get_or(&p[0], "EventTimeLocal", 0, 0));
            transit_money_str(buf, sizeof(buf), (int64_t)en1545_get_or(&p[0], "EventPriceAmount", 0, 0), 2, "EUR");
            transit_print_kv("Last refill", _YELLOW_("%s") "  %s, device %u, organisation %u", when, buf,
                             (unsigned)en1545_get_or(&p[0], "EventDeviceId", 0, 0), (unsigned)en1545_get_or(&p[0], "LoadingOrganisationID", 0, 0));
        }
    }

    uint8_t n = 0;
    const uint8_t *log = transit_mfdes_file_data(dump, sys->aid, HSL_FID_LOG, HSL_LOG_LEN, &len);
    for (uint32_t off = 0; log != NULL && off + HSL_LOG_LEN <= len && n < HSL_MAX_TRIPS; off += HSL_LOG_LEN) {
        if (transit_is_zero(log + off, HSL_LOG_LEN)) {
            continue;
        }
        hsl_trip_t *t = &trips[n++];
        en1545_parse(log + off, HSL_LOG_LEN, 0, sys->log, &t->log);
        t->has_log = true;
        t->when = hsl_when(&t->log);
    }

    const uint8_t *arvo = transit_mfdes_file_data(dump, sys->aid, HSL_FID_ARVO, 1, &len);
    if (arvo != NULL && transit_is_zero(arvo, len) == false) {
        transit_print_section("Value ticket");
        en1545_parse(arvo, len, 0, sys->arvo, &p[0]);
        hsl_print_arvo(&p[0], sys->aid == HSL_AID_V1, 0);
        en1545_parse(arvo, len, sys->arvo_embed, sys->arvo_embed_f, &p[1]);
        hsl_add_embed(trips, &n, &p[1], en1545_get_or(&p[0], "ContractWalttiRegion", 0, 0));
    }

    const uint8_t *kausi = transit_mfdes_file_data(dump, sys->aid, HSL_FID_KAUSI, 1, &len);
    if (kausi != NULL && transit_is_zero(kausi, len) == false) {
        en1545_parse(kausi, len, sys->kausi_load_off, sys->kausi_load, &p[0]);
        uint8_t shown = 0;
        for (uint8_t i = 0; i < 2; i++) {
            size_t off = (size_t)i * sys->product_len;
            if (off + sys->product_len > len || transit_is_zero(kausi + off, sys->product_len)) {
                continue;
            }
            en1545_parse(kausi + off, sys->product_len, 0, sys->kausi_product, &p[1]);
            // Waltti marks an unused slot this way
            if (sys->aid == HSL_AID_WALTTI && en1545_get_or(&p[1], "ContractStartDate", 0, 0) == 999 && en1545_get_or(&p[1], "ContractEndDate", 0, 0) == 0) {
                continue;
            }
            transit_print_section("Period pass");
            hsl_print_kausi(&p[1], &p[0]);
            shown++;
        }
        if (shown == 0 && (sys->aid != HSL_AID_WALTTI || en1545_get_or(&p[0], "ContractPeriodDays", 0, 0) != 511)) {
            transit_print_section("Period pass");
            hsl_print_kausi(NULL, &p[0]);
        }
        en1545_parse(kausi, len, sys->kausi_embed, sys->kausi_embed_f, &p[1]);
        hsl_add_embed(trips, &n, &p[1], 0);
    }

    // newest first
    for (uint8_t i = 1; i < n; i++) {
        for (uint8_t j = i; j > 0 && trips[j - 1].when < trips[j].when; j--) {
            hsl_trip_t tmp = trips[j];
            trips[j] = trips[j - 1];
            trips[j - 1] = tmp;
        }
    }
    if (n != 0) {
        transit_print_section("Trips");
    }
    for (uint8_t i = 0; i < n; i++) {
        char label[16];
        snprintf(label, sizeof(label), "Trip %u", (unsigned)i + 1U);
        hsl_print_trip(label, &trips[i]);
    }

    free(trips);
    free(p);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test, Metrodroid hslv2.json test card and its expected decode
//-----------------------------------------------------------------------------

int hsl_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing HSL decode");

    static uint8_t f1[35] = {
        0x01, 0xFF, 0x15, 0x00, 0x14, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF,
        0x00, 0x0A, 0xF2, 0x0F, 0x02, 0x71, 0x00, 0x06, 0xE0, 0x4D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00
    };
    static uint8_t f2[13] = { 0x00, 0x02, 0x87, 0xFF, 0xEC, 0x18, 0x00, 0xFA, 0x00, 0x00, 0x00, 0x10, 0x00 };
    static uint8_t f3[45] = {
        0x81, 0xF4, 0x00, 0x00, 0x41, 0x0B, 0x40, 0x04, 0x13, 0xFF, 0xF7, 0x00, 0x02, 0x03, 0x98, 0x00,
        0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xFF, 0xF6, 0x5E, 0x00, 0x00, 0xA2,
        0x00, 0x00, 0x00, 0x05, 0xFF, 0xFB, 0x2E, 0x21, 0x94, 0x5D, 0xD2, 0x08, 0x00
    };
    static uint8_t f4[7 * HSL_LOG_LEN];
    static uint8_t f8[11] = { 0x21, 0x92, 0x46, 0x20, 0x00, 0x11, 0x23, 0x45, 0x67, 0x89, 0x10 };
    static const uint8_t rec6[HSL_LOG_LEN] = { 0xBF, 0xFF, 0x65, 0xE0, 0x00, 0x0A, 0x20, 0xE6, 0x02, 0x00, 0x05, 0x00 };
    memset(f4, 0, sizeof(f4));
    memcpy(f4 + (6 * HSL_LOG_LEN), rec6, sizeof(rec6));

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    en1545_parsed_t *p = calloc(2, sizeof(en1545_parsed_t));
    if (dump == NULL || p == NULL) {
        free(dump);
        free(p);
        return PM3_EMALLOC;
    }
    dump->appcount = 1;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = HSL_AID_V2;
    const struct {
        uint8_t fid;
        uint8_t *data;
        uint32_t len;
    } files[] = {
        {HSL_FID_KAUSI, f1, sizeof(f1)}, {HSL_FID_PURSE, f2, sizeof(f2)}, {HSL_FID_ARVO, f3, sizeof(f3)},
        {HSL_FID_LOG, f4, sizeof(f4)}, {HSL_FID_INFO, f8, sizeof(f8)},
    };
    for (uint8_t i = 0; i < ARRAYLEN(files); i++) {
        app->files[i].num = files[i].fid;
        app->files[i].read_ok = true;
        app->files[i].data = files[i].data;
        app->files[i].datalen = files[i].len;
    }
    app->filecount = ARRAYLEN(files);

    bool ok = transit_check("detected", is_valid_hsl_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "HSL", TRANSIT_ID_MATCH);
    char buf[64];
    hsl_serial_str(buf, sizeof(buf), f8);
    ok &= transit_check_str("serial", buf, "924620 0011 2345 6789");
    ok &= transit_check("balance", transit_bits_be(f2, sizeof(f2), 0, 20), 40);

    en1545_parse(f2, sizeof(f2), 0, &hsl_refill, &p[0]);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&p[0], "EventDate", 0, 0), en1545_get_or(&p[0], "EventTimeLocal", 0, 0));
    ok &= transit_check_str("refill time", buf, "2019-06-06 23:31");
    ok &= transit_check("refill amount", en1545_get_or(&p[0], "EventPriceAmount", 0, 0), 500);

    en1545_parse(f3, sizeof(f3), 0, &hsl_arvo_v2, &p[0]);
    hsl_parsed_area_str(buf, sizeof(buf), &p[0], "Contract", true, 0, 0);
    ok &= transit_check_str("eTicket area", buf, "zones ABC");
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&p[0], "ContractEndDate", 0, 0), en1545_get_or(&p[0], "ContractEndTimeLocal", 0, 0));
    ok &= transit_check_str("eTicket end", buf, "2019-06-07 01:21");
    ok &= transit_check("eTicket price", en1545_get_or(&p[0], "ContractPriceAmount", 0, 0), 460);

    en1545_parse(f3, sizeof(f3), 286, &hsl_embed_v2, &p[1]);
    ok &= transit_check("trip vehicle", en1545_get_or(&p[1], "EventVehicleId", 0, 0), 1074);
    ok &= transit_check_str("trip mode", hsl_mode_str(en1545_get_or(&p[1], "BoardingLocationNumber", 0, 0)), "train");
    hsl_parsed_area_str(buf, sizeof(buf), &p[1], "EventBoarding", false, 0, 0);
    ok &= transit_check_str("trip zone", buf, "Zone C");

    en1545_parse(f1, 7, 0, &hsl_kausi_product_v2, &p[0]);
    hsl_parsed_area_str(buf, sizeof(buf), &p[0], "Contract", true, 0, 0);
    ok &= transit_check_str("PeriodPass area", buf, "zones BC");
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&p[0], "ContractStartDate", 0, 0));
    ok &= transit_check_str("PeriodPass start", buf, "2019-06-09");
    en1545_parse(f1, sizeof(f1), 112, &hsl_kausi_load_v2, &p[1]);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&p[1], "ContractSaleDate", 0, 0), en1545_get_or(&p[1], "ContractSaleTimeLocal", 0, 0));
    ok &= transit_check_str("PeriodPass sold", buf, "2019-06-08 12:34");
    ok &= transit_check("PeriodPass price", en1545_get_or(&p[1], "ContractPriceAmount", 0, 0), 20000);

    if (ok) {
        ok &= (hsl_parser_parse(dump) == PM3_SUCCESS);
    }
    app->aid = 0x1420EF;
    ok &= transit_check("reversed AID rejected", is_valid_hsl_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "HSL", TRANSIT_ID_NONE);
    free(dump);
    free(p);

    return transit_selftest_result("HSL", ok);
}

//-----------------------------------------------------------------------------
// Ultralight tickets, layout from Metrodroid HSLUltralightTransitData
//-----------------------------------------------------------------------------

bool is_valid_hsl_ul_card(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < HSL_UL_MIN_LEN) {
        return false;
    }
    const uint8_t *p4 = data + (4 * HSL_UL_PAGE_SIZE);
    uint8_t version = p4[0] >> 4;
    return (version == 1 || version == 2) && p4[1] == 0x92 && p4[2] == 0x46 && p4[3] == 0x21;
}

// pages 4..5 hex, 7 digits from the UID, one more field, grouped 6 4 4
static void hsl_ul_serial_str(char *out, size_t outlen, const uint8_t *data) {
    const uint8_t *uid = data;
    uint32_t a = (uid[1] << 16) | (uid[2] << 8) | data[4];
    uint32_t b = (data[5] << 16) | (data[6] << 8) | data[7];
    uint32_t num = (a ^ b) & 0x7FFFFF;
    const uint8_t *p4 = data + (4 * HSL_UL_PAGE_SIZE);
    char s[32];
    snprintf(s, sizeof(s), "%02X%02X%02X%02X%02X%07u%u", p4[1], p4[2], p4[3], p4[4], p4[5], (unsigned)num,
             (unsigned)(p4[6] >> 4));
    snprintf(out, outlen, "%.6s %.4s %.4s %s", s, s + 6, s + 10, s + 14);
}

int hsl_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_hsl_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *p4 = data + (4 * HSL_UL_PAGE_SIZE);
    const uint8_t *p5 = data + (5 * HSL_UL_PAGE_SIZE);
    uint8_t version = p4[0] >> 4;
    uint8_t city = p5[0];
    char buf[48];

    transit_print_header((city == HSL_UL_CITY_TAMPERE) ? "Tampere Ultralight" : "HSL Ultralight");
    hsl_ul_serial_str(buf, sizeof(buf), data);
    transit_print_kv("Serial", _YELLOW_("%s"), buf);
    transit_print_kv("Application", "version %u, key version %u, platform %u, security level %u, city %u", version, p4[0] & 0x0F,
                     (unsigned)transit_bits_be(p5, 4, 20, 3), (unsigned)transit_bits_be(p5, 4, 23, 1), city);

    const uint8_t *arvo = data + HSL_UL_ARVO_OFF;
    if (transit_is_zero(arvo, HSL_UL_ARVO_LEN)) {
        transit_print_kv("eTicket", "%s", "none");
        return PM3_SUCCESS;
    }

    hsl_trip_t *t = calloc(1, sizeof(hsl_trip_t));
    en1545_parsed_t *a = calloc(1, sizeof(en1545_parsed_t));
    if (t == NULL || a == NULL) {
        free(t);
        free(a);
        return PM3_EMALLOC;
    }

    transit_print_section("Value ticket");
    en1545_parse(arvo, HSL_UL_ARVO_LEN, 0, (version == 2) ? &hsl_arvo_v2_ul : &hsl_arvo_v1_ul, a);
    hsl_print_arvo(a, true, city);

    en1545_parse(arvo, HSL_UL_ARVO_LEN, HSL_UL_EMBED_BITS, (version == 2) ? &hsl_embed_v2 : &hsl_embed_v1, &t->embed);
    if (en1545_get_or(&t->embed, "EventDate", 0, 0) != 0) {
        t->has_embed = true;
        t->when = hsl_when(&t->embed);
        t->ul_city = city;
        transit_print_section("Trips");
        hsl_print_trip("Trip 1", t);
    }

    free(t);
    free(a);
    return PM3_SUCCESS;
}

int hsl_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing HSL Ultralight decode");

    // Tampere v1 ticket, zones A..C, bought 2020-02-10 hour 9, trip 09:12 in zone A
    uint8_t data[20 * HSL_UL_PAGE_SIZE] = {
        0x04, 0x11, 0x22, 0x00, 0x33, 0x44, 0x55, 0x66,
    };
    data[16] = 0x13;
    data[17] = 0x92;
    data[18] = 0x46;
    data[19] = 0x21;
    data[20] = HSL_UL_CITY_TAMPERE;
    data[21] = 0x02;
    data[22] = 0x50;

    uint8_t *r = data + HSL_UL_ARVO_OFF;
    uint16_t day = (uint16_t)(transit_days_from_civil(2020, 2, 10) - TRANSIT_DAYS_TO_1997);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 17, 2, 0);              // period in minutes
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 19, 8, 80);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 27, 1, 0);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 28, 4, 12);             // A..C
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 32, 14, day);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 46, 5, 9);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 68, 14, 360);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 82, 5, 1);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 136, 14, day);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 150, 11, (9 * 60) + 12);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 161, 14, day);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, 175, 11, (10 * 60) + 32);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, HSL_UL_EMBED_BITS, 14, day);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, HSL_UL_EMBED_BITS + 14, 11, (9 * 60) + 12);
    transit_set_bits_be(r, HSL_UL_ARVO_LEN, HSL_UL_EMBED_BITS + 25, 14, 1234);

    bool ok = transit_check("detected", is_valid_hsl_ul_card(data, sizeof(data)), true);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "HSL Ultralight", TRANSIT_ID_POSSIBLE);

    en1545_parsed_t *a = calloc(1, sizeof(en1545_parsed_t));
    if (a == NULL) {
        return PM3_EMALLOC;
    }
    char buf[48];
    en1545_parse(r, HSL_UL_ARVO_LEN, 0, &hsl_arvo_v1_ul, a);
    ok &= transit_check("period", en1545_get_or(a, "ContractPeriod", 0, 0), 80);
    ok &= transit_check("price", en1545_get_or(a, "ContractPriceAmount", 0, 0), 360);
    hsl_parsed_area_str(buf, sizeof(buf), a, "Contract", true, 0, HSL_UL_CITY_TAMPERE);
    ok &= transit_check_str("Tampere zones", buf, "zones ABC");
    hsl_waltti_area_str(buf, sizeof(buf), 245, 1, false);
    ok &= transit_check_str("Waltti region", buf, "region 245 ( Tampere ), zone A");
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(a, "ContractEndDate", 0, 0), en1545_get_or(a, "ContractEndTimeLocal", 0, 0));
    ok &= transit_check_str("valid until", buf, "2020-02-10 10:32");
    en1545_parse(r, HSL_UL_ARVO_LEN, HSL_UL_EMBED_BITS, &hsl_embed_v1, a);
    ok &= transit_check("trip vehicle", en1545_get_or(a, "EventVehicleId", 0, 0), 1234);
    free(a);

    hsl_ul_serial_str(buf, sizeof(buf), data);
    // UID bytes 112233 ^ 445566 = 5601109
    ok &= transit_check_str("serial", buf, "924621 0102 5601 1095");
    if (ok) {
        ok &= (hsl_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }

    data[18] = 0x47;
    ok &= transit_check("other header rejected", is_valid_hsl_ul_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("not identified", data, sizeof(data), "HSL Ultralight", TRANSIT_ID_NONE);

    return transit_selftest_result("HSL Ultralight", ok);
}
