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
// High frequency ISO 18002 / FeliCa commands
//-----------------------------------------------------------------------------
#include "cmdhffelica.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <inttypes.h>
#include <time.h>
#include "cmdparser.h"   // command_t
#include "comms.h"
#include "cmdtrace.h"
#include "crc16.h"
#include "util.h"
#include "fileutils.h"
#include "commonutil.h" // ARRAYLEN
#include "ui.h"
#include "iso18092.h"       // felica_card_select_t struct
#include "protocols.h"
#include "des.h"
#include "platform_util.h"
#include "crypto/libpcrypto.h"
#include "cliparser.h"   // cliparser
#include "util_posix.h"  // msleep, msclock
#include "jansson.h"
#include "jsonutils.h"
#include "parsers/parsetransit.h"  // transit card parsers
#include "nfc/ndef.h"    // NDEFRecordsDecodeAndPrint


#define FELICA_BLK_SIZE 16
#define FELICA_BLK_HALF (FELICA_BLK_SIZE/2)

#define FELICA_BLK_NUMBER_RC    0x80
#define FELICA_BLK_NUMBER_ID    0x82
#define FELICA_BLK_NUMBER_D_ID  0x83
#define FELICA_BLK_NUMBER_WCNT  0x90
#define FELICA_BLK_NUMBER_MACA  0x91
#define FELICA_BLK_NUMBER_STATE 0x92

#define FELICA_DEFAULT_TIMEOUT_MS 2000U
#define FELICA_DEFAULT_RETRY_COUNT 3U
#define FELICA_DISCOVER_DEFAULT_RETRY_COUNT 5U
#define FELICA_DISCOVERY_RETRY_BACKOFF_MS 1000U
#define FELICA_TARGET_PRESENCE_ATTEMPTS 3U
#define FELICA_PLATFORM_INFO_MAX_LEN 64U
#define FELICA_PLATFORM_INFO_WITH_MAC_INFO_LEN 25U
#define FELICA_PLATFORM_INFO_WITH_MAC_LEN 20U
#define FELICA_PLATFORM_INFO_WITH_MAC_TOTAL_LEN (FELICA_PLATFORM_INFO_WITH_MAC_INFO_LEN + FELICA_PLATFORM_INFO_WITH_MAC_LEN)
#define FELICA_CONTAINER_ISSUE_INFO_LEN 16U
#define FELICA_CONTAINER_PROPERTY_MAX_LEN 64U
#define FELICA_SPECIFICATION_VERSION_MAX_LEN (4U + (FELICA_SPECIFICATION_VERSION_MAX_OPTIONS * 2U))
#define FELICA_OPTIONAL_CMD_TIMEOUT_MS 250U
#define FELICA_OPTIONAL_CMD_RETRIES 3U
// Per FeliCa spec, Polling max response at 16 timeslots is ~25ms; keep extra margin.
#define FELICA_POLLING_TIMEOUT_MS 100U
#define FELICA_READER_SYSTEM_POLL_TIMEOUT_MS 2500U
#define FELICA_READER_SYSTEM_POLL_ATTEMPTS 4U
#define FELICA_SEAC_POLL_TIMEOUT_MS 200U
#define FELICA_SEAC_POLL_RETRY_COUNT 5U
#define FELICA_SEAC_POLL_FRAME_LEN 6U
#define FELICA_SEAC_POLL_TIME_SLOT 0x01U
#define FELICA_SEAC_IDM_LEN 8U
#define FELICA_SEAC_CTX_LEN 2U
#define FELICA_SEAC_CHALLENGE_LEN 8U
#define FELICA_SEAC_AUTH1_FRAME_LEN 21U
#define FELICA_SEAC_POLL_RESPONSE_DATA_LEN (FELICA_SEAC_IDM_LEN + FELICA_SEAC_CTX_LEN)
#define FELICA_SEAC_AUTH1_RESPONSE_DATA_LEN ((2U * FELICA_SEAC_CHALLENGE_LEN) + 1U)
#define FELICA_SEAC_AUTH2_FRAME_LEN 13U
#define FELICA_SEAC_AUTH2_RESPONSE_DATA_LEN 8U
#define FELICA_SEAC_RAW_MAX_FRAMES 8
#define FELICA_REQUEST_SYSTEM_CODE_ATTEMPTS 5U
#define FELICA_CMD_ATTEMPTS_UNKNOWN 3U
#define FELICA_CMD_ATTEMPTS_SUPPORTED 5U
#define FELICA_SYSTEM_CODE_MAX_COUNT 16U
#define FELICA_DISCOVERED_SYSTEM_MAX_COUNT FELICA_SYSTEM_CODE_MAX_COUNT
#define FELICA_DUMP_DEFAULT_NODE_CAPACITY 128U
#define FELICA_DUMP_COMMON_AREA_NODE_CAPACITY 256U
#define FELICA_POLLING_REQUEST_NO_DATA 0x00U
#define FELICA_POLLING_REQUEST_SYSTEM_CODE 0x01U
#define FELICA_SYSTEM_LIST_JSON "felica/felica_system_code_list"
#define FELICA_IC_CODE_LIST_JSON "felica/ic_code_list"
#define FELICA_ISSUERS_JSON "felica/issuers"
#define FELICA_CONTAINER_ISSUE_LIST_JSON "felica/felica_container_issue_information_list"
#define FELICA_AUTH_KEY_FILE_VERSION 1

#define FELICA_AUTH_DES_KEY_LEN 8U
#define FELICA_AUTH_CHALLENGE_LEN 8U
#define FELICA_AUTH2_CIPHERTEXT_LEN 32U
#define FELICA_AUTH_MAX_CODES 64U
#define FELICA_AUTH_MAX_NODES 256U
#define FELICA_AUTH_SYSTEM_NODE_BE 0xFFFFU
#define FELICA_AUTH_ROOT_AREA_BE 0x0000U

#define FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE 32U
#define FELICA_MAX_NODE_NUMBER 0x03FFU
#define FELICA_LITE_NODE_DISCOVERY_MAX_NODE_NUMBER 16U
#define FELICA_PRESENCE_SERVICE_CODE_LE ((uint16_t)FELICA_SERVICE_ATTRIBUTE_RANDOM_RO_WITHOUT_KEY)
#define FELICA_LITE_PRIMARY_SERVICE_CODE_LE 0x000BU
#define FELICA_LITE_NDEF_SERVICE_CODE_LE 0x0009U
#define FELICA_SYSTEM_SERVICE_MAX_COUNT 32U
#define FELICA_SYSTEM_SERVICE_NODE_MAX_COUNT 64U
#define FELICA_SYSTEM_SERVICE_NODE_MATCHER_MAX_COUNT 8U
#define FELICA_SYSTEM_SERVICE_BLOCK_LIST_ELEMENT_MAX_LEN 3U
#define FELICA_SERVICE_BLOCK_DATA_CACHE_MAX_COUNT 16U

static const uint16_t FELICA_LITE_DUMP_EXTRA_BLOCKS[] = {
    0x000EU, // REG
    0x0080U, // RC
    0x0081U, // MAC
    0x0082U, // ID
    0x0083U, // D_ID
    0x0084U, // SER_C
    0x0085U, // SYS_C
    0x0086U, // CKV
    0x0087U, // CK
    0x0088U, // MC
    0x0090U, // WCNT
    0x0091U, // MAC_A
    0x0092U, // STATE
    0x0093U, // EXKV
    0x0094U, // EXK
    0x00A0U, // CRC_CHECK
};

static bool felica_is_lite_assumed_node(uint16_t node_code_le) {
    return (node_code_le == FELICA_LITE_PRIMARY_SERVICE_CODE_LE ||
            node_code_le == FELICA_LITE_NDEF_SERVICE_CODE_LE);
}

static bool felica_is_lite_ic_type(uint8_t ic_type) {
    return (ic_type == 0xF0 || ic_type == 0xF1);
}

static bool felica_pmm_is_sd2_or_newer(const uint8_t *pmm) {
    // SD2+ officially starts with 0x44, but 0x38/0x3B also express those features
    return (pmm != NULL && (pmm[1] == 0x38 || pmm[1] == 0x3B || (pmm[1] >= 0x44 && pmm[1] <= 0x7F)));
}

static bool felica_pmm_is_lite(const uint8_t *pmm) {
    return (pmm != NULL && pmm[0] == 0x00 && felica_is_lite_ic_type(pmm[1]));
}

typedef struct {
    uint8_t identifier;
    const char *name;
    bool has_aes_key_versions;
    bool has_des_key_versions;
} felica_encryption_identifier_info_t;

static const felica_encryption_identifier_info_t FELICA_ENCRYPTION_IDENTIFIER_INFO[] = {
    {FELICA_ENCRYPTION_IDENTIFIER_AES128, "AES128", true, false},
    {FELICA_ENCRYPTION_IDENTIFIER_AES128_DES112, "AES128_DES112", true, true},
    {FELICA_ENCRYPTION_IDENTIFIER_AES128_DES56, "AES128_DES56", true, true},
    {FELICA_ENCRYPTION_IDENTIFIER_DES112, "DES112", false, true},
    {FELICA_ENCRYPTION_IDENTIFIER_DES56, "DES56", false, true},
};

static const felica_encryption_identifier_info_t *felica_encryption_identifier_get_info(uint8_t encryption_identifier) {
    for (size_t i = 0; i < ARRAYLEN(FELICA_ENCRYPTION_IDENTIFIER_INFO); i++) {
        if (FELICA_ENCRYPTION_IDENTIFIER_INFO[i].identifier == encryption_identifier) {
            return &FELICA_ENCRYPTION_IDENTIFIER_INFO[i];
        }
    }

    return NULL;
}

typedef struct {
    uint8_t attribute;
    bool is_area;
    bool with_key;
    bool with_pin;
} felica_request_service_probe_attribute_t;

static const felica_request_service_probe_attribute_t FELICA_REQUEST_SERVICE_PROBE_ATTRIBUTES[] = {
    {FELICA_AREA_ATTRIBUTE_CAN_CREATE_SUBAREA, true, true, false},
    {FELICA_AREA_ATTRIBUTE_CANNOT_CREATE_SUBAREA, true, true, false},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RW_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RW_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RO_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RO_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RW_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RW_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RO_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RO_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RW_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RW_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_CASHBACK_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_CASHBACK_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_DECREMENT_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_DECREMENT_WITHOUT_KEY, false, false, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RO_WITH_KEY, false, true, false},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RO_WITHOUT_KEY, false, false, false},
    {FELICA_AREA_ATTRIBUTE_CAN_CREATE_SUBAREA_WITH_PIN, true, true, true},
    {FELICA_AREA_ATTRIBUTE_CANNOT_CREATE_SUBAREA_WITH_PIN, true, true, true},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RW_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RW_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RO_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_RANDOM_RO_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RW_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RW_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RO_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_CYCLIC_RO_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RW_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RW_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_CASHBACK_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_CASHBACK_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_DECREMENT_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_DECREMENT_WITHOUT_KEY_WITH_PIN, false, false, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RO_WITH_KEY_WITH_PIN, false, true, true},
    {FELICA_SERVICE_ATTRIBUTE_PURSE_RO_WITHOUT_KEY_WITH_PIN, false, false, true},
};

typedef enum {
    FELICA_NODE_DISCOVERY_NONE = 0,
    FELICA_NODE_DISCOVERY_REQUEST_CODE_LIST,
    FELICA_NODE_DISCOVERY_SEARCH_SERVICE_CODE,
    FELICA_NODE_DISCOVERY_REQUEST_SERVICE,
    FELICA_NODE_DISCOVERY_READ_WITHOUT_ENCRYPTION,
} felica_node_discovery_method_t;

typedef enum {
    FELICA_NODE_TYPE_AREA = 0,
    FELICA_NODE_TYPE_SERVICE,
    FELICA_NODE_TYPE_SYSTEM,
} felica_node_type_t;

typedef struct {
    felica_node_type_t type;
    uint16_t node_code_le;
    bool has_end_code;
    uint16_t end_code_le;
} felica_discovered_node_t;

typedef struct {
    uint16_t block_number;
    uint8_t data[FELICA_BLK_SIZE];
} felica_dump_block_t;

typedef struct {
    bool has_value;
    uint16_t value;
} felica_key_version_t;

typedef struct {
    bool has_value;
    uint8_t value;
} felica_dump_encryption_identifier_t;

typedef struct {
    felica_node_type_t type;
    uint16_t node_code_le;
    bool has_end_code;
    uint16_t end_code_le;
    felica_key_version_t des_key_version;
    felica_key_version_t aes_key_version;
    felica_dump_block_t *blocks;
    size_t block_count;
    size_t block_capacity;
} felica_dump_node_t;

typedef struct {
    uint16_t system_code;
    uint8_t idm[8];
    uint8_t pmm[8];
    felica_dump_encryption_identifier_t encryption_identifier;
    felica_dump_node_t *nodes;
    size_t node_count;
    size_t node_capacity;
} felica_dump_system_t;

typedef struct {
    bool has_specification_version;
    uint8_t specification_version[FELICA_SPECIFICATION_VERSION_MAX_LEN];
    size_t specification_version_len;
    bool has_product_information;
    uint8_t product_information[FELICA_PLATFORM_INFO_MAX_LEN];
    size_t product_information_len;
    bool has_container_issue_information;
    uint8_t container_issue_information[FELICA_CONTAINER_ISSUE_INFO_LEN];
} felica_dump_metadata_t;

static uint8_t felica_node_attribute(uint16_t node_code_le) {
    return node_code_le & FELICA_NODE_ATTRIBUTE_MASK;
}

static bool felica_is_area_start_attribute(uint8_t attribute) {
    switch (attribute) {
        case FELICA_AREA_ATTRIBUTE_CAN_CREATE_SUBAREA:
        case FELICA_AREA_ATTRIBUTE_CANNOT_CREATE_SUBAREA:
        case FELICA_AREA_ATTRIBUTE_CAN_CREATE_SUBAREA_WITH_PIN:
        case FELICA_AREA_ATTRIBUTE_CANNOT_CREATE_SUBAREA_WITH_PIN:
            return true;
        default:
            return false;
    }
}

static felica_node_type_t felica_node_type_from_code(uint16_t node_code_le) {
    if (node_code_le == FELICA_SYSTEM_NODE) {
        return FELICA_NODE_TYPE_SYSTEM;
    }
    if (felica_is_area_start_attribute(felica_node_attribute(node_code_le))) {
        return FELICA_NODE_TYPE_AREA;
    }
    return FELICA_NODE_TYPE_SERVICE;
}

typedef struct {
    uint8_t encryption_identifier;
    bool has_aes_key_versions;
    bool has_des_key_versions;
    uint16_t aes_key_versions_le[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE];
    uint16_t des_key_versions_le[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE];
} felica_request_service_v2_key_versions_t;

typedef int (*felica_node_discovery_visitor_t)(const felica_discovered_node_t *node, void *ctx);
typedef bool (*felica_node_discovery_runner_t)(uint8_t *flags,
                                               const uint8_t *idm,
                                               uint32_t retry_count,
                                               felica_node_discovery_visitor_t visitor,
                                               void *ctx,
                                               uint32_t *discovered_count,
                                               int *stop_status);

typedef struct {
    felica_node_discovery_method_t method;
    const char *cli_name;
    const char *display_name;
    felica_node_discovery_runner_t run;
} felica_node_discovery_method_info_t;

typedef struct {
    uint32_t area_count;
    uint32_t service_count;
    uint16_t area_end_stack[8];
    int depth;
    bool header_printed;
} felica_scsvcode_context_t;

typedef struct {
    uint8_t *flags;
    felica_dump_system_t *system;
    uint8_t block_frame[PM3_CMD_DATA_SIZE];
    uint16_t block_datalen;
    uint32_t retry_count;
    uint32_t service_count;
    uint32_t public_service_count;
} felica_dump_context_t;

typedef struct {
    uint16_t system_code;
    uint8_t idm[8];
    bool has_idm;
    uint8_t pmm[8];
    bool has_pmm;
    bool has_auth;
    uint8_t idi[8];
    uint8_t pmi[8];
} felica_discovered_system_t;

typedef struct {
    json_t *node_root;
    json_t *group_user_root;
} felica_auth_key_store_t;

typedef enum {
    FELICA_CAP_UNKNOWN = 0,
    FELICA_CAP_SUPPORTED,
    FELICA_CAP_UNSUPPORTED,
} felica_capability_state_t;

typedef struct {
    felica_capability_state_t supports_request_service_v2;
    felica_capability_state_t supports_request_system_code;
    felica_capability_state_t supports_search_service_code;
    felica_capability_state_t supports_request_product_information;
    felica_capability_state_t supports_request_specification_version;
    felica_capability_state_t supports_get_container_id;
    felica_capability_state_t supports_get_container_issue_information;
    felica_capability_state_t supports_get_container_property;
    felica_capability_state_t supports_echo;
} felica_card_capabilities_t;

typedef struct {
    uint16_t code_be;
    felica_key_version_t aes_key_version;
    felica_key_version_t des_key_version;
} felica_node_t;

static void felica_auth_key_store_load(felica_auth_key_store_t *store, bool verbose);
static void felica_auth_key_store_free(felica_auth_key_store_t *store);
static void felica_collect_service_node_codes(const json_t *system_entry, uint16_t *codes, size_t *count);
static void felica_auth_collect_codes(const felica_auth_key_store_t *store, uint16_t system_code,
                                      uint16_t *codes, size_t *count);
static void felica_auth_add_unique_code(uint16_t *codes, size_t *count, uint16_t code);
static const felica_node_t *felica_find_node(const felica_node_t *versions,
                                             size_t version_count, uint16_t code_be);
static bool felica_node_present(const felica_node_t *node);
static int felica_collect_key_versions(uint8_t flags, const uint8_t *idm,
                                       const uint16_t *codes_be, size_t code_count,
                                       felica_node_t *versions_out,
                                       felica_card_capabilities_t *caps);
static void felica_authenticate_system(const felica_auth_key_store_t *store, uint8_t flags,
                                       felica_discovered_system_t *system,
                                       const felica_node_t *versions, size_t version_count, bool verbose);

typedef struct {
    size_t count;
    felica_discovered_system_t systems[FELICA_DISCOVERED_SYSTEM_MAX_COUNT];
} felica_discovered_system_list_t;

typedef struct {
    uint16_t system_code;
    const char *label;
} felica_system_probe_target_t;

static const felica_system_probe_target_t FELICA_MANUAL_SYSTEM_PROBE_TARGETS[] = {
    {FELICA_SYSTEM_CODE_NFC_TYPE3, "NDEF"},
    {FELICA_SYSTEM_CODE_FELICA_LITE, "FeliCa Lite"},
    {FELICA_SYSTEM_CODE_FELICA_SECURE_ID, "FeliCa Secure ID"},
};

typedef struct {
    const char *name;
    const char *type;
    size_t required_node_count;
    size_t present_node_count;
} felica_system_service_t;

typedef struct {
    uint8_t block_list_element[FELICA_SYSTEM_SERVICE_BLOCK_LIST_ELEMENT_MAX_LEN];
    uint8_t block_list_element_len;
    const char *data_regex;
} felica_system_service_node_matcher_t;

typedef struct {
    uint16_t node_code_le;
    size_t service_index;
    size_t matcher_count;
    felica_system_service_node_matcher_t matchers[FELICA_SYSTEM_SERVICE_NODE_MATCHER_MAX_COUNT];
} felica_system_service_node_t;

typedef struct {
    bool valid;
    uint8_t idm[8];
    uint16_t service_code_le;
    uint16_t block_number;
    uint8_t block_data[FELICA_BLK_SIZE];
} felica_service_block_data_cache_entry_t;

typedef struct {
    size_t count;
    felica_service_block_data_cache_entry_t entries[FELICA_SERVICE_BLOCK_DATA_CACHE_MAX_COUNT];
} felica_service_block_data_cache_t;

typedef enum {
    FELICA_IDM_RESOLVE_STANDALONE = 0,
    FELICA_IDM_RESOLVE_CHAINED,
} felica_idm_resolution_mode_t;



static int CmdHelp(const char *Cmd);
static void clear_and_send_command(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose);
static void clear_and_send_command_ex(uint8_t flags, uint16_t datalen, uint8_t *data, uint16_t numbits, bool verbose, bool normalize_frame);
static int send_felica_payload_with_retries(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                            int expected_response_cmd, uint32_t timeout_ms, uint32_t retries, uint32_t backoff_ms, bool logging,
                                            PacketResponseNG *resp, const char *request_name);
static int send_read_without_encryption_ex(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                           felica_read_without_encryption_response_t *rd_noCry_resp,
                                           uint32_t timeout_ms, uint32_t retries, uint32_t backoff_ms, bool logging);
static bool felica_discover_nodes_with_request_code_list(uint8_t *flags,
                                                         const uint8_t *idm,
                                                         uint32_t retry_count,
                                                         felica_node_discovery_visitor_t visitor,
                                                         void *ctx,
                                                         uint32_t *discovered_count,
                                                         int *stop_status);
static bool felica_discover_nodes_with_search_service_code(uint8_t *flags,
                                                           const uint8_t *idm,
                                                           uint32_t retry_count,
                                                           felica_node_discovery_visitor_t visitor,
                                                           void *ctx,
                                                           uint32_t *discovered_count,
                                                           int *stop_status);
static bool felica_discover_nodes_with_request_service(uint8_t *flags,
                                                       const uint8_t *idm,
                                                       uint32_t retry_count,
                                                       felica_node_discovery_visitor_t visitor,
                                                       void *ctx,
                                                       uint32_t *discovered_count,
                                                       int *stop_status);
static bool felica_discover_nodes_with_read_without_encryption(uint8_t *flags,
        const uint8_t *idm,
        uint32_t retry_count,
        felica_node_discovery_visitor_t visitor,
        void *ctx,
        uint32_t *discovered_count,
        int *stop_status);
static bool felica_discover_nodes_with_read_without_encryption_ex(uint8_t *flags,
        const uint8_t *idm,
        uint32_t retry_count,
        const uint8_t *pmm,
        felica_node_discovery_visitor_t visitor,
        void *ctx,
        uint32_t *discovered_count,
        int *stop_status);
static int send_polling(uint8_t flags, uint16_t system_code, uint8_t request_code,
                        uint32_t timeout_ms, uint32_t retries, bool logging,
                        uint8_t *idm_out, uint8_t *pmm_out, uint16_t *returned_system_code);
static const felica_node_discovery_method_info_t *felica_get_node_discovery_method_info(felica_node_discovery_method_t method);
static const char *felica_node_discovery_method_display_name(felica_node_discovery_method_t method);
static void felica_print_node_discovery_method_used(felica_node_discovery_method_t method);
static int felica_compare_discovered_nodes(const void *lhs, const void *rhs);
static const char *felica_get_json_string(const json_t *obj, const char *key);
static const char *felica_ic_code_name(uint8_t rom_type, uint8_t ic_type);
static felica_card_select_t last_known_card;
static json_t *felica_system_list = NULL;
static bool felica_system_list_loaded = false;
static json_t *felica_ic_code_list = NULL;
static bool felica_ic_code_list_loaded = false;
static json_t *felica_container_issue_list = NULL;
static bool felica_container_issue_list_loaded = false;
static json_t *felica_issuers_list = NULL;
static bool felica_issuers_list_loaded = false;

static void set_last_known_card(felica_card_select_t card) {
    last_known_card = card;
}

static void felica_set_last_known_idm(const uint8_t *idm) {
    if (idm == NULL) {
        return;
    }

    if (memcmp(last_known_card.IDm, idm, sizeof(last_known_card.IDm)) == 0) {
        return;
    }

    memset(&last_known_card, 0, sizeof(last_known_card));
    memcpy(last_known_card.IDm, idm, sizeof(last_known_card.IDm));
}

static void print_status_flag1_interpretation(void) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, _CYAN_("Status Flag 1"));
    PrintAndLogEx(INFO, "----+--------------------------------------------------------------------------------------------------------------------");
    PrintAndLogEx(INFO, " 00 | Indicates the successful completion of a command.");
    PrintAndLogEx(INFO, " FF | If an error occurs during the processing of a command that includes no list in the command packet, \n"
                  "    | or if an error occurs independently of any list, the card returns a response by setting FFh to Status Flag1.");
    PrintAndLogEx(INFO, " XX | If an error occurs while processing a command that includes Service Code List or Block List \n"
                  "    | in the command packet, the card returns a response by setting a number in the list to Status Flag1,\n"
                  "    | indicating the location of the error.");
    PrintAndLogEx(INFO, "----+--------------------------------------------------------------------------------------------------------------------");
}

static void print_status_flag2_interpration(void) {
    PrintAndLogEx(INFO, _CYAN_("Status Flag 2"));
    PrintAndLogEx(INFO, "----+--------------------------------------------------------------------------------------------------------------------");
    PrintAndLogEx(INFO, " 00 | Indicates the successful completion of a command.");
    PrintAndLogEx(INFO, " 01 | The calculated result is either less than zero when the purse data is decremented, or exceeds 4\n"
                  "    | Bytes when the purse data is incremented.");
    PrintAndLogEx(INFO, " 02 | The specified data exceeds the value of cashback data at cashback of purse.");
    PrintAndLogEx(INFO, " 70 | Memory error (fatal error).");
    PrintAndLogEx(INFO, " 71 | The number of memory rewrites exceeds the upper limit (this is only a warning; data writing is performed as normal).\n"
                  "    | The maximum number of rewrites can differ, depending on the product being used.\n"
                  "    | In addition, Status Flag1 is either 00h or FFh depending on the product being used.");

    PrintAndLogEx(INFO, " A1 | Illegal Number of Service| Number of Service or Number of Node specified by the command \n"
                  "    | falls outside the range of the prescribed value.");
    PrintAndLogEx(INFO, " A2 | Illegal command packet (specified Number of Block) : Number of Block specified by the \n"
                  "    | command falls outside the range of the prescribed values for the product.");
    PrintAndLogEx(INFO, " A3 | Illegal Block List (specified order of Service) : Service Code List Order specified by \n"
                  "    | Block List Element falls outside the Number of Service specified by the command \n"
                  "    | (or the Number of Service specified at the times of mutual authentication).");
    PrintAndLogEx(INFO, " A4 | Illegal Service type : Area Attribute specified by the command or Service Attribute of Service Code is incorrect.");
    PrintAndLogEx(INFO, " A5 | Access is not allowed : Area or Service specified by the command cannot be accessed.\n"
                  "    | The parameter specified by the command does not satisfy the conditions for success.");
    PrintAndLogEx(INFO, " A6 | Illegal Service Code List : Target to be accessed, identified by Service Code List Order, specified by Block\n"
                  "    | List Element does not exist. Or, Node specified by Node Code List does not exist.");
    PrintAndLogEx(INFO, " A7 | Illegal Block List (Access Mode) : Access Mode specified by Block List Element is incorrect.");
    PrintAndLogEx(INFO, " A8 | Illegal Block Number Block Number (access to the specified data is inhibited) :\n"
                  "    | specified by Block List Element exceeds the number of Blocks assigned to Service.");
    PrintAndLogEx(INFO, " A9 | Data write failure : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " AA | Key-change failure : Key change failed.");
    PrintAndLogEx(INFO, " AB | Illegal Package Parity or illegal Package MAC : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " AC | Illegal parameter : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " AD | Service exists already : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " AE | Illegal System Code : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " AF | Too many simultaneous cyclic write operations : Number of simultaneous write Blocks\n"
                  "    | specified by the command to Cyclic Service exceeds the number of Blocks assigned to Service.");
    PrintAndLogEx(INFO, " C0 | Illegal Package Identifier : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " C1 | Discrepancy of parameters inside and outside Package : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, " C2 | Command is disabled already : This is the error that occurs in issuance commands.");
    PrintAndLogEx(INFO, "----+--------------------------------------------------------------------------------------------------------------------");
    PrintAndLogEx(NORMAL, "");
}

static void print_block_list_element_constraints(void) {
    PrintAndLogEx(INFO, "    - Each Block List Element shall satisfy the following conditions:");
    PrintAndLogEx(INFO, "        - The value of Service Code List Order shall not exceed Number of Service.");
    PrintAndLogEx(INFO, "        - Access Mode shall be 000b.");
    PrintAndLogEx(INFO, "        - The target specified by Service Code shall not be Area or System.");
    PrintAndLogEx(INFO, "        - Service specified in Service Code List shall exist in System.");
    PrintAndLogEx(INFO, "        - Service Attribute of Service specified in Service Code List shall be authentication-not-required Service.");
    PrintAndLogEx(INFO, "        - Block Number shall be in the range of the number of Blocks assigned to the specified Service.");
}

static void print_number_of_service_constraints(void) {
    PrintAndLogEx(INFO, "    - Number of Service: shall be a positive integer in the range of 1 to 16, inclusive.");
}

static void print_number_of_block_constraints(void) {
    PrintAndLogEx(INFO, "    - Number of Block: shall be less than or equal to the maximum number of Blocks that can be read simultaneously.\n"
                  "            The maximum number of Blocks that can be read simultaneously can differ, depending on the product being used.\n"
                  "            Use as default 01");
}

static void print_service_code_list_constraints(void) {
    PrintAndLogEx(INFO, "    - Service Code List: For Service Code List, only Service Code existing in the product shall be specified:");
    PrintAndLogEx(INFO, "        - Even when Service Code exists in the product, Service Code not referenced from Block List shall not \n"
                  "          be specified to Service Code List.");
    PrintAndLogEx(INFO, "        - For existence or nonexistence of Service in a product, please check using the Request Service \n"
                  "          ( or Request Service v2 ) command.");
}

/*
static int usage_hf_felica_sim(void) {
    PrintAndLogEx(INFO, "\n Emulating ISO/18092 FeliCa tag \n");
    PrintAndLogEx(INFO, "Usage: hf felica sim -t <type> [-v]");
    PrintAndLogEx(INFO, "Options:");
    PrintAndLogEx(INFO, "    t     : 1 = FeliCa");
    PrintAndLogEx(INFO, "          : 2 = FeliCaLiteS");
    PrintAndLogEx(INFO, "    v     : (Optional) Verbose");
    PrintAndLogEx(INFO, "Examples:");
    PrintAndLogEx(INFO, "          hf felica sim -t 1");
    return PM3_SUCCESS;
}
*/

static int print_authentication1(void) {
    PrintAndLogEx(INFO, "Initiate mutual authentication. This command must always be executed before Auth2 command");
    PrintAndLogEx(INFO, "and mutual authentication is achieve only after Auth2 command has succeeded.");
    PrintAndLogEx(INFO, "  - Auth1 Parameters:");
    PrintAndLogEx(INFO, "    - Number of Areas n: 1-byte ( 1 <= n <= 8 )");
    PrintAndLogEx(INFO, "    - Area Code List: 2n byte");
    PrintAndLogEx(INFO, "    - Number of Services m: 1-byte ( 1 <= n <= 8 )");
    PrintAndLogEx(INFO, "    - Service Code List: 2n byte");
    PrintAndLogEx(INFO, "    - 3DES-Key: 128-bit master secret used for the encryption");
    PrintAndLogEx(INFO, "    - M1c: Encrypted random number - challenge for tag authentication ( 8-byte )");
    PrintAndLogEx(INFO, "  - Response:");
    PrintAndLogEx(INFO, "    - Response Code: 11h 1-byte");
    PrintAndLogEx(INFO, "    - Manufacture ID(IDm): 8-byte");
    PrintAndLogEx(INFO, "    - M2c: 8-byte");
    PrintAndLogEx(INFO, "    - M3c: 8-byte");
    PrintAndLogEx(INFO, "  - Success: Card Mode switches to Mode1. You can check this with the request response command.");
    PrintAndLogEx(INFO, "  - Unsuccessful: Card should not respond at all.");
    return PM3_SUCCESS;
}

static int print_authentication2(void) {
    PrintAndLogEx(INFO, "Complete mutual authentication.");
    PrintAndLogEx(INFO, "This command can only be executed subsquent to Auth1 command.");
    PrintAndLogEx(INFO, "  - Auth2 Parameters:");
    PrintAndLogEx(INFO, "    - Manufacturer IDm: ( 8-byte )");
    PrintAndLogEx(INFO, "    - M3c: card challenge ( 8-byte )");
    PrintAndLogEx(INFO, "    - 3DES Key: key used for decryption of M3c ( 16-byte )");
    PrintAndLogEx(INFO, "  - Response ( encrypted ):");
    PrintAndLogEx(INFO, "    - Response Code: 13h ( 1-byte )");
    PrintAndLogEx(INFO, "    - IDtc:  ( 8-byte )");
    PrintAndLogEx(INFO, "    - IDi ( encrypted ):  ( 8-byte )");
    PrintAndLogEx(INFO, "    - PMi ( encrypted ):  ( 8-byte )");
    PrintAndLogEx(INFO, "  - Success: Card switches to mode2 and sends response frame.");
    PrintAndLogEx(INFO, "  - Unsuccessful: Card should not respond at all.");
    return PM3_SUCCESS;
}

static const char *felica_specification_option_name(size_t option_index) {
    switch (option_index) {
        case 0:
            return "DES.....................";
        case 1:
            return "Special.................";
        case 2:
            return "Extended Overlap........";
        case 3:
            return "Value-Limited Purse.....";
        case 4:
            return "Communication with MAC..";
        default:
            return "Unknown.................";
    }
}

static void print_specification_versions(int level,
                                         const felica_request_specification_version_info_t *specification_version_info,
                                         bool include_hex) {
    if (specification_version_info == NULL || specification_version_info->has_specification_version == false) {
        return;
    }

    uint8_t basic_major = specification_version_info->basic_version[1] & 0x0F;
    uint8_t basic_minor = (specification_version_info->basic_version[0] >> 4) & 0x0F;
    uint8_t basic_patch = specification_version_info->basic_version[0] & 0x0F;
    PrintAndLogEx(level, "Versions:");

    PrintAndLogEx(level, "  Format version.......... " _GREEN_("%02X"), specification_version_info->format_version);

    PrintAndLogEx(level, "  Option count............ " _GREEN_("%u"), specification_version_info->number_of_option);

    if (include_hex) {
        PrintAndLogEx(level, "  Specification........... " _GREEN_("%u.%u.%u") " ( " _YELLOW_("0x%02X%02X") " )",
                      basic_major, basic_minor, basic_patch,
                      specification_version_info->basic_version[0],
                      specification_version_info->basic_version[1]);
    } else {
        PrintAndLogEx(level, "  Specification........... " _GREEN_("%u.%u.%u"), basic_major, basic_minor, basic_patch);
    }

    for (size_t i = 0; i < specification_version_info->option_version_count; i++) {
        const uint8_t *option = specification_version_info->option_version_list + (i * 2);
        uint8_t option_major = option[1] & 0x0F;
        uint8_t option_minor = (option[0] >> 4) & 0x0F;
        uint8_t option_patch = option[0] & 0x0F;
        const char *option_name = felica_specification_option_name(i);

        if (include_hex) {
            PrintAndLogEx(level, "  %s " _GREEN_("%u.%u.%u") " ( " _YELLOW_("0x%02X%02X") " )",
                          option_name, option_major, option_minor, option_patch,
                          option[0], option[1]);
        } else {
            PrintAndLogEx(level, "  %s " _GREEN_("%u.%u.%u"),
                          option_name, option_major, option_minor, option_patch);
        }
    }
}

static void print_platform_information(const uint8_t *platform_information_data,
                                       size_t platform_information_data_len) {
    if (platform_information_data == NULL || platform_information_data_len == 0) {
        return;
    }

    if (platform_information_data_len == FELICA_PLATFORM_INFO_WITH_MAC_TOTAL_LEN) {
        PrintAndLogEx(INFO, "Platform info:");
        PrintAndLogEx(INFO, "  Info.......... " _GREEN_("%s"),
                      sprint_hex_inrow(platform_information_data, FELICA_PLATFORM_INFO_WITH_MAC_INFO_LEN));
        PrintAndLogEx(INFO, "  MAC........... " _GREEN_("%s"),
                      sprint_hex_inrow(platform_information_data + FELICA_PLATFORM_INFO_WITH_MAC_INFO_LEN,
                                       FELICA_PLATFORM_INFO_WITH_MAC_LEN));
        return;
    }

    PrintAndLogEx(INFO, "Platform info.. " _YELLOW_("%s"),
                  sprint_hex_inrow(platform_information_data, platform_information_data_len));
}

static json_t *felica_get_system_list(void) {
    if (felica_system_list_loaded) {
        return felica_system_list;
    }

    felica_system_list_loaded = true;

    char *path = NULL;
    if (searchFile(&path, RESOURCES_SUBDIR, FELICA_SYSTEM_LIST_JSON, ".json", true) != PM3_SUCCESS) {
        return NULL;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to parse `%s` line %d: %s", path, error.line, error.text);
        free(path);
        return NULL;
    }

    if (json_is_array(root) == false) {
        PrintAndLogEx(WARNING, "Invalid `%s` format, expected array root", path);
        json_decref(root);
        free(path);
        return NULL;
    }

    felica_system_list = root;
    free(path);
    return felica_system_list;
}

static const char *felica_get_json_string(const json_t *obj, const char *key) {
    if (obj == NULL || key == NULL) {
        return NULL;
    }

    json_t *value = json_object_get(obj, key);
    if (json_is_string(value) == false) {
        return NULL;
    }

    const char *str = json_string_value(value);
    if (str == NULL || str[0] == '\0') {
        return NULL;
    }

    return str;
}

static json_t *felica_get_ic_code_list(void) {
    if (felica_ic_code_list_loaded) {
        return felica_ic_code_list;
    }

    felica_ic_code_list_loaded = true;

    char *path = NULL;
    if (searchFile(&path, RESOURCES_SUBDIR, FELICA_IC_CODE_LIST_JSON, ".json", true) != PM3_SUCCESS) {
        return NULL;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to parse `%s` line %d: %s", path, error.line, error.text);
        free(path);
        return NULL;
    }

    if (json_is_array(root) == false) {
        PrintAndLogEx(WARNING, "Invalid `%s` format, expected array root", path);
        json_decref(root);
        free(path);
        return NULL;
    }

    felica_ic_code_list = root;
    free(path);
    return felica_ic_code_list;
}

static json_t *felica_get_issuers_list(void) {
    if (felica_issuers_list_loaded) {
        return felica_issuers_list;
    }

    felica_issuers_list_loaded = true;

    char *path = NULL;
    if (searchFile(&path, RESOURCES_SUBDIR, FELICA_ISSUERS_JSON, ".json", true) != PM3_SUCCESS) {
        return NULL;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to parse `%s` line %d: %s", path, error.line, error.text);
        free(path);
        return NULL;
    }

    if (json_is_array(root) == false) {
        PrintAndLogEx(WARNING, "Invalid `%s` format, expected array root", path);
        json_decref(root);
        free(path);
        return NULL;
    }

    felica_issuers_list = root;
    free(path);
    return felica_issuers_list;
}

// First issuers.json entry whose `system` matches and whose `prefix` is absent (a per-system
// date-only fallback) or equals idi[0..1]. Entries are scanned in file order, so specific
// prefixes precede the fallback for the same system.
static const json_t *felica_find_issuer_entry(uint16_t system_code, const uint8_t idi[8]) {
    json_t *list = felica_get_issuers_list();
    if (list == NULL) {
        return NULL;
    }

    char system_hex[5] = {0};
    char prefix_hex[5] = {0};
    snprintf(system_hex, sizeof(system_hex), "%04X", system_code);
    snprintf(prefix_hex, sizeof(prefix_hex), "%02X%02X", idi[0], idi[1]);

    size_t index = 0;
    json_t *entry = NULL;
    json_array_foreach(list, index, entry) {
        if (json_is_object(entry) == false) {
            continue;
        }
        const char *entry_system = felica_get_json_string(entry, "system");
        if (entry_system == NULL || strcasecmp(entry_system, system_hex) != 0) {
            continue;
        }
        const char *entry_prefix = felica_get_json_string(entry, "prefix");
        if (entry_prefix == NULL || strcasecmp(entry_prefix, prefix_hex) == 0) {
            return entry;
        }
    }
    return NULL;
}

static bool felica_date_is_acceptable(int year, int month, int day) {
    if (month < 1 || month > 12 || day < 1 || day > 31) {
        return false;
    }
    static const int days_in_month[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int max_day = days_in_month[month - 1];
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0)) {
        max_day = 29;
    }
    if (day > max_day) {
        return false;
    }

    int current_year = 9999;
    const time_t now = time(NULL);
    if (now != (time_t) -1) {
        const struct tm *tm_now = gmtime(&now);
        if (tm_now != NULL) {
            current_year = tm_now->tm_year + 1900;
        }
    }
    return year >= 2000 && year <= current_year + 1;
}

static bool felica_epoch_offset_date(uint16_t offset_days, int *year, int *month, int *day) {
    // Days since 1970-01-01 (2000-01-01 is 10957 days after the Unix epoch). Converted to a civil
    // date with a pure integer algorithm (Howard Hinnant's civil_from_days) so there is no time_t
    // width/overflow dependency; offset_days is a uint16_t, so all intermediates stay small.
    const long z = (long)offset_days + 10957 + 719468; // shift to the internal era epoch (0000-03-01)
    const long era = z / 146097;
    const long doe = z - era * 146097;                                        // [0, 146096]
    const long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;   // [0, 399]
    const long y = yoe + era * 400;
    const long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);                 // [0, 365]
    const long mp = (5 * doy + 2) / 153;                                      // [0, 11]
    *day = (int)(doy - (153 * mp + 2) / 5 + 1);                               // [1, 31]
    *month = (int)(mp < 10 ? mp + 3 : mp - 9);                                // [1, 12]
    *year = (int)(y + (*month <= 2));
    return true;
}

// Default IDi byte offset for each encoding, overridable per entry via `date_offset`.
static int felica_default_date_offset(const char *encoding) {
    if (encoding != NULL && strcmp(encoding, "bcd") == 0) {
        return 0;
    }
    return 4;   // packed, epoch
}

// Resolve an entry's date `format` (encoding) and its byte `offset` (default per encoding,
// overridden by the optional `date_offset` field). Returns the encoding, or NULL if absent.
static const char *felica_entry_format(const json_t *entry, int *offset) {
    const char *encoding = felica_get_json_string(entry, "format");
    if (encoding == NULL) {
        return NULL;
    }
    *offset = felica_default_date_offset(encoding);
    json_t *offset_json = json_object_get_ci(entry, "date_offset");
    if (json_is_integer(offset_json)) {
        *offset = (int)json_integer_value(offset_json);
    }
    return encoding;
}

// Decode the date at `offset` in the IDi per `encoding`: packed (big-endian Y/M/D bit-field),
// epoch (little-endian days since 2000-01-01), bcd (4-byte BCD century/year/month/day). Returns
// the raw y/m/d (not calendar-validated).
static bool felica_idi_decode(const char *encoding, int offset, const uint8_t idi[8], int *year, int *month, int *day) {
    if (encoding == NULL) {
        return false;
    }
    if (strcmp(encoding, "packed") == 0) {
        if (offset < 0 || offset + 1 >= 8) {
            return false;
        }
        const uint16_t p = ((uint16_t)idi[offset] << 8) | idi[offset + 1];
        *year = 2000 + ((p >> 9) & 0x3F);
        *month = (p >> 5) & 0x0F;
        *day = p & 0x1F;
        return true;
    }
    if (strcmp(encoding, "epoch") == 0) {
        if (offset < 0 || offset + 1 >= 8) {
            return false;
        }
        const uint16_t n = (uint16_t)idi[offset] | ((uint16_t)idi[offset + 1] << 8);
        return felica_epoch_offset_date(n, year, month, day);
    }
    if (strcmp(encoding, "bcd") == 0) {
        if (offset < 0 || offset + 3 >= 8) {
            return false;
        }
        int digits[4];
        for (int i = 0; i < 4; i++) {
            const int hi = idi[offset + i] >> 4;
            const int lo = idi[offset + i] & 0x0F;
            if (hi > 9 || lo > 9) {
                return false;
            }
            digits[i] = hi * 10 + lo;
        }
        *year = digits[0] * 100 + digits[1];
        *month = digits[2];
        *day = digits[3];
        return true;
    }
    return false;
}

// Issuance date for display: line is suppressed unless it decodes to a sane calendar date.
static bool felica_idi_decode_date(const json_t *entry, const uint8_t idi[8], int *year, int *month, int *day) {
    int offset = 0;
    const char *encoding = felica_entry_format(entry, &offset);
    return felica_idi_decode(encoding, offset, idi, year, month, day) &&
           felica_date_is_acceptable(*year, *month, *day);
}

// Date embedded in the serial: raw values (an identifier, not calendar-validated). BCD systems
// carry no serial.
static bool felica_idi_serial_date(const json_t *entry, const uint8_t idi[8], int *year, int *month, int *day) {
    int offset = 0;
    const char *encoding = felica_entry_format(entry, &offset);
    if (encoding == NULL || strcmp(encoding, "bcd") == 0) {
        return false;
    }
    return felica_idi_decode(encoding, offset, idi, year, month, day);
}

// Regroup a serial for display: first `first` chars, then space-separated 4-char chunks.
static void felica_group_serial(const char *raw, int first, char *out, size_t out_sz) {
    size_t len = strlen(raw);
    size_t pos = 0;
    size_t o = 0;
    size_t head = ((size_t)first < len) ? (size_t)first : len;
    for (size_t i = 0; i < head && o + 1 < out_sz; i++) {
        out[o++] = raw[pos++];
    }
    while (pos < len && o + 1 < out_sz) {
        out[o++] = ' ';
        for (int k = 0; k < 4 && pos < len && o + 1 < out_sz; k++) {
            out[o++] = raw[pos++];
        }
    }
    out[o] = '\0';
}

static bool felica_idi_format_serial(const json_t *entry, const uint8_t idi[8], char *out, size_t out_sz) {
    // A serial exists only when the row names an issuer `code` (date-only fallback rows omit it)
    // and its date format carries one (bcd does not).
    const char *encoding = felica_get_json_string(entry, "format");
    const char *code = felica_get_json_string(entry, "code");
    if (encoding == NULL || code == NULL) {
        return false;
    }

    int year = 0, month = 0, day = 0;
    if (felica_idi_serial_date(entry, idi, &year, &month, &day) == false) {
        return false;
    }

    // epoch defaults to LE/width 4, packed to BE/width 5; either is overridable per entry.
    bool little_endian = (strcmp(encoding, "epoch") == 0);
    const char *endian = felica_get_json_string(entry, "counter_endian");
    if (endian != NULL) {
        little_endian = (strcasecmp(endian, "le") == 0);
    }
    int counter_width = (strcmp(encoding, "epoch") == 0) ? 4 : 5;
    json_t *width_json = json_object_get_ci(entry, "counter_width");
    if (json_is_integer(width_json)) {
        const long w = (long)json_integer_value(width_json);
        if (w >= 1 && w <= 16) {
            counter_width = (int)w;
        }
    }
    const uint16_t counter = little_endian
                             ? (uint16_t)((uint16_t)idi[6] | ((uint16_t)idi[7] << 8))
                             : (uint16_t)(((uint16_t)idi[6] << 8) | idi[7]);

    char raw[64] = {0};
    if (snprintf(raw, sizeof(raw), "%s%02X%02X%02d%02d%02d%0*u",
                 code, idi[2], idi[3], year % 100, month, day,
                 counter_width, (unsigned int)counter) < 0) {
        return false;
    }

    json_t *group_json = json_object_get_ci(entry, "serial_group");
    if (json_is_integer(group_json)) {
        felica_group_serial(raw, (int)json_integer_value(group_json), out, out_sz);
    } else {
        snprintf(out, out_sz, "%s", raw);
    }
    return true;
}

static json_t *felica_get_container_issue_list(void) {
    if (felica_container_issue_list_loaded) {
        return felica_container_issue_list;
    }

    felica_container_issue_list_loaded = true;

    char *path = NULL;
    if (searchFile(&path, RESOURCES_SUBDIR, FELICA_CONTAINER_ISSUE_LIST_JSON, ".json", true) != PM3_SUCCESS) {
        return NULL;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to parse `%s` line %d: %s", path, error.line, error.text);
        free(path);
        return NULL;
    }

    if (json_is_array(root) == false) {
        PrintAndLogEx(WARNING, "Invalid `%s` format, expected array root", path);
        json_decref(root);
        free(path);
        return NULL;
    }

    felica_container_issue_list = root;
    free(path);
    return felica_container_issue_list;
}

static bool felica_container_issue_matches(const felica_get_container_issue_info_response_t *response,
                                           const json_t *entry) {
    if (response == NULL || json_is_object(entry) == false) {
        return false;
    }

    const char *format_hex = felica_get_json_string(entry, "format_version_carrier_info");
    const char *model = felica_get_json_string(entry, "mobile_phone_model_info");
    if (format_hex == NULL || model == NULL ||
            strlen(format_hex) != (sizeof(response->format_version_carrier_information) * 2U)) {
        return false;
    }

    uint8_t expected_format[sizeof(response->format_version_carrier_information)] = {0};
    size_t expected_format_len = 0;
    if (hexstr_to_byte_array(format_hex, expected_format, &expected_format_len) == false ||
            expected_format_len != sizeof(expected_format) ||
            memcmp(response->format_version_carrier_information, expected_format, sizeof(expected_format)) != 0) {
        return false;
    }

    const size_t model_len = strlen(model);
    if (model_len == 0 || model_len > sizeof(response->mobile_phone_model_information) ||
            memcmp(response->mobile_phone_model_information, model, model_len) != 0) {
        return false;
    }

    for (size_t i = model_len; i < sizeof(response->mobile_phone_model_information); i++) {
        if (response->mobile_phone_model_information[i] != 0x00) {
            return false;
        }
    }

    return true;
}

static void felica_print_container_issue_annotations(const felica_get_container_issue_info_response_t *response) {
    json_t *list = felica_get_container_issue_list();
    if (response == NULL || list == NULL) {
        return;
    }

    size_t index = 0;
    json_t *entry = NULL;
    json_array_foreach(list, index, entry) {
        if (felica_container_issue_matches(response, entry) == false) {
            continue;
        }

        const char *name = felica_get_json_string(entry, "name");
        if (name == NULL) {
            continue;
        }

        const char *carrier = felica_get_json_string(entry, "carrier");
        PrintAndLogEx(INFO, "  Device Model.......... " _GREEN_("%s"), name);
        if (carrier) {
            PrintAndLogEx(INFO, "  Carrier............... " _GREEN_("%s"), carrier);
        }
    }
}

static const json_t *felica_find_ic_annotation(uint8_t rom_type, uint8_t ic_type, bool strict_rom) {
    json_t *ic_code_list = felica_get_ic_code_list();
    if (ic_code_list == NULL) {
        return NULL;
    }

    char rom_hex[3] = {0};
    char ic_hex[3] = {0};
    snprintf(rom_hex, sizeof(rom_hex), "%02X", rom_type);
    snprintf(ic_hex, sizeof(ic_hex), "%02X", ic_type);

    size_t index = 0;
    json_t *entry = NULL;
    const json_t *ic_fallback = NULL;
    json_array_foreach(ic_code_list, index, entry) {
        if (json_is_object(entry) == false) {
            continue;
        }

        const char *entry_ic = felica_get_json_string(entry, "ic");
        if (entry_ic == NULL || strcmp(entry_ic, ic_hex) != 0) {
            continue;
        }

        const char *entry_rom = felica_get_json_string(entry, "rom");
        if (entry_rom != NULL && strcmp(entry_rom, rom_hex) == 0) {
            return entry;
        }

        if (ic_fallback == NULL && (strict_rom == false || entry_rom == NULL)) {
            ic_fallback = entry;
        }
    }

    return ic_fallback;
}

static const char *felica_ic_code_name(uint8_t rom_type, uint8_t ic_type) {
    if (ic_type == 0xFF && rom_type != 0xFF) {
        return "Unknown IC Type";
    }

    const json_t *entry = felica_find_ic_annotation(rom_type, ic_type, false);
    const char *name = felica_get_json_string(entry, "name");
    return name ? name : "Unknown IC Type";
}

static uint32_t felica_capability_attempts(felica_capability_state_t state) {
    switch (state) {
        case FELICA_CAP_SUPPORTED:
            return FELICA_CMD_ATTEMPTS_SUPPORTED;
        case FELICA_CAP_UNSUPPORTED:
            return 0;
        case FELICA_CAP_UNKNOWN:
            return FELICA_CMD_ATTEMPTS_UNKNOWN;
    }
    return FELICA_CMD_ATTEMPTS_UNKNOWN;
}

static felica_capability_state_t felica_command_support_from_json(const json_t *commands, const char *name) {
    json_t *command = json_object_get_ci(commands, name);
    if (json_is_object(command) == false) {
        return FELICA_CAP_UNKNOWN;
    }
    json_t *supported = json_object_get_ci(command, "supported");
    if (json_is_boolean(supported) == false) {
        return FELICA_CAP_UNKNOWN;
    }
    return json_is_true(supported) ? FELICA_CAP_SUPPORTED : FELICA_CAP_UNSUPPORTED;
}

static void felica_capabilities_apply_ic_annotation(felica_card_capabilities_t *caps, uint8_t rom_type, uint8_t ic_type) {
    const json_t *entry = felica_find_ic_annotation(rom_type, ic_type, true);
    json_t *commands = json_object_get_ci(entry, "commands");
    if (json_is_object(commands) == false) {
        return;
    }

    const struct {
        const char *name;
        felica_capability_state_t *field;
    } command_fields[] = {
        {"request_service_v2", &caps->supports_request_service_v2},
        {"request_system_code", &caps->supports_request_system_code},
        {"search_service_code", &caps->supports_search_service_code},
        {"request_product_information", &caps->supports_request_product_information},
        {"request_specification_version", &caps->supports_request_specification_version},
        {"get_container_id", &caps->supports_get_container_id},
        {"get_container_issue_information", &caps->supports_get_container_issue_information},
        {"get_container_property", &caps->supports_get_container_property},
        {"echo", &caps->supports_echo},
    };

    for (size_t i = 0; i < ARRAYLEN(command_fields); i++) {
        felica_capability_state_t state = felica_command_support_from_json(commands, command_fields[i].name);
        if (state != FELICA_CAP_UNKNOWN) {
            *command_fields[i].field = state;
        }
    }
}

static const char *felica_idm_prefix_name(const uint8_t *idm, char *buf, size_t buf_len) {
    if (idm == NULL) {
        return NULL;
    }

    const uint16_t prefix = ((uint16_t)idm[0] << 8) | idm[1];
    switch (prefix) {
        case 0x01FE:
            return "NFCIP-1 / peer-to-peer";
        case 0x02FE:
            return "Open ID assignment";
        case 0x03FE:
            return "FeliCa Plug ID with DFC";
        case 0x05FE:
            return "Unregistered mobile device random ID";
        default:
            break;
    }

    if (idm[1] == 0xFE && (idm[0] & 0x0F) == 0x04) {
        if (buf == NULL || buf_len == 0) {
            return "Sony FeliCa Standard random ID";
        }
        snprintf(buf, buf_len, "Sony FeliCa Standard random ID (system %u)", idm[0] >> 4);
        return buf;
    }

    return NULL;
}

static const json_t *felica_find_system_annotation(uint16_t system_code) {
    json_t *system_list = felica_get_system_list();
    if (system_list == NULL) {
        return NULL;
    }

    char code_hex[5] = {0};
    snprintf(code_hex, sizeof(code_hex), "%04X", system_code);

    size_t index = 0;
    json_t *entry = NULL;
    json_array_foreach(system_list, index, entry) {
        if (json_is_object(entry) == false) {
            continue;
        }

        const char *entry_code = felica_get_json_string(entry, "code");
        if (entry_code && strcmp(entry_code, code_hex) == 0) {
            return entry;
        }
    }

    return NULL;
}

static void felica_print_system_code_annotation(int level, const uint8_t *system_code_bytes) {
    if (system_code_bytes == NULL) {
        return;
    }

    uint16_t system_code = ((uint16_t)system_code_bytes[0] << 8) | system_code_bytes[1];
    char code_hex[5] = {0};
    snprintf(code_hex, sizeof(code_hex), "%04X", system_code);

    const json_t *entry = felica_find_system_annotation(system_code);
    if (entry == NULL) {
        PrintAndLogEx(level, "  " _YELLOW_("%s") "............. UNKNOWN ( " _RED_("Report to Iceman!") " )", code_hex);
        return;
    }

    const char *name = felica_get_json_string(entry, "name");
    const char *region = felica_get_json_string(entry, "region");
    const char *card_type = felica_get_json_string(entry, "type");

    if (name == NULL) {
        PrintAndLogEx(level, "  " _YELLOW_("%s") "............. UNKNOWN ( " _RED_("Report to Iceman!") " )", code_hex);
        return;
    }

    if (region && card_type) {
        PrintAndLogEx(level, "  " _YELLOW_("%s") "............. %s ( " _YELLOW_("%s, %s") " )", code_hex, name, region, card_type);
    } else if (region) {
        PrintAndLogEx(level, "  " _YELLOW_("%s") "............. %s ( " _YELLOW_("%s") " )", code_hex, name, region);
    } else if (card_type) {
        PrintAndLogEx(level, "  " _YELLOW_("%s") "............. %s ( " _YELLOW_("%s") " )", code_hex, name, card_type);
    } else {
        PrintAndLogEx(level, "  " _YELLOW_("%s") "............. %s", code_hex, name);
    }
}

static bool felica_parse_service_node_code(const char *code_hex, uint16_t *node_code_le_out) {
    if (code_hex == NULL || node_code_le_out == NULL) {
        return false;
    }

    const size_t len = strlen(code_hex);
    if (len != 4U && len != 8U) {
        return false;
    }

    uint8_t code_bytes[4] = {0};
    size_t code_bytes_len = 0;
    if (hexstr_to_byte_array(code_hex, code_bytes, &code_bytes_len) == false) {
        return false;
    }

    if (code_bytes_len != 2U && code_bytes_len != 4U) {
        return false;
    }

    /*
     * JSON stores node codes in network order.
     * Request Service packet builder expects a LE scalar and then writes it LE on wire,
     * so keep original wire byte order by storing swapped scalar here.
     */
    *node_code_le_out = (uint16_t)((uint16_t)code_bytes[1] << 8) | code_bytes[0];
    return true;
}

static bool felica_parse_block_list_element(const char *ble_hex, uint8_t *ble_out, uint8_t *ble_len_out) {
    if (ble_hex == NULL || ble_out == NULL || ble_len_out == NULL) {
        return false;
    }

    const bool explicit_raw_ble = str_startswith(ble_hex, "ble:") || str_startswith(ble_hex, "BLE:");
    const char *value_hex = explicit_raw_ble ? (ble_hex + 4) : ble_hex;
    const size_t len = strlen(value_hex);

    if (explicit_raw_ble) {
        if (len != 4U && len != 6U) {
            return false;
        }

        uint8_t ble_bytes[FELICA_SYSTEM_SERVICE_BLOCK_LIST_ELEMENT_MAX_LEN] = {0};
        size_t ble_bytes_len = 0;
        if (hexstr_to_byte_array(value_hex, ble_bytes, &ble_bytes_len) == false) {
            return false;
        }

        if (ble_bytes_len != 2U && ble_bytes_len != 3U) {
            return false;
        }

        if (ble_bytes_len == 2U) {
            // For 2-byte BLE form, bit7 must be set.
            ble_bytes[0] |= 0x80U;
        }

        memcpy(ble_out, ble_bytes, ble_bytes_len);
        *ble_len_out = (uint8_t)ble_bytes_len;
        return true;
    }

    // Default matcher key mode: block index in hex (for example "82" or "0082").
    if (len != 2U && len != 4U) {
        return false;
    }

    uint8_t index_bytes[2] = {0};
    size_t index_bytes_len = 0;
    if (hexstr_to_byte_array(value_hex, index_bytes, &index_bytes_len) == false) {
        return false;
    }

    if (index_bytes_len != 1U && index_bytes_len != 2U) {
        return false;
    }

    uint16_t block_index = 0;
    for (size_t i = 0; i < index_bytes_len; i++) {
        block_index = (uint16_t)((block_index << 8) | index_bytes[i]);
    }

    if (block_index > 0xFFU) {
        return false;
    }

    // Short (2-byte) block-list element: access mode/order defaults + 8-bit block index.
    ble_out[0] = 0x80;
    ble_out[1] = (uint8_t)block_index;
    *ble_len_out = 2U;
    return true;
}

static size_t felica_parse_service_node_matchers(const json_t *node_json,
                                                 felica_system_service_node_matcher_t *matchers,
                                                 size_t matcher_capacity) {
    if (node_json == NULL || matchers == NULL || matcher_capacity == 0) {
        return 0;
    }

    json_t *data_json = json_object_get(node_json, "data");
    if (json_is_object(data_json) == false) {
        return 0;
    }

    size_t matcher_count = 0;
    const char *ble_hex = NULL;
    json_t *regex_json = NULL;
    json_object_foreach(data_json, ble_hex, regex_json) {
        if (matcher_count >= matcher_capacity) {
            break;
        }

        if (json_is_string(regex_json) == false) {
            continue;
        }

        const char *data_regex = json_string_value(regex_json);
        if (data_regex == NULL || data_regex[0] == '\0') {
            continue;
        }

        felica_system_service_node_matcher_t *matcher = &matchers[matcher_count];
        memset(matcher, 0, sizeof(*matcher));
        if (felica_parse_block_list_element(ble_hex, matcher->block_list_element, &matcher->block_list_element_len) == false) {
            continue;
        }

        matcher->data_regex = data_regex;
        matcher_count++;
    }

    return matcher_count;
}

static int felica_read_service_block_for_node(uint8_t flags, const uint8_t *idm,
                                              uint16_t node_code_le,
                                              const uint8_t *block_list_element, uint8_t block_list_element_len,
                                              uint8_t *block_data_out, size_t block_data_out_capacity, size_t *block_data_len_out) {
    if (idm == NULL || block_list_element == NULL || block_data_out == NULL || block_data_len_out == NULL) {
        return PM3_EINVARG;
    }

    *block_data_len_out = 0;

    if (block_list_element_len != 2U && block_list_element_len != 3U) {
        return PM3_EINVARG;
    }

    const uint16_t datalen = (uint16_t)(1 + 1 + 8 + 1 + 2 + 1 + block_list_element_len);
    uint8_t data[1 + 1 + 8 + 1 + 2 + 1 + FELICA_SYSTEM_SERVICE_BLOCK_LIST_ELEMENT_MAX_LEN] = {0};
    data[0] = (uint8_t)datalen;
    data[1] = FELICA_READ_WITHOUT_ENCRYPTION_REQ;
    memcpy(data + 2, idm, 8);
    data[10] = 0x01;
    data[11] = node_code_le & 0xFF;
    data[12] = (node_code_le >> 8) & 0xFF;
    data[13] = 0x01;
    memcpy(data + 14, block_list_element, block_list_element_len);

    felica_read_without_encryption_response_t rd_resp;
    if (send_read_without_encryption_ex(flags, datalen, data, false, &rd_resp,
                                        FELICA_OPTIONAL_CMD_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES,
                                        0, false) != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (rd_resp.status_flags.status_flag1[0] != 0x00 || rd_resp.status_flags.status_flag2[0] != 0x00) {
        return PM3_ESOFT;
    }

    if (rd_resp.number_of_block[0] == 0) {
        return PM3_ESOFT;
    }

    size_t copy_len = MIN((size_t)FELICA_BLK_SIZE, block_data_out_capacity);
    memcpy(block_data_out, rd_resp.block_data, copy_len);
    *block_data_len_out = copy_len;
    return PM3_SUCCESS;
}

static bool felica_block_number_from_block_list_element(const uint8_t *block_list_element,
                                                        uint8_t block_list_element_len, uint16_t *block_number) {
    if (block_list_element == NULL || block_number == NULL) {
        return false;
    }

    if (block_list_element_len == 2U) {
        *block_number = block_list_element[1];
        return true;
    }

    if (block_list_element_len == 3U) {
        *block_number = block_list_element[1] | ((uint16_t)block_list_element[2] << 8);
        return true;
    }

    return false;
}

static bool felica_service_block_data_cache_entry_matches(const felica_service_block_data_cache_entry_t *entry,
                                                          const uint8_t *idm, uint16_t service_code_le, uint16_t block_number) {
    return entry && entry->valid &&
           memcmp(entry->idm, idm, sizeof(entry->idm)) == 0 &&
           entry->service_code_le == service_code_le &&
           entry->block_number == block_number;
}

static int felica_read_service_block_for_node_cached(uint8_t flags, const uint8_t *idm,
                                                     uint16_t service_code_le,
                                                     const uint8_t *block_list_element, uint8_t block_list_element_len,
                                                     uint8_t *block_data_out, size_t block_data_out_capacity, size_t *block_data_len_out,
                                                     felica_service_block_data_cache_t *cache) {
    if (idm == NULL || block_list_element == NULL || block_data_out == NULL || block_data_len_out == NULL) {
        return PM3_EINVARG;
    }

    *block_data_len_out = 0;

    if (block_list_element_len != 2U && block_list_element_len != 3U) {
        return PM3_EINVARG;
    }

    uint16_t block_number = 0;
    if (felica_block_number_from_block_list_element(block_list_element,
                                                    block_list_element_len, &block_number) == false) {
        return PM3_EINVARG;
    }

    if (cache) {
        for (size_t i = 0; i < cache->count; i++) {
            const felica_service_block_data_cache_entry_t *entry = &cache->entries[i];
            if (felica_service_block_data_cache_entry_matches(entry, idm, service_code_le, block_number) == false) {
                continue;
            }

            const size_t copy_len = MIN((size_t)FELICA_BLK_SIZE, block_data_out_capacity);
            memcpy(block_data_out, entry->block_data, copy_len);
            *block_data_len_out = copy_len;
            return PM3_SUCCESS;
        }
    }

    uint8_t block_data[FELICA_BLK_SIZE] = {0};
    size_t block_data_len = 0;
    int status = felica_read_service_block_for_node(flags, idm, service_code_le,
                                                    block_list_element, block_list_element_len,
                                                    block_data, sizeof(block_data), &block_data_len);
    if (status != PM3_SUCCESS) {
        return status;
    }

    if (cache && cache->count < ARRAYLEN(cache->entries)) {
        felica_service_block_data_cache_entry_t *entry = &cache->entries[cache->count++];
        memset(entry, 0, sizeof(*entry));
        entry->valid = true;
        memcpy(entry->idm, idm, sizeof(entry->idm));
        entry->service_code_le = service_code_le;
        entry->block_number = block_number;
        memcpy(entry->block_data, block_data, sizeof(entry->block_data));
    }

    const size_t copy_len = MIN(block_data_len, block_data_out_capacity);
    memcpy(block_data_out, block_data, copy_len);
    *block_data_len_out = copy_len;
    return PM3_SUCCESS;
}

static bool felica_match_service_node_data(uint8_t flags, const uint8_t *idm, uint16_t node_code_le,
                                           const felica_system_service_node_matcher_t *matchers, size_t matcher_count,
                                           felica_service_block_data_cache_t *block_data_cache) {
    if (idm == NULL || matchers == NULL || matcher_count == 0) {
        return true;
    }

    for (size_t i = 0; i < matcher_count; i++) {
        if (matchers[i].data_regex == NULL || matchers[i].data_regex[0] == '\0') {
            return false;
        }

        uint8_t block_data[FELICA_BLK_SIZE] = {0};
        size_t block_data_len = 0;
        if (felica_read_service_block_for_node_cached(flags, idm, node_code_le,
                                                      matchers[i].block_list_element, matchers[i].block_list_element_len,
                                                      block_data, sizeof(block_data), &block_data_len,
                                                      block_data_cache) != PM3_SUCCESS) {
            return false;
        }

        char block_hex[(FELICA_BLK_SIZE * 2) + 1] = {0};
        hex_to_buffer((uint8_t *)block_hex, block_data, block_data_len, sizeof(block_hex) - 1, 0, 0, true);
        if (str_regex_match_case_insensitive(matchers[i].data_regex, block_hex) == false) {
            return false;
        }
    }

    return true;
}

static int felica_build_request_service_payload(uint8_t command, const uint8_t *idm,
                                                const uint16_t *node_codes_le, size_t node_count,
                                                uint8_t *data, size_t data_size, uint16_t *datalen_out) {
    if (idm == NULL || node_codes_le == NULL || data == NULL || datalen_out == NULL ||
            node_count == 0 || node_count > FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE) {
        return PM3_EINVARG;
    }

    const uint16_t datalen = (uint16_t)(1 + 1 + 8 + 1 + (node_count * 2U));
    if (data_size < datalen) {
        return PM3_EINVARG;
    }

    memset(data, 0, datalen);
    data[0] = (uint8_t)datalen;
    data[1] = command;
    memcpy(data + 2, idm, 8);
    data[10] = (uint8_t)node_count;
    for (size_t i = 0; i < node_count; i++) {
        data[11 + i * 2] = node_codes_le[i] & 0xFF;
        data[12 + i * 2] = (node_codes_le[i] >> 8) & 0xFF;
    }

    *datalen_out = datalen;
    return PM3_SUCCESS;
}

static int felica_request_service_key_versions(uint8_t flags, const uint8_t *idm,
                                               const uint16_t *node_codes_le, size_t node_count,
                                               uint32_t retries, uint16_t *key_versions_le_out, size_t *returned_nodes_out) {
    if (idm == NULL || node_codes_le == NULL || key_versions_le_out == NULL) {
        return PM3_EINVARG;
    }

    if (node_count == 0 || node_count > FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE) {
        return PM3_EINVARG;
    }

    if (returned_nodes_out) {
        *returned_nodes_out = 0;
    }

    uint8_t data[1 + 1 + 8 + 1 + (FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE * 2)] = {0};
    uint16_t datalen = 0;
    int ret = felica_build_request_service_payload(FELICA_REQUEST_SERVICE_REQ, idm, node_codes_le, node_count,
                                                   data, sizeof(data), &datalen);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, false,
                                         FELICA_REQUEST_SERVICE_RES,
                                         FELICA_OPTIONAL_CMD_TIMEOUT_MS, retries,
                                         0, false, &resp, "request service") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    size_t offset = sizeof(felica_frame_response_t);
    if (resp.length < (offset + 1U)) {
        return PM3_ESOFT;
    }

    size_t returned_nodes = resp.data.asBytes[offset++];
    size_t available_nodes = (resp.length > offset) ? ((resp.length - offset) / 2U) : 0;
    if (returned_nodes > available_nodes) {
        returned_nodes = available_nodes;
    }
    if (returned_nodes > node_count) {
        returned_nodes = node_count;
    }

    for (size_t i = 0; i < returned_nodes; i++) {
        key_versions_le_out[i] = (uint16_t)resp.data.asBytes[offset + i * 2] |
                                 ((uint16_t)resp.data.asBytes[offset + i * 2 + 1] << 8);
    }

    if (returned_nodes_out) {
        *returned_nodes_out = returned_nodes;
    }
    return PM3_SUCCESS;
}

static int felica_request_service_v2_key_versions(uint8_t flags, const uint8_t *idm,
                                                  const uint16_t *node_codes_le, size_t node_count,
                                                  uint32_t retries,
                                                  felica_request_service_v2_key_versions_t *key_versions_out) {
    if (idm == NULL || node_codes_le == NULL || key_versions_out == NULL) {
        return PM3_EINVARG;
    }

    if (node_count == 0 || node_count > FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE) {
        return PM3_EINVARG;
    }

    memset(key_versions_out, 0, sizeof(*key_versions_out));

    uint8_t data[1 + 1 + 8 + 1 + (FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE * 2)] = {0};
    uint16_t datalen = 0;
    int ret = felica_build_request_service_payload(FELICA_REQUEST_SERVICE_V2_REQ, idm, node_codes_le, node_count,
                                                   data, sizeof(data), &datalen);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, false,
                                         FELICA_REQUEST_SERVICE_V2_RES,
                                         FELICA_OPTIONAL_CMD_TIMEOUT_MS, retries,
                                         0, false, &resp, "request service v2") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    size_t offset = sizeof(felica_frame_response_t);
    if (resp.length < (offset + 2U)) {
        return PM3_ESOFT;
    }

    const uint8_t status_flag1 = resp.data.asBytes[offset++];
    const uint8_t status_flag2 = resp.data.asBytes[offset++];
    if (status_flag1 != 0x00 || status_flag2 != 0x00) {
        return PM3_ERFTRANS;
    }

    if (resp.length < (offset + 2U)) {
        return PM3_ESOFT;
    }

    const uint8_t encryption_identifier = resp.data.asBytes[offset++];
    const felica_encryption_identifier_info_t *encryption_identifier_info =
        felica_encryption_identifier_get_info(encryption_identifier);
    const bool has_aes_key_versions = encryption_identifier_info ? encryption_identifier_info->has_aes_key_versions : false;
    const bool has_des_key_versions = encryption_identifier_info ? encryption_identifier_info->has_des_key_versions : false;

    const size_t returned_nodes = resp.data.asBytes[offset++];
    if (returned_nodes != node_count) {
        return PM3_ESOFT;
    }

    const size_t aes_bytes = returned_nodes * 2U;
    const size_t des_bytes = has_des_key_versions ? (returned_nodes * 2U) : 0U;
    if (resp.length < (offset + aes_bytes + des_bytes)) {
        return PM3_ESOFT;
    }

    key_versions_out->encryption_identifier = encryption_identifier;
    key_versions_out->has_aes_key_versions = has_aes_key_versions;
    key_versions_out->has_des_key_versions = has_des_key_versions;

    for (size_t i = 0; i < returned_nodes; i++) {
        key_versions_out->aes_key_versions_le[i] = (uint16_t)resp.data.asBytes[offset + i * 2] |
                                                   ((uint16_t)resp.data.asBytes[offset + i * 2 + 1] << 8);
    }
    offset += aes_bytes;

    if (has_des_key_versions) {
        for (size_t i = 0; i < returned_nodes; i++) {
            key_versions_out->des_key_versions_le[i] = (uint16_t)resp.data.asBytes[offset + i * 2] |
                                                       ((uint16_t)resp.data.asBytes[offset + i * 2 + 1] << 8);
        }
    }

    return PM3_SUCCESS;
}

static void felica_collect_service_node_codes(const json_t *system_entry, uint16_t *codes, size_t *count) {
    json_t *services_json = json_object_get(system_entry, "services");
    if (json_is_array(services_json) == false) {
        return;
    }

    size_t service_index_json = 0;
    json_t *service_json = NULL;
    json_array_foreach(services_json, service_index_json, service_json) {
        if (json_is_object(service_json) == false) {
            continue;
        }
        json_t *nodes_json = json_object_get(service_json, "nodes");
        if (json_is_array(nodes_json) == false) {
            continue;
        }

        size_t node_index_json = 0;
        json_t *node_json = NULL;
        json_array_foreach(nodes_json, node_index_json, node_json) {
            uint16_t node_code_le = 0;
            if (json_is_object(node_json) &&
                    felica_parse_service_node_code(felica_get_json_string(node_json, "code"), &node_code_le)) {
                felica_auth_add_unique_code(codes, count, BSWAP_16(node_code_le));
            }
        }
    }
}

static void felica_info_process_system_services(int level, uint8_t flags,
                                                uint16_t system_code, const uint8_t *idm, const json_t *system_entry,
                                                felica_service_block_data_cache_t *block_data_cache,
                                                const felica_node_t *versions, size_t version_count) {
    if (idm == NULL || system_entry == NULL) {
        return;
    }

    json_t *services_json = json_object_get(system_entry, "services");
    if (json_is_array(services_json) == false || json_array_size(services_json) == 0) {
        return;
    }

    felica_system_service_t services[FELICA_SYSTEM_SERVICE_MAX_COUNT];
    memset(services, 0, sizeof(services));

    felica_system_service_node_t nodes[FELICA_SYSTEM_SERVICE_NODE_MAX_COUNT];
    memset(nodes, 0, sizeof(nodes));

    size_t service_count = 0;
    size_t node_count = 0;

    size_t service_index_json = 0;
    json_t *service_json = NULL;
    json_array_foreach(services_json, service_index_json, service_json) {
        if (json_is_object(service_json) == false) {
            continue;
        }
        if (service_count >= FELICA_SYSTEM_SERVICE_MAX_COUNT) {
            break;
        }

        json_t *nodes_json = json_object_get(service_json, "nodes");
        if (json_is_array(nodes_json) == false || json_array_size(nodes_json) == 0) {
            continue;
        }

        felica_system_service_t *service = &services[service_count];
        service->name = felica_get_json_string(service_json, "name");
        service->type = felica_get_json_string(service_json, "type");

        const size_t this_service_index = service_count;
        size_t node_index_json = 0;
        json_t *node_json = NULL;
        json_array_foreach(nodes_json, node_index_json, node_json) {
            if (json_is_object(node_json) == false) {
                continue;
            }
            if (node_count >= FELICA_SYSTEM_SERVICE_NODE_MAX_COUNT) {
                break;
            }

            uint16_t node_code_le = 0;
            if (felica_parse_service_node_code(felica_get_json_string(node_json, "code"), &node_code_le) == false) {
                continue;
            }

            json_t *data_json = json_object_get(node_json, "data");
            const bool has_data_matchers = json_is_object(data_json) && (json_object_size(data_json) > 0);
            const size_t matcher_count = felica_parse_service_node_matchers(node_json,
                                         nodes[node_count].matchers,
                                         ARRAYLEN(nodes[node_count].matchers));
            if (has_data_matchers && matcher_count == 0) {
                continue;
            }

            nodes[node_count].node_code_le = node_code_le;
            nodes[node_count].service_index = this_service_index;
            nodes[node_count].matcher_count = matcher_count;
            node_count++;
            service->required_node_count++;
        }

        if (service->required_node_count > 0) {
            service_count++;
        }

        if (node_count >= FELICA_SYSTEM_SERVICE_NODE_MAX_COUNT) {
            break;
        }
    }

    if (service_count == 0 || node_count == 0) {
        return;
    }

    if (system_code == FELICA_SYSTEM_CODE_FELICA_LITE) {
        for (size_t i = 0; i < node_count; i++) {
            const felica_system_service_node_t *node = &nodes[i];
            if (felica_is_lite_assumed_node(node->node_code_le) == false) {
                continue;
            }

            if (node->matcher_count > 0 &&
                    felica_match_service_node_data(flags, idm, node->node_code_le,
                                                   node->matchers, node->matcher_count, block_data_cache) == false) {
                continue;
            }

            const size_t service_index = node->service_index;
            if (service_index < service_count) {
                services[service_index].present_node_count++;
            }
        }
    } else {
        for (size_t i = 0; i < node_count; i++) {
            const felica_system_service_node_t *node = &nodes[i];
            const felica_node_t *card_node =
                felica_find_node(versions, version_count, BSWAP_16(node->node_code_le));
            if (card_node == NULL || felica_node_present(card_node) == false) {
                continue;
            }

            if (node->matcher_count > 0 &&
                    felica_match_service_node_data(flags, idm, node->node_code_le,
                                                   node->matchers, node->matcher_count, block_data_cache) == false) {
                continue;
            }

            const size_t service_index = node->service_index;
            if (service_index < service_count) {
                services[service_index].present_node_count++;
            }
        }
    }

    size_t present_services_count = 0;
    for (size_t i = 0; i < service_count; i++) {
        if (services[i].present_node_count > 0) {
            present_services_count++;
        }
    }

    if (present_services_count == 0) {
        return;
    }

    PrintAndLogEx(level, "    Services...... " _GREEN_("%u:"), (unsigned int)present_services_count);
    for (size_t i = 0; i < service_count; i++) {
        if (services[i].present_node_count == 0) {
            continue;
        }
        const char *name = (services[i].name != NULL) ? services[i].name : "Unknown service";
        if (services[i].type) {
            PrintAndLogEx(level, "    - %s ( " _YELLOW_("%s") " )", name, services[i].type);
        } else {
            PrintAndLogEx(level, "    - %s", name);
        }
    }
}

static void felica_info_process_system(int level, uint8_t flags, felica_discovered_system_t *system,
                                       const felica_auth_key_store_t *auth_keys,
                                       felica_card_capabilities_t *caps, bool verbose) {
    if (system == NULL) {
        return;
    }

    const json_t *entry = felica_find_system_annotation(system->system_code);
    const char *name = NULL;
    const char *region = NULL;
    const char *card_type = NULL;

    if (entry) {
        name = felica_get_json_string(entry, "name");
        region = felica_get_json_string(entry, "region");
        card_type = felica_get_json_string(entry, "type");
    }

    if (name == NULL) {
        PrintAndLogEx(level, "  " _YELLOW_("UNKNOWN") " ( " _RED_("REPORT TO ICEMAN") " )");
    } else if (region && card_type) {
        PrintAndLogEx(level, "  %s ( " _YELLOW_("%s, %s") " )", name, region, card_type);
    } else if (region) {
        PrintAndLogEx(level, "  %s ( " _YELLOW_("%s") " )", name, region);
    } else if (card_type) {
        PrintAndLogEx(level, "  %s ( " _YELLOW_("%s") " )", name, card_type);
    } else {
        PrintAndLogEx(level, "  %s", name);
    }

    PrintAndLogEx(level, "    System Code.... " _YELLOW_("%04X"), system->system_code);

    uint16_t combined_codes[FELICA_AUTH_MAX_NODES];
    size_t combined_code_count = 0;
    felica_node_t versions[FELICA_AUTH_MAX_NODES] = {0};
    bool have_versions = false;
    bool has_auth_codes = false;

    if (system->has_idm) {
        felica_auth_collect_codes(auth_keys, system->system_code, combined_codes, &combined_code_count);
        has_auth_codes = (combined_code_count > 0);
        if (system->system_code != FELICA_SYSTEM_CODE_FELICA_LITE) {
            felica_collect_service_node_codes(entry, combined_codes, &combined_code_count);
        }

        if (verbose) PrintAndLogEx(INFO, "[auth] system %04X: %zu code(s) to query", system->system_code, combined_code_count);

        if (combined_code_count > 0) {
            uint8_t poll_idm[8] = {0};
            uint8_t poll_pmm[8] = {0};
            if (send_polling(flags, system->system_code, FELICA_POLLING_REQUEST_NO_DATA,
                             FELICA_POLLING_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES, false,
                             poll_idm, poll_pmm, NULL) != PM3_SUCCESS) {
                if (verbose) PrintAndLogEx(INFO, "[auth]   polling system %04X failed", system->system_code);
            } else if (felica_collect_key_versions(flags, system->idm, combined_codes,
                                                   combined_code_count, versions, caps) != PM3_SUCCESS) {
                if (verbose) PrintAndLogEx(INFO, "[auth]   key version query FAILED for all %zu code(s)", combined_code_count);
            } else {
                have_versions = true;
                for (size_t i = 0; i < combined_code_count; i++) {
                    if (verbose) PrintAndLogEx(INFO, "[auth]   card: node %04X -> DES %u AES %u%s",
                                                   versions[i].code_be,
                                                   versions[i].des_key_version.value, versions[i].aes_key_version.value,
                                                   felica_node_present(&versions[i]) ? "" : " ( absent )");
                }
            }
        }

        if (have_versions && has_auth_codes) {
            felica_authenticate_system(auth_keys, flags, system, versions, combined_code_count, verbose);
        }
    }

    if (system->has_idm) {
        PrintAndLogEx(level, "    IDM............ " _GREEN_("%s"),
                      sprint_hex_inrow(system->idm, sizeof(system->idm)));
        if (system->has_auth) {
            PrintAndLogEx(level, "    IDi............ " _GREEN_("%s"),
                          sprint_hex_inrow(system->idi, sizeof(system->idi)));
            PrintAndLogEx(level, "    PMi............ " _GREEN_("%s"),
                          sprint_hex_inrow(system->pmi, sizeof(system->pmi)));

            static const uint8_t zero_idi[8] = {0};
            const json_t *issuer_entry = (memcmp(system->idi, zero_idi, sizeof(zero_idi)) != 0)
                                         ? felica_find_issuer_entry(system->system_code, system->idi)
                                         : NULL;
            if (issuer_entry != NULL) {
                int year = 0, month = 0, day = 0;
                const bool has_issuance_date = felica_idi_decode_date(issuer_entry, system->idi, &year, &month, &day);
                char serial[96] = {0};
                const bool has_serial = felica_idi_format_serial(issuer_entry, system->idi, serial, sizeof(serial));

                if (has_issuance_date || has_serial) {
                    PrintAndLogEx(level, "    Details:");
                    if (has_issuance_date) {
                        PrintAndLogEx(level, "      Issuance Date.. " _GREEN_("%04d-%02d-%02d"), year, month, day);
                    }
                    if (has_serial) {
                        PrintAndLogEx(level, "      Serial......... " _GREEN_("%s"), serial);
                    }
                }
            }
        }
    } else {
        PrintAndLogEx(level, "    IDM............ " _RED_("N/A"));
    }

    if (system->has_idm) {
        felica_service_block_data_cache_t block_data_cache;
        memset(&block_data_cache, 0, sizeof(block_data_cache));

        if (system->system_code == FELICA_SYSTEM_CODE_FELICA_LITE) {
            static const uint8_t lite_id_block_list_element[] = {0x80U, FELICA_BLK_NUMBER_ID};
            uint8_t lite_id_block[FELICA_BLK_SIZE] = {0};
            size_t lite_id_block_len = 0;

            if (felica_read_service_block_for_node_cached(flags, system->idm, FELICA_PRESENCE_SERVICE_CODE_LE,
                                                          lite_id_block_list_element, sizeof(lite_id_block_list_element),
                                                          lite_id_block, sizeof(lite_id_block), &lite_id_block_len,
                                                          &block_data_cache) == PM3_SUCCESS &&
                    lite_id_block_len >= FELICA_BLK_SIZE) {
                const uint8_t *lite_tail = lite_id_block + FELICA_BLK_HALF;
                const uint16_t dfc = (uint16_t)((uint16_t)lite_tail[0] << 8) | lite_tail[1];
                if (dfc == 0x0000U) {
                    PrintAndLogEx(level, "    DFC............ " _YELLOW_("%02X%02X") " ( Unused )", lite_tail[0], lite_tail[1]);
                } else {
                    PrintAndLogEx(level, "    DFC............ " _YELLOW_("%02X%02X"), lite_tail[0], lite_tail[1]);
                }
                PrintAndLogEx(level, "    ARB............ " _YELLOW_("%s"), sprint_hex_inrow(lite_tail + 2, 6));
            } else {
                PrintAndLogEx(level, "    DFC............ " _RED_("N/A"));
                PrintAndLogEx(level, "    ARB............ " _RED_("N/A"));
            }
        }

        felica_info_process_system_services(level, flags, system->system_code, system->idm, entry, &block_data_cache,
                                            versions, have_versions ? combined_code_count : 0);
    }
}

static int send_request_system_code(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                    uint32_t timeout_ms, uint32_t retries, bool logging,
                                    felica_syscode_response_t *system_code_response) {
    if (system_code_response == NULL) {
        return PM3_EINVARG;
    }

    memset(system_code_response, 0, sizeof(*system_code_response));

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, verbose,
                                         FELICA_REQUEST_SYSTEM_CODE_RES,
                                         timeout_ms, retries,
                                         0, logging, &resp, "request system code") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (resp.length < (sizeof(felica_frame_response_t) + 1 + 2)) {
        return PM3_ESOFT;
    }

    const size_t payload_length = resp.length - 2;
    const size_t number_of_systems_offset = sizeof(felica_frame_response_t);
    if (payload_length < (number_of_systems_offset + 1)) {
        return PM3_ESOFT;
    }

    uint8_t reported_system_count = resp.data.asBytes[number_of_systems_offset];
    const size_t available_system_count = (payload_length - number_of_systems_offset - 1) / 2;
    if (reported_system_count > available_system_count) {
        return PM3_ESOFT;
    }

    if (reported_system_count > FELICA_SYSTEM_CODE_MAX_COUNT) {
        return PM3_ESOFT;
    }

    if (reported_system_count == 0) {
        memcpy(system_code_response, resp.data.asBytes, sizeof(felica_frame_response_t) + 1);
        return PM3_SUCCESS;
    }

    memcpy(system_code_response, resp.data.asBytes, sizeof(felica_frame_response_t) + 1);
    memcpy(system_code_response->system_code_list,
           resp.data.asBytes + number_of_systems_offset + 1,
           (size_t)reported_system_count * 2U);
    return PM3_SUCCESS;
}

static uint16_t felica_system_code_from_bytes(const uint8_t *system_code_bytes) {
    if (system_code_bytes == NULL) {
        return 0;
    }
    return (uint16_t)((uint16_t)system_code_bytes[0] << 8) | system_code_bytes[1];
}

static void felica_system_code_to_bytes(uint16_t system_code, uint8_t *system_code_bytes_out) {
    if (system_code_bytes_out == NULL) {
        return;
    }
    system_code_bytes_out[0] = (uint8_t)((system_code >> 8) & 0xFFU);
    system_code_bytes_out[1] = (uint8_t)(system_code & 0xFFU);
}

static bool felica_add_unique_discovered_system(felica_discovered_system_t *systems, size_t *count,
                                                uint16_t system_code, const uint8_t *idm, const uint8_t *pmm) {
    if (systems == NULL || count == NULL) {
        return false;
    }

    for (size_t i = 0; i < *count; i++) {
        if (systems[i].system_code != system_code) {
            continue;
        }

        if (idm) {
            memcpy(systems[i].idm, idm, sizeof(systems[i].idm));
            systems[i].has_idm = true;
        }
        if (pmm) {
            memcpy(systems[i].pmm, pmm, sizeof(systems[i].pmm));
            systems[i].has_pmm = true;
        }
        return true;
    }

    if (*count >= FELICA_DISCOVERED_SYSTEM_MAX_COUNT) {
        return false;
    }

    felica_discovered_system_t *system = &systems[*count];
    memset(system, 0, sizeof(*system));
    system->system_code = system_code;
    if (idm) {
        memcpy(system->idm, idm, sizeof(system->idm));
        system->has_idm = true;
    }
    if (pmm) {
        memcpy(system->pmm, pmm, sizeof(system->pmm));
        system->has_pmm = true;
    }

    (*count)++;
    return true;
}

static int send_polling(uint8_t flags, uint16_t system_code, uint8_t request_code,
                        uint32_t timeout_ms, uint32_t retries, bool logging,
                        uint8_t *idm_out, uint8_t *pmm_out, uint16_t *returned_system_code) {
    if (idm_out == NULL) {
        return PM3_EINVARG;
    }

    uint8_t polling_request[6] = {0};
    polling_request[0] = sizeof(polling_request);
    polling_request[1] = FELICA_POLLING_REQ;
    felica_system_code_to_bytes(system_code, polling_request + 2);
    polling_request[4] = request_code;
    polling_request[5] = 0x00; // one target at a time

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, sizeof(polling_request), polling_request, false,
                                         FELICA_POLLING_RES,
                                         timeout_ms, retries,
                                         0, logging, &resp, "polling") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    static const size_t poll_response_min_len = 22U;
    static const size_t poll_response_idm_offset = 4U;
    static const size_t poll_response_pmm_offset = 12U;
    static const size_t poll_response_system_code_offset = 20U;

    if (resp.length < poll_response_min_len) {
        return PM3_ESOFT;
    }

    memcpy(idm_out, resp.data.asBytes + poll_response_idm_offset, 8);
    if (pmm_out) {
        memcpy(pmm_out, resp.data.asBytes + poll_response_pmm_offset, 8);
    }

    if (returned_system_code) {
        if (request_code == FELICA_POLLING_REQUEST_SYSTEM_CODE) {
            if (resp.length < (poll_response_min_len + 2U)) {
                return PM3_ESOFT;
            }
            *returned_system_code = felica_system_code_from_bytes(resp.data.asBytes + poll_response_system_code_offset);
        } else {
            *returned_system_code = system_code;
        }
    }

    return PM3_SUCCESS;
}

static int discover_systems(uint8_t flags, const uint8_t *primary_idm,
                            felica_card_capabilities_t *caps, uint32_t polling_retries,
                            felica_discovered_system_list_t *discovered_systems) {
    if (primary_idm == NULL || caps == NULL || discovered_systems == NULL) {
        return PM3_EINVARG;
    }

    memset(discovered_systems, 0, sizeof(*discovered_systems));

    bool got_system_code_list = false;
    if (caps->supports_request_system_code != FELICA_CAP_UNSUPPORTED) {
        felica_request_system_code_request_t request_system_code_request;
        memset(&request_system_code_request, 0, sizeof(request_system_code_request));
        request_system_code_request.length[0] = sizeof(request_system_code_request);
        request_system_code_request.command_code[0] = FELICA_REQUEST_SYSTEM_CODE_REQ;
        memcpy(request_system_code_request.IDm, primary_idm, sizeof(request_system_code_request.IDm));

        const uint32_t attempts = felica_capability_attempts(caps->supports_request_system_code);
        for (uint32_t attempt = 0; attempt < attempts; attempt++) {
            felica_syscode_response_t system_code_response;
            const int request_system_code_status = send_request_system_code(flags,
                                                   sizeof(request_system_code_request), (uint8_t *)&request_system_code_request,
                                                   false, FELICA_OPTIONAL_CMD_TIMEOUT_MS, 0, false,
                                                   &system_code_response);

            if (request_system_code_status != PM3_SUCCESS) {
                continue;
            }

            got_system_code_list = true;
            const size_t reported_systems = system_code_response.number_of_systems[0];
            for (size_t i = 0; i < reported_systems; i++) {
                const uint16_t system_code = felica_system_code_from_bytes(system_code_response.system_code_list + (i * 2U));
                if (felica_add_unique_discovered_system(discovered_systems->systems, &discovered_systems->count,
                                                        system_code, NULL, NULL) == false) {
                    break;
                }
            }
            break;
        }
        if (caps->supports_request_system_code == FELICA_CAP_UNKNOWN) {
            caps->supports_request_system_code =
                got_system_code_list ? FELICA_CAP_SUPPORTED : FELICA_CAP_UNSUPPORTED;
        }
    }

    uint16_t primary_system_code = 0;
    uint8_t primary_idm_polled[8] = {0};
    uint8_t primary_pmm_polled[8] = {0};
    if (send_polling(flags, FELICA_SYSTEM_CODE_WILDCARD, FELICA_POLLING_REQUEST_SYSTEM_CODE,
                     FELICA_POLLING_TIMEOUT_MS, polling_retries, false,
                     primary_idm_polled, primary_pmm_polled, &primary_system_code) == PM3_SUCCESS) {
        felica_add_unique_discovered_system(discovered_systems->systems, &discovered_systems->count,
                                            primary_system_code, primary_idm_polled, primary_pmm_polled);
    }

    // Probe systems manually, for the following reasons:
    // * FeliCa Lite cards do not support RequestSystemCode
    // * FeliCa Standard SD2 cards may host independent Lite/Secure ID environments
    //   not discoverable through RequestSystemCode
    bool probe_selected = false;
    const bool probe_allowed = got_system_code_list == false ||
                               felica_pmm_is_lite(primary_pmm_polled) ||
                               felica_pmm_is_sd2_or_newer(primary_pmm_polled);
    for (size_t i = 0; probe_allowed && i < ARRAYLEN(FELICA_MANUAL_SYSTEM_PROBE_TARGETS); i++) {
        const uint16_t system_code = FELICA_MANUAL_SYSTEM_PROBE_TARGETS[i].system_code;
        bool known = false;
        for (size_t j = 0; j < discovered_systems->count; j++) {
            if (discovered_systems->systems[j].system_code == system_code) {
                known = true;
                break;
            }
        }
        if (known) {
            continue;
        }

        uint8_t probed_idm[8] = {0};
        uint8_t probed_pmm[8] = {0};
        if (send_polling(flags, system_code, FELICA_POLLING_REQUEST_NO_DATA,
                         FELICA_POLLING_TIMEOUT_MS, polling_retries, false,
                         probed_idm, probed_pmm, NULL) != PM3_SUCCESS) {
            continue;
        }

        felica_add_unique_discovered_system(discovered_systems->systems, &discovered_systems->count,
                                            system_code, probed_idm, probed_pmm);
        probe_selected = true;
    }

    if (discovered_systems->count == 0) {
        return PM3_ERFTRANS;
    }

    for (size_t i = 0; i < discovered_systems->count; i++) {
        uint8_t resolved_idm[8] = {0};
        uint8_t resolved_pmm[8] = {0};
        if (send_polling(flags,
                         discovered_systems->systems[i].system_code,
                         FELICA_POLLING_REQUEST_NO_DATA,
                         FELICA_POLLING_TIMEOUT_MS,
                         polling_retries,
                         false,
                         resolved_idm, resolved_pmm, NULL) != PM3_SUCCESS) {
            continue;
        }

        memcpy(discovered_systems->systems[i].idm, resolved_idm, sizeof(discovered_systems->systems[i].idm));
        discovered_systems->systems[i].has_idm = true;
        memcpy(discovered_systems->systems[i].pmm, resolved_pmm, sizeof(discovered_systems->systems[i].pmm));
        discovered_systems->systems[i].has_pmm = true;
    }

    size_t write_index = 0;
    for (size_t i = 0; i < discovered_systems->count; i++) {
        if (discovered_systems->systems[i].has_idm == false) {
            continue;
        }

        if (write_index != i) {
            discovered_systems->systems[write_index] = discovered_systems->systems[i];
        }
        write_index++;
    }
    discovered_systems->count = write_index;

    // For SD2 cards, dedicated environments may have a more limited command set
    // so we reselect the main Standard system
    if (probe_selected && felica_pmm_is_sd2_or_newer(primary_pmm_polled)) {
        uint8_t reselect_idm[8] = {0};
        send_polling(flags, FELICA_SYSTEM_CODE_WILDCARD, FELICA_POLLING_REQUEST_NO_DATA,
                     FELICA_POLLING_TIMEOUT_MS, polling_retries, false,
                     reselect_idm, NULL, NULL);
    }

    if (discovered_systems->count == 0) {
        return PM3_ERFTRANS;
    }

    return PM3_SUCCESS;
}

/**
 * Wait for response from pm3 or timeout.
 * Checks if receveid bytes have a valid CRC.
 * @param verbose prints out the response received.
 * @param logging prints warning/error logs.
 */
static bool waitCmdFelicaEx(bool iSelect, PacketResponseNG *resp, bool verbose, bool logging, uint32_t timeout_ms) {
    if (WaitForResponseTimeout(CMD_HF_FELICA_COMMAND, resp, timeout_ms) == false) {
        if (logging) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
        }
        return false;
    }

    if (resp->status != PM3_SUCCESS) {
        if (logging) {
            PrintAndLogEx(WARNING, "FeliCa command failed ( %d )", resp->status);
        }
        return false;
    }

    uint16_t len = resp->length;

    if (len == 0 || len == 1) {
        if (logging) {
            PrintAndLogEx(ERR, "Could not receive data correctly!");
        }
        return false;
    }

    if (iSelect == false) {
        if (len < 4) {
            if (logging) {
                PrintAndLogEx(ERR, "received too short frame!");
            }
            return false;
        }

        if (check_crc(CRC_FELICA, resp->data.asBytes + 2, len - 2) == false) {
            if (logging) {
                PrintAndLogEx(WARNING, "CRC ( " _RED_("fail") " )");
            }
            return false;
        }

        if (resp->data.asBytes[0] != 0xB2 || resp->data.asBytes[1] != 0x4D) {
            if (logging) {
                PrintAndLogEx(ERR, "received incorrect frame format!");
            }
            return false;
        }
    }

    if (verbose && logging) {
        PrintAndLogEx(SUCCESS, "( %u ) %s", len, sprint_hex(resp->data.asBytes, len));
    }
    return true;
}

static bool waitCmdFelica(bool iSelect, PacketResponseNG *resp, bool verbose) {
    return waitCmdFelicaEx(iSelect, resp, verbose, true, FELICA_DEFAULT_TIMEOUT_MS);
}

static bool get_seac_response_data(const PacketResponseNG *resp, uint8_t command, uint8_t selector,
                                   const uint8_t **response_data, size_t *response_data_len) {
    if (resp == NULL || response_data == NULL || response_data_len == NULL) {
        return false;
    }

    *response_data = NULL;
    *response_data_len = 0;

    static const size_t response_header_len = 4U;
    if (resp->length < (3U + response_header_len + 2U)) {
        return false;
    }

    if (resp->data.asBytes[0] != 0xB2 || resp->data.asBytes[1] != 0x4D) {
        return false;
    }

    if (check_crc(CRC_FELICA, resp->data.asBytes + 2, resp->length - 2) == false) {
        return false;
    }

    const size_t frame_len = resp->data.asBytes[2];
    if (frame_len <= (1U + response_header_len)) {
        return false;
    }

    const size_t decoded_frame_len = frame_len + 4U;
    if (decoded_frame_len > resp->length) {
        return false;
    }

    // The response echoes CMD, System Code, and selector.
    const uint8_t expected_header[] = {command, 0x01, 0x01, selector};
    if (memcmp(resp->data.asBytes + 3, expected_header, sizeof(expected_header)) != 0) {
        return false;
    }

    const size_t response_offset = 3U + response_header_len;
    const size_t response_len = frame_len - 1U - response_header_len;
    if ((response_offset + response_len + 2U) > decoded_frame_len) {
        return false;
    }

    *response_data = resp->data.asBytes + response_offset;
    *response_data_len = response_len;
    return true;
}

// The card holds its Auth1 state only while powered, so a SEAC transaction keeps
// one field from the first frame on; the caller drops it when done.
static uint8_t seac_frame_flags(bool first) {
    uint8_t flags = FELICA_RAW | FELICA_APPEND_CRC | FELICA_NO_DISCONNECT;
    if (first) {
        flags |= FELICA_CONNECT | FELICA_CLEARTRACE | FELICA_NO_SELECT;
    }
    return flags;
}

static int poll_seac(uint8_t selector, uint8_t *idm, uint8_t *ctx, uint32_t retries) {
    uint8_t poll_frame[FELICA_SEAC_POLL_FRAME_LEN] = {
        FELICA_SEAC_POLL_FRAME_LEN, FELICA_SEAC_POLLING_CMD, 0x01, 0x01, selector, FELICA_SEAC_POLL_TIME_SLOT,
    };

    PacketResponseNG resp;
    int ret = PM3_ERFTRANS;
    for (uint32_t attempt = 0; attempt <= retries; attempt++) {
        // the field is kept on, so cycle it by hand before a retry
        if (attempt > 0) {
            DropField();
        }

        ret = send_felica_payload_with_retries(seac_frame_flags(true), sizeof(poll_frame), poll_frame, false,
                                               -1, FELICA_SEAC_POLL_TIMEOUT_MS, 0,
                                               0, false, &resp, NULL);
        if (ret == PM3_SUCCESS) {
            break;
        }
    }

    if (ret != PM3_SUCCESS) {
        return ret;
    }

    const uint8_t *response_data = NULL;
    size_t response_data_len = 0;
    if (get_seac_response_data(&resp, FELICA_SEAC_POLLING_CMD, selector,
                               &response_data, &response_data_len) == false ||
            response_data_len != FELICA_SEAC_POLL_RESPONSE_DATA_LEN) {
        return PM3_ESOFT;
    }

    memcpy(idm, response_data, FELICA_SEAC_IDM_LEN);
    memcpy(ctx, response_data + FELICA_SEAC_IDM_LEN, FELICA_SEAC_CTX_LEN);
    return PM3_SUCCESS;
}

static int auth1_seac(uint8_t selector, const uint8_t *idm, const uint8_t *challenge1a,
                      uint8_t *challenge1b, uint8_t *challenge2a, uint8_t *trailer) {
    uint8_t auth1_frame[FELICA_SEAC_AUTH1_FRAME_LEN] = {0};
    auth1_frame[0] = (uint8_t)sizeof(auth1_frame);
    auth1_frame[1] = FELICA_SEAC_AUTHENTICATION1_CMD;
    auth1_frame[2] = 0x01;
    auth1_frame[3] = 0x01;
    auth1_frame[4] = selector;
    memcpy(auth1_frame + 5, idm, FELICA_SEAC_IDM_LEN);
    memcpy(auth1_frame + 5 + FELICA_SEAC_IDM_LEN, challenge1a, FELICA_SEAC_CHALLENGE_LEN);

    PacketResponseNG resp;
    int ret = send_felica_payload_with_retries(seac_frame_flags(false), sizeof(auth1_frame), auth1_frame, false,
                                               -1, FELICA_SEAC_POLL_TIMEOUT_MS, FELICA_SEAC_POLL_RETRY_COUNT,
                                               0, false, &resp, NULL);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    const uint8_t *response_data = NULL;
    size_t response_data_len = 0;
    if (get_seac_response_data(&resp, FELICA_SEAC_AUTHENTICATION1_CMD, selector,
                               &response_data, &response_data_len) == false ||
            response_data_len != FELICA_SEAC_AUTH1_RESPONSE_DATA_LEN) {
        return PM3_ESOFT;
    }

    memcpy(challenge1b, response_data, FELICA_SEAC_CHALLENGE_LEN);
    memcpy(challenge2a, response_data + FELICA_SEAC_CHALLENGE_LEN, FELICA_SEAC_CHALLENGE_LEN);
    *trailer = response_data[FELICA_SEAC_AUTH1_RESPONSE_DATA_LEN - 1U];
    return PM3_SUCCESS;
}

static int auth2_seac(uint8_t selector, const uint8_t *challenge2b, uint8_t *protected_idi) {
    uint8_t auth2_frame[FELICA_SEAC_AUTH2_FRAME_LEN] = {0};
    auth2_frame[0] = (uint8_t)sizeof(auth2_frame);
    auth2_frame[1] = FELICA_SEAC_AUTHENTICATION2_CMD;
    auth2_frame[2] = 0x01;
    auth2_frame[3] = 0x01;
    auth2_frame[4] = selector;
    memcpy(auth2_frame + 5, challenge2b, FELICA_SEAC_CHALLENGE_LEN);

    PacketResponseNG resp;
    int ret = send_felica_payload_with_retries(seac_frame_flags(false), sizeof(auth2_frame), auth2_frame, false,
                                               -1, FELICA_SEAC_POLL_TIMEOUT_MS, FELICA_SEAC_POLL_RETRY_COUNT,
                                               0, false, &resp, NULL);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    const uint8_t *response_data = NULL;
    size_t response_data_len = 0;
    if (get_seac_response_data(&resp, FELICA_SEAC_AUTHENTICATION2_CMD, selector,
                               &response_data, &response_data_len) == false ||
            response_data_len != FELICA_SEAC_AUTH2_RESPONSE_DATA_LEN) {
        return PM3_ESOFT;
    }

    memcpy(protected_idi, response_data, FELICA_SEAC_AUTH2_RESPONSE_DATA_LEN);
    return PM3_SUCCESS;
}

static const char *seac_cmd_name(uint8_t cmd) {
    switch (cmd) {
        case FELICA_SEAC_POLLING_CMD:
            return "POLLING";
        case FELICA_SEAC_AUTHENTICATION1_CMD:
            return "AUTHENTICATION1";
        case FELICA_SEAC_AUTHENTICATION2_CMD:
            return "AUTHENTICATION2";
        case FELICA_SEAC_WRITE_CMD:
            return "WRITE";
        case FELICA_SEAC_READ_CMD:
            return "READ";
        case FELICA_SEAC_EXTENDED_CMD:
            return "EXTENDED";
        default:
            return "?";
    }
}

// body = CMD | payload. A SEAC card echoes CMD, where FeliCa answers CMD + 1.
// Sent once: a raw frame may write, so it is never retried.
static int seac_exchange_raw(bool first, const uint8_t *body, size_t body_len,
                             uint8_t *rx_body, size_t rx_body_max, size_t *rx_body_len) {
    if (body_len == 0 || body_len > FELICA_MAX_DATA_SIZE) {
        return PM3_EINVARG;
    }

    uint8_t frame[FELICA_MAX_DATA_SIZE + 1] = {0};
    frame[0] = (uint8_t)(body_len + 1);
    memcpy(frame + 1, body, body_len);

    PacketResponseNG resp;
    int ret = send_felica_payload_with_retries(seac_frame_flags(first), (uint16_t)(body_len + 1), frame, false,
                                               -1, FELICA_SEAC_POLL_TIMEOUT_MS, 0,
                                               0, false, &resp, NULL);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    // sync and CRC were checked on receipt: B2 4D | LEN | CMD | payload | CRC[2]
    const uint8_t *rx = resp.data.asBytes;
    const size_t rx_len = rx[2];
    if (rx_len < 2 || rx_len + 4U > resp.length || rx_len - 1U > rx_body_max) {
        return PM3_ELENGTH;
    }

    memcpy(rx_body, rx + 3, rx_len - 1U);
    *rx_body_len = rx_len - 1U;
    return rx[3] == body[0] ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static void print_seac_card(uint8_t selector, const uint8_t *idm, const uint8_t *ctx) {
    PrintAndLogEx(INFO, "Selector....... " _YELLOW_("%02X"), selector);
    PrintAndLogEx(INFO, "IDm............ " _YELLOW_("%s"), sprint_hex_inrow(idm, FELICA_SEAC_IDM_LEN));
    PrintAndLogEx(INFO, "CTX............ " _YELLOW_("%s") " ( key version )", sprint_hex_inrow(ctx, FELICA_SEAC_CTX_LEN));
}

// retries: poll attempts after the first, each one restarts the field
int info_felica_seac(uint32_t retries) {
    uint8_t idm[FELICA_SEAC_IDM_LEN] = {0};
    uint8_t ctx[FELICA_SEAC_CTX_LEN] = {0};
    int ret = poll_seac(0x01, idm, ctx, retries);
    DropField();
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Tag Information") " ---------------------------");
    PrintAndLogEx(INFO, "Type........... " _YELLOW_("FeliCa SEAC"));
    print_seac_card(0x01, idm, ctx);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}


static int CmdHFFelicaList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf felica", "felica");
}

int read_felica_uid(bool loop, bool verbose) {

    int res = PM3_ETIMEOUT;

    do {
        clear_and_send_command(FELICA_CONNECT | FELICA_CLEARTRACE, 0, NULL, false);
        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_FELICA_COMMAND, &resp, 2500)) {

            int status = resp.status;

            if (loop) {
                if (status != PM3_SUCCESS) {
                    continue;
                }
            } else {
                // when not in continuous mode
                if (status != PM3_SUCCESS) {
                    if (verbose) {
                        PrintAndLogEx(WARNING, "FeliCa card select failed ( %d )", status);
                    }
                    res = status;
                    break;
                }
            }

            if (resp.length < sizeof(felica_card_select_t)) {
                if (verbose) {
                    PrintAndLogEx(WARNING, "FeliCa card select returned invalid payload");
                }
                res = PM3_ESOFT;
                break;
            }

            felica_card_select_t card;
            memcpy(&card, (felica_card_select_t *)resp.data.asBytes, sizeof(felica_card_select_t));
            if (loop == false) {
                PrintAndLogEx(NORMAL, "");
            }
            PrintAndLogEx(SUCCESS, "IDm: " _GREEN_("%s"), sprint_hex_inrow(card.IDm, sizeof(card.IDm)));
            set_last_known_card(card);

            res = PM3_SUCCESS;
        }

    } while (loop && (kbd_enter_pressed() == false));

    DropField();
    return res;
}

static int read_felica_system(uint16_t system_code, bool loop, bool verbose) {
    uint8_t system_bytes[2];
    felica_system_code_to_bytes(system_code, system_bytes);
    const uint8_t flags = FELICA_CONNECT | FELICA_CLEARTRACE | FELICA_NO_DISCONNECT | FELICA_SYSTEM_SELECT;
    int res = PM3_ETIMEOUT;

    for (uint32_t attempt = 0; loop || attempt < FELICA_READER_SYSTEM_POLL_ATTEMPTS; attempt++) {
        clear_and_send_command_ex(flags, sizeof(system_bytes), system_bytes, 0, false, false);
        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_FELICA_COMMAND, &resp, FELICA_READER_SYSTEM_POLL_TIMEOUT_MS) &&
                resp.status == PM3_SUCCESS && resp.length >= sizeof(felica_card_select_t)) {
            felica_card_select_t card;
            memcpy(&card, resp.data.asBytes, sizeof(card));
            set_last_known_card(card);
            if (verbose) {
                PrintAndLogEx(SUCCESS, "IDm: " _GREEN_("%s"), sprint_hex_inrow(card.IDm, sizeof(card.IDm)));
            }
            res = PM3_SUCCESS;
            if (loop == false) {
                break;
            }
        }
        if (kbd_enter_pressed()) {
            if (res != PM3_SUCCESS) {
                res = PM3_EOPABORTED;
            }
            break;
        }
    }

    DropField();
    return res;
}

static int CmdHFFelicaReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica reader",
                  "Act as a ISO 18092 / FeliCa reader. Look for FeliCa tags until Enter or the pm3 button is pressed",
                  "hf felica reader -@\n"
                  "hf felica reader --sys 0003 -@    -> Continuous polling for system 0003");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("s", "silent", "silent ( no messages )"),
        arg_lit0("@", NULL, "optional - continuous reader mode"),
        arg_str0(NULL, "sys", "<hex>", "poll a specific 2-byte system code ( 4 attempts, or continuous with -@ )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = (arg_get_lit(ctx, 1) == false);
    bool cm = arg_get_lit(ctx, 2);
    struct arg_str *system_arg = arg_get_str(ctx, 3);
    bool has_system = system_arg->count > 0;
    uint8_t system_bytes[2] = {0};
    int system_len = 0;
    int parse_status = has_system ? CLIParamHexToBuf(system_arg, system_bytes, sizeof(system_bytes), &system_len) : PM3_SUCCESS;
    bool invalid_system = parse_status != PM3_SUCCESS ||
                          (has_system && (strlen(system_arg->sval[0]) != 4 || system_len != 2));
    CLIParserFree(ctx);

    if (invalid_system) {
        PrintAndLogEx(ERR, "System code must be exactly 4 hex digits");
        return PM3_EINVARG;
    }

    if (cm) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    if (has_system) {
        uint16_t system_code = felica_system_code_from_bytes(system_bytes);
        return read_felica_system(system_code, cm, verbose);
    }
    return read_felica_uid(cm, verbose);
}

static int send_get_container_id(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                 felica_get_container_id_response_t *container_id_response) {
    (void)verbose;
    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, false,
                                         FELICA_GET_CONTAINER_ID_RES,
                                         FELICA_OPTIONAL_CMD_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES,
                                         0, false, &resp, "get container id") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (resp.length < sizeof(*container_id_response)) {
        return PM3_ESOFT;
    }

    memcpy(container_id_response, (felica_get_container_id_response_t *)resp.data.asBytes, sizeof(*container_id_response));
    return PM3_SUCCESS;
}

static int send_get_container_property(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                       uint8_t *container_property_data, size_t container_property_data_capacity,
                                       size_t *container_property_data_len) {
    (void)verbose;
    if (container_property_data == NULL || container_property_data_len == NULL) {
        return PM3_EINVARG;
    }

    *container_property_data_len = 0;

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, false,
                                         FELICA_GET_CONTAINER_PROPERTY_RES,
                                         FELICA_OPTIONAL_CMD_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES,
                                         0, false, &resp, "get container property") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (resp.length < sizeof(felica_get_container_property_response_t)) {
        return PM3_ESOFT;
    }

    const size_t frame_len_offset = 2;
    if (resp.data.asBytes[frame_len_offset] < 2) {
        return PM3_ESOFT;
    }

    const size_t property_data_len = resp.data.asBytes[frame_len_offset] - 2;
    if (property_data_len == 0 || property_data_len > FELICA_CONTAINER_PROPERTY_MAX_LEN) {
        return PM3_ESOFT;
    }

    const size_t property_data_offset = sizeof(felica_frame_response_noidm_t);
    if (resp.length < property_data_offset + property_data_len) {
        return PM3_ESOFT;
    }

    size_t copy_len = property_data_len;
    if (copy_len > container_property_data_capacity) {
        copy_len = container_property_data_capacity;
    }

    memcpy(container_property_data, resp.data.asBytes + property_data_offset, copy_len);
    *container_property_data_len = copy_len;
    return PM3_SUCCESS;
}

static int send_get_container_issue_information(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                                felica_get_container_issue_info_response_t *container_issue_info_response) {
    (void)verbose;
    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, false,
                                         FELICA_GET_CONTAINER_ISSUE_INFORMATION_RES,
                                         FELICA_OPTIONAL_CMD_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES,
                                         0, false, &resp, "get container issue info") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (resp.length < sizeof(*container_issue_info_response)) {
        return PM3_ESOFT;
    }

    memcpy(container_issue_info_response, (felica_get_container_issue_info_response_t *)resp.data.asBytes, sizeof(*container_issue_info_response));
    return PM3_SUCCESS;
}

static int send_get_platform_information(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                         felica_status_flags_t *status_flags, uint8_t *platform_information_data,
                                         size_t platform_information_data_capacity, size_t *platform_information_data_len) {
    (void)verbose;
    if (status_flags == NULL || platform_information_data == NULL || platform_information_data_len == NULL) {
        return PM3_EINVARG;
    }

    *platform_information_data_len = 0;

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, false,
                                         FELICA_REQUEST_PRODUCT_INFORMATION_RES,
                                         FELICA_OPTIONAL_CMD_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES,
                                         0, false, &resp, "get platform info") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (resp.length < (sizeof(felica_frame_response_t) + sizeof(felica_status_flags_t))) {
        return PM3_ESOFT;
    }

    const size_t status_offset = sizeof(felica_frame_response_t);
    memcpy(status_flags, resp.data.asBytes + status_offset, sizeof(*status_flags));

    if (status_flags->status_flag1[0] != 0x00 || status_flags->status_flag2[0] != 0x00) {
        return PM3_SUCCESS;
    }

    const size_t data_len_offset = sizeof(felica_frame_response_t) + sizeof(felica_status_flags_t);
    if (resp.length < (data_len_offset + 1)) {
        return PM3_ESOFT;
    }

    const size_t payload_len = resp.length - (data_len_offset + 1);
    const size_t data_len = resp.data.asBytes[data_len_offset];
    if (data_len > FELICA_PLATFORM_INFO_MAX_LEN) {
        return PM3_ESOFT;
    }
    if (payload_len < data_len) {
        return PM3_ESOFT;
    }

    size_t copy_len = data_len;
    if (copy_len > platform_information_data_capacity) {
        copy_len = platform_information_data_capacity;
    }

    memcpy(platform_information_data, resp.data.asBytes + data_len_offset + 1, copy_len);
    *platform_information_data_len = copy_len;
    return PM3_SUCCESS;
}

static int send_request_specification_version(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                              bool logging, uint32_t timeout_ms, uint32_t retries,
                                              felica_request_specification_version_info_t *specification_version_info) {
    if (specification_version_info == NULL) {
        return PM3_EINVARG;
    }

    memset(specification_version_info, 0, sizeof(*specification_version_info));

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, verbose,
                                         FELICA_REQUEST_SPECIFICATION_VERSION_RES,
                                         timeout_ms, retries,
                                         0, logging, &resp, "request specification version") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (resp.length < sizeof(felica_status_response_t)) {
        return PM3_ESOFT;
    }

    const size_t status_offset = sizeof(felica_frame_response_t);
    memcpy(&specification_version_info->status_flags,
           resp.data.asBytes + status_offset,
           sizeof(specification_version_info->status_flags));

    if (specification_version_info->status_flags.status_flag1[0] != 0x00) {
        return PM3_SUCCESS;
    }

    const size_t specification_offset = sizeof(felica_status_response_t);
    if (resp.length < specification_offset + 4) {
        return PM3_ESOFT;
    }

    specification_version_info->has_specification_version = true;
    specification_version_info->format_version = resp.data.asBytes[specification_offset];
    memcpy(specification_version_info->basic_version,
           resp.data.asBytes + specification_offset + 1,
           sizeof(specification_version_info->basic_version));
    specification_version_info->number_of_option = resp.data.asBytes[specification_offset + 3];

    const size_t option_bytes = (size_t)specification_version_info->number_of_option * 2U;
    const size_t payload_bytes = resp.length - (specification_offset + 4);
    if (payload_bytes < option_bytes) {
        return PM3_ESOFT;
    }

    size_t copy_option_bytes = option_bytes;
    if (copy_option_bytes > sizeof(specification_version_info->option_version_list)) {
        copy_option_bytes = sizeof(specification_version_info->option_version_list);
    }

    memcpy(specification_version_info->option_version_list,
           resp.data.asBytes + specification_offset + 4,
           copy_option_bytes);
    specification_version_info->option_version_count = copy_option_bytes / 2U;
    return PM3_SUCCESS;
}

static int info_felica(bool verbose, bool no_ic_optimizations) {

    clear_and_send_command(FELICA_CONNECT | FELICA_CLEARTRACE | FELICA_NO_DISCONNECT, 0, NULL, false);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_FELICA_COMMAND, &resp, 2500) == false) {
        DropField();
        if (verbose) PrintAndLogEx(WARNING, "FeliCa card select failed");
        return PM3_ESOFT;
    }

    if (resp.status != PM3_SUCCESS) {
        switch (resp.status) {
            case PM3_ETIMEOUT:
                if (verbose) {
                    PrintAndLogEx(WARNING, "card timeout");
                }
                break;
            case PM3_EWRONGANSWER:
                if (verbose) {
                    PrintAndLogEx(WARNING, "card answered wrong");
                }
                break;
            case PM3_ECRC:
                if (verbose) {
                    PrintAndLogEx(WARNING, "CRC check failed");
                }
                break;
            default:
                if (verbose) {
                    PrintAndLogEx(WARNING, "FeliCa card select failed ( %d )", resp.status);
                }
                break;
        }
        DropField();
        return resp.status;
    }

    if (resp.length < sizeof(felica_card_select_t)) {
        if (verbose) {
            PrintAndLogEx(WARNING, "FeliCa card select returned invalid payload");
        }
        DropField();
        return PM3_ESOFT;
    }

    felica_card_select_t card;
    memcpy(&card, (felica_card_select_t *)resp.data.asBytes, sizeof(felica_card_select_t));
    felica_auth_key_store_t auth_keys = {0};
    felica_auth_key_store_load(&auth_keys, verbose);
    if (verbose) PrintAndLogEx(INFO, "[auth] loaded " _YELLOW_("%zu") " node key(s), " _YELLOW_("%zu") " group/user keyset(s)",
                                   json_array_size(json_object_get_ci(auth_keys.node_root, "keys")),
                                   json_array_size(json_object_get_ci(auth_keys.group_user_root, "keysets")));
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Tag Information") " ---------------------------");
    PrintAndLogEx(INFO, "Primary IDm.... " _YELLOW_("%s"), sprint_hex_inrow(card.IDm, sizeof(card.IDm)));
    char idm_prefix_buf[64] = {0};
    const char *idm_prefix_name = felica_idm_prefix_name(card.IDm, idm_prefix_buf, sizeof(idm_prefix_buf));
    if (idm_prefix_name) {
        PrintAndLogEx(INFO, "  Code......... " _GREEN_("%s") " ( %s )",
                      sprint_hex_inrow(card.code, sizeof(card.code)), idm_prefix_name);
    } else {
        PrintAndLogEx(INFO, "  Code......... " _GREEN_("%s"), sprint_hex_inrow(card.code, sizeof(card.code)));
    }
    PrintAndLogEx(INFO, "  NFCID2.......     " _GREEN_("%s"), sprint_hex_inrow(card.uid, sizeof(card.uid)));
    const int16_t days_since_2000 = (int16_t)(((uint16_t)card.IDm[5] << 8) | card.IDm[4]);
    const time_t felica_epoch = (time_t)946684800; // 2000-01-01 UTC
    const time_t now = time(NULL);
    if (days_since_2000 >= 0 && now != (time_t) -1 && now >= felica_epoch &&
            (time_t)days_since_2000 <= (now - felica_epoch) / 86400) {
        const time_t manufacturing_time = felica_epoch + ((time_t)days_since_2000 * 86400);
        const struct tm *date = gmtime(&manufacturing_time);
        char date_string[11] = {0};
        if (date != NULL && strftime(date_string, sizeof(date_string), "%Y-%m-%d", date) != 0) {
            PrintAndLogEx(INFO, "  Mfg date.....     " _GREEN_("%s"), date_string);
        }
    }
    PrintAndLogEx(INFO, "PMM............ " _YELLOW_("%s"), sprint_hex_inrow(card.PMm, sizeof(card.PMm)));
    PrintAndLogEx(INFO, "  IC code...... " _GREEN_("%s") " ( %s )",
                  sprint_hex_inrow(card.iccode, sizeof(card.iccode)),
                  felica_ic_code_name(card.iccode[0], card.iccode[1]));
    PrintAndLogEx(INFO, "  MRT..........     " _GREEN_("%s"), sprint_hex_inrow(card.mrt, sizeof(card.mrt)));
    set_last_known_card(card);
    const uint8_t optional_flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    const bool is_felica_lite = felica_is_lite_ic_type(card.iccode[1]);
    felica_card_capabilities_t caps = {0};
    if (no_ic_optimizations == false) {
        felica_capabilities_apply_ic_annotation(&caps, card.iccode[0], card.iccode[1]);
    }

    if (is_felica_lite == false) {
        felica_get_platform_info_request_t platform_info_request;
        memset(&platform_info_request, 0, sizeof(platform_info_request));
        platform_info_request.length[0] = sizeof(platform_info_request);
        platform_info_request.command_code[0] = FELICA_REQUEST_PRODUCT_INFORMATION_REQ;
        memcpy(platform_info_request.IDm, card.IDm, sizeof(platform_info_request.IDm));

        felica_status_flags_t platform_status_flags;
        uint8_t platform_information_data[FELICA_PLATFORM_INFO_MAX_LEN] = {0};
        size_t platform_information_data_len = 0;
        if (caps.supports_request_product_information != FELICA_CAP_UNSUPPORTED &&
                send_get_platform_information(optional_flags,
                                              sizeof(platform_info_request), (uint8_t *)&platform_info_request,
                                              false, &platform_status_flags, platform_information_data,
                                              sizeof(platform_information_data),
                                              &platform_information_data_len) == PM3_SUCCESS &&
                platform_information_data_len > 0) {
            print_platform_information(platform_information_data, platform_information_data_len);
        }

        felica_request_specification_version_request_t request_specification_version_request;
        memset(&request_specification_version_request, 0, sizeof(request_specification_version_request));
        request_specification_version_request.length[0] = sizeof(request_specification_version_request);
        request_specification_version_request.command_code[0] = FELICA_REQUEST_SPECIFICATION_VERSION_REQ;
        memcpy(request_specification_version_request.IDm, card.IDm, sizeof(request_specification_version_request.IDm));

        felica_request_specification_version_info_t specification_version_info;
        if (caps.supports_request_specification_version != FELICA_CAP_UNSUPPORTED &&
                send_request_specification_version(optional_flags, sizeof(request_specification_version_request),
                                                   (uint8_t *)&request_specification_version_request, false,
                                                   false, FELICA_OPTIONAL_CMD_TIMEOUT_MS,
                                                   felica_capability_attempts(caps.supports_request_specification_version) - 1U,
                                                   &specification_version_info) == PM3_SUCCESS &&
                specification_version_info.has_specification_version) {
            print_specification_versions(INFO, &specification_version_info, true);
        }

        felica_get_container_id_request_t container_id_request;
        memset(&container_id_request, 0, sizeof(container_id_request));
        container_id_request.length[0] = sizeof(container_id_request);
        container_id_request.command_code[0] = FELICA_GET_CONTAINER_ID_REQ;

        felica_get_container_id_response_t container_id_response;
        if (caps.supports_get_container_id != FELICA_CAP_UNSUPPORTED &&
                send_get_container_id(optional_flags, sizeof(container_id_request),
                                      (uint8_t *)&container_id_request, false,
                                      &container_id_response) == PM3_SUCCESS) {
            PrintAndLogEx(INFO, "Container IDm.. " _YELLOW_("%s"),
                          sprint_hex_inrow(container_id_response.container_idm, sizeof(container_id_response.container_idm)));
        }

        felica_get_container_issue_info_request_t container_issue_info_request;
        memset(&container_issue_info_request, 0, sizeof(container_issue_info_request));
        container_issue_info_request.length[0] = sizeof(container_issue_info_request);
        container_issue_info_request.command_code[0] = FELICA_GET_CONTAINER_ISSUE_INFORMATION_REQ;
        memcpy(container_issue_info_request.IDm, card.IDm, sizeof(container_issue_info_request.IDm));

        felica_get_container_issue_info_response_t container_issue_info_response;
        if (caps.supports_get_container_issue_information != FELICA_CAP_UNSUPPORTED &&
                send_get_container_issue_information(optional_flags,
                                                     sizeof(container_issue_info_request), (uint8_t *)&container_issue_info_request, false,
                                                     &container_issue_info_response) == PM3_SUCCESS) {
            char model_ascii[sizeof(container_issue_info_response.mobile_phone_model_information) + 1] = {0};
            bool model_is_ascii = decode_zero_padded_ascii(
                                      container_issue_info_response.mobile_phone_model_information,
                                      sizeof(container_issue_info_response.mobile_phone_model_information),
                                      model_ascii,
                                      sizeof(model_ascii)
                                  );
            PrintAndLogEx(INFO, "Container issue info:");
            PrintAndLogEx(INFO, "  Format/Carrier info... " _YELLOW_("%s"),
                          sprint_hex_inrow(container_issue_info_response.format_version_carrier_information,
                                           sizeof(container_issue_info_response.format_version_carrier_information)));
            if (model_is_ascii) {
                PrintAndLogEx(INFO, "  Model info............ " _GREEN_("%s") " ( ASCII )", model_ascii);
            } else {
                PrintAndLogEx(INFO, "  Model info............ " _YELLOW_("%s") " ( HEX )",
                              sprint_hex_inrow(container_issue_info_response.mobile_phone_model_information,
                                               sizeof(container_issue_info_response.mobile_phone_model_information)));
            }
            felica_print_container_issue_annotations(&container_issue_info_response);
        }

        const uint16_t container_properties[] = {0x0000, 0x0001};
        uint8_t container_property_data[FELICA_CONTAINER_PROPERTY_MAX_LEN] = {0};
        bool has_container_properties = false;
        const bool try_container_property = (caps.supports_get_container_property != FELICA_CAP_UNSUPPORTED);
        for (size_t i = 0; try_container_property && i < ARRAYLEN(container_properties); i++) {
            felica_get_container_property_request_t container_property_request;
            memset(&container_property_request, 0, sizeof(container_property_request));
            container_property_request.length[0] = sizeof(container_property_request);
            container_property_request.command_code[0] = FELICA_GET_CONTAINER_PROPERTY_REQ;
            container_property_request.property_index[0] = container_properties[i] & 0xFF;
            container_property_request.property_index[1] = (container_properties[i] >> 8) & 0xFF;

            size_t container_property_data_len = 0;
            int container_property_status = send_get_container_property(optional_flags, sizeof(container_property_request),
                                                                        (uint8_t *)&container_property_request, false,
                                                                        container_property_data, sizeof(container_property_data),
                                                                        &container_property_data_len);
            if (container_property_status != PM3_SUCCESS) {
                if (i == 0) {
                    break;
                }
                continue;
            }

            if (container_property_data_len > 0) {
                if (has_container_properties == false) {
                    PrintAndLogEx(INFO, "Container properties:");
                    has_container_properties = true;
                }
                PrintAndLogEx(INFO, "  0x%04X........... " _YELLOW_("%s"), container_properties[i],
                              sprint_hex_inrow(container_property_data, container_property_data_len));
            }
        }
    }

    felica_discovered_system_list_t discovered_systems;
    if (discover_systems(optional_flags, card.IDm, &caps, FELICA_OPTIONAL_CMD_RETRIES, &discovered_systems) == PM3_SUCCESS &&
            discovered_systems.count > 0) {
        PrintAndLogEx(INFO, "Systems........ " _GREEN_("%u:"), (unsigned int)discovered_systems.count);
        for (size_t i = 0; i < discovered_systems.count; i++) {
            felica_info_process_system(INFO, optional_flags, &discovered_systems.systems[i], &auth_keys, &caps, verbose);
        }

        uint16_t codes[FELICA_DISCOVERED_SYSTEM_MAX_COUNT];
        size_t ncodes = 0;
        for (size_t i = 0; i < discovered_systems.count && ncodes < ARRAYLEN(codes); i++) {
            codes[ncodes++] = discovered_systems.systems[i].system_code;
        }
        transit_idents_t transit_ids;
        if (transit_felica_identify(codes, ncodes, &transit_ids) > 0) {
            PrintAndLogEx(NORMAL, "");
            transit_print_idents(&transit_ids);
            transit_print_ident_hints(&transit_ids, NULL);
        }

        for (size_t i = 0; i < ncodes; i++) {
            if (codes[i] == FELICA_SYSTEM_CODE_NFC_TYPE3) {
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf felica ndefread") "`");
                break;
            }
        }
    }

    felica_auth_key_store_free(&auth_keys);
    DropField();
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHFFelicaInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica info",
                  "Reader for FeliCa based tags",
                  "hf felica info\n"
                  "hf felica info -v    -> show authentication trace\n"
                  "hf felica info --no-ic-optimizations    -> probe all commands, ignoring known IC support");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output ( authentication trace )"),
        arg_lit0(NULL, "no-ic-optimizations", "attempt all commands even if the IC is known not to support them"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    bool no_ic_optimizations = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);
    int ret = info_felica(verbose, no_ic_optimizations);
    return ret == PM3_SUCCESS ? ret : info_felica_seac(FELICA_SEAC_POLL_RETRY_COUNT);
}

static int seac_parse_selector(CLIParserContext *ctx, int idx, uint8_t *selector) {
    uint8_t selector_data[1] = {0};
    int selector_len = 0;
    int ret = CLIParamHexToBuf(arg_get_str(ctx, idx), selector_data, sizeof(selector_data), &selector_len);
    if (ret != PM3_SUCCESS || (selector_len != 0 && selector_len != (int)sizeof(selector_data))) {
        PrintAndLogEx(ERR, "Selector must be exactly 1 byte");
        return PM3_EINVARG;
    }
    *selector = selector_len == 0 ? 0x01 : selector_data[0];
    return PM3_SUCCESS;
}

static int seac_parse_challenge(CLIParserContext *ctx, int idx, const char *name, bool required, uint8_t *challenge) {
    int challenge_len = 0;
    int ret = CLIParamHexToBuf(arg_get_str(ctx, idx), challenge, FELICA_SEAC_CHALLENGE_LEN, &challenge_len);
    if (ret != PM3_SUCCESS || (challenge_len != 0 && challenge_len != FELICA_SEAC_CHALLENGE_LEN) ||
            (required && challenge_len == 0)) {
        PrintAndLogEx(ERR, "%s must be exactly 8 bytes", name);
        return PM3_EINVARG;
    }
    return PM3_SUCCESS;
}

typedef struct {
    uint8_t selector;
    uint8_t idm[FELICA_SEAC_IDM_LEN];
    uint8_t ctx[FELICA_SEAC_CTX_LEN];
    uint8_t challenge1a[FELICA_SEAC_CHALLENGE_LEN];
    uint8_t challenge1b[FELICA_SEAC_CHALLENGE_LEN];
    uint8_t challenge2a[FELICA_SEAC_CHALLENGE_LEN];
    uint8_t trailer;
} seac_auth1_result_t;

// Leaves the field on, the caller drops it.
static int seac_poll_and_auth1(seac_auth1_result_t *r) {
    int ret = poll_seac(r->selector, r->idm, r->ctx, FELICA_SEAC_POLL_RETRY_COUNT);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "No SEAC card response for selector %02X", r->selector);
        return ret;
    }

    ret = auth1_seac(r->selector, r->idm, r->challenge1a, r->challenge1b, r->challenge2a, &r->trailer);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "No valid SEAC Authentication1 response");
    }
    return ret;
}

static void print_seac_auth1(const seac_auth1_result_t *r) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("SEAC Authentication1") " ----------------------");
    print_seac_card(r->selector, r->idm, r->ctx);
    PrintAndLogEx(INFO, "Challenge1a.... " _YELLOW_("%s"), sprint_hex_inrow(r->challenge1a, sizeof(r->challenge1a)));
    PrintAndLogEx(INFO, "Challenge1b.... " _YELLOW_("%s"), sprint_hex_inrow(r->challenge1b, sizeof(r->challenge1b)));
    PrintAndLogEx(INFO, "Challenge2a.... " _YELLOW_("%s"), sprint_hex_inrow(r->challenge2a, sizeof(r->challenge2a)));
    PrintAndLogEx(INFO, "Trailer........ " _YELLOW_("%02X"), r->trailer);
}

static int CmdHFFelicaSeacAuth1(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica seacauth1",
                  "Send FeliCa SEAC Authentication1 after polling, in one field.\n"
                  "Challenge1a defaults to all zero, a real one comes from the reader's SAM.",
                  "hf felica seacauth1\n"
                  "hf felica seacauth1 --selector 0F\n"
                  "hf felica seacauth1 --challenge 0001020304050607\n"
                  "hf felica seacauth1 -s 0F -c FFFFFFFFFFFFFFFF");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("s", "selector", "<hex>", "selector, 1 byte ( default 01 )"),
        arg_str0("c", "challenge", "<hex>", "Challenge1a, 8 bytes ( default all zero )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    seac_auth1_result_t r = {0};
    if (seac_parse_selector(ctx, 1, &r.selector) != PM3_SUCCESS ||
            seac_parse_challenge(ctx, 2, "Challenge1a", false, r.challenge1a) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    int ret = seac_poll_and_auth1(&r);
    DropField();
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    print_seac_auth1(&r);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHFFelicaSeacAuth2(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica seacauth2",
                  "Run SEAC Polling, Authentication1 and Authentication2 in one field.\n"
                  "SEAC keys live only in the reader's SAM: Challenge1a and Challenge2b must\n"
                  "come from a SAM or a captured transaction. A card that accepts a replayed\n"
                  "pair returns ProtectedIDi, which the SAM decrypts into the card ID.",
                  "hf felica seacauth2 --challenge2 0011223344556677\n"
                  "hf felica seacauth2 -s 0F -c 0001020304050607 --challenge2 0011223344556677");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("s", "selector", "<hex>", "selector, 1 byte ( default 01 )"),
        arg_str0("c", "challenge", "<hex>", "Challenge1a, 8 bytes ( default all zero )"),
        arg_str1(NULL, "challenge2", "<hex>", "Challenge2b, 8 bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    seac_auth1_result_t r = {0};
    uint8_t challenge2b[FELICA_SEAC_CHALLENGE_LEN] = {0};
    if (seac_parse_selector(ctx, 1, &r.selector) != PM3_SUCCESS ||
            seac_parse_challenge(ctx, 2, "Challenge1a", false, r.challenge1a) != PM3_SUCCESS ||
            seac_parse_challenge(ctx, 3, "Challenge2b", true, challenge2b) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    int ret = seac_poll_and_auth1(&r);
    if (ret != PM3_SUCCESS) {
        DropField();
        return ret;
    }

    uint8_t protected_idi[FELICA_SEAC_AUTH2_RESPONSE_DATA_LEN] = {0};
    int ret2 = auth2_seac(r.selector, challenge2b, protected_idi);
    DropField();

    print_seac_auth1(&r);
    PrintAndLogEx(INFO, "--- " _CYAN_("SEAC Authentication2") " ----------------------");
    PrintAndLogEx(INFO, "Challenge2b.... " _YELLOW_("%s"), sprint_hex_inrow(challenge2b, sizeof(challenge2b)));
    if (ret2 != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Authentication2 ( " _RED_("no valid response") " )");
        PrintAndLogEx(NORMAL, "");
        return ret2;
    }
    PrintAndLogEx(INFO, "ProtectedIDi... " _GREEN_("%s"), sprint_hex_inrow(protected_idi, sizeof(protected_idi)));
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHFFelicaSeacRaw(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica seacraw",
                  "Send SEAC frames in one field, e.g. to replay a captured transaction.\n"
                  "Each -d is CMD | payload; LEN and CRC are added. A SEAC card echoes CMD.\n"
                  "Read ( 04 ) and write ( 03 ) carry up to 64 payload bytes, longer bodies and\n"
                  "formats go out as FF. Frames 03 and FF can change the card and need --force.",
                  "hf felica seacraw -d 0001010101                                 -> poll, selector 01\n"
                  "hf felica seacraw -p -d 0101010101020304050607080000000000000000 -> presence probe, IDm 0102030405060708");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("p", "poll", "poll first and print IDm / CTX"),
        arg_str0("s", "selector", "<hex>", "polling selector, 1 byte ( default 01 )"),
        arg_strn("d", "data", "<hex>", 1, FELICA_SEAC_RAW_MAX_FRAMES, "frame: CMD | payload, repeatable, sent in order"),
        arg_lit0(NULL, "force", "allow frames 03 ( write ) and FF ( extended read/write/format )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool poll = arg_get_lit(ctx, 1);
    uint8_t selector = 0x01;
    if (seac_parse_selector(ctx, 2, &selector) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    struct arg_str *frames_arg = arg_get_str(ctx, 3);
    bool force = arg_get_lit(ctx, 4);
    int frame_count = frames_arg->count;
    uint8_t frames[FELICA_SEAC_RAW_MAX_FRAMES][FELICA_MAX_DATA_SIZE];
    int frame_lens[FELICA_SEAC_RAW_MAX_FRAMES] = {0};
    for (int i = 0; i < frame_count; i++) {
        if (param_gethex_to_eol(frames_arg->sval[i], 0, frames[i], FELICA_MAX_DATA_SIZE, &frame_lens[i]) != 0 ||
                frame_lens[i] == 0) {
            CLIParserFree(ctx);
            PrintAndLogEx(ERR, "Frame %d: expected 1..%u hex bytes", i + 1, FELICA_MAX_DATA_SIZE);
            return PM3_EINVARG;
        }
        uint8_t cmd = frames[i][0];
        if ((cmd == FELICA_SEAC_WRITE_CMD || cmd == FELICA_SEAC_EXTENDED_CMD) && force == false) {
            CLIParserFree(ctx);
            PrintAndLogEx(ERR, "Frame %d is %02X ( %s ), add --force to send it", i + 1, cmd, seac_cmd_name(cmd));
            return PM3_EINVARG;
        }
        if ((cmd == FELICA_SEAC_WRITE_CMD || cmd == FELICA_SEAC_READ_CMD) &&
                frame_lens[i] - 1 > (int)FELICA_SEAC_SHORT_BODY_MAX_LEN) {
            PrintAndLogEx(WARNING, "Frame %d: %d payload bytes, a reader would send this as FF", i + 1, frame_lens[i] - 1);
        }
    }
    CLIParserFree(ctx);

    bool first = true;
    if (poll) {
        uint8_t idm[FELICA_SEAC_IDM_LEN] = {0};
        uint8_t seac_ctx[FELICA_SEAC_CTX_LEN] = {0};
        int ret = poll_seac(selector, idm, seac_ctx, FELICA_SEAC_POLL_RETRY_COUNT);
        if (ret != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(ERR, "No SEAC card response for selector %02X", selector);
            return ret;
        }
        print_seac_card(selector, idm, seac_ctx);
        first = false;
    }

    int ret = PM3_SUCCESS;
    for (int i = 0; i < frame_count; i++) {
        uint8_t rx[FELICA_MAX_DATA_SIZE] = {0};
        size_t rx_len = 0;
        uint8_t cmd = frames[i][0];
        PrintAndLogEx(INFO, "%-15s -> %s", seac_cmd_name(cmd), sprint_hex_inrow(frames[i], frame_lens[i]));
        ret = seac_exchange_raw(first, frames[i], frame_lens[i], rx, sizeof(rx), &rx_len);
        first = false;
        if (ret == PM3_EWRONGANSWER) {
            PrintAndLogEx(FAILED, "%-15s <- %s ( " _RED_("CMD not echoed") " )", "", sprint_hex_inrow(rx, rx_len));
            break;
        }
        if (ret != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "%-15s <- ( " _RED_("no valid response") " )", "");
            break;
        }
        PrintAndLogEx(SUCCESS, "%-15s <- " _GREEN_("%s"), "", sprint_hex_inrow(rx, rx_len));
    }

    DropField();
    return ret;
}

/**
 * Clears command buffer and sends the given data to pm3 with NG mode.
 */
static void clear_and_send_command_ex(uint8_t flags, uint16_t datalen, uint8_t *data, uint16_t numbits, bool verbose, bool normalize_frame) {
    uint16_t payload_len = 0;
    uint8_t *payload = data;

    // ARMSRC implementation adds FeliCa preamble and length automatically (felica_sendraw:575-576)
    // A bunch of code in this module adds length byte at data[0] regardless of that, which is wrong
    // This is a workaround to extract the actual payload correctly so that length byte isn't repeated
    // It also strips CRC if present, as ARMSRC adds it too
    if (normalize_frame && data && datalen) {
        if (datalen >= data[0] && data[0] > 0) {
            payload_len = data[0] - 1;
            if (payload_len > datalen - 1) {
                payload_len = datalen - 1;
            }
            payload = data + 1;
        } else {
            payload_len = datalen;
        }
    } else {
        payload_len = datalen;
    }

    clearCommandBuffer();
    if (verbose) {
        PrintAndLogEx(INFO, "Send raw command - Frame: %s", sprint_hex(payload, payload_len));
    }

    uint8_t packet_buf[sizeof(felica_raw_cmd_t) + PM3_CMD_DATA_SIZE] = {0};
    felica_raw_cmd_t *packet = (felica_raw_cmd_t *)packet_buf;
    packet->flags = flags;
    packet->numbits = numbits;
    packet->rawlen = payload_len;
    if (payload_len) {
        memcpy(packet->raw, payload, payload_len);
    }

    SendCommandNG(CMD_HF_FELICA_COMMAND, packet_buf, FELICA_RAW_LEN(payload_len));
}

static void clear_and_send_command(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose) {
    clear_and_send_command_ex(flags, datalen, data, 0, verbose, true);
}

static int felica_select_target_keep_field(const uint8_t *custom_idm, size_t custom_idm_len, uint8_t *idm_out) {
    if (idm_out == NULL) {
        return PM3_EINVARG;
    }

    if (custom_idm_len > 0 && custom_idm_len != sizeof(last_known_card.IDm)) {
        return PM3_EINVARG;
    }

    clear_and_send_command(FELICA_CONNECT | FELICA_CLEARTRACE | FELICA_NO_DISCONNECT, 0, NULL, false);

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_FELICA_COMMAND, &resp, 2500) == false) {
        DropField();
        PrintAndLogEx(FAILED, "No FeliCa tag detected while polling.");
        return PM3_ESOFT;
    }

    if (resp.status != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(FAILED, "FeliCa card select failed ( %d ).", resp.status);
        return resp.status;
    }

    if (resp.length < sizeof(felica_card_select_t)) {
        DropField();
        PrintAndLogEx(FAILED, "FeliCa card select returned invalid payload.");
        return PM3_ESOFT;
    }

    felica_card_select_t card;
    memcpy(&card, (felica_card_select_t *)resp.data.asBytes, sizeof(card));

    if (custom_idm_len == sizeof(card.IDm) && memcmp(custom_idm, card.IDm, sizeof(card.IDm)) != 0) {
        DropField();
        PrintAndLogEx(FAILED, "Tag with explicit IDm not detected: " _YELLOW_("%s"),
                      sprint_hex_inrow(custom_idm, sizeof(card.IDm)));
        return PM3_ERFTRANS;
    }

    set_last_known_card(card);
    memcpy(idm_out, card.IDm, sizeof(card.IDm));
    if (custom_idm_len == sizeof(card.IDm)) {
        PrintAndLogEx(INFO, "Using explicit IDm... " _GREEN_("%s"),
                      sprint_hex_inrow(idm_out, sizeof(card.IDm)));
    } else {
        PrintAndLogEx(INFO, "Using selected IDm... " _GREEN_("%s"),
                      sprint_hex_inrow(idm_out, sizeof(card.IDm)));
    }

    return PM3_SUCCESS;
}

/**
 * Prints read-without-encryption response.
 * @param rd_noCry_resp Response frame.
 * @param block_index Optional explicit block index (UINT16_MAX to use tag value)
 */
static void print_read_without_encryption_response(felica_read_without_encryption_response_t *rd_noCry_resp, uint16_t block_index) {

    uint16_t display_block = block_index;

    if (rd_noCry_resp->status_flags.status_flag1[0] == 00 &&
            rd_noCry_resp->status_flags.status_flag2[0] == 00) {

        char *temp = sprint_hex(rd_noCry_resp->block_data, FELICA_BLK_SIZE);

        char bl_data[256];
        strncpy(bl_data, temp, sizeof(bl_data) - 1);


        PrintAndLogEx(INFO, "  %04X | %s  ", display_block, bl_data);
    } else {
        char sf1[8];
        char sf2[8];
        snprintf(sf1, sizeof(sf1), "%02X", rd_noCry_resp->status_flags.status_flag1[0]);
        snprintf(sf2, sizeof(sf2), "%02X", rd_noCry_resp->status_flags.status_flag2[0]);
        PrintAndLogEx(INFO, "  %04X | Status flag 1... %s; Status flag 2... %s", display_block, sf1, sf2);
    }
}

/**
 * Generic FeliCa command sender with timeout and retries.
 * @param flags command flags
 * @param datalen command payload length
 * @param data command payload
 * @param verbose verbose output
 * @param expected_response_cmd expected command code in response, -1 to skip check
 * @param timeout_ms timeout in milliseconds for each attempt
 * @param retries retry count after the first attempt
 * @param resp response output
 * @param request_name request label used in retry logs
 * @return PM3_SUCCESS on success
 */
static int send_felica_payload_with_retries(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                            int expected_response_cmd, uint32_t timeout_ms, uint32_t retries, uint32_t backoff_ms, bool logging,
                                            PacketResponseNG *resp, const char *request_name) {
    for (uint32_t attempt = 0; attempt <= retries; attempt++) {
        if (attempt > 0) {
            if (logging) {
                if (request_name) {
                    PrintAndLogEx(WARNING, "Retrying %s ( %" PRIu32 "/%" PRIu32 " )",
                                  request_name, attempt, retries);
                } else {
                    PrintAndLogEx(WARNING, "Retrying request ( %" PRIu32 "/%" PRIu32 " )",
                                  attempt, retries);
                }
            }
            uint32_t backoff_delay_ms = 0;
            if (backoff_ms > 0) {
                static const uint32_t schedule_ms[] = {0U, 100U, 200U, 500U, 1000U};
                size_t index = (size_t)(attempt - 1U);
                if (index >= ARRAYLEN(schedule_ms)) {
                    index = ARRAYLEN(schedule_ms) - 1U;
                }
                backoff_delay_ms = schedule_ms[index];
                if (backoff_delay_ms > backoff_ms) {
                    backoff_delay_ms = backoff_ms;
                }
            }
            if (backoff_delay_ms > 0) {
                msleep(backoff_delay_ms);
            }
        }

        clear_and_send_command(flags, datalen, data, verbose);
        if (waitCmdFelicaEx(false, resp, verbose, logging, timeout_ms) == false) {
            continue;
        }

        if (expected_response_cmd >= 0) {
            if (resp->length < sizeof(felica_frame_response_noidm_t)) {
                continue;
            }

            const felica_frame_response_noidm_t *frame_response = (const felica_frame_response_noidm_t *)resp->data.asBytes;
            if (frame_response->cmd_code[0] != (uint8_t)expected_response_cmd) {
                if (logging && attempt == retries) {
                    PrintAndLogEx(FAILED, "Bad response cmd 0x%02X ( expected 0x%02X ).",
                                  frame_response->cmd_code[0], (uint8_t)expected_response_cmd);
                }
                continue;
            }
        }

        return PM3_SUCCESS;
    }

    return PM3_ERFTRANS;
}

/**
 * Sends a request service frame to the pm3 and prints response.
 */
int send_request_service(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose) {
    if (!datalen) {
        return PM3_ERFTRANS;
    }
    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, verbose,
                                         0x03,
                                         FELICA_DEFAULT_TIMEOUT_MS, 0,
                                         0, true,
                                         &resp, "request service") != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "\nGot no response from card");
        return PM3_ERFTRANS;
    }

    felica_request_service_response_t r;
    memcpy(&r, (felica_request_service_response_t *)resp.data.asBytes, sizeof(felica_request_service_response_t));

    if (r.frame_response.IDm[0] != 0) {
        PrintAndLogEx(SUCCESS, "Service Response:");
        PrintAndLogEx(SUCCESS, "IDm... %s", sprint_hex_inrow(r.frame_response.IDm, sizeof(r.frame_response.IDm)));
        PrintAndLogEx(SUCCESS, "  Node number............. %s", sprint_hex(r.node_number, sizeof(r.node_number)));
        PrintAndLogEx(SUCCESS, "  Node key version list... %s\n", sprint_hex(r.node_key_versions, sizeof(r.node_key_versions)));
    }
    return PM3_SUCCESS;
}

/**
 * Sends a read_without_encryption frame to pm3 and stores the response.
 * @param flags to use for pm3 communication.
 * @param datalen frame length.
 * @param data frame to be sent.
 * @param verbose display additional output.
 * @param rd_noCry_resp frame in which the response will be saved.
 * @return success if response was received.
 */
static int send_read_without_encryption_ex(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                           felica_read_without_encryption_response_t *rd_noCry_resp,
                                           uint32_t timeout_ms, uint32_t retries, uint32_t backoff_ms, bool logging) {
    if (rd_noCry_resp == NULL) {
        return PM3_EINVARG;
    }

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, verbose,
                                         0x07, timeout_ms, retries,
                                         backoff_ms, logging,
                                         &resp, "read without encryption") != PM3_SUCCESS) {
        if (logging) {
            PrintAndLogEx(ERR, "No response from card");
        }
        return PM3_ERFTRANS;
    }

    const size_t min_response_len = sizeof(felica_frame_response_t) + sizeof(felica_status_flags_t) + 1U;
    if (resp.length < min_response_len) {
        return PM3_ESOFT;
    }

    memset(rd_noCry_resp, 0, sizeof(*rd_noCry_resp));
    const size_t copy_len = MIN(resp.length, sizeof(*rd_noCry_resp));
    memcpy(rd_noCry_resp, resp.data.asBytes, copy_len);

    if (rd_noCry_resp->status_flags.status_flag1[0] == 0x00 && rd_noCry_resp->status_flags.status_flag2[0] == 0x00) {
        const size_t block_count = rd_noCry_resp->number_of_block[0];
        if (block_count == 0 || block_count > 15U) {
            return PM3_ESOFT;
        }

        const size_t expected_len = min_response_len + (block_count * FELICA_BLK_SIZE);
        if (resp.length < expected_len) {
            return PM3_ESOFT;
        }
    }

    return PM3_SUCCESS;
}

/**
 * Sends a read_without_encryption frame to pm3 and stores the response.
 * Uses default timeout and no retries.
 */
static int send_read_without_encryption(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                        felica_read_without_encryption_response_t *rd_noCry_resp) {
    return send_read_without_encryption_ex(flags, datalen, data, verbose, rd_noCry_resp,
                                           FELICA_DEFAULT_TIMEOUT_MS, 0, 0, true);
}

static int felica_discover_target(felica_card_select_t *card) {
    if (card == NULL) {
        return PM3_EINVARG;
    }

    int last_status = PM3_ETIMEOUT;
    for (uint32_t attempt = 0; attempt < FELICA_TARGET_PRESENCE_ATTEMPTS; attempt++) {
        clear_and_send_command(FELICA_CONNECT | FELICA_CLEARTRACE, 0, NULL, false);

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_FELICA_COMMAND, &resp, 2500) == false) {
            last_status = PM3_ETIMEOUT;
            DropField();
            continue;
        }

        if (resp.status != PM3_SUCCESS) {
            last_status = resp.status;
            DropField();
            continue;
        }

        if (resp.length < sizeof(*card)) {
            last_status = PM3_ESOFT;
            DropField();
            continue;
        }

        memcpy(card, resp.data.asBytes, sizeof(*card));
        set_last_known_card(*card);
        DropField();
        return PM3_SUCCESS;
    }

    return last_status;
}

// Presence is checked by issuing ReadWithoutEncryption against service number 0
// with the unauthenticated random-read attribute and verifying the response IDm.
static int felica_presence_check_idm(const uint8_t *idm) {
    if (idm == NULL) {
        return PM3_EINVARG;
    }

    uint8_t data[16] = {0};
    data[0] = sizeof(data);
    data[1] = FELICA_READ_WITHOUT_ENCRYPTION_REQ;
    memcpy(data + 2, idm, 8);
    data[10] = 0x01;
    data[11] = FELICA_PRESENCE_SERVICE_CODE_LE & 0xFF;
    data[12] = (FELICA_PRESENCE_SERVICE_CODE_LE >> 8) & 0xFF;
    data[13] = 0x01;
    data[14] = 0x80;
    data[15] = 0x00;

    PacketResponseNG resp;
    const uint8_t flags = FELICA_CONNECT | FELICA_CLEARTRACE | FELICA_NO_SELECT | FELICA_APPEND_CRC | FELICA_RAW;
    const int ret = send_felica_payload_with_retries(flags, sizeof(data), data, false,
                                                     FELICA_READ_WITHOUT_ENCRYPTION_RES,
                                                     FELICA_DEFAULT_TIMEOUT_MS, FELICA_TARGET_PRESENCE_ATTEMPTS - 1U,
                                                     0, false,
                                                     &resp, "presence check");
    DropField();
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    if (resp.length < sizeof(felica_frame_response_t)) {
        return PM3_ESOFT;
    }

    const felica_frame_response_t *frame_response = (const felica_frame_response_t *)resp.data.asBytes;
    if (memcmp(frame_response->IDm, idm, sizeof(frame_response->IDm)) != 0) {
        return PM3_ERFTRANS;
    }

    return PM3_SUCCESS;
}

static int felica_ensure_target_present(const uint8_t *custom_idm,
                                        size_t custom_idm_len,
                                        felica_idm_resolution_mode_t mode,
                                        uint8_t *idm_out) {
    if (idm_out == NULL) {
        return PM3_EINVARG;
    }

    if (custom_idm_len > 0 && custom_idm_len != sizeof(last_known_card.IDm)) {
        return PM3_EINVARG;
    }

    if (custom_idm_len == sizeof(last_known_card.IDm)) {
        memcpy(idm_out, custom_idm, sizeof(last_known_card.IDm));

        if (mode == FELICA_IDM_RESOLVE_CHAINED) {
            PrintAndLogEx(INFO, "Using explicit IDm... " _GREEN_("%s"),
                          sprint_hex_inrow(idm_out, sizeof(last_known_card.IDm)));
            return PM3_SUCCESS;
        }

        if (felica_presence_check_idm(idm_out) != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Tag with explicit IDm not detected: " _YELLOW_("%s"),
                          sprint_hex_inrow(idm_out, sizeof(last_known_card.IDm)));
            return PM3_ERFTRANS;
        }

        felica_set_last_known_idm(idm_out);
        PrintAndLogEx(INFO, "Using explicit IDm... " _GREEN_("%s"),
                      sprint_hex_inrow(idm_out, sizeof(last_known_card.IDm)));
        return PM3_SUCCESS;
    }

    if (mode == FELICA_IDM_RESOLVE_CHAINED) {
        if (last_known_card.IDm[0] == 0 || last_known_card.IDm[1] == 0) {
            PrintAndLogEx(WARNING, "No last known card! Use `" _YELLOW_("hf felica reader") "` first or set a custom IDm");
            return PM3_EINVARG;
        }

        memcpy(idm_out, last_known_card.IDm, sizeof(last_known_card.IDm));
        PrintAndLogEx(INFO, "Using cached IDm.... " _GREEN_("%s"),
                      sprint_hex_inrow(idm_out, sizeof(last_known_card.IDm)));
        return PM3_SUCCESS;
    }

    if (last_known_card.IDm[0] != 0 && last_known_card.IDm[1] != 0) {
        if (felica_presence_check_idm(last_known_card.IDm) == PM3_SUCCESS) {
            memcpy(idm_out, last_known_card.IDm, sizeof(last_known_card.IDm));
            PrintAndLogEx(INFO, "Using cached IDm.... " _GREEN_("%s"),
                          sprint_hex_inrow(idm_out, sizeof(last_known_card.IDm)));
            return PM3_SUCCESS;
        }

        PrintAndLogEx(WARNING, "Cached IDm is no longer present. Polling for a new tag...");
    } else {
        PrintAndLogEx(WARNING, "No cached IDm available. Polling for a new tag...");
    }

    felica_card_select_t card = {0};
    const int ret = felica_discover_target(&card);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No FeliCa tag detected while polling.");
        return ret;
    }

    memcpy(idm_out, card.IDm, sizeof(card.IDm));
    PrintAndLogEx(INFO, "Using polled IDm.... " _GREEN_("%s"),
                  sprint_hex_inrow(idm_out, sizeof(card.IDm)));
    return PM3_SUCCESS;
}

static int send_request_code_list(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                  uint32_t timeout_ms, uint32_t retries, uint32_t backoff_ms,
                                  bool logging, PacketResponseNG *resp) {
    return send_felica_payload_with_retries(flags, datalen, data, verbose,
                                            FELICA_REQUEST_CODE_LIST_RES,
                                            timeout_ms, retries, backoff_ms,
                                            logging, resp, "request code list");
}

/**
 * Sends a Search Service Code frame to pm3 and stores the response.
 * @param flags to use for pm3 communication.
 * @param datalen frame length.
 * @param data frame to be sent.
 * @param verbose display additional output.
 * @param timeout_ms timeout in milliseconds for each attempt.
 * @param retries retry count after the first attempt.
 * @param search_sv_resp frame in which the response will be saved.
 * @return success if response was received.
 */
static int send_search_service_code(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose,
                                    uint32_t timeout_ms, uint32_t retries, uint32_t backoff_ms,
                                    bool logging,
                                    felica_search_service_code_response_t *search_sv_resp) {
    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, verbose,
                                         0x0B, timeout_ms, retries,
                                         backoff_ms, logging,
                                         &resp, "search service") != PM3_SUCCESS) {
        if (logging) {
            PrintAndLogEx(ERR, "No response from card");
        }
        return PM3_ERFTRANS;
    }

    memcpy(search_sv_resp, (felica_search_service_code_response_t *)resp.data.asBytes, sizeof(felica_search_service_code_response_t));
    return PM3_SUCCESS;
}

typedef struct {
    uint16_t code_be;
    uint8_t key[FELICA_AUTH_DES_KEY_LEN];
} felica_auth_node_key_t;

typedef enum {
    FELICA_AUTH_CREDENTIAL_MISS = 0,
    FELICA_AUTH_SUCCESS,
    FELICA_AUTH_HARD_FAILURE,
} felica_auth_candidate_result_t;

// DES session from Authentication1 / 2, Read / Write run in it
typedef struct {
    bool auth1_ok;
    bool auth2_ok;
    bool field_kept;
    uint8_t idm[8];
    uint8_t alpha[8];
    uint8_t l[8];
    uint8_t key[8];     // session key, R2
    uint8_t tid[6];     // transaction id, R1[2..8]
    uint16_t tn;        // last transaction number
} felica_des_session_t;

static bool felica_code_from_hex(const char *hex, uint16_t *out) {
    uint8_t bytes[2] = {0};
    size_t parsed = 0;
    if (hex == NULL || out == NULL || strlen(hex) != 4U ||
            hexstr_to_byte_array(hex, bytes, &parsed) == false || parsed != 2U) {
        return false;
    }
    *out = ((uint16_t)bytes[0] << 8) | bytes[1];
    return true;
}

static bool felica_auth_parse_key_version(const json_t *value, uint16_t *out) {
    if (json_is_integer(value) == false || out == NULL) {
        return false;
    }
    const json_int_t version = json_integer_value(value);
    if (version < 0 || version > 0xFFFF) {
        return false;
    }
    *out = (uint16_t)version;
    return true;
}

static bool felica_auth_versions_has_code(const json_t *versions, uint16_t wanted_code) {
    if (json_is_object(versions) == false) {
        return false;
    }

    const char *code_hex = NULL;
    json_t *version_json = NULL;
    json_object_foreach((json_t *)versions, code_hex, version_json) {
        uint16_t code = 0;
        if (felica_code_from_hex(code_hex, &code) && code == wanted_code) {
            return true;
        }
    }
    return false;
}

static bool felica_auth_validate_node_record(const json_t *record) {
    uint8_t key[FELICA_AUTH_DES_KEY_LEN] = {0};
    uint16_t ignored = 0;
    const bool valid = json_is_object(record) &&
                       felica_code_from_hex(json_string_value(json_object_get_ci(record, "system")), &ignored) &&
                       felica_code_from_hex(json_string_value(json_object_get_ci(record, "node")), &ignored) &&
                       felica_auth_parse_key_version(json_object_get_ci(record, "version"), &ignored) &&
                       json_string_hex(json_object_get_ci(record, "key"), key, sizeof(key));
    mbedtls_platform_zeroize(key, sizeof(key));
    return valid;
}

static bool felica_auth_parse_code_array(const json_t *array, uint16_t *codes, size_t capacity, size_t *count_out) {
    if (json_is_array(array) == false || codes == NULL || count_out == NULL || json_array_size(array) > capacity) {
        return false;
    }
    const size_t count = json_array_size(array);
    for (size_t i = 0; i < count; i++) {
        if (felica_code_from_hex(json_string_value(json_array_get(array, i)), &codes[i]) == false) {
            return false;
        }
    }
    *count_out = count;
    return true;
}

static bool felica_auth_validate_code_array(const json_t *array) {
    uint16_t codes[FELICA_AUTH_MAX_CODES] = {0};
    size_t count = 0;
    return felica_auth_parse_code_array(array, codes, ARRAYLEN(codes), &count) && count > 0;
}

static bool felica_auth_versions_cover_codes(const json_t *versions, const json_t *codes) {
    for (size_t i = 0; i < json_array_size(codes); i++) {
        uint16_t code = 0;
        if (felica_code_from_hex(json_string_value(json_array_get(codes, i)), &code) == false ||
                felica_auth_versions_has_code(versions, code) == false) {
            return false;
        }
    }
    return true;
}

static bool felica_auth_validate_group_user_record(const json_t *record) {
    uint16_t ignored = 0;
    uint8_t group_key[FELICA_AUTH_DES_KEY_LEN] = {0};
    uint8_t user_key[FELICA_AUTH_DES_KEY_LEN] = {0};
    json_t *versions = json_is_object(record) ? json_object_get_ci(record, "versions") : NULL;
    json_t *areas = json_is_object(record) ? json_object_get_ci(record, "areas") : NULL;
    json_t *nodes = json_is_object(record) ? json_object_get_ci(record, "nodes") : NULL;

    bool valid = json_is_object(record) &&
                 felica_code_from_hex(json_string_value(json_object_get_ci(record, "system")), &ignored) &&
                 json_is_object(versions) && json_object_size(versions) > 0 &&
                 felica_auth_validate_code_array(areas) && felica_auth_validate_code_array(nodes) &&
                 json_array_size(areas) + json_array_size(nodes) <= FELICA_AUTH_MAX_CODES &&
                 json_string_hex(json_object_get_ci(record, "group_key"), group_key, sizeof(group_key)) &&
                 json_string_hex(json_object_get_ci(record, "user_key"), user_key, sizeof(user_key));

    if (valid) {
        const char *code_hex = NULL;
        json_t *version_json = NULL;
        json_object_foreach(versions, code_hex, version_json) {
            uint16_t code = 0;
            uint16_t key_version = 0;
            if (felica_code_from_hex(code_hex, &code) == false ||
                    felica_auth_parse_key_version(version_json, &key_version) == false) {
                valid = false;
                break;
            }
        }
    }

    valid = valid &&
            felica_auth_versions_has_code(versions, FELICA_AUTH_SYSTEM_NODE_BE) &&
            felica_auth_versions_cover_codes(versions, areas) &&
            felica_auth_versions_cover_codes(versions, nodes);

    mbedtls_platform_zeroize(group_key, sizeof(group_key));
    mbedtls_platform_zeroize(user_key, sizeof(user_key));
    return valid;
}

typedef struct {
    const char *resource;
    const char *file_type;
    const char *records_key;
    bool (*validate_record)(const json_t *record);
} felica_auth_key_file_t;

static const felica_auth_key_file_t FELICA_AUTH_NODE_KEY_FILE = {
    "felica/node_keys", "felicanodekeys", "keys", felica_auth_validate_node_record
};

static const felica_auth_key_file_t FELICA_AUTH_GROUP_USER_KEY_FILE = {
    "felica/group_user_keys", "felicagroupuserkeys", "keysets", felica_auth_validate_group_user_record
};

static json_t *felica_auth_load_key_file(const felica_auth_key_file_t *spec, bool verbose) {
    char *path = NULL;
    if (searchFile(&path, RESOURCES_SUBDIR, spec->resource, ".json", true) != PM3_SUCCESS) {
        if (verbose) PrintAndLogEx(INFO, "[auth] `%s.json` not found on any search path", spec->resource);
        return NULL;
    }
    if (verbose) PrintAndLogEx(INFO, "[auth] loading `%s`", path);

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to parse `%s` line %d: %s", path, error.line, error.text);
        free(path);
        return NULL;
    }

    json_t *file_type = json_object_get_ci(root, "file_type");
    json_t *version = json_object_get_ci(root, "version");
    json_t *records = json_object_get_ci(root, spec->records_key);

    if (json_is_string(file_type) == false ||
            strcasecmp(json_string_value(file_type), spec->file_type) != 0 ||
            json_is_integer(version) == false || json_integer_value(version) != FELICA_AUTH_KEY_FILE_VERSION ||
            json_is_array(records) == false) {
        PrintAndLogEx(WARNING, "Invalid FeliCa authentication key file `%s` ( bad header )", path);
        json_decref(root);
        free(path);
        return NULL;
    }

    const size_t original_count = json_array_size(records);
    for (size_t i = original_count; i-- > 0;) {
        if (spec->validate_record(json_array_get(records, i)) == false) {
            PrintAndLogEx(WARNING, "Skipping invalid record #%zu in `%s`", i, path);
            json_array_remove(records, i);
        }
    }

    if (verbose) PrintAndLogEx(INFO, "[auth]   loaded %zu of %zu `%s` record(s)", json_array_size(records), original_count, spec->records_key);
    free(path);
    return root;
}

static void felica_auth_key_store_load(felica_auth_key_store_t *store, bool verbose) {
    if (store == NULL) {
        return;
    }

    memset(store, 0, sizeof(*store));
    store->node_root = felica_auth_load_key_file(&FELICA_AUTH_NODE_KEY_FILE, verbose);
    store->group_user_root = felica_auth_load_key_file(&FELICA_AUTH_GROUP_USER_KEY_FILE, verbose);
}

static void felica_auth_key_store_free(felica_auth_key_store_t *store) {
    if (store == NULL) {
        return;
    }
    json_decref(store->node_root);
    json_decref(store->group_user_root);
    memset(store, 0, sizeof(*store));
}

static bool felica_auth_record_matches_system(const json_t *record, uint16_t system_code) {
    uint16_t record_system = 0;
    return json_is_object(record) &&
           felica_code_from_hex(json_string_value(json_object_get_ci(record, "system")), &record_system) &&
           record_system == system_code;
}

static void felica_auth_add_unique_code(uint16_t *codes, size_t *count, uint16_t code) {
    for (size_t i = 0; i < *count; i++) {
        if (codes[i] == code) {
            return;
        }
    }
    if (*count < FELICA_AUTH_MAX_NODES) {
        codes[(*count)++] = code;
    }
}

static void felica_auth_collect_codes(const felica_auth_key_store_t *store, uint16_t system_code,
                                      uint16_t *codes, size_t *count) {
    *count = 0;

    size_t index = 0;
    json_t *record = NULL;
    json_t *keys = json_object_get_ci(store->node_root, FELICA_AUTH_NODE_KEY_FILE.records_key);
    json_array_foreach(keys, index, record) {
        if (felica_auth_record_matches_system(record, system_code) == false) {
            continue;
        }
        uint16_t code = 0;
        felica_code_from_hex(json_string_value(json_object_get_ci(record, "node")), &code);
        felica_auth_add_unique_code(codes, count, code);
    }

    json_t *keysets = json_object_get_ci(store->group_user_root, FELICA_AUTH_GROUP_USER_KEY_FILE.records_key);
    json_array_foreach(keysets, index, record) {
        if (felica_auth_record_matches_system(record, system_code) == false) {
            continue;
        }
        const char *code_hex = NULL;
        json_t *version_json = NULL;
        json_object_foreach(json_object_get_ci(record, "versions"), code_hex, version_json) {
            uint16_t code = 0;
            if (felica_code_from_hex(code_hex, &code)) {
                felica_auth_add_unique_code(codes, count, code);
            }
        }
    }
}

static int felica_collect_key_versions_v2(uint8_t flags, const uint8_t *idm,
                                          const uint16_t *codes_be, size_t code_count,
                                          felica_node_t *versions, uint32_t retries) {
    bool encryption_identifier_set = false;
    uint8_t encryption_identifier = 0;

    for (size_t processed = 0; processed < code_count;) {
        const size_t batch_count = MIN(FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE, code_count - processed);
        uint16_t batch_codes_le[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
        for (size_t i = 0; i < batch_count; i++) {
            batch_codes_le[i] = BSWAP_16(codes_be[processed + i]);
        }

        felica_request_service_v2_key_versions_t response;
        int result = felica_request_service_v2_key_versions(flags, idm, batch_codes_le, batch_count,
                                                            retries, &response);
        if (result != PM3_SUCCESS || felica_encryption_identifier_get_info(response.encryption_identifier) == NULL) {
            return PM3_ERFTRANS;
        }
        if (encryption_identifier_set && encryption_identifier != response.encryption_identifier) {
            return PM3_ESOFT;
        }
        encryption_identifier_set = true;
        encryption_identifier = response.encryption_identifier;

        for (size_t i = 0; i < batch_count; i++) {
            felica_node_t *entry = &versions[processed + i];
            entry->code_be = codes_be[processed + i];
            entry->des_key_version.has_value = response.has_des_key_versions && response.des_key_versions_le[i] != 0xFFFFU;
            entry->des_key_version.value = response.des_key_versions_le[i];
            entry->aes_key_version.has_value = response.has_aes_key_versions && response.aes_key_versions_le[i] != 0xFFFFU;
            entry->aes_key_version.value = response.aes_key_versions_le[i];
        }
        processed += batch_count;
    }
    return PM3_SUCCESS;
}

static int felica_collect_key_versions_v1(uint8_t flags, const uint8_t *idm,
                                          const uint16_t *codes_be, size_t code_count,
                                          felica_node_t *versions) {
    for (size_t processed = 0; processed < code_count;) {
        const size_t batch_count = MIN(FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE, code_count - processed);
        uint16_t batch_codes_le[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
        uint16_t key_versions[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
        for (size_t i = 0; i < batch_count; i++) {
            batch_codes_le[i] = BSWAP_16(codes_be[processed + i]);
        }

        size_t returned_nodes = 0;
        int result = felica_request_service_key_versions(flags, idm, batch_codes_le, batch_count,
                                                         FELICA_OPTIONAL_CMD_RETRIES, key_versions, &returned_nodes);
        if (result != PM3_SUCCESS || returned_nodes != batch_count) {
            return PM3_ERFTRANS;
        }

        for (size_t i = 0; i < batch_count; i++) {
            felica_node_t *entry = &versions[processed + i];
            entry->code_be = codes_be[processed + i];
            // RequestService V1 reports one key version and does not distinguish ciphers.
            entry->des_key_version.has_value = key_versions[i] != 0xFFFFU;
            entry->des_key_version.value = key_versions[i];
            entry->aes_key_version.has_value = false;
        }
        processed += batch_count;
    }
    return PM3_SUCCESS;
}

// A node is present on the card if either cipher reports a valid key version.
static bool felica_node_present(const felica_node_t *node) {
    return node->des_key_version.has_value || node->aes_key_version.has_value;
}

static const felica_node_t *felica_find_node(const felica_node_t *nodes, size_t node_count, uint16_t code_be) {
    for (size_t i = 0; i < node_count; i++) {
        if (nodes[i].code_be == code_be) {
            return &nodes[i];
        }
    }
    return NULL;
}

static int felica_collect_key_versions(uint8_t flags, const uint8_t *idm,
                                       const uint16_t *codes_be, size_t code_count,
                                       felica_node_t *versions_out,
                                       felica_card_capabilities_t *caps) {
    const felica_capability_state_t v2_state = (caps != NULL) ? caps->supports_request_service_v2 : FELICA_CAP_UNKNOWN;
    int result = PM3_ERFTRANS;
    if (v2_state != FELICA_CAP_UNSUPPORTED) {
        result = felica_collect_key_versions_v2(flags, idm, codes_be, code_count, versions_out,
                                                felica_capability_attempts(v2_state) - 1U);
        if (caps != NULL && caps->supports_request_service_v2 == FELICA_CAP_UNKNOWN) {
            caps->supports_request_service_v2 =
                (result == PM3_SUCCESS) ? FELICA_CAP_SUPPORTED : FELICA_CAP_UNSUPPORTED;
        }
    }
    if (result != PM3_SUCCESS) {
        memset(versions_out, 0, code_count * sizeof(*versions_out));
        result = felica_collect_key_versions_v1(flags, idm, codes_be, code_count, versions_out);
    }
    return result;
}

static void felica_auth_des3_encrypt(const uint8_t first_key[8], const uint8_t second_key[8],
                                     const uint8_t input[8], uint8_t output[8]) {
    uint8_t key[16] = {0};
    memcpy(key, first_key, 8);
    memcpy(key + 8, second_key, 8);
    des3_encrypt(output, input, key, 2);
    mbedtls_platform_zeroize(key, sizeof(key));
}

static void felica_auth_des3_decrypt(const uint8_t first_key[8], const uint8_t second_key[8],
                                     const uint8_t input[8], uint8_t output[8]) {
    uint8_t key[16] = {0};
    memcpy(key, first_key, 8);
    memcpy(key + 8, second_key, 8);
    des3_decrypt(output, input, key, 2);
    mbedtls_platform_zeroize(key, sizeof(key));
}

static int felica_auth_send_authentication1(uint8_t flags, const uint8_t idm[8],
                                            const uint16_t *areas_be, size_t area_count,
                                            const uint16_t *nodes_be, size_t node_count,
                                            const uint8_t challenge1a[8], felica_auth1_response_t *response) {
    if (idm == NULL || areas_be == NULL || nodes_be == NULL || challenge1a == NULL || response == NULL ||
            area_count == 0 || node_count == 0 || area_count + node_count > FELICA_AUTH_MAX_CODES) {
        return PM3_EINVARG;
    }

    uint8_t frame[1 + 1 + 8 + 1 + (FELICA_AUTH_MAX_CODES * 2U) + 1 + 8] = {0};
    size_t offset = 0;
    const size_t frame_length = 1U + 1U + 8U + 1U + (area_count * 2U) + 1U + (node_count * 2U) + 8U;
    frame[offset++] = (uint8_t)frame_length;
    frame[offset++] = FELICA_AUTHENTICATION1_REQ;
    memcpy(frame + offset, idm, 8);
    offset += 8;
    frame[offset++] = (uint8_t)area_count;
    for (size_t i = 0; i < area_count; i++) {
        frame[offset++] = (uint8_t)(areas_be[i] >> 8);
        frame[offset++] = (uint8_t)areas_be[i];
    }
    frame[offset++] = (uint8_t)node_count;
    for (size_t i = 0; i < node_count; i++) {
        frame[offset++] = (uint8_t)(nodes_be[i] >> 8);
        frame[offset++] = (uint8_t)nodes_be[i];
    }
    memcpy(frame + offset, challenge1a, 8);

    PacketResponseNG packet;
    int result = send_felica_payload_with_retries(flags, (uint16_t)frame_length, frame, false,
                                                  FELICA_AUTHENTICATION1_RES,
                                                  FELICA_DEFAULT_TIMEOUT_MS, 2U, 0, false,
                                                  &packet, "authentication1");
    mbedtls_platform_zeroize(frame, sizeof(frame));
    if (result != PM3_SUCCESS || packet.length < sizeof(*response)) {
        return PM3_ERFTRANS;
    }

    memcpy(response, packet.data.asBytes, sizeof(*response));
    if (memcmp(response->frame_response.IDm, idm, 8) != 0) {
        mbedtls_platform_zeroize(response, sizeof(*response));
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static int felica_auth_send_authentication2_once(uint8_t flags, const uint8_t idm[8],
                                                 const uint8_t challenge2b[8], uint8_t ciphertext[32]) {
    uint8_t frame[18] = {0};
    frame[0] = sizeof(frame);
    frame[1] = FELICA_AUTHENTICATION2_REQ;
    memcpy(frame + 2, idm, 8);
    memcpy(frame + 10, challenge2b, 8);

    PacketResponseNG packet;
    int result = send_felica_payload_with_retries(flags, sizeof(frame), frame, false,
                                                  FELICA_AUTHENTICATION2_RES,
                                                  FELICA_DEFAULT_TIMEOUT_MS, 2U, 0, false,
                                                  &packet, "authentication2");
    mbedtls_platform_zeroize(frame, sizeof(frame));
    const size_t ciphertext_offset = sizeof(felica_frame_response_noidm_t);
    if (result != PM3_SUCCESS || packet.length < ciphertext_offset + FELICA_AUTH2_CIPHERTEXT_LEN) {
        return PM3_ERFTRANS;
    }

    memcpy(ciphertext, packet.data.asBytes + ciphertext_offset, FELICA_AUTH2_CIPHERTEXT_LEN);
    return PM3_SUCCESS;
}

static bool felica_auth_validate_authentication2(const uint8_t ciphertext[32], const uint8_t session_key[8],
                                                 const uint8_t expected_transaction_id[6],
                                                 uint8_t idi[8], uint8_t pmi[8], uint16_t *tn) {
    uint8_t plaintext[FELICA_AUTH2_CIPHERTEXT_LEN] = {0};
    uint8_t iv[8] = {0};
    mbedtls_des_context context;
    mbedtls_des_init(&context);
    bool valid = false;

    if (mbedtls_des_setkey_dec(&context, session_key) != 0 ||
            mbedtls_des_crypt_cbc(&context, MBEDTLS_DES_DECRYPT, sizeof(plaintext), iv, ciphertext, plaintext) != 0) {
        goto cleanup;
    }

    uint8_t current[8] = {0};
    memcpy(current, plaintext + 24, sizeof(current));
    for (int offset = 16; offset >= 0; offset -= 8) {
        uint8_t next[8] = {0};
        des_decrypt(next, current, plaintext + offset);
        memcpy(current, next, sizeof(current));
        mbedtls_platform_zeroize(next, sizeof(next));
    }

    uint8_t expected_mac_state[8] = {0};
    expected_mac_state[0] = (uint8_t)(sizeof(plaintext) + 2U);
    expected_mac_state[1] = FELICA_AUTHENTICATION2_RES;
    valid = memcmp(current, expected_mac_state, sizeof(current)) == 0 &&
            memcmp(plaintext + 2, expected_transaction_id, 6) == 0;
    if (valid) {
        memcpy(idi, plaintext + 8, 8);
        memcpy(pmi, plaintext + 16, 8);
        if (tn) {
            *tn = (uint16_t)(plaintext[0] | (plaintext[1] << 8));
        }
    }

    mbedtls_platform_zeroize(current, sizeof(current));
    mbedtls_platform_zeroize(expected_mac_state, sizeof(expected_mac_state));

cleanup:
    mbedtls_des_free(&context);
    mbedtls_platform_zeroize(iv, sizeof(iv));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    return valid;
}

static felica_auth_candidate_result_t felica_auth_try_candidate(uint8_t flags, const uint8_t idm[8],
        const uint16_t *areas_be, size_t area_count,
        const uint16_t *nodes_be, size_t node_count,
        const uint8_t group_key[8], const uint8_t user_key[8],
        uint8_t idi[8], uint8_t pmi[8], felica_des_session_t *session, bool verbose) {
    uint8_t random1[8] = {0};
    uint8_t l[8] = {0};
    uint8_t alpha[8] = {0};
    uint8_t beta[8] = {0};
    uint8_t challenge1a[8] = {0};
    uint8_t expected_challenge1b[8] = {0};
    uint8_t random2[8] = {0};
    uint8_t challenge2b[8] = {0};
    uint8_t ciphertext[32] = {0};
    felica_auth1_response_t auth1_response = {0};
    felica_auth_candidate_result_t result = FELICA_AUTH_CREDENTIAL_MISS;

    if (pcrypto_rng_fill_oneshot(random1, sizeof(random1), "hf_felica_info_auth") != PM3_SUCCESS) {
        result = FELICA_AUTH_HARD_FAILURE;
        goto cleanup;
    }

    for (size_t i = 0; i < sizeof(l); i++) {
        l[i] = group_key[i] ^ idm[i];
    }
    des_encrypt(alpha, user_key, l);
    des_encrypt(beta, l, alpha);
    felica_auth_des3_encrypt(alpha, l, random1, challenge1a);

    if (felica_auth_send_authentication1(flags, idm, areas_be, area_count, nodes_be, node_count,
                                         challenge1a, &auth1_response) != PM3_SUCCESS) {
        if (verbose) PrintAndLogEx(INFO, "[auth]     auth1: no/!bad response from card ( card may have rejected the scope )");
        goto cleanup;
    }

    felica_auth_des3_encrypt(l, beta, random1, expected_challenge1b);
    if (memcmp(expected_challenge1b, auth1_response.m2c, 8) != 0) {
        if (verbose) PrintAndLogEx(INFO, "[auth]     auth1: challenge1B mismatch -> wrong credential, trying next");
        goto cleanup;
    }
    if (verbose) PrintAndLogEx(INFO, "[auth]     auth1: " _GREEN_("challenge1B OK") ", credential is correct");

    felica_auth_des3_decrypt(l, beta, auth1_response.m3c, random2);
    felica_auth_des3_encrypt(alpha, l, random2, challenge2b);

    for (size_t validation_attempt = 0; validation_attempt < 2U; validation_attempt++) {
        mbedtls_platform_zeroize(ciphertext, sizeof(ciphertext));
        if (felica_auth_send_authentication2_once(flags, idm, challenge2b, ciphertext) != PM3_SUCCESS) {
            if (verbose) PrintAndLogEx(INFO, "[auth]     auth2: no response ( attempt %zu )", validation_attempt + 1);
            result = FELICA_AUTH_HARD_FAILURE;
            goto cleanup;
        }
        uint16_t tn = 0;
        if (felica_auth_validate_authentication2(ciphertext, random2, random1 + 2, idi, pmi, &tn)) {
            if (verbose) PrintAndLogEx(INFO, "[auth]     auth2: " _GREEN_("SUCCESS"));
            if (session) {
                memcpy(session->idm, idm, sizeof(session->idm));
                memcpy(session->key, random2, sizeof(session->key));
                memcpy(session->tid, random1 + 2, sizeof(session->tid));
                session->tn = tn;
            }
            result = FELICA_AUTH_SUCCESS;
            goto cleanup;
        }
        if (verbose) PrintAndLogEx(INFO, "[auth]     auth2: MAC/transaction-id validation failed ( attempt %zu )", validation_attempt + 1);
    }
    result = FELICA_AUTH_HARD_FAILURE;

cleanup:
    mbedtls_platform_zeroize(random1, sizeof(random1));
    mbedtls_platform_zeroize(l, sizeof(l));
    mbedtls_platform_zeroize(alpha, sizeof(alpha));
    mbedtls_platform_zeroize(beta, sizeof(beta));
    mbedtls_platform_zeroize(challenge1a, sizeof(challenge1a));
    mbedtls_platform_zeroize(expected_challenge1b, sizeof(expected_challenge1b));
    mbedtls_platform_zeroize(random2, sizeof(random2));
    mbedtls_platform_zeroize(challenge2b, sizeof(challenge2b));
    mbedtls_platform_zeroize(ciphertext, sizeof(ciphertext));
    mbedtls_platform_zeroize(&auth1_response, sizeof(auth1_response));
    return result;
}


// MAC chain from [LEN, code, 0..], each plaintext block keys the next DES step
static void felica_des_mac(uint8_t len, uint8_t code, const uint8_t *plain, size_t plain_len, uint8_t mac[8]) {
    uint8_t m[8] = {len, code, 0, 0, 0, 0, 0, 0};
    for (size_t i = 0; i + 8 <= plain_len; i += 8) {
        uint8_t next[8] = {0};
        des_encrypt(next, m, plain + i);
        memcpy(m, next, sizeof(m));
        mbedtls_platform_zeroize(next, sizeof(next));
    }
    memcpy(mac, m, sizeof(m));
    mbedtls_platform_zeroize(m, sizeof(m));
}

// frame = LEN code E_R2( TN TID payload pad MAC ), uses TN + 1
static int felica_des_sm_wrap(felica_des_session_t *s, uint8_t code, const uint8_t *payload, size_t payload_len,
                              uint8_t *frame, size_t frame_size, size_t *frame_len) {
    size_t body_len = 8 + payload_len;
    if (body_len % 8) {
        body_len += 8 - (body_len % 8);
    }

    const size_t total = body_len + 8;
    if (2 + total > 0xFF || 2 + total > frame_size) {
        return PM3_EINVARG;
    }

    uint8_t plain[0x100] = {0};
    const uint16_t tn = (uint16_t)(s->tn + 1);
    plain[0] = (uint8_t)tn;
    plain[1] = (uint8_t)(tn >> 8);
    memcpy(plain + 2, s->tid, sizeof(s->tid));
    memcpy(plain + 8, payload, payload_len);
    const uint8_t pad = (uint8_t)(body_len - 8 - payload_len);
    memset(plain + 8 + payload_len, pad, pad);
    felica_des_mac((uint8_t)(2 + total), code, plain, body_len, plain + body_len);

    uint8_t iv[8] = {0};
    mbedtls_des_context context;
    mbedtls_des_init(&context);
    int res = PM3_SUCCESS;
    if (mbedtls_des_setkey_enc(&context, s->key) != 0 ||
            mbedtls_des_crypt_cbc(&context, MBEDTLS_DES_ENCRYPT, total, iv, plain, frame + 2) != 0) {
        res = PM3_ESOFT;
    }
    mbedtls_des_free(&context);
    mbedtls_platform_zeroize(plain, sizeof(plain));

    if (res == PM3_SUCCESS) {
        frame[0] = (uint8_t)(2 + total);
        frame[1] = code;
        *frame_len = 2 + total;
        s->tn = tn;
    }
    return res;
}

// frame = LEN code ciphertext. out gets the data after TN TID, pad included
static int felica_des_sm_unwrap(felica_des_session_t *s, uint8_t code, const uint8_t *frame, size_t frame_len,
                                uint8_t *out, size_t out_size, size_t *out_len) {
    if (frame_len < 2 || frame[0] > frame_len || frame[1] != code) {
        return PM3_ESOFT;
    }

    if (frame[0] < 18) {
        return PM3_ESOFT;
    }

    const size_t ct_len = frame[0] - 2U;
    if ((ct_len % 8) || ct_len - 16 > out_size) {
        return PM3_ESOFT;
    }

    uint8_t plain[0x100] = {0};
    uint8_t mac[8] = {0};
    uint8_t iv[8] = {0};
    mbedtls_des_context context;
    mbedtls_des_init(&context);
    int res = PM3_SUCCESS;
    if (mbedtls_des_setkey_dec(&context, s->key) != 0 ||
            mbedtls_des_crypt_cbc(&context, MBEDTLS_DES_DECRYPT, ct_len, iv, frame + 2, plain) != 0) {
        res = PM3_ESOFT;
        goto out;
    }

    felica_des_mac(frame[0], code, plain, ct_len - 8, mac);
    const uint16_t tn = (uint16_t)(plain[0] | (plain[1] << 8));
    if (memcmp(mac, plain + ct_len - 8, sizeof(mac)) != 0 ||
            memcmp(plain + 2, s->tid, sizeof(s->tid)) != 0 || tn <= s->tn) {
        res = PM3_ESOFT;
        goto out;
    }

    s->tn = tn;
    memcpy(out, plain + 8, ct_len - 16);
    *out_len = ct_len - 16;

out:
    mbedtls_des_free(&context);
    mbedtls_platform_zeroize(plain, sizeof(plain));
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return res;
}

static felica_des_session_t felica_des_session;

static void felica_des_session_end(bool drop_field) {
    mbedtls_platform_zeroize(&felica_des_session, sizeof(felica_des_session));
    if (drop_field) {
        DropField();
    }
}

// sends a session frame, a field left on by the previous step is required
static int felica_des_session_send(uint8_t *frame, uint16_t frame_len, uint8_t expected, bool keep, bool verbose,
                                   PacketResponseNG *resp, const char *name) {
    uint8_t flags = FELICA_APPEND_CRC | FELICA_RAW;
    if (keep) {
        flags |= FELICA_NO_DISCONNECT;
    }

    if (send_felica_payload_with_retries(flags, frame_len, frame, verbose, expected,
                                         FELICA_DEFAULT_TIMEOUT_MS, 0, 0, true, resp, name) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No valid %s response", name);
        felica_des_session_end(true);
        return PM3_ERFTRANS;
    }

    felica_des_session.field_kept = keep;
    if (keep == false) {
        felica_des_session.auth1_ok = false;
        felica_des_session.auth2_ok = false;
    }
    return PM3_SUCCESS;
}

static bool felica_des_session_ready(bool need_auth2) {
    if (felica_des_session.auth1_ok == false || felica_des_session.field_kept == false) {
        PrintAndLogEx(WARNING, "No DES session. Run `" _YELLOW_("hf felica auth1") "` with keys and " _YELLOW_("-k") " first");
        return false;
    }

    if (need_auth2 && felica_des_session.auth2_ok == false) {
        PrintAndLogEx(WARNING, "Mutual authentication not complete. Run `" _YELLOW_("hf felica auth2 -k") "` first");
        return false;
    }
    return true;
}

// sends Read / Write in the DES session, out gets the plaintext after TN TID
static int felica_des_secure_exchange(uint8_t code, const uint8_t *plain, size_t plain_len, bool keep, bool verbose,
                                      uint8_t *out, size_t out_size, size_t *out_len, const char *name) {
    felica_des_session_t *s = &felica_des_session;
    uint8_t frame[0x100] = {0};
    size_t frame_len = 0;
    if (felica_des_sm_wrap(s, code, plain, plain_len, frame, sizeof(frame), &frame_len) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Payload too long");
        return PM3_EINVARG;
    }

    PacketResponseNG resp;
    int res = felica_des_session_send(frame, (uint16_t)frame_len, code + 1, keep, verbose, &resp, name);
    mbedtls_platform_zeroize(frame, sizeof(frame));
    if (res != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    // skip the two sync bytes
    if (resp.length < 2 ||
            felica_des_sm_unwrap(s, code + 1, resp.data.asBytes + 2, resp.length - 2, out, out_size, out_len) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Response MAC, transaction id or number mismatch");
        felica_des_session_end(true);
        return PM3_ESOFT;
    }

    if (keep == false) {
        felica_des_session_end(false);
    }
    return PM3_SUCCESS;
}

static void felica_auth_collect_matching_node_keys(const felica_auth_key_store_t *store, uint16_t system_code,
                                                   const felica_node_t *versions, size_t version_count,
                                                   felica_auth_node_key_t *keys, size_t *key_count_out) {
    size_t key_count = 0;

    json_t *records = json_object_get_ci(store->node_root, FELICA_AUTH_NODE_KEY_FILE.records_key);
    size_t index = 0;
    json_t *record = NULL;
    json_array_foreach(records, index, record) {
        if (felica_auth_record_matches_system(record, system_code) == false || key_count >= FELICA_AUTH_MAX_NODES) {
            continue;
        }

        uint16_t code = 0;
        uint16_t wanted_version = 0;
        felica_code_from_hex(json_string_value(json_object_get_ci(record, "node")), &code);
        felica_auth_parse_key_version(json_object_get_ci(record, "version"), &wanted_version);
        const felica_node_t *card_node = felica_find_node(versions, version_count, code);
        if (card_node == NULL || card_node->des_key_version.has_value == false ||
                card_node->des_key_version.value != wanted_version) {
            continue;
        }

        keys[key_count].code_be = code;
        json_string_hex(json_object_get_ci(record, "key"), keys[key_count].key, sizeof(keys[key_count].key));
        key_count++;
    }

    *key_count_out = key_count;
}

static felica_auth_candidate_result_t felica_auth_try_node_pair(uint8_t flags, const uint8_t idm[8],
        const felica_auth_node_key_t *keys, size_t key_count,
        uint16_t left_code, uint16_t right_code,
        bool *attempted, uint8_t idi[8], uint8_t pmi[8], bool verbose) {
    const uint16_t areas[] = {left_code};
    const uint16_t nodes[] = {right_code};

    for (size_t system_index = 0; system_index < key_count; system_index++) {
        if (keys[system_index].code_be != FELICA_AUTH_SYSTEM_NODE_BE) {
            continue;
        }
        for (size_t left_index = 0; left_index < key_count; left_index++) {
            if (keys[left_index].code_be != left_code) {
                continue;
            }
            for (size_t right_index = 0; right_index < key_count; right_index++) {
                if (keys[right_index].code_be != right_code ||
                        (left_code == right_code && left_index != right_index)) {
                    continue;
                }

                uint8_t group_key[8] = {0};
                uint8_t user_key[8] = {0};
                des_encrypt(group_key, keys[system_index].key, keys[left_index].key);
                des_encrypt(user_key, group_key, keys[right_index].key);
                if (verbose) PrintAndLogEx(INFO, "[auth]   ATTEMPTING node-derived auth, scope %04X / %04X", left_code, right_code);
                *attempted = true;
                const felica_auth_candidate_result_t result =
                    felica_auth_try_candidate(flags, idm, areas, ARRAYLEN(areas), nodes, ARRAYLEN(nodes),
                                              group_key, user_key, idi, pmi, NULL, verbose);
                mbedtls_platform_zeroize(group_key, sizeof(group_key));
                mbedtls_platform_zeroize(user_key, sizeof(user_key));
                if (result != FELICA_AUTH_CREDENTIAL_MISS) {
                    return result;
                }
            }
        }
    }
    return FELICA_AUTH_CREDENTIAL_MISS;
}

static felica_auth_candidate_result_t felica_auth_try_node_keys(uint8_t flags, const uint8_t idm[8],
        const felica_auth_node_key_t *keys, size_t key_count,
        bool *attempted, uint8_t idi[8], uint8_t pmi[8], bool verbose) {
    bool has_system_key = false;
    uint16_t areas[FELICA_AUTH_MAX_NODES];
    size_t area_count = 0;

    for (size_t i = 0; i < key_count; i++) {
        if (keys[i].code_be == FELICA_AUTH_SYSTEM_NODE_BE) {
            has_system_key = true;
        } else if (felica_node_type_from_code(BSWAP_16(keys[i].code_be)) == FELICA_NODE_TYPE_AREA) {
            felica_auth_add_unique_code(areas, &area_count, keys[i].code_be);
        }
    }

    if (has_system_key == false || area_count == 0) {
        return FELICA_AUTH_CREDENTIAL_MISS;
    }
    bool has_root = false;
    for (size_t i = 0; i < area_count; i++) {
        if (areas[i] == FELICA_AUTH_ROOT_AREA_BE) {
            has_root = true;
            break;
        }
    }

    felica_auth_candidate_result_t result = FELICA_AUTH_CREDENTIAL_MISS;
    if (has_root) {
        result = felica_auth_try_node_pair(flags, idm, keys, key_count,
                                           FELICA_AUTH_ROOT_AREA_BE, FELICA_AUTH_ROOT_AREA_BE,
                                           attempted, idi, pmi, verbose);
        for (size_t i = 0; i < area_count && result == FELICA_AUTH_CREDENTIAL_MISS; i++) {
            if (areas[i] != FELICA_AUTH_ROOT_AREA_BE) {
                result = felica_auth_try_node_pair(flags, idm, keys, key_count,
                                                   FELICA_AUTH_ROOT_AREA_BE, areas[i], attempted, idi, pmi, verbose);
            }
        }
    }

    for (size_t i = 0; i < area_count && result == FELICA_AUTH_CREDENTIAL_MISS; i++) {
        if (areas[i] != FELICA_AUTH_ROOT_AREA_BE) {
            result = felica_auth_try_node_pair(flags, idm, keys, key_count,
                                               areas[i], areas[i], attempted, idi, pmi, verbose);
        }
    }
    return result;
}

static bool felica_auth_group_versions_match(const json_t *versions_json,
                                             const felica_node_t *versions, size_t version_count, bool verbose) {
    const char *code_hex = NULL;
    json_t *wanted_version_json = NULL;
    json_object_foreach((json_t *)versions_json, code_hex, wanted_version_json) {
        uint16_t code = 0;
        uint16_t wanted_version = 0;
        if (felica_code_from_hex(code_hex, &code) == false ||
                felica_auth_parse_key_version(wanted_version_json, &wanted_version) == false) {
            if (verbose) PrintAndLogEx(INFO, "[auth]     versions entry `%s` unparsable ( code must be 4 hex chars, version a number )",
                                           code_hex ? code_hex : "( null )");
            return false;
        }
        const felica_node_t *card_node = felica_find_node(versions, version_count, code);
        if (card_node == NULL) {
            if (verbose) PrintAndLogEx(INFO, "[auth]     node %04X: card never queried this node", code);
            return false;
        }
        if (card_node->des_key_version.has_value == false) {
            if (verbose) PrintAndLogEx(INFO, "[auth]     node %04X: no DES key version on card", code);
            return false;
        }
        if (card_node->des_key_version.value != wanted_version) {
            if (verbose) PrintAndLogEx(INFO, "[auth]     node %04X: version mismatch, file %u vs card %u",
                                           code, wanted_version, card_node->des_key_version.value);
            return false;
        }
    }
    return true;
}

static bool felica_auth_json_code_array_contains(const json_t *array, uint16_t wanted_code) {
    size_t index = 0;
    json_t *value = NULL;
    json_array_foreach((json_t *)array, index, value) {
        uint16_t code = 0;
        if (felica_code_from_hex(json_string_value(value), &code) && code == wanted_code) {
            return true;
        }
    }
    return false;
}

static felica_auth_candidate_result_t felica_auth_try_group_user_keys(const felica_auth_key_store_t *store,
        uint8_t flags, uint16_t system_code,
        const uint8_t idm[8],
        const felica_node_t *versions,
        size_t version_count, bool *attempted,
        uint8_t idi[8], uint8_t pmi[8], bool verbose) {
    json_t *keysets = json_object_get_ci(store->group_user_root, FELICA_AUTH_GROUP_USER_KEY_FILE.records_key);
    for (int root_preference = 1; root_preference >= 0; root_preference--) {
        size_t index = 0;
        json_t *record = NULL;
        json_array_foreach(keysets, index, record) {
            if (felica_auth_record_matches_system(record, system_code) == false) {
                if (verbose) PrintAndLogEx(INFO, "[auth]   keyset #%zu: different system, skipped", index);
                continue;
            }
            json_t *areas_json = json_object_get_ci(record, "areas");
            const bool contains_root = felica_auth_json_code_array_contains(areas_json, FELICA_AUTH_ROOT_AREA_BE);
            if (contains_root != (root_preference != 0)) {
                continue;
            }
            if (verbose) PrintAndLogEx(INFO, "[auth]   keyset #%zu ( %s root ): checking versions",
                                           index, contains_root ? "contains" : "no");
            json_t *versions_json = json_object_get_ci(record, "versions");
            if (felica_auth_group_versions_match(versions_json, versions, version_count, verbose) == false) {
                if (verbose) PrintAndLogEx(INFO, "[auth]   keyset #%zu: version check FAILED, skipped", index);
                continue;
            }

            uint16_t areas[FELICA_AUTH_MAX_CODES] = {0};
            uint16_t nodes[FELICA_AUTH_MAX_CODES] = {0};
            size_t area_count = 0;
            size_t node_count = 0;
            uint8_t group_key[8] = {0};
            uint8_t user_key[8] = {0};
            if (felica_auth_parse_code_array(areas_json, areas, ARRAYLEN(areas), &area_count) == false ||
                    felica_auth_parse_code_array(json_object_get_ci(record, "nodes"), nodes, ARRAYLEN(nodes), &node_count) == false ||
                    json_string_hex(json_object_get_ci(record, "group_key"), group_key, sizeof(group_key)) == false ||
                    json_string_hex(json_object_get_ci(record, "user_key"), user_key, sizeof(user_key)) == false) {
                if (verbose) PrintAndLogEx(INFO, "[auth]   keyset #%zu: areas/nodes/group_key/user_key unparsable, skipped", index);
                mbedtls_platform_zeroize(group_key, sizeof(group_key));
                mbedtls_platform_zeroize(user_key, sizeof(user_key));
                continue;
            }

            if (verbose) PrintAndLogEx(INFO, "[auth]   keyset #%zu: ATTEMPTING auth, %zu area(s) + %zu node(s)",
                                           index, area_count, node_count);
            *attempted = true;
            const felica_auth_candidate_result_t result =
                felica_auth_try_candidate(flags, idm, areas, area_count, nodes, node_count,
                                          group_key, user_key, idi, pmi, NULL, verbose);
            mbedtls_platform_zeroize(group_key, sizeof(group_key));
            mbedtls_platform_zeroize(user_key, sizeof(user_key));
            mbedtls_platform_zeroize(areas, sizeof(areas));
            mbedtls_platform_zeroize(nodes, sizeof(nodes));
            if (result != FELICA_AUTH_CREDENTIAL_MISS) {
                return result;
            }
        }
    }
    return FELICA_AUTH_CREDENTIAL_MISS;
}

static void felica_authenticate_system(const felica_auth_key_store_t *store, uint8_t flags,
                                       felica_discovered_system_t *system,
                                       const felica_node_t *versions, size_t version_count, bool verbose) {
    if (store == NULL || system == NULL || version_count == 0) {
        return;
    }

    felica_auth_node_key_t node_keys[FELICA_AUTH_MAX_NODES];
    size_t node_key_count = 0;
    felica_auth_collect_matching_node_keys(store, system->system_code, versions, version_count,
                                           node_keys, &node_key_count);

    bool attempted = false;
    felica_auth_candidate_result_t auth_result =
        felica_auth_try_node_keys(flags, system->idm, node_keys, node_key_count, &attempted,
                                  system->idi, system->pmi, verbose);
    if (auth_result == FELICA_AUTH_CREDENTIAL_MISS) {
        auth_result = felica_auth_try_group_user_keys(store, flags, system->system_code, system->idm,
                                                      versions, version_count, &attempted,
                                                      system->idi, system->pmi, verbose);
    }
    system->has_auth = (auth_result == FELICA_AUTH_SUCCESS);

    mbedtls_platform_zeroize(node_keys, sizeof(node_keys));

    if (attempted) {
        DropField();
        uint8_t recovery_idm[8] = {0};
        uint8_t recovery_pmm[8] = {0};
        (void)send_polling(flags, system->system_code, FELICA_POLLING_REQUEST_NO_DATA,
                           FELICA_POLLING_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES, false,
                           recovery_idm, recovery_pmm, NULL);
        mbedtls_platform_zeroize(recovery_idm, sizeof(recovery_idm));
        mbedtls_platform_zeroize(recovery_pmm, sizeof(recovery_pmm));
    }
}

static void felica_drop_connect_flag(uint8_t *flags) {
    if (flags) {
        *flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    }
}

static void felica_set_discovered_count(uint32_t *discovered_count, uint32_t count) {
    if (discovered_count) {
        *discovered_count = count;
    }
}

static void felica_set_stop_status(int *stop_status, int status) {
    if (stop_status) {
        *stop_status = status;
    }
}

static bool felica_discovery_aborted(int *stop_status) {
    if (kbd_enter_pressed()) {
        felica_set_stop_status(stop_status, PM3_EOPABORTED);
        return true;
    }
    return false;
}

static int felica_emit_discovered_node(const felica_discovered_node_t *node,
                                       felica_node_discovery_visitor_t visitor,
                                       void *ctx,
                                       uint32_t *discovered_count,
                                       int *stop_status) {
    int ret = visitor(node, ctx);
    if (ret != PM3_SUCCESS) {
        felica_set_stop_status(stop_status, ret);
        return ret;
    }

    if (discovered_count) {
        (*discovered_count)++;
    }

    return PM3_SUCCESS;
}

static const felica_node_discovery_method_info_t FELICA_NODE_DISCOVERY_METHODS[] = {
    {
        .method = FELICA_NODE_DISCOVERY_REQUEST_CODE_LIST,
        .cli_name = "request_code_list",
        .display_name = "RequestCodeList",
        .run = felica_discover_nodes_with_request_code_list
    },
    {
        .method = FELICA_NODE_DISCOVERY_SEARCH_SERVICE_CODE,
        .cli_name = "search_service_code",
        .display_name = "SearchServiceCode",
        .run = felica_discover_nodes_with_search_service_code
    },
    {
        .method = FELICA_NODE_DISCOVERY_REQUEST_SERVICE,
        .cli_name = "request_service",
        .display_name = "RequestService",
        .run = felica_discover_nodes_with_request_service
    },
    {
        .method = FELICA_NODE_DISCOVERY_READ_WITHOUT_ENCRYPTION,
        .cli_name = "read_without_encryption",
        .display_name = "ReadWithoutEncryption",
        .run = felica_discover_nodes_with_read_without_encryption
    },
};

static const felica_node_discovery_method_info_t *felica_get_node_discovery_method_info(felica_node_discovery_method_t method) {
    for (size_t i = 0; i < ARRAYLEN(FELICA_NODE_DISCOVERY_METHODS); i++) {
        if (FELICA_NODE_DISCOVERY_METHODS[i].method == method) {
            return &FELICA_NODE_DISCOVERY_METHODS[i];
        }
    }
    return NULL;
}

static const char *felica_node_discovery_method_display_name(felica_node_discovery_method_t method) {
    if (method == FELICA_NODE_DISCOVERY_NONE) {
        return "Auto";
    }
    const felica_node_discovery_method_info_t *info = felica_get_node_discovery_method_info(method);
    return info ? info->display_name : "Auto";
}

static void felica_print_node_discovery_method_used(felica_node_discovery_method_t method) {
    const char *name = felica_node_discovery_method_display_name(method);
    if (method == FELICA_NODE_DISCOVERY_REQUEST_CODE_LIST) {
        PrintAndLogEx(INFO, "Node discovery method used: " _GREEN_("%s"), name);
        return;
    }
    if (method == FELICA_NODE_DISCOVERY_REQUEST_SERVICE) {
        PrintAndLogEx(INFO, "Node discovery method used: " _YELLOW_("%s"), name);
        return;
    }
    if (method == FELICA_NODE_DISCOVERY_READ_WITHOUT_ENCRYPTION) {
        PrintAndLogEx(INFO, "Node discovery method used: " _RED_("%s"), name);
        return;
    }
    PrintAndLogEx(INFO, "Node discovery method used: %s", name);
}

static bool felica_discover_nodes_with_request_code_list(uint8_t *flags,
                                                         const uint8_t *idm,
                                                         uint32_t retry_count,
                                                         felica_node_discovery_visitor_t visitor,
                                                         void *ctx,
                                                         uint32_t *discovered_count,
                                                         int *stop_status) {

    uint8_t data[14] = {0};
    data[0] = sizeof(data);
    data[1] = FELICA_REQUEST_CODE_LIST_REQ;
    memcpy(data + 2, idm, 8);
    data[10] = 0x00;
    data[11] = 0x00;

    bool supported = false;
    uint32_t local_count = 0;

    for (uint16_t index = 1; index != 0; index++) {
        if (felica_discovery_aborted(stop_status)) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        data[12] = index & 0xFF;
        data[13] = (index >> 8) & 0xFF;

        PacketResponseNG resp;
        if (send_request_code_list(*flags, sizeof(data), data, false,
                                   FELICA_DEFAULT_TIMEOUT_MS, retry_count,
                                   supported ? FELICA_DISCOVERY_RETRY_BACKOFF_MS : 0, supported, &resp) != PM3_SUCCESS) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        if (supported == false) {
            supported = true;
            felica_print_node_discovery_method_used(FELICA_NODE_DISCOVERY_REQUEST_CODE_LIST);
        }
        felica_drop_connect_flag(flags);

        size_t offset = sizeof(felica_frame_response_t);
        if (resp.length < offset + 4) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        const uint8_t status_flag1 = resp.data.asBytes[offset++];
        const uint8_t status_flag2 = resp.data.asBytes[offset++];
        if (status_flag1 != 0x00 || status_flag2 != 0x00) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        const bool continue_flag = resp.data.asBytes[offset++] != 0x00;
        const uint8_t area_count = resp.data.asBytes[offset++];
        const size_t area_bytes = (size_t)area_count * 4U;

        if (resp.length < offset + area_bytes + 1U) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        felica_discovered_node_t batch_nodes[128];
        size_t batch_count = 0;

        for (uint8_t i = 0; i < area_count; i++) {
            felica_discovered_node_t node = {0};
            node.node_code_le = (uint16_t)resp.data.asBytes[offset] |
                                ((uint16_t)resp.data.asBytes[offset + 1] << 8);
            node.type = felica_node_type_from_code(node.node_code_le);
            node.has_end_code = (node.type == FELICA_NODE_TYPE_AREA);
            node.end_code_le = node.has_end_code
                               ? ((uint16_t)resp.data.asBytes[offset + 2] |
                                  ((uint16_t)resp.data.asBytes[offset + 3] << 8))
                               : 0;
            offset += 4;
            if (batch_count < ARRAYLEN(batch_nodes)) {
                batch_nodes[batch_count++] = node;
            }
        }

        const uint8_t service_count = resp.data.asBytes[offset++];
        const size_t service_bytes = (size_t)service_count * 2U;
        if (resp.length < offset + service_bytes) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        for (uint8_t i = 0; i < service_count; i++) {
            felica_discovered_node_t node = {0};
            node.node_code_le = (uint16_t)resp.data.asBytes[offset] |
                                ((uint16_t)resp.data.asBytes[offset + 1] << 8);
            node.type = felica_node_type_from_code(node.node_code_le);
            node.has_end_code = false;
            node.end_code_le = 0;
            offset += 2;
            if (batch_count < ARRAYLEN(batch_nodes)) {
                batch_nodes[batch_count++] = node;
            }
        }

        qsort(batch_nodes, batch_count, sizeof(batch_nodes[0]), felica_compare_discovered_nodes);
        for (size_t i = 0; i < batch_count; i++) {
            if (felica_emit_discovered_node(&batch_nodes[i], visitor, ctx, &local_count, stop_status) != PM3_SUCCESS) {
                felica_set_discovered_count(discovered_count, local_count);
                return false;
            }
        }

        if (continue_flag == false) {
            break;
        }
    }

    if (supported) {
        felica_discovered_node_t node = {0};
        node.type = FELICA_NODE_TYPE_SYSTEM;
        node.node_code_le = FELICA_SYSTEM_NODE;
        node.has_end_code = false;
        node.end_code_le = 0;
        /*
         * RequestCodeList does not report the system node explicitly, but any
         * target supporting node-list discovery has a system node. Treat it as
         * implicit and emit it last, matching SearchServiceCode ordering.
         */
        if (felica_emit_discovered_node(&node, visitor, ctx, &local_count, stop_status) != PM3_SUCCESS) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }
    }

    felica_set_discovered_count(discovered_count, local_count);

    return supported;
}

static bool felica_discover_nodes_with_search_service_code(uint8_t *flags,
                                                           const uint8_t *idm,
                                                           uint32_t retry_count,
                                                           felica_node_discovery_visitor_t visitor,
                                                           void *ctx,
                                                           uint32_t *discovered_count,
                                                           int *stop_status) {

    uint8_t data[12] = {0};
    data[0] = sizeof(data);
    data[1] = FELICA_SEARCH_SERVICE_CODE_REQ;
    memcpy(data + 2, idm, 8);

    bool supported = false;
    uint32_t local_count = 0;

    for (uint32_t cursor = 0; cursor <= 0xFFFFU; cursor++) {
        if (felica_discovery_aborted(stop_status)) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        data[10] = cursor & 0xFF;
        data[11] = (cursor >> 8) & 0xFF;

        felica_search_service_code_response_t resp;
        if (send_search_service_code(*flags, sizeof(data), data, false,
                                     FELICA_DEFAULT_TIMEOUT_MS, retry_count,
                                     supported ? FELICA_DISCOVERY_RETRY_BACKOFF_MS : 0,
                                     supported,
                                     &resp) != PM3_SUCCESS) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        if (supported == false) {
            supported = true;
            felica_print_node_discovery_method_used(FELICA_NODE_DISCOVERY_SEARCH_SERVICE_CODE);
        }
        felica_drop_connect_flag(flags);

        const uint8_t frame_len = resp.frame_response.length[0];
        if (frame_len != 0x0C && frame_len != 0x0E) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        const uint16_t node_code_le = (uint16_t)resp.payload[0] | ((uint16_t)resp.payload[1] << 8);
        felica_discovered_node_t node = {0};
        node.node_code_le = node_code_le;
        node.type = felica_node_type_from_code(node_code_le);
        node.has_end_code = (node.type == FELICA_NODE_TYPE_AREA && frame_len == 0x0E);
        node.end_code_le = node.has_end_code ? ((uint16_t)resp.payload[2] | ((uint16_t)resp.payload[3] << 8)) : 0;

        if (felica_emit_discovered_node(&node, visitor, ctx, &local_count, stop_status) != PM3_SUCCESS) {
            felica_set_discovered_count(discovered_count, local_count);
            return false;
        }

        if (node.type == FELICA_NODE_TYPE_SYSTEM) {
            break;
        }
    }

    felica_set_discovered_count(discovered_count, local_count);

    return supported;
}

static bool felica_request_service_send_probe_batch(uint8_t *flags,
                                                    const uint8_t *idm,
                                                    uint32_t retry_count,
                                                    const uint16_t *node_codes_le,
                                                    const felica_node_type_t *node_types,
                                                    size_t node_count,
                                                    felica_node_discovery_visitor_t visitor,
                                                    void *ctx,
                                                    bool *supported,
                                                    uint32_t *discovered_count,
                                                    int *stop_status) {
    if (node_count == 0 || node_count > FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE) {
        return false;
    }

    uint8_t data[1 + 1 + 8 + 1 + (FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE * 2)] = {0};
    uint16_t datalen = 0;
    if (felica_build_request_service_payload(FELICA_REQUEST_SERVICE_REQ, idm, node_codes_le, node_count,
                                             data, sizeof(data), &datalen) != PM3_SUCCESS) {
        return false;
    }

    PacketResponseNG resp;
    const bool logging = (supported != NULL) && (*supported);
    const uint32_t backoff_ms = logging ? FELICA_DISCOVERY_RETRY_BACKOFF_MS : 0;
    if (send_felica_payload_with_retries(*flags, datalen, data, false,
                                         FELICA_REQUEST_SERVICE_RES,
                                         FELICA_DEFAULT_TIMEOUT_MS, retry_count,
                                         backoff_ms, logging, &resp, "request service") != PM3_SUCCESS) {
        return false;
    }

    if (supported) {
        if (*supported == false) {
            felica_print_node_discovery_method_used(FELICA_NODE_DISCOVERY_REQUEST_SERVICE);
        }
        *supported = true;
    }
    felica_drop_connect_flag(flags);

    size_t offset = sizeof(felica_frame_response_t);
    if (resp.length < offset + 1U) {
        return false;
    }

    size_t returned_nodes = resp.data.asBytes[offset++];
    size_t available_nodes = (resp.length > offset) ? ((resp.length - offset) / 2U) : 0;
    if (returned_nodes > available_nodes) {
        returned_nodes = available_nodes;
    }
    if (returned_nodes > node_count) {
        returned_nodes = node_count;
    }

    for (size_t i = 0; i < returned_nodes; i++) {
        const uint16_t key_version = (uint16_t)resp.data.asBytes[offset + i * 2] |
                                     ((uint16_t)resp.data.asBytes[offset + i * 2 + 1] << 8);
        if (key_version == 0xFFFF && node_types[i] != FELICA_NODE_TYPE_SYSTEM) {
            continue;
        }

        felica_discovered_node_t node = {0};
        node.type = node_types[i];
        node.node_code_le = node_codes_le[i];
        node.has_end_code = false;
        node.end_code_le = 0;

        if (felica_emit_discovered_node(&node, visitor, ctx, discovered_count, stop_status) != PM3_SUCCESS) {
            return false;
        }
    }

    return true;
}

static bool felica_discover_nodes_with_request_service(uint8_t *flags,
                                                       const uint8_t *idm,
                                                       uint32_t retry_count,
                                                       felica_node_discovery_visitor_t visitor,
                                                       void *ctx,
                                                       uint32_t *discovered_count,
                                                       int *stop_status) {
    bool supported = false;
    uint32_t local_count = 0;

    uint16_t batch_codes[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
    felica_node_type_t batch_types[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
    size_t batch_count = 0;

    for (uint16_t number = 0; number <= FELICA_MAX_NODE_NUMBER; number++) {
        for (size_t j = 0; j < ARRAYLEN(FELICA_REQUEST_SERVICE_PROBE_ATTRIBUTES); j++) {
            if (felica_discovery_aborted(stop_status)) {
                felica_set_discovered_count(discovered_count, local_count);
                return false;
            }

            const felica_request_service_probe_attribute_t probe_attr = FELICA_REQUEST_SERVICE_PROBE_ATTRIBUTES[j];
            if (probe_attr.with_pin) {
                // Some cards do not react well to RequestService probes that include
                // unsupported node attributes, so PIN-related nodes supported only on mobile are skipped here.
                continue;
            }

            const uint16_t node_code_le = (uint16_t)((number << 6) | probe_attr.attribute);
            if (node_code_le == FELICA_SYSTEM_NODE) {
                continue;
            }

            batch_codes[batch_count] = node_code_le;
            batch_types[batch_count] = felica_node_type_from_code(node_code_le);
            batch_count++;

            if (batch_count == FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE) {
                if (felica_request_service_send_probe_batch(flags, idm, retry_count,
                                                            batch_codes, batch_types, batch_count,
                                                            visitor, ctx, &supported, &local_count, stop_status) == false) {
                    felica_set_discovered_count(discovered_count, local_count);
                    if (stop_status && *stop_status == PM3_EOPABORTED) {
                        return false;
                    }
                    if (supported) {
                        PrintAndLogEx(WARNING, "Node discovery interrupted due to communication loss.");
                    }
                    return false;
                }
                batch_count = 0;
            }
        }
    }

    batch_codes[batch_count] = FELICA_SYSTEM_NODE;
    batch_types[batch_count] = FELICA_NODE_TYPE_SYSTEM;
    batch_count++;

    if (batch_count > 0) {
        if (felica_request_service_send_probe_batch(flags, idm, retry_count,
                                                    batch_codes, batch_types, batch_count,
                                                    visitor, ctx, &supported, &local_count, stop_status) == false) {
            felica_set_discovered_count(discovered_count, local_count);
            if (stop_status && *stop_status == PM3_EOPABORTED) {
                return false;
            }
            if (supported) {
                PrintAndLogEx(WARNING, "Node discovery interrupted due to communication loss.");
            }
            return false;
        }
    }

    felica_set_discovered_count(discovered_count, local_count);

    return supported;
}

static bool felica_discover_nodes_with_read_without_encryption_ex(uint8_t *flags,
        const uint8_t *idm,
        uint32_t retry_count,
        const uint8_t *pmm,
        felica_node_discovery_visitor_t visitor,
        void *ctx,
        uint32_t *discovered_count,
        int *stop_status) {
    uint8_t data[16] = {0};
    data[0] = sizeof(data);
    data[1] = FELICA_READ_WITHOUT_ENCRYPTION_REQ;
    memcpy(data + 2, idm, 8);
    data[10] = 0x01;
    data[13] = 0x01;
    data[14] = 0x80;
    data[15] = 0x00;

    bool supported = false;
    uint32_t local_count = 0;
    // FeliCa Lite normally needs node 0; keep 16 for odd mode-node declarations.
    const uint16_t max_node_number = felica_pmm_is_lite(pmm) ? FELICA_LITE_NODE_DISCOVERY_MAX_NODE_NUMBER : FELICA_MAX_NODE_NUMBER;

    for (uint16_t node_number = 0; node_number <= max_node_number; node_number++) {
        for (size_t i = 0; i < ARRAYLEN(FELICA_REQUEST_SERVICE_PROBE_ATTRIBUTES); i++) {
            if (felica_discovery_aborted(stop_status)) {
                felica_set_discovered_count(discovered_count, local_count);
                return false;
            }

            const felica_request_service_probe_attribute_t probe_attr = FELICA_REQUEST_SERVICE_PROBE_ATTRIBUTES[i];
            if (probe_attr.is_area || probe_attr.with_key || probe_attr.with_pin) {
                continue;
            }

            const uint16_t service_code_le = (uint16_t)((node_number << 6) | probe_attr.attribute);
            data[11] = service_code_le & 0xFF;
            data[12] = (service_code_le >> 8) & 0xFF;

            felica_read_without_encryption_response_t resp;
            if (send_read_without_encryption_ex(*flags, sizeof(data), data, false,
                                                &resp,
                                                FELICA_DEFAULT_TIMEOUT_MS, retry_count,
                                                supported ? FELICA_DISCOVERY_RETRY_BACKOFF_MS : 0, supported) != PM3_SUCCESS) {
                if (supported == false) {
                    return false;
                }
                PrintAndLogEx(WARNING, "Stopping ReadWithoutEncryption discovery due to communication loss ( possible card removed ).");
                if (discovered_count) {
                    *discovered_count = local_count;
                }
                return true;
            }

            if (supported == false) {
                supported = true;
                felica_print_node_discovery_method_used(FELICA_NODE_DISCOVERY_READ_WITHOUT_ENCRYPTION);
            }
            felica_drop_connect_flag(flags);

            /*
             * For discovery via ReadWithoutEncryption:
             * - A6 (Illegal Service Code List) is treated as "node does not exist".
             * - Other status codes (for example A8, B1) still imply the node exists.
             */
            if (resp.status_flags.status_flag2[0] == 0xA6) {
                continue;
            }

            felica_discovered_node_t node = {0};
            node.type = FELICA_NODE_TYPE_SERVICE;
            node.node_code_le = service_code_le;
            node.has_end_code = false;
            node.end_code_le = 0;

            if (felica_emit_discovered_node(&node, visitor, ctx, &local_count, stop_status) != PM3_SUCCESS) {
                if (discovered_count) {
                    *discovered_count = local_count;
                }
                return false;
            }
        }
    }

    if (discovered_count) {
        *discovered_count = local_count;
    }

    return supported;
}

static bool felica_discover_nodes_with_read_without_encryption(uint8_t *flags,
        const uint8_t *idm,
        uint32_t retry_count,
        felica_node_discovery_visitor_t visitor,
        void *ctx,
        uint32_t *discovered_count,
        int *stop_status) {
    return felica_discover_nodes_with_read_without_encryption_ex(flags, idm, retry_count, NULL,
            visitor, ctx, discovered_count, stop_status);
}

static const char *felica_node_discovery_method_cli_name(felica_node_discovery_method_t method) {
    if (method == FELICA_NODE_DISCOVERY_NONE) {
        return "auto";
    }
    const felica_node_discovery_method_info_t *info = felica_get_node_discovery_method_info(method);
    return info ? info->cli_name : "auto";
}

static int felica_parse_node_discovery_method(const char *method_str, felica_node_discovery_method_t *method_out) {
    if (method_out == NULL) {
        return PM3_EINVARG;
    }

    *method_out = FELICA_NODE_DISCOVERY_NONE;

    if (method_str == NULL || method_str[0] == '\0' || strcmp(method_str, "auto") == 0) {
        return PM3_SUCCESS;
    }

    for (size_t i = 0; i < ARRAYLEN(FELICA_NODE_DISCOVERY_METHODS); i++) {
        if (strcmp(method_str, FELICA_NODE_DISCOVERY_METHODS[i].cli_name) == 0) {
            *method_out = FELICA_NODE_DISCOVERY_METHODS[i].method;
            return PM3_SUCCESS;
        }
    }

    PrintAndLogEx(ERR, "Unknown --method `%s`.", method_str);
    PrintAndLogEx(INFO, "Valid values: auto, request_code_list, search_service_code, request_service, read_without_encryption");
    return PM3_EINVARG;
}

static int felica_discover_nodes(const uint8_t *idm,
                                 const uint8_t *pmm,
                                 uint8_t *flags,
                                 uint32_t retry_count,
                                 felica_node_discovery_method_t selected_method,
                                 felica_node_discovery_visitor_t visitor,
                                 void *ctx,
                                 felica_node_discovery_method_t *method_out,
                                 uint32_t *discovered_count_out) {
    if (idm == NULL || flags == NULL || visitor == NULL) {
        return PM3_EINVARG;
    }

    felica_node_discovery_method_t ignored_method = FELICA_NODE_DISCOVERY_NONE;
    uint32_t ignored_count = 0;
    felica_node_discovery_method_t *const out_method = method_out ? method_out : &ignored_method;
    uint32_t *const out_count = discovered_count_out ? discovered_count_out : &ignored_count;

    uint32_t discovered_count = 0;
    const bool auto_mode = (selected_method == FELICA_NODE_DISCOVERY_NONE);
    for (size_t i = 0; i < ARRAYLEN(FELICA_NODE_DISCOVERY_METHODS); i++) {
        const felica_node_discovery_method_info_t *info = &FELICA_NODE_DISCOVERY_METHODS[i];
        if (!auto_mode && selected_method != info->method) {
            continue;
        }

        discovered_count = 0;
        int stop_status = PM3_SUCCESS;
        bool discovered = false;
        if (info->method == FELICA_NODE_DISCOVERY_READ_WITHOUT_ENCRYPTION) {
            discovered = felica_discover_nodes_with_read_without_encryption_ex(flags, idm, retry_count, pmm,
                         visitor, ctx, &discovered_count, &stop_status);
        } else {
            discovered = info->run(flags, idm, retry_count, visitor, ctx, &discovered_count, &stop_status);
        }

        if (discovered) {
            *out_method = info->method;
            *out_count = discovered_count;
            return PM3_SUCCESS;
        }

        if (stop_status != PM3_SUCCESS) {
            *out_method = info->method;
            *out_count = discovered_count;
            return stop_status;
        }

        if (discovered_count > 0) {
            *out_method = info->method;
            *out_count = discovered_count;
            return PM3_ERFTRANS;
        }

        if (!auto_mode) {
            *out_method = FELICA_NODE_DISCOVERY_NONE;
            *out_count = discovered_count;
            return PM3_ERFTRANS;
        }
    }

    *out_method = FELICA_NODE_DISCOVERY_NONE;
    *out_count = 0;
    return PM3_ERFTRANS;
}

static bool felica_format_service_attribute(uint16_t service_code_le, char *attrib_str, size_t attrib_str_size) {
    if (attrib_str == NULL || attrib_str_size == 0) {
        return false;
    }

    const uint8_t attribute = service_code_le & 0x3F;
    const bool is_public = (attribute & FELICA_SERVICE_ATTRIBUTE_UNAUTH_READ) != 0;
    const bool is_purse = (attribute & FELICA_SERVICE_ATTRIBUTE_PURSE) != 0;
    const char *visibility = is_public ? "Public " : "Private";
    const char *group = NULL;
    const char *mode = NULL;

    if (is_purse) {
        group = "Purse ";
        switch ((attribute & FELICA_SERVICE_ATTRIBUTE_PURSE_SUBFIELD) >> 1) {
            case 0:
                mode = "Direct";
                break;
            case 1:
                mode = "Cashback";
                break;
            case 2:
                mode = "Decrement";
                break;
            case 3:
                mode = "Read Only";
                break;
            default:
                mode = "Unknown";
                break;
        }
    } else {
        const bool is_random = (attribute & FELICA_SERVICE_ATTRIBUTE_RANDOM_ACCESS) != 0;
        const bool is_readonly = (attribute & FELICA_SERVICE_ATTRIBUTE_READ_ONLY) != 0;
        group = is_random ? "Random" : "Cyclic";
        mode = is_readonly ? "Read Only" : "Read/Write";
    }

    snprintf(attrib_str, attrib_str_size, "| %s | %s | %s |", visibility, group, mode);
    return is_public;
}

static int felica_compare_discovered_nodes(const void *lhs, const void *rhs) {
    const felica_discovered_node_t *a = (const felica_discovered_node_t *)lhs;
    const felica_discovered_node_t *b = (const felica_discovered_node_t *)rhs;

    if (a->node_code_le < b->node_code_le) {
        return -1;
    }
    if (a->node_code_le > b->node_code_le) {
        return 1;
    }

    if (a->type != b->type) {
        return a->type < b->type ? -1 : 1;
    }

    if (a->has_end_code != b->has_end_code) {
        return a->has_end_code ? -1 : 1;
    }

    if (a->end_code_le < b->end_code_le) {
        return -1;
    }
    if (a->end_code_le > b->end_code_le) {
        return 1;
    }

    return 0;
}

static int felica_scsvcode_discovery_visitor(const felica_discovered_node_t *node, void *ctx) {
    if (node == NULL || ctx == NULL) {
        return PM3_EINVARG;
    }

    felica_scsvcode_context_t *scsv_ctx = (felica_scsvcode_context_t *)ctx;
    if (scsv_ctx->header_printed == false) {
        PrintAndLogEx(INFO, "┌───────────────────────────────────────────────");
        scsv_ctx->header_printed = true;
    }

    while (scsv_ctx->depth && node->node_code_le > scsv_ctx->area_end_stack[scsv_ctx->depth]) {
        scsv_ctx->depth--;
    }

    char prefix[64] = "";
    for (int level = 1; level < scsv_ctx->depth; level++) {
        const bool more_siblings = node->node_code_le < scsv_ctx->area_end_stack[level];
        strcat(prefix, more_siblings ? "│   " : "    ");
    }
    strcat(prefix, "├── ");

    const uint16_t node_code_be = BSWAP_16(node->node_code_le);
    const uint16_t node_number = node->node_code_le >> 6;

    if (node->type == FELICA_NODE_TYPE_SYSTEM) {
        PrintAndLogEx(INFO, "%sSYSTEM_%04X", prefix, node_code_be);
    } else if (node->type == FELICA_NODE_TYPE_AREA) {
        scsv_ctx->area_count++;
        if (node->has_end_code) {
            const uint16_t end_code_be = BSWAP_16(node->end_code_le);
            const uint16_t end_number = node->end_code_le >> 6;
            PrintAndLogEx(INFO, "%sAREA_%04X%04X ( %u-%u )", prefix,
                          node_code_be, end_code_be,
                          node_number, end_number);

            if (scsv_ctx->depth < 7) {
                scsv_ctx->area_end_stack[++scsv_ctx->depth] = node->end_code_le;
            }
        } else {
            PrintAndLogEx(INFO, "%sAREA_%04X ( %u-? )", prefix, node_code_be, node_number);
        }
    } else {
        scsv_ctx->service_count++;
        PrintAndLogEx(INFO, "%sSVC_%04X ( %u )", prefix, node_code_be, node_number);
    }

    return PM3_SUCCESS;
}

static void felica_scsvcode_print_footer(const felica_scsvcode_context_t *scsv_ctx) {
    if (scsv_ctx == NULL || scsv_ctx->header_printed == false) {
        return;
    }

    char bar[128] = {0};
    str_append(bar, sizeof(bar), "└");
    for (int i = 0; i < scsv_ctx->depth - 1; i++) {
        str_append(bar, sizeof(bar), "───┴");
    }
    str_append(bar, sizeof(bar), "───────────────────────");
    PrintAndLogEx(INFO, "%s", bar);
}

static void felica_dump_node_free(felica_dump_node_t *node) {
    if (node == NULL) {
        return;
    }
    free(node->blocks);
    memset(node, 0, sizeof(*node));
}

static void felica_dump_system_free(felica_dump_system_t *system) {
    if (system == NULL) {
        return;
    }
    for (size_t i = 0; i < system->node_count; i++) {
        felica_dump_node_free(&system->nodes[i]);
    }
    free(system->nodes);
    memset(system, 0, sizeof(*system));
}

static void felica_dump_systems_free(felica_dump_system_t *systems, size_t system_count) {
    if (systems == NULL) {
        return;
    }
    for (size_t i = 0; i < system_count; i++) {
        felica_dump_system_free(&systems[i]);
    }
}

// Hand the public service blocks to the transit parsers, blocks laid out by number
static void felica_dump_run_transit_parsers(const felica_dump_system_t *systems, size_t system_count) {
    transit_felica_system_t tsys[FELICA_DISCOVERED_SYSTEM_MAX_COUNT];
    memset(tsys, 0, sizeof(tsys));
    size_t tcount = 0;

    for (size_t i = 0; i < system_count && tcount < ARRAYLEN(tsys); i++) {
        const felica_dump_system_t *sys = &systems[i];
        transit_felica_service_t *svc = calloc(sys->node_count + 1, sizeof(transit_felica_service_t));
        if (svc == NULL) {
            break;
        }
        size_t n = 0;
        for (size_t j = 0; j < sys->node_count; j++) {
            const felica_dump_node_t *node = &sys->nodes[j];
            if (node->type != FELICA_NODE_TYPE_SERVICE) {
                continue;
            }
            // locked services stay listed without blocks, some parsers name the issuer by them
            svc[n].code = node->node_code_le;
            uint32_t blocks = 0;
            for (size_t k = 0; k < node->block_count; k++) {
                if (node->blocks[k].block_number >= blocks) {
                    blocks = (uint32_t)node->blocks[k].block_number + 1;
                }
            }
            uint8_t *buf = (blocks > 0) ? calloc(blocks, FELICA_BLK_SIZE) : NULL;
            if (buf != NULL) {
                for (size_t k = 0; k < node->block_count; k++) {
                    memcpy(buf + ((size_t)node->blocks[k].block_number * FELICA_BLK_SIZE), node->blocks[k].data, FELICA_BLK_SIZE);
                }
                svc[n].block_count = (uint16_t)blocks;
                svc[n].blocks = buf;
            }
            n++;
        }
        tsys[tcount].system_code = sys->system_code;
        memcpy(tsys[tcount].idm, sys->idm, sizeof(tsys[tcount].idm));
        tsys[tcount].service_count = n;
        tsys[tcount].services = svc;
        tcount++;
    }

    transit_felica_card_t card = { .system_count = tcount, .systems = tsys };
    (void)transit_felica_parse(&card);

    for (size_t i = 0; i < tcount; i++) {
        for (size_t j = 0; j < tsys[i].service_count; j++) {
            free((void *)tsys[i].services[j].blocks);
        }
        free((void *)tsys[i].services);
    }
}

static felica_dump_node_t *felica_dump_system_add_node(felica_dump_system_t *system,
                                                       const felica_discovered_node_t *node) {
    if (system == NULL || node == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < system->node_count; i++) {
        felica_dump_node_t *dump_node = &system->nodes[i];
        if (dump_node->type == node->type &&
                dump_node->node_code_le == node->node_code_le &&
                dump_node->has_end_code == node->has_end_code &&
                dump_node->end_code_le == node->end_code_le) {
            return dump_node;
        }
    }

    if (system->node_count == system->node_capacity) {
        // Common area is the most populated FeliCa system, it is unlikely that any other one may have more than 128 nodes
        size_t new_capacity = (system->node_capacity == 0)
                              ? (system->system_code == FELICA_SYSTEM_CODE_FELICA_NETWORKS_COMMON_AREA
                                 ? FELICA_DUMP_COMMON_AREA_NODE_CAPACITY
                                 : FELICA_DUMP_DEFAULT_NODE_CAPACITY)
                              : system->node_capacity * 2U;
        felica_dump_node_t *new_nodes = realloc(system->nodes, new_capacity * sizeof(system->nodes[0]));
        if (new_nodes == NULL) {
            return NULL;
        }
        memset(new_nodes + system->node_capacity, 0, (new_capacity - system->node_capacity) * sizeof(new_nodes[0]));
        system->nodes = new_nodes;
        system->node_capacity = new_capacity;
    }

    felica_dump_node_t *dump_node = &system->nodes[system->node_count++];
    memset(dump_node, 0, sizeof(*dump_node));
    dump_node->type = node->type;
    dump_node->node_code_le = node->node_code_le;
    dump_node->has_end_code = node->has_end_code;
    dump_node->end_code_le = node->end_code_le;
    return dump_node;
}

static int felica_dump_node_add_block(felica_dump_node_t *node, uint16_t block_number, const uint8_t *block_data) {
    if (node == NULL || block_data == NULL) {
        return PM3_EINVARG;
    }

    for (size_t i = 0; i < node->block_count; i++) {
        if (node->blocks[i].block_number == block_number) {
            memcpy(node->blocks[i].data, block_data, FELICA_BLK_SIZE);
            return PM3_SUCCESS;
        }
    }

    if (node->block_count == node->block_capacity) {
        const size_t new_capacity = (node->block_capacity == 0) ? 16U : node->block_capacity * 2U;
        felica_dump_block_t *new_blocks = realloc(node->blocks, new_capacity * sizeof(node->blocks[0]));
        if (new_blocks == NULL) {
            return PM3_EMALLOC;
        }
        memset(new_blocks + node->block_capacity, 0, (new_capacity - node->block_capacity) * sizeof(new_blocks[0]));
        node->blocks = new_blocks;
        node->block_capacity = new_capacity;
    }

    felica_dump_block_t *block = &node->blocks[node->block_count++];
    block->block_number = block_number;
    memcpy(block->data, block_data, FELICA_BLK_SIZE);
    return PM3_SUCCESS;
}

static bool felica_dump_node_has_block(const felica_dump_node_t *node, uint16_t block_number) {
    if (node == NULL) {
        return false;
    }

    for (size_t i = 0; i < node->block_count; i++) {
        if (node->blocks[i].block_number == block_number) {
            return true;
        }
    }

    return false;
}

static int felica_dump_try_read_service_block(felica_dump_context_t *dump_ctx, felica_dump_node_t *dump_node,
                                              uint16_t block_number, bool *read_success) {
    if (dump_ctx == NULL || dump_ctx->flags == NULL || read_success == NULL || block_number > 0x00FFU) {
        return PM3_EINVARG;
    }

    *read_success = false;
    dump_ctx->block_frame[15] = (uint8_t)(block_number & 0xFFU);
    felica_read_without_encryption_response_t rd_noCry_resp;
    if (send_read_without_encryption_ex(*(dump_ctx->flags), dump_ctx->block_datalen,
                                        dump_ctx->block_frame, false,
                                        &rd_noCry_resp,
                                        FELICA_DEFAULT_TIMEOUT_MS, dump_ctx->retry_count, 0, true) != PM3_SUCCESS) {
        return PM3_SUCCESS;
    }

    if (rd_noCry_resp.status_flags.status_flag1[0] != 0x00 || rd_noCry_resp.status_flags.status_flag2[0] != 0x00) {
        return PM3_SUCCESS;
    }

    print_read_without_encryption_response(&rd_noCry_resp, block_number);
    if (dump_node) {
        int ret = felica_dump_node_add_block(dump_node, block_number, rd_noCry_resp.block_data);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }

    *read_success = true;
    return PM3_SUCCESS;
}

static void felica_dump_reset_key_versions(felica_dump_system_t *system) {
    if (system == NULL) {
        return;
    }

    system->encryption_identifier.has_value = false;
    system->encryption_identifier.value = 0;
    for (size_t i = 0; i < system->node_count; i++) {
        system->nodes[i].des_key_version.has_value = false;
        system->nodes[i].des_key_version.value = 0;
        system->nodes[i].aes_key_version.has_value = false;
        system->nodes[i].aes_key_version.value = 0;
    }
}

static json_t *felica_dump_key_version_json(uint16_t key_version_le) {
    const uint8_t version_bytes[] = {
        key_version_le & 0xFFU,
        (key_version_le >> 8) & 0xFFU
    };

    return json_string(sprint_hex_inrow(version_bytes, sizeof(version_bytes)));
}

static json_t *felica_dump_encryption_identifier_json(uint8_t encryption_identifier) {
    const felica_encryption_identifier_info_t *encryption_identifier_info =
        felica_encryption_identifier_get_info(encryption_identifier);
    if (encryption_identifier_info) {
        return json_string(encryption_identifier_info->name);
    }

    char encryption_identifier_hex[3] = {0};
    snprintf(encryption_identifier_hex, sizeof(encryption_identifier_hex), "%02X", encryption_identifier);
    return json_string(encryption_identifier_hex);
}

static int felica_dump_json_set_new(json_t *object, const char *key, json_t *value) {
    if (object == NULL || key == NULL || value == NULL) {
        json_decref(value);
        return PM3_EMALLOC;
    }

    const int ret = json_object_set(object, key, value);
    json_decref(value);
    return (ret == 0) ? PM3_SUCCESS : PM3_EMALLOC;
}

static int felica_dump_json_set_hex_or_null(json_t *object, const char *key,
                                            const uint8_t *data, size_t data_len, bool has_value) {
    if (has_value == false) {
        return felica_dump_json_set_new(object, key, json_null());
    }
    if (data == NULL) {
        return PM3_EINVARG;
    }

    return felica_dump_json_set_new(object, key, json_string(sprint_hex_inrow(data, data_len)));
}

static json_t *felica_dump_node_json(const felica_dump_node_t *node) {
    if (node == NULL) {
        return NULL;
    }

    json_t *node_json = json_object();
    json_t *data_json = json_object();
    if (node_json == NULL || data_json == NULL) {
        json_decref(node_json);
        json_decref(data_json);
        return NULL;
    }

    char node_code_hex[9] = {0};
    const uint16_t node_code_be = BSWAP_16(node->node_code_le);
    if (node->type == FELICA_NODE_TYPE_AREA && node->has_end_code) {
        const uint16_t end_code_be = BSWAP_16(node->end_code_le);
        snprintf(node_code_hex, sizeof(node_code_hex), "%04X%04X", node_code_be, end_code_be);
    } else {
        snprintf(node_code_hex, sizeof(node_code_hex), "%04X", node_code_be);
    }

    const char *node_type = "service";
    if (node->type == FELICA_NODE_TYPE_SYSTEM) {
        node_type = "system";
    } else if (node->type == FELICA_NODE_TYPE_AREA) {
        node_type = "area";
    }

    if (felica_dump_json_set_new(node_json, "type", json_string(node_type)) != PM3_SUCCESS ||
            felica_dump_json_set_new(node_json, "code", json_string(node_code_hex)) != PM3_SUCCESS ||
            felica_dump_json_set_new(node_json, "des_key_version", node->des_key_version.has_value ? felica_dump_key_version_json(node->des_key_version.value) : json_null()) != PM3_SUCCESS ||
            felica_dump_json_set_new(node_json, "aes_key_version", node->aes_key_version.has_value ? felica_dump_key_version_json(node->aes_key_version.value) : json_null()) != PM3_SUCCESS) {
        json_decref(data_json);
        json_decref(node_json);
        return NULL;
    }

    for (size_t i = 0; i < node->block_count; i++) {
        char block_number_hex[5] = {0};
        snprintf(block_number_hex, sizeof(block_number_hex), "%04X", node->blocks[i].block_number);
        if (felica_dump_json_set_new(data_json, block_number_hex,
                                     json_string(sprint_hex_inrow(node->blocks[i].data, FELICA_BLK_SIZE))) != PM3_SUCCESS) {
            json_decref(data_json);
            json_decref(node_json);
            return NULL;
        }
    }

    if (json_object_set(node_json, "data", data_json) != 0) {
        json_decref(data_json);
        json_decref(node_json);
        return NULL;
    }
    json_decref(data_json);

    return node_json;
}

static json_t *felica_dump_system_json(const felica_dump_system_t *system) {
    if (system == NULL) {
        return NULL;
    }

    json_t *system_json = json_object();
    json_t *nodes_json = json_array();
    if (system_json == NULL || nodes_json == NULL) {
        json_decref(system_json);
        json_decref(nodes_json);
        return NULL;
    }

    char system_code_hex[5] = {0};
    snprintf(system_code_hex, sizeof(system_code_hex), "%04X", system->system_code);

    if (felica_dump_json_set_new(system_json, "code", json_string(system_code_hex)) != PM3_SUCCESS ||
            felica_dump_json_set_new(system_json, "idm", json_string(sprint_hex_inrow(system->idm, sizeof(system->idm)))) != PM3_SUCCESS ||
            felica_dump_json_set_new(system_json, "pmm", json_string(sprint_hex_inrow(system->pmm, sizeof(system->pmm)))) != PM3_SUCCESS) {
        json_decref(nodes_json);
        json_decref(system_json);
        return NULL;
    }

    if (system->encryption_identifier.has_value) {
        if (felica_dump_json_set_new(system_json, "encryption_identifier",
                                     felica_dump_encryption_identifier_json(system->encryption_identifier.value)) != PM3_SUCCESS) {
            json_decref(nodes_json);
            json_decref(system_json);
            return NULL;
        }
    } else if (felica_dump_json_set_new(system_json, "encryption_identifier", json_null()) != PM3_SUCCESS) {
        json_decref(nodes_json);
        json_decref(system_json);
        return NULL;
    }

    for (size_t i = 0; i < system->node_count; i++) {
        const felica_dump_node_t *node = &system->nodes[i];
        if (node->type == FELICA_NODE_TYPE_SYSTEM &&
                node->des_key_version.has_value == false &&
                node->aes_key_version.has_value == false) {
            continue;
        }

        json_t *node_json = felica_dump_node_json(node);
        if (node_json == NULL) {
            json_decref(nodes_json);
            json_decref(system_json);
            return NULL;
        }
        if (json_array_append(nodes_json, node_json) != 0) {
            json_decref(node_json);
            json_decref(nodes_json);
            json_decref(system_json);
            return NULL;
        }
        json_decref(node_json);
    }

    if (json_object_set(system_json, "nodes", nodes_json) != 0) {
        json_decref(nodes_json);
        json_decref(system_json);
        return NULL;
    }
    json_decref(nodes_json);

    return system_json;
}

static json_t *felica_dump_systems_json(const felica_dump_system_t *systems, size_t system_count,
                                        const felica_dump_metadata_t *metadata) {
    if (systems == NULL) {
        return NULL;
    }

    json_t *root = json_object();
    json_t *systems_json = json_array();
    if (root == NULL || systems_json == NULL) {
        json_decref(root);
        json_decref(systems_json);
        return NULL;
    }

    if (felica_dump_json_set_hex_or_null(root, "specification_version",
                                         metadata ? metadata->specification_version : NULL,
                                         metadata ? metadata->specification_version_len : 0,
                                         metadata && metadata->has_specification_version) != PM3_SUCCESS ||
            felica_dump_json_set_hex_or_null(root, "product_information",
                                             metadata ? metadata->product_information : NULL,
                                             metadata ? metadata->product_information_len : 0,
                                             metadata && metadata->has_product_information) != PM3_SUCCESS ||
            felica_dump_json_set_hex_or_null(root, "container_issue_information",
                                             metadata ? metadata->container_issue_information : NULL,
                                             metadata ? sizeof(metadata->container_issue_information) : 0,
                                             metadata && metadata->has_container_issue_information) != PM3_SUCCESS) {
        json_decref(systems_json);
        json_decref(root);
        return NULL;
    }

    for (size_t i = 0; i < system_count; i++) {
        json_t *system_json = felica_dump_system_json(&systems[i]);
        if (system_json == NULL) {
            json_decref(systems_json);
            json_decref(root);
            return NULL;
        }
        if (json_array_append(systems_json, system_json) != 0) {
            json_decref(system_json);
            json_decref(systems_json);
            json_decref(root);
            return NULL;
        }
        json_decref(system_json);
    }

    if (json_object_set(root, "systems", systems_json) != 0) {
        json_decref(systems_json);
        json_decref(root);
        return NULL;
    }
    json_decref(systems_json);

    return root;
}

static bool felica_dump_specification_version_to_bytes(const felica_request_specification_version_info_t *info,
                                                       uint8_t *data, size_t data_capacity, size_t *data_len) {
    if (info == NULL || data == NULL || data_len == NULL || info->has_specification_version == false) {
        return false;
    }

    *data_len = 0;
    if (info->option_version_count < info->number_of_option) {
        return false;
    }

    const size_t option_bytes = (size_t)info->number_of_option * 2U;
    const size_t payload_len = 4U + option_bytes;
    if (payload_len > data_capacity || option_bytes > sizeof(info->option_version_list)) {
        return false;
    }

    data[0] = info->format_version;
    memcpy(data + 1, info->basic_version, sizeof(info->basic_version));
    data[3] = info->number_of_option;
    memcpy(data + 4, info->option_version_list, option_bytes);
    *data_len = payload_len;
    return true;
}

static void felica_dump_collect_metadata(const uint8_t *idm, felica_dump_metadata_t *metadata) {
    if (idm == NULL || metadata == NULL) {
        return;
    }

    memset(metadata, 0, sizeof(*metadata));
    const uint8_t optional_flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;

    felica_request_specification_version_request_t spec_request;
    memset(&spec_request, 0, sizeof(spec_request));
    spec_request.length[0] = sizeof(spec_request);
    spec_request.command_code[0] = FELICA_REQUEST_SPECIFICATION_VERSION_REQ;
    memcpy(spec_request.IDm, idm, sizeof(spec_request.IDm));

    felica_request_specification_version_info_t spec_info;
    if (send_request_specification_version(optional_flags, sizeof(spec_request),
                                           (uint8_t *)&spec_request, false, false,
                                           FELICA_OPTIONAL_CMD_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES,
                                           &spec_info) == PM3_SUCCESS &&
            felica_dump_specification_version_to_bytes(&spec_info,
                                                       metadata->specification_version,
                                                       sizeof(metadata->specification_version),
                                                       &metadata->specification_version_len)) {
        metadata->has_specification_version = true;
    }

    felica_get_platform_info_request_t product_request;
    memset(&product_request, 0, sizeof(product_request));
    product_request.length[0] = sizeof(product_request);
    product_request.command_code[0] = FELICA_REQUEST_PRODUCT_INFORMATION_REQ;
    memcpy(product_request.IDm, idm, sizeof(product_request.IDm));

    felica_status_flags_t product_status_flags;
    if (send_get_platform_information(optional_flags,
                                      sizeof(product_request), (uint8_t *)&product_request,
                                      false, &product_status_flags,
                                      metadata->product_information,
                                      sizeof(metadata->product_information),
                                      &metadata->product_information_len) == PM3_SUCCESS &&
            metadata->product_information_len > 0) {
        metadata->has_product_information = true;
    }

    felica_get_container_issue_info_request_t container_issue_request;
    memset(&container_issue_request, 0, sizeof(container_issue_request));
    container_issue_request.length[0] = sizeof(container_issue_request);
    container_issue_request.command_code[0] = FELICA_GET_CONTAINER_ISSUE_INFORMATION_REQ;
    memcpy(container_issue_request.IDm, idm, sizeof(container_issue_request.IDm));

    felica_get_container_issue_info_response_t container_issue_response;
    if (send_get_container_issue_information(optional_flags,
                                             sizeof(container_issue_request), (uint8_t *)&container_issue_request,
                                             false, &container_issue_response) == PM3_SUCCESS) {
        memcpy(metadata->container_issue_information,
               container_issue_response.format_version_carrier_information,
               sizeof(container_issue_response.format_version_carrier_information));
        memcpy(metadata->container_issue_information + sizeof(container_issue_response.format_version_carrier_information),
               container_issue_response.mobile_phone_model_information,
               sizeof(container_issue_response.mobile_phone_model_information));
        metadata->has_container_issue_information = true;
    }
}

static int felica_dump_collect_key_versions_v2(felica_dump_system_t *system, uint8_t flags, uint32_t retry_count) {
    if (system == NULL) {
        return PM3_EINVARG;
    }

    for (size_t processed = 0; processed < system->node_count;) {
        const size_t batch_count = MIN(FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE, system->node_count - processed);
        uint16_t batch_codes[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
        for (size_t i = 0; i < batch_count; i++) {
            batch_codes[i] = system->nodes[processed + i].node_code_le;
        }

        felica_request_service_v2_key_versions_t versions;
        int ret = felica_request_service_v2_key_versions(flags, system->idm, batch_codes, batch_count,
                                                         retry_count, &versions);
        if (ret != PM3_SUCCESS) {
            return ret;
        }

        if (system->encryption_identifier.has_value &&
                system->encryption_identifier.value != versions.encryption_identifier) {
            return PM3_ESOFT;
        }
        system->encryption_identifier.has_value = true;
        system->encryption_identifier.value = versions.encryption_identifier;

        for (size_t i = 0; i < batch_count; i++) {
            felica_dump_node_t *node = &system->nodes[processed + i];
            if (versions.has_aes_key_versions) {
                node->aes_key_version.has_value = true;
                node->aes_key_version.value = versions.aes_key_versions_le[i];
            }
            if (versions.has_des_key_versions) {
                node->des_key_version.has_value = true;
                node->des_key_version.value = versions.des_key_versions_le[i];
            }
        }

        processed += batch_count;
    }

    return PM3_SUCCESS;
}

static int felica_dump_collect_key_versions_v1(felica_dump_system_t *system, uint8_t flags, uint32_t retry_count) {
    if (system == NULL) {
        return PM3_EINVARG;
    }

    for (size_t processed = 0; processed < system->node_count;) {
        const size_t batch_count = MIN(FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE, system->node_count - processed);
        uint16_t batch_codes[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
        uint16_t key_versions[FELICA_REQUEST_SERVICE_DISCOVERY_BATCH_SIZE] = {0};
        for (size_t i = 0; i < batch_count; i++) {
            batch_codes[i] = system->nodes[processed + i].node_code_le;
        }

        size_t returned_nodes = 0;
        int ret = felica_request_service_key_versions(flags, system->idm, batch_codes, batch_count,
                                                      retry_count, key_versions, &returned_nodes);
        if (ret != PM3_SUCCESS) {
            return ret;
        }

        if (returned_nodes < batch_count) {
            return PM3_ESOFT;
        }

        for (size_t i = 0; i < batch_count; i++) {
            felica_dump_node_t *node = &system->nodes[processed + i];
            node->des_key_version.has_value = true;
            node->des_key_version.value = key_versions[i];
        }

        processed += batch_count;
    }

    return PM3_SUCCESS;
}

static int felica_dump_collect_key_versions(felica_dump_system_t *system, uint32_t retry_count) {
    if (system == NULL) {
        return PM3_EINVARG;
    }

    if (system->node_count == 0) {
        return PM3_SUCCESS;
    }

    uint8_t flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    int ret = send_polling(flags, system->system_code, FELICA_POLLING_REQUEST_NO_DATA,
                           FELICA_POLLING_TIMEOUT_MS, retry_count, false,
                           system->idm, system->pmm, NULL);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Unable to poll system " _YELLOW_("%04X") " for key versions.", system->system_code);
        return ret;
    }

    PrintAndLogEx(INFO, "Collecting key versions for system " _YELLOW_("%04X") "...", system->system_code);
    ret = felica_dump_collect_key_versions_v2(system, flags, retry_count);
    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "RequestServiceV2 key versions collected for system " _YELLOW_("%04X") ".", system->system_code);
        return PM3_SUCCESS;
    }

    felica_dump_reset_key_versions(system);

    PrintAndLogEx(INFO, "RequestServiceV2 unavailable for system " _YELLOW_("%04X") "; trying RequestService.", system->system_code);
    ret = felica_dump_collect_key_versions_v1(system, flags, retry_count);
    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "RequestService key versions collected for system " _YELLOW_("%04X") ".", system->system_code);
        return PM3_SUCCESS;
    }

    PrintAndLogEx(WARNING, "Unable to collect key versions for system " _YELLOW_("%04X") ".", system->system_code);
    return ret;
}

// node codes in network order, as the service list above
static void felica_dump_print_key_versions(const felica_dump_system_t *system) {
    bool any = false;
    for (size_t i = 0; i < system->node_count; i++) {
        any |= system->nodes[i].aes_key_version.has_value || system->nodes[i].des_key_version.has_value;
    }

    if (any == false) {
        return;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Key versions %04X") " ---------------------------", system->system_code);
    PrintAndLogEx(INFO, " node | type    | AES  | DES  | read");
    PrintAndLogEx(INFO, "------+---------+------+------+--------");
    for (size_t i = 0; i < system->node_count; i++) {
        const felica_dump_node_t *n = &system->nodes[i];
        const char *type = "Service";
        bool keyless = false;
        if (n->type == FELICA_NODE_TYPE_SYSTEM) {
            type = "System ";
        } else if (n->type == FELICA_NODE_TYPE_AREA) {
            type = "Area   ";
        } else {
            keyless = (felica_node_attribute(n->node_code_le) & FELICA_SERVICE_ATTRIBUTE_UNAUTH_READ) != 0;
        }

        char aes[5] = "--";
        char des[5] = "--";
        if (n->aes_key_version.has_value) {
            snprintf(aes, sizeof(aes), "%04X", n->aes_key_version.value);
        }
        if (n->des_key_version.has_value) {
            snprintf(des, sizeof(des), "%04X", n->des_key_version.value);
        }
        PrintAndLogEx(INFO, " %04X | %s | %-4s | %-4s | %s", BSWAP_16(n->node_code_le), type, aes, des,
                      keyless ? _GREEN_("no key") : "key");
    }
}

static felica_dump_node_t *felica_dump_find_service(felica_dump_system_t *system, uint16_t code_be) {
    for (size_t i = 0; i < system->node_count; i++) {
        felica_dump_node_t *node = &system->nodes[i];
        if (node->type == FELICA_NODE_TYPE_SERVICE && node->node_code_le == BSWAP_16(code_be)) {
            return node;
        }
    }
    return NULL;
}

// reads blocks 00.. in the DES session until the card refuses one
static int felica_dump_read_auth_service(felica_dump_node_t *node, uint8_t service_index) {
    PrintAndLogEx(INFO, "Service %04X ( " _GREEN_("authenticated") " )", BSWAP_16(node->node_code_le));
    PrintAndLogEx(INFO, " block | data  ");
    PrintAndLogEx(INFO, "-------+----------------------------------------");

    for (uint16_t block = 0x00; block <= 0xFF; block++) {
        if (kbd_enter_pressed()) {
            return PM3_EOPABORTED;
        }

        // n, 2 byte block list element
        const uint8_t plain[] = {1, (uint8_t)(0x80 | service_index), (uint8_t)block};
        uint8_t out[0x100] = {0};
        size_t out_len = 0;
        if (felica_des_secure_exchange(FELICA_READ_SECURE_REQ, plain, sizeof(plain), true, false,
                                       out, sizeof(out), &out_len, "read") != PM3_SUCCESS) {
            return PM3_ERFTRANS;
        }

        // SF1 SF2 n data
        if (out_len < 3 + FELICA_BLK_SIZE || out[0] != 0x00 || out[2] != 1) {
            break;
        }

        PrintAndLogEx(INFO, "  %04X | %s  ", block, sprint_hex(out + 3, FELICA_BLK_SIZE));
        int ret = felica_dump_node_add_block(node, block, out + 3);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }
    return PM3_SUCCESS;
}

// polls the system and authenticates, the session is kept on success
static felica_auth_candidate_result_t felica_dump_auth_keyset(uint8_t flags, uint16_t system_code, uint32_t retry_count,
        const uint16_t *areas, size_t area_count,
        const uint16_t *nodes, size_t node_count,
        const uint8_t group_key[8], const uint8_t user_key[8], uint8_t idi[8]) {
    uint8_t idm[8] = {0};
    uint8_t pmm[8] = {0};
    uint8_t pmi[8] = {0};
    felica_des_session_end(true);
    if (send_polling(flags, system_code, FELICA_POLLING_REQUEST_NO_DATA,
                     FELICA_POLLING_TIMEOUT_MS, retry_count, false, idm, pmm, NULL) != PM3_SUCCESS) {
        return FELICA_AUTH_HARD_FAILURE;
    }

    felica_auth_candidate_result_t ar = felica_auth_try_candidate(flags, idm, areas, area_count, nodes, node_count,
                                        group_key, user_key, idi, pmi, &felica_des_session, false);
    if (ar != FELICA_AUTH_SUCCESS) {
        felica_des_session_end(true);
        return ar;
    }

    felica_des_session.auth1_ok = true;
    felica_des_session.auth2_ok = true;
    felica_des_session.field_kept = true;
    return ar;
}

// group/user keysets of the key store, read the services they cover that the public pass could not
static int felica_dump_auth_system(const felica_auth_key_store_t *store, felica_dump_system_t *system,
                                   felica_card_capabilities_t *caps, uint32_t retry_count, uint32_t *auth_service_count) {
    uint8_t flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    uint16_t codes[FELICA_AUTH_MAX_NODES] = {0};
    size_t code_count = 0;
    felica_node_t versions[FELICA_AUTH_MAX_NODES] = {0};
    bool have_versions = false;

    json_t *keysets = json_object_get_ci(store->group_user_root, FELICA_AUTH_GROUP_USER_KEY_FILE.records_key);
    size_t index = 0;
    json_t *record = NULL;
    json_array_foreach(keysets, index, record) {
        if (felica_auth_record_matches_system(record, system->system_code) == false) {
            continue;
        }

        uint16_t areas[FELICA_AUTH_MAX_CODES] = {0};
        uint16_t nodes[FELICA_AUTH_MAX_CODES] = {0};
        size_t area_count = 0;
        size_t node_count = 0;
        if (felica_auth_parse_code_array(json_object_get_ci(record, "areas"), areas, ARRAYLEN(areas), &area_count) == false ||
                felica_auth_parse_code_array(json_object_get_ci(record, "nodes"), nodes, ARRAYLEN(nodes), &node_count) == false) {
            continue;
        }

        // services still without data, a block list element holds a 4 bit service index
        bool wanted = false;
        for (size_t i = 0; i < node_count && i < 16; i++) {
            const felica_dump_node_t *node = felica_dump_find_service(system, nodes[i]);
            wanted |= (node && node->block_count == 0);
        }

        if (wanted == false) {
            continue;
        }

        if (have_versions == false) {
            uint8_t idm[8] = {0};
            uint8_t pmm[8] = {0};
            felica_auth_collect_codes(store, system->system_code, codes, &code_count);
            if (send_polling(flags, system->system_code, FELICA_POLLING_REQUEST_NO_DATA,
                             FELICA_POLLING_TIMEOUT_MS, retry_count, false, idm, pmm, NULL) != PM3_SUCCESS ||
                    felica_collect_key_versions(flags, idm, codes, code_count, versions, caps) != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "Unable to read key versions of system " _YELLOW_("%04X") " for authentication", system->system_code);
                return PM3_SUCCESS;
            }
            have_versions = true;
        }

        if (felica_auth_group_versions_match(json_object_get_ci(record, "versions"), versions, code_count, false) == false) {
            continue;
        }

        uint8_t group_key[8] = {0};
        uint8_t user_key[8] = {0};
        json_string_hex(json_object_get_ci(record, "group_key"), group_key, sizeof(group_key));
        json_string_hex(json_object_get_ci(record, "user_key"), user_key, sizeof(user_key));

        bool authenticated = false;
        bool reported = false;
        int ret = PM3_SUCCESS;
        for (size_t i = 0; i < node_count && i < 16 && ret == PM3_SUCCESS; i++) {
            felica_dump_node_t *node = felica_dump_find_service(system, nodes[i]);
            if (node == NULL || node->block_count != 0) {
                continue;
            }

            if (authenticated == false) {
                uint8_t idi[8] = {0};
                felica_auth_candidate_result_t ar = felica_dump_auth_keyset(flags, system->system_code, retry_count,
                                                                            areas, area_count, nodes, node_count,
                                                                            group_key, user_key, idi);
                if (reported == false) {
                    PrintAndLogEx(NORMAL, "");
                    if (ar == FELICA_AUTH_SUCCESS) {
                        PrintAndLogEx(SUCCESS, "Keyset #%zu, system " _YELLOW_("%04X") " ( " _GREEN_("ok") " ) IDi " _YELLOW_("%s"),
                                      index, system->system_code, sprint_hex_inrow(idi, sizeof(idi)));
                    } else {
                        PrintAndLogEx(INFO, "Keyset #%zu, system " _YELLOW_("%04X") " ( " _RED_("fail") " )", index, system->system_code);
                    }
                    reported = true;
                }

                if (ar != FELICA_AUTH_SUCCESS) {
                    break;
                }
                authenticated = true;
            }

            ret = felica_dump_read_auth_service(node, (uint8_t)i);
            if (node->block_count) {
                (*auth_service_count)++;
            }

            // session lost at the end of a service, authenticate again for the next one
            if (ret == PM3_ERFTRANS && node->block_count) {
                authenticated = false;
                ret = PM3_SUCCESS;
            }
        }

        mbedtls_platform_zeroize(group_key, sizeof(group_key));
        mbedtls_platform_zeroize(user_key, sizeof(user_key));
        felica_des_session_end(true);
        if (ret == PM3_EOPABORTED || ret == PM3_EMALLOC) {
            return ret;
        }
    }
    return PM3_SUCCESS;
}

static int felica_dump_discovery_visitor(const felica_discovered_node_t *node, void *ctx) {
    if (node == NULL || ctx == NULL) {
        return PM3_EINVARG;
    }

    felica_dump_context_t *dump_ctx = (felica_dump_context_t *)ctx;
    if (dump_ctx->flags == NULL) {
        return PM3_EINVARG;
    }

    felica_dump_node_t *dump_node = NULL;
    if (dump_ctx->system) {
        dump_node = felica_dump_system_add_node(dump_ctx->system, node);
        if (dump_node == NULL) {
            return PM3_EMALLOC;
        }
    }

    if (node->type != FELICA_NODE_TYPE_SERVICE) {
        return PM3_SUCCESS;
    }

    dump_ctx->service_count++;

    char attrib_str[64] = {0};
    const bool is_public = felica_format_service_attribute(node->node_code_le, attrib_str, sizeof(attrib_str));
    PrintAndLogEx(INFO, "Service %04X %s", BSWAP_16(node->node_code_le), attrib_str);

    if (is_public == false) {
        return PM3_SUCCESS;
    }

    if ((node->node_code_le & FELICA_SERVICE_ATTRIBUTE_PIN_REQUIRED) != 0) {
        PrintAndLogEx(INFO, " PIN protected; skipping unauthenticated read.");
        return PM3_SUCCESS;
    }

    dump_ctx->public_service_count++;

    PrintAndLogEx(INFO, " block | data  ");
    PrintAndLogEx(INFO, "-------+----------------------------------------");

    dump_ctx->block_frame[11] = node->node_code_le & 0xFF;
    dump_ctx->block_frame[12] = (node->node_code_le >> 8) & 0xFF;

    for (uint16_t block = 0x00; block <= 0xFF; block++) {
        if (kbd_enter_pressed()) {
            return PM3_EOPABORTED;
        }

        bool read_success = false;
        int ret = felica_dump_try_read_service_block(dump_ctx, dump_node, block, &read_success);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
        if (read_success == false) {
            break;
        }
    }

    if (felica_is_lite_assumed_node(node->node_code_le)) {
        for (size_t i = 0; i < ARRAYLEN(FELICA_LITE_DUMP_EXTRA_BLOCKS); i++) {
            const uint16_t block = FELICA_LITE_DUMP_EXTRA_BLOCKS[i];
            if (dump_node && felica_dump_node_has_block(dump_node, block)) {
                continue;
            }
            if (kbd_enter_pressed()) {
                return PM3_EOPABORTED;
            }

            bool read_success = false;
            int ret = felica_dump_try_read_service_block(dump_ctx, dump_node, block, &read_success);
            if (ret != PM3_SUCCESS) {
                return ret;
            }
        }
    }

    return PM3_SUCCESS;
}

static int felica_dump_single_system(const felica_discovered_system_t *system,
                                     felica_dump_system_t *dump_system,
                                     uint32_t retry_count,
                                     uint32_t *discovered_nodes_out,
                                     uint32_t *service_count_out,
                                     uint32_t *public_service_count_out) {
    if (system == NULL || dump_system == NULL || discovered_nodes_out == NULL || service_count_out == NULL || public_service_count_out == NULL) {
        return PM3_EINVARG;
    }

    *discovered_nodes_out = 0;
    *service_count_out = 0;
    *public_service_count_out = 0;
    memset(dump_system, 0, sizeof(*dump_system));
    dump_system->system_code = system->system_code;

    const json_t *system_annotation = felica_find_system_annotation(system->system_code);
    const char *system_name = felica_get_json_string(system_annotation, "name");
    if (system_name) {
        PrintAndLogEx(INFO, "--- " _CYAN_("System %04X") " ( %s ) ---------------------------", system->system_code, system_name);
    } else {
        PrintAndLogEx(INFO, "--- " _CYAN_("System %04X") " ---------------------------", system->system_code);
    }

    uint8_t flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    uint8_t idm[8] = {0};
    uint8_t pmm[8] = {0};
    if (send_polling(flags, system->system_code, FELICA_POLLING_REQUEST_NO_DATA,
                     FELICA_POLLING_TIMEOUT_MS, retry_count, false,
                     idm, pmm, NULL) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Unable to poll system " _YELLOW_("%04X") ".", system->system_code);
        return PM3_ERFTRANS;
    }

    felica_drop_connect_flag(&flags);
    memcpy(dump_system->idm, idm, sizeof(dump_system->idm));
    memcpy(dump_system->pmm, pmm, sizeof(dump_system->pmm));
    PrintAndLogEx(INFO, "IDm............ " _YELLOW_("%s"), sprint_hex_inrow(idm, sizeof(idm)));

    felica_dump_context_t dump_ctx;
    memset(&dump_ctx, 0, sizeof(dump_ctx));
    dump_ctx.flags = &flags;
    dump_ctx.system = dump_system;
    dump_ctx.retry_count = retry_count;
    dump_ctx.block_datalen = 16;
    dump_ctx.block_frame[0] = dump_ctx.block_datalen;
    dump_ctx.block_frame[1] = FELICA_READ_WITHOUT_ENCRYPTION_REQ;
    memcpy(dump_ctx.block_frame + 2, idm, sizeof(idm));
    dump_ctx.block_frame[10] = 0x01;
    dump_ctx.block_frame[13] = 0x01;
    dump_ctx.block_frame[14] = 0x80;

    uint32_t discovered_nodes = 0;
    int ret = felica_discover_nodes(idm, pmm, &flags, retry_count,
                                    FELICA_NODE_DISCOVERY_NONE,
                                    felica_dump_discovery_visitor, &dump_ctx,
                                    NULL, &discovered_nodes);

    if (ret == PM3_EOPABORTED) {
        *discovered_nodes_out = discovered_nodes;
        *service_count_out = dump_ctx.service_count;
        *public_service_count_out = dump_ctx.public_service_count;
        PrintAndLogEx(WARNING, "Unauth service dump aborted by user. Discovered %" PRIu32 " node(s), visited %" PRIu32 " service(s), dumped %" PRIu32 " public service(s).",
                      discovered_nodes, dump_ctx.service_count, dump_ctx.public_service_count);
        return ret;
    }

    if (ret != PM3_SUCCESS) {
        *discovered_nodes_out = discovered_nodes;
        *service_count_out = dump_ctx.service_count;
        *public_service_count_out = dump_ctx.public_service_count;
        PrintAndLogEx(FAILED, "Unable to discover nodes using RequestCodeList/SearchServiceCode/RequestService/ReadWithoutEncryption.");
        return ret;
    }

    *discovered_nodes_out = discovered_nodes;
    *service_count_out = dump_ctx.service_count;
    *public_service_count_out = dump_ctx.public_service_count;

    PrintAndLogEx(SUCCESS, "System dump complete. Discovered %" PRIu32 " node(s), visited %" PRIu32 " service(s), dumped %" PRIu32 " public service(s).",
                  discovered_nodes, dump_ctx.service_count, dump_ctx.public_service_count);

    return PM3_SUCCESS;
}

/**
 * Sends a write_without_encryption frame to pm3 and stores the response.
 * @param flags to use for pm3 communication.
 * @param datalen frame length.
 * @param data frame to be sent.
 * @param verbose display additional output.
 * @param wr_resp frame in which the response will be saved.
 * @return success if response was received.
 */
static int send_write_without_encryption(uint8_t flags, uint16_t datalen, uint8_t *data, bool verbose, felica_status_response_t *wr_resp) {
    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, datalen, data, verbose,
                                         -1,
                                         FELICA_DEFAULT_TIMEOUT_MS, 0,
                                         0, true,
                                         &resp, "write block") != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "no response from card");
        return PM3_ERFTRANS;
    }

    memcpy(wr_resp, (felica_status_response_t *)resp.data.asBytes, sizeof(felica_status_response_t));
    return PM3_SUCCESS;
}

// card keys from group/user service keys, as felica_auth_try_candidate
static void felica_auth_diversify(const uint8_t gsk[8], const uint8_t usk[8], const uint8_t idm[8],
                                  uint8_t l[8], uint8_t alpha[8], uint8_t beta[8]) {
    for (size_t i = 0; i < 8; i++) {
        l[i] = gsk[i] ^ idm[i];
    }
    des_encrypt(alpha, usk, l);
    des_encrypt(beta, l, alpha);
}

/**
 * Command parser for auth1
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaAuthentication1(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica auth1",
                  "Initiate mutual authentication. This command must always be executed before Auth2 command\n"
                  "and mutual authentication is achieve only after Auth2 command has succeeded.\n"
                  "Use -k to keep the field on for `hf felica auth2`.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica auth1 --an 01 --acl 0000 --sn 01 --scl 8B00 --gsk 0011223344556677 --usk 8899AABBCCDDEEFF\n"
                  "hf felica auth1 --idm 11100910C11BC407 --an 01 --acl 0000 --sn 01 --scl 8B00 --gsk 0011223344556677 --usk 8899AABBCCDDEEFF\n"
                  "hf felica auth1 --scl 8B000B01 --gsk 0011223344556677 --usk 8899AABBCCDDEEFF -k\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "an",  "<hex>", "number of areas, 1 byte ( def: --acl count )"),
        arg_str0(NULL, "acl", "<hex>", "area code list, 2 bytes each ( def 0000 )"),
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_str0(NULL, "sn",  "<hex>", "number of service, 1 byte ( def: --scl count )"),
        arg_str0(NULL, "scl", "<hex>", "service code list, 2 bytes each"),
        arg_str0(NULL, "gsk", "<hex>", "group service key, 8 bytes"),
        arg_str0(NULL, "usk", "<hex>", "user service key, 8 bytes"),
        arg_lit0("k", "keep", "keep field on for auth2"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t an[1] = {0};
    int anlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), an, sizeof(an), &anlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t acl[FELICA_AUTH_MAX_CODES * 2] = {0};
    int acllen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 2), acl, sizeof(acl), &acllen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t idm[8] = {0};
    int ilen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 3), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t sn[1] = {0};
    int snlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 4), sn, sizeof(sn), &snlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t scl[FELICA_AUTH_MAX_CODES * 2] = {0};
    int scllen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 5), scl, sizeof(scl), &scllen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t gsk[8] = {0};
    int gsklen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 6), gsk, sizeof(gsk), &gsklen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t usk[8] = {0};
    int usklen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 7), usk, sizeof(usk), &usklen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool keep = arg_get_lit(ctx, 8);
    bool verbose = arg_get_lit(ctx, 9);
    CLIParserFree(ctx);
    if (verbose) {
        print_authentication1();
        return PM3_SUCCESS;
    }

    if (gsklen != 8 || usklen != 8) {
        PrintAndLogEx(ERR, "Need group and user service keys, 8 bytes each");
        return PM3_EINVARG;
    }

    if (acllen == 0) {
        acllen = 2;
    }

    if ((acllen % 2) || (scllen % 2) || acllen + scllen > (int)(FELICA_AUTH_MAX_CODES * 2)) {
        PrintAndLogEx(ERR, "Area and service codes are 2 bytes each, %u codes max", FELICA_AUTH_MAX_CODES);
        return PM3_EINVARG;
    }

    felica_des_session_end(false);

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));

    // Length (1),
    // Command ID (1),
    // IDm (8),
    // Number of Area (1),
    // Area Code List (2n),
    // Number of Service (1),
    // Service Code List (2n),
    // M1c (8)
    uint16_t datalen = 2;
    data[1] = FELICA_AUTHENTICATION1_REQ; // Command ID

    uint8_t resolved_idm[8] = {0};
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, resolved_idm);
    if (res != PM3_SUCCESS) {
        return res;
    }
    memcpy(data + datalen, resolved_idm, sizeof(resolved_idm));
    datalen += sizeof(resolved_idm);

    uint8_t l[8], alpha[8], beta[8];
    felica_auth_diversify(gsk, usk, resolved_idm, l, alpha, beta);
    mbedtls_platform_zeroize(gsk, sizeof(gsk));
    mbedtls_platform_zeroize(usk, sizeof(usk));

    data[datalen++] = anlen ? an[0] : (uint8_t)(acllen / 2);
    memcpy(data + datalen, acl, acllen);
    datalen += acllen;
    data[datalen++] = snlen ? sn[0] : (uint8_t)(scllen / 2);
    memcpy(data + datalen, scl, scllen);
    datalen += scllen;

    // READER CHALLENGE - (RANDOM To Encrypt = Rac)
    uint8_t rc[8] = {0};
    if (pcrypto_rng_fill_oneshot(rc, sizeof(rc), "hf_felica_auth1") != PM3_SUCCESS) {
        return PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "Reader challenge ( unencrypted ): %s", sprint_hex(rc, sizeof(rc)));

    // M1c = 3DES(alpha, L)(Rc)
    uint8_t output[8];
    felica_auth_des3_encrypt(alpha, l, rc, output);

    PrintAndLogEx(INFO, "3DES ENCRYPTED M1c: %s", sprint_hex(output, sizeof(output)));

    // Add M1c Challenge to frame
    memcpy(data + datalen, output, sizeof(output));
    datalen += sizeof(output);
    data[0] = (uint8_t)datalen;

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);
    if (keep) {
        flags |= FELICA_NO_DISCONNECT;
    }

    PrintAndLogEx(INFO, "Client send AUTH1 frame: %s", sprint_hex(data, datalen));
    clear_and_send_command(flags, datalen, data, false);

    PacketResponseNG resp;
    if (waitCmdFelica(false, &resp, true) == false) {
        PrintAndLogEx(ERR, "no response from card");
        felica_des_session_end(keep);
        return PM3_ERFTRANS;
    }

    felica_auth1_response_t auth1_response;
    memcpy(&auth1_response, (felica_auth1_response_t *)resp.data.asBytes, sizeof(felica_auth1_response_t));

    if (auth1_response.frame_response.cmd_code[0] != FELICA_AUTHENTICATION1_RES) {
        PrintAndLogEx(ERR, "response code does not match");
        felica_des_session_end(keep);
        return PM3_ERFTRANS;
    }

    PrintAndLogEx(SUCCESS, "Auth1 response:");
    PrintAndLogEx(SUCCESS, "IDm... %s", sprint_hex(auth1_response.frame_response.IDm, sizeof(auth1_response.frame_response.IDm)));
    PrintAndLogEx(SUCCESS, "M2C... %s", sprint_hex(auth1_response.m2c, sizeof(auth1_response.m2c)));
    PrintAndLogEx(SUCCESS, "M3C... %s", sprint_hex(auth1_response.m3c, sizeof(auth1_response.m3c)));


    // M2c = 3DES(L, beta)(Rc)
    uint8_t m2c[8];
    felica_auth_des3_encrypt(l, beta, rc, m2c);

    bool is_key_correct = memcmp(m2c, auth1_response.m2c, sizeof(m2c)) == 0;

    if (is_key_correct) {
        PrintAndLogEx(SUCCESS, "Auth1 done with correct key material!");
        if (keep) {
            // R2 = 3DES-dec(L, beta)(M3c), session key
            felica_des_session_t *s = &felica_des_session;
            felica_auth_des3_decrypt(l, beta, auth1_response.m3c, s->key);
            memcpy(s->idm, resolved_idm, sizeof(s->idm));
            memcpy(s->alpha, alpha, sizeof(s->alpha));
            memcpy(s->l, l, sizeof(s->l));
            memcpy(s->tid, rc + 2, sizeof(s->tid));
            s->auth1_ok = true;
            s->field_kept = true;
            PrintAndLogEx(HINT, "Hint: complete with `" _YELLOW_("hf felica auth2 -k") "`");
        } else {
            PrintAndLogEx(HINT, "Hint: use " _YELLOW_("-k") " to continue with `" _YELLOW_("hf felica auth2") "`");
        }
    } else {
        PrintAndLogEx(INFO, "Expected M2c: %s", sprint_hex(m2c, sizeof(m2c)));
        PrintAndLogEx(ERR, "M2C does not match ( Rc not recovered )!");
        PrintAndLogEx(ERR, "Probably wrong keys");
        felica_des_session_end(keep);
    }

    mbedtls_platform_zeroize(l, sizeof(l));
    mbedtls_platform_zeroize(alpha, sizeof(alpha));
    mbedtls_platform_zeroize(beta, sizeof(beta));
    mbedtls_platform_zeroize(rc, sizeof(rc));
    return is_key_correct ? PM3_SUCCESS : PM3_ESOFT;
}

/**
 * Command parser for auth2
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaAuthentication2(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica auth2",
                  "Complete mutual authentication. This command can only be executed subsquent to Auth1\n"
                  "Needs `hf felica auth1 -k` right before. Use -k to keep the field on for `hf felica read`.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica auth2 -k\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k", "keep", "keep field on for read"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool keep = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);
    if (verbose) {
        print_authentication2();
        return PM3_SUCCESS;
    }

    if (felica_des_session_ready(false) == false) {
        return PM3_EINVARG;
    }

    felica_des_session_t *s = &felica_des_session;

    // Length (1), Command ID (1), IDm (8), M4c (8)
    uint8_t data[18] = {sizeof(data), FELICA_AUTHENTICATION2_REQ};
    memcpy(data + 2, s->idm, sizeof(s->idm));

    // M4c = 3DES(alpha, L)(R2)
    felica_auth_des3_encrypt(s->alpha, s->l, s->key, data + 10);
    PrintAndLogEx(INFO, "3DES encrypted M4c......... %s", sprint_hex_inrow(data + 10, 8));

    PacketResponseNG resp;
    if (felica_des_session_send(data, sizeof(data), FELICA_AUTHENTICATION2_RES, keep, false, &resp, "authentication2") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    // sync, len, code, then 32 bytes DES-CBC under R2
    const size_t offset = sizeof(felica_frame_response_noidm_t);
    uint8_t idi[8] = {0};
    uint8_t pmi[8] = {0};
    uint16_t tn = 0;
    if (resp.length < offset + FELICA_AUTH2_CIPHERTEXT_LEN ||
            felica_auth_validate_authentication2(resp.data.asBytes + offset, s->key, s->tid, idi, pmi, &tn) == false) {
        PrintAndLogEx(ERR, "Auth2 response MAC or transaction id mismatch");
        felica_des_session_end(true);
        return PM3_ESOFT;
    }

    // challenge keys are done, Read / Write only need R2
    mbedtls_platform_zeroize(s->alpha, sizeof(s->alpha));
    mbedtls_platform_zeroize(s->l, sizeof(s->l));
    s->tn = tn;
    s->auth2_ok = true;

    PrintAndLogEx(SUCCESS, "Auth2 response:");
    PrintAndLogEx(SUCCESS, "TN............ %04X", tn);
    PrintAndLogEx(SUCCESS, "IDi........... %s", sprint_hex(idi, sizeof(idi)));
    PrintAndLogEx(SUCCESS, "PMi........... %s", sprint_hex(pmi, sizeof(pmi)));
    PrintAndLogEx(SUCCESS, "Session key... %s", sprint_hex(s->key, sizeof(s->key)));
    PrintAndLogEx(SUCCESS, "Mutual authentication ( " _GREEN_("ok") " )");
    if (keep == false) {
        felica_des_session_end(false);
    }
    return PM3_SUCCESS;
}


// FeliCa AES (v2) mutual authentication and secure messaging, per UM-unofficial / felica-rs v2_aes.rs
#define FELICA_V2_BLOCK_LEN 16U
#define FELICA_V2_C3C_LEN 4U
#define FELICA_V2_MAC_LEN 8U
#define FELICA_V2_MAX_NODES 32U
#define FELICA_V2_AUTH1_RES_LEN 46U
#define FELICA_V2_AUTH2_REQ_LEN 26U
#define FELICA_V2_AUTH2_RES_LEN 28U
// LEN + code + TN(2) + MAC(8)
#define FELICA_V2_SM_OVERHEAD 12U
#define FELICA_V2_SM_MAX_PLAIN (0xFFU - FELICA_V2_SM_OVERHEAD)

typedef struct {
    bool auth1_ok;
    bool auth2_ok;
    bool field_kept;
    uint8_t idm[8];
    uint8_t alpha[FELICA_V2_BLOCK_LEN];
    uint8_t r1[FELICA_V2_BLOCK_LEN];
    uint8_t r2[FELICA_V2_BLOCK_LEN];
    uint8_t c3c[FELICA_V2_C3C_LEN];
    uint8_t kenc[FELICA_V2_BLOCK_LEN];
    uint8_t kmac[FELICA_V2_BLOCK_LEN];
    uint16_t tn;
} felica_v2_session_t;

static felica_v2_session_t felica_v2_session;

static void felica_v2_session_end(bool drop_field) {
    mbedtls_platform_zeroize(&felica_v2_session, sizeof(felica_v2_session));
    if (drop_field) {
        DropField();
    }
}

static int felica_v2_aes_enc(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t tmp[FELICA_V2_BLOCK_LEN];
    memcpy(tmp, in, sizeof(tmp));
    return aes_encode(NULL, key, tmp, out, FELICA_V2_BLOCK_LEN);
}

static int felica_v2_aes_dec(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t tmp[FELICA_V2_BLOCK_LEN];
    memcpy(tmp, in, sizeof(tmp));
    return aes_decode(NULL, key, tmp, out, FELICA_V2_BLOCK_LEN);
}

// alpha = AES_H(01 02 00*4 IDm 01 00), beta = AES_H(02 02 00*4 IDm 01 00)
static int felica_v2_transform_keys(const uint8_t h[16], const uint8_t idm[8], uint8_t alpha[16], uint8_t beta[16]) {
    uint8_t b[FELICA_V2_BLOCK_LEN] = {0x01, 0x02};
    memcpy(b + 6, idm, 8);
    b[14] = 0x01;
    if (felica_v2_aes_enc(h, b, alpha)) {
        return PM3_ESOFT;
    }

    b[0] = 0x02;
    return felica_v2_aes_enc(h, b, beta) ? PM3_ESOFT : PM3_SUCCESS;
}

// K_enc = AES_R2(01 03 00*12 01 00), K_mac = AES_R2(02 03 00*12 01 00)
static int felica_v2_session_keys(felica_v2_session_t *s) {
    uint8_t b[FELICA_V2_BLOCK_LEN] = {0x01, 0x03};
    b[14] = 0x01;
    if (felica_v2_aes_enc(s->r2, b, s->kenc)) {
        return PM3_ESOFT;
    }

    b[0] = 0x02;
    return felica_v2_aes_enc(s->r2, b, s->kmac) ? PM3_ESOFT : PM3_SUCCESS;
}

// IV = 01 LEN code TN(2) TID(6) C3C[1..3] 00 00, TID = R1[2..7]
static void felica_v2_sm_iv(const felica_v2_session_t *s, uint8_t len, uint8_t code, const uint8_t tn[2], uint8_t iv[16]) {
    iv[0] = 0x01;
    iv[1] = len;
    iv[2] = code;
    iv[3] = tn[0];
    iv[4] = tn[1];
    memcpy(iv + 5, s->r1 + 2, 6);
    memcpy(iv + 11, s->c3c + 1, 3);
    iv[14] = 0x00;
    iv[15] = 0x00;
}

// MAC = AES-CMAC_Kmac(B0 | payload)[0..7], B0 = 19 IV[1..13] len(BE16)
static int felica_v2_sm_mac(const felica_v2_session_t *s, const uint8_t iv[16], const uint8_t *payload, size_t len, uint8_t mac[8]) {
    if (len > FELICA_V2_SM_MAX_PLAIN) {
        return PM3_EINVARG;
    }

    uint8_t buf[FELICA_V2_BLOCK_LEN + FELICA_V2_SM_MAX_PLAIN] = {0};
    buf[0] = 0x19;
    memcpy(buf + 1, iv + 1, 13);
    buf[14] = (uint8_t)(len >> 8);
    buf[15] = (uint8_t)len;
    memcpy(buf + FELICA_V2_BLOCK_LEN, payload, len);

    uint8_t full[FELICA_V2_BLOCK_LEN] = {0};
    int res = aes_cmac(NULL, s->kmac, buf, full, (int)(FELICA_V2_BLOCK_LEN + len));
    memcpy(mac, full, FELICA_V2_MAC_LEN);
    return res ? PM3_ESOFT : PM3_SUCCESS;
}

// OFB under K_enc, payload first, MAC keystream starts at the next 16-byte boundary. Symmetric.
static int felica_v2_sm_ofb(const felica_v2_session_t *s, const uint8_t iv[16], const uint8_t *in, size_t len,
                            uint8_t *out, const uint8_t mac_in[8], uint8_t mac_out[8]) {
    uint8_t ks[FELICA_V2_BLOCK_LEN];
    memcpy(ks, iv, sizeof(ks));

    for (size_t off = 0; off < len; off += FELICA_V2_BLOCK_LEN) {
        if (felica_v2_aes_enc(s->kenc, ks, ks)) {
            return PM3_ESOFT;
        }
        for (size_t i = 0; i < FELICA_V2_BLOCK_LEN && off + i < len; i++) {
            out[off + i] = in[off + i] ^ ks[i];
        }
    }

    if (felica_v2_aes_enc(s->kenc, ks, ks)) {
        return PM3_ESOFT;
    }
    for (size_t i = 0; i < FELICA_V2_MAC_LEN; i++) {
        mac_out[i] = mac_in[i] ^ ks[i];
    }
    return PM3_SUCCESS;
}

// frame = LEN code TN(2,LE) Enc(plain) EncMAC(8), no CRC
static int felica_v2_sm_wrap(const felica_v2_session_t *s, uint8_t code, uint16_t tn,
                             const uint8_t *plain, size_t plain_len, uint8_t *frame, uint16_t *frame_len) {
    if (plain_len > FELICA_V2_SM_MAX_PLAIN) {
        return PM3_EINVARG;
    }

    const uint8_t len = (uint8_t)(FELICA_V2_SM_OVERHEAD + plain_len);
    frame[0] = len;
    frame[1] = code;
    frame[2] = (uint8_t)tn;
    frame[3] = (uint8_t)(tn >> 8);

    uint8_t iv[FELICA_V2_BLOCK_LEN];
    uint8_t mac[FELICA_V2_MAC_LEN];
    felica_v2_sm_iv(s, len, code, frame + 2, iv);
    if (felica_v2_sm_mac(s, iv, plain, plain_len, mac) != PM3_SUCCESS) {
        return PM3_ESOFT;
    }

    int res = felica_v2_sm_ofb(s, iv, plain, plain_len, frame + 4, mac, frame + 4 + plain_len);
    *frame_len = len;
    return res;
}

// frame starts at LEN (after sync); checks the MAC, returns plaintext and TN
static int felica_v2_sm_unwrap(const felica_v2_session_t *s, const uint8_t *frame, size_t frame_size, uint8_t code,
                               uint8_t *plain, size_t *plain_len, uint16_t *tn) {
    if (frame_size < FELICA_V2_SM_OVERHEAD || frame[0] < FELICA_V2_SM_OVERHEAD || frame[0] > frame_size || frame[1] != code) {
        return PM3_ELENGTH;
    }

    const size_t len = frame[0] - FELICA_V2_SM_OVERHEAD;
    uint8_t iv[FELICA_V2_BLOCK_LEN];
    uint8_t mac[FELICA_V2_MAC_LEN];
    uint8_t expected[FELICA_V2_MAC_LEN];
    felica_v2_sm_iv(s, frame[0], code, frame + 2, iv);
    if (felica_v2_sm_ofb(s, iv, frame + 4, len, plain, frame + 4 + len, mac) != PM3_SUCCESS ||
            felica_v2_sm_mac(s, iv, plain, len, expected) != PM3_SUCCESS) {
        return PM3_ESOFT;
    }

    *plain_len = len;
    *tn = (uint16_t)(frame[2] | (frame[3] << 8));
    return memcmp(mac, expected, sizeof(mac)) == 0 ? PM3_SUCCESS : PM3_ECRC;
}

static int felica_v2_parse_node_list(CLIParserContext *ctx, int idx, uint8_t *codes, uint8_t *count) {
    int len = 0;
    if (CLIParamHexToBuf(arg_get_str(ctx, idx), codes, FELICA_V2_MAX_NODES * 2, &len) || len == 0 || (len % 2)) {
        PrintAndLogEx(ERR, "Node code list must be 1..%u codes, 2 bytes each ( little endian )", FELICA_V2_MAX_NODES);
        return PM3_EINVARG;
    }
    *count = (uint8_t)(len / 2);
    return PM3_SUCCESS;
}

// block list elements are 2 bytes when bit 7 is set, 3 bytes otherwise
static bool felica_v2_count_ble(const uint8_t *ble, size_t len, uint8_t *count) {
    size_t i = 0;
    size_t n = 0;
    while (i < len) {
        i += (ble[i] & 0x80) ? 2 : 3;
        n++;
    }
    if (i != len || n == 0 || n > 0xFF) {
        return false;
    }
    *count = (uint8_t)n;
    return true;
}

// sends a session frame, a field left on by the previous step is required
static int felica_v2_session_send(uint8_t *frame, uint16_t frame_len, uint8_t expected, bool keep, bool verbose,
                                  PacketResponseNG *resp, const char *name) {
    uint8_t flags = FELICA_APPEND_CRC | FELICA_RAW;
    if (keep) {
        flags |= FELICA_NO_DISCONNECT;
    }

    if (send_felica_payload_with_retries(flags, frame_len, frame, verbose, expected,
                                         FELICA_DEFAULT_TIMEOUT_MS, 0, 0, true, resp, name) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No valid %s response", name);
        felica_v2_session_end(true);
        return PM3_ERFTRANS;
    }

    felica_v2_session.field_kept = keep;
    if (keep == false) {
        felica_v2_session.auth1_ok = false;
        felica_v2_session.auth2_ok = false;
    }
    return PM3_SUCCESS;
}

static bool felica_v2_session_ready(bool need_auth2) {
    if (felica_v2_session.auth1_ok == false || felica_v2_session.field_kept == false) {
        PrintAndLogEx(WARNING, "No AES session. Run `" _YELLOW_("hf felica auth1v2") "` with keys and " _YELLOW_("-k") " first");
        return false;
    }

    if (need_auth2 && felica_v2_session.auth2_ok == false) {
        PrintAndLogEx(WARNING, "Mutual authentication not complete. Run `" _YELLOW_("hf felica auth2v2 -k") "` first");
        return false;
    }
    return true;
}

static int CmdHFFelicaRequestServiceV2(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica rqservicev2",
                  "Use this command to verify the existence of Area or Service, and to acquire Key Version ( v2 ).\n"
                  "The card returns the encryption identifier and AES key versions, followed by DES key versions\n"
                  "when it holds both. Node codes are given in little endian, FFFF is the System.",
                  "hf felica rqservicev2 -c FFFF\n"
                  "hf felica rqservicev2 -c FFFF00000008\n"
                  "hf felica rqservicev2 --idm 010110019822D501 -c FFFF00000008"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("c", "code", "<hex>", "Node Code List ( little endian ), 1..32 codes"),
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t codes[FELICA_V2_MAX_NODES * 2] = {0};
    uint8_t count = 0;
    if (felica_v2_parse_node_list(ctx, 1, codes, &count) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), idm, sizeof(idm), &ilen);
    CLIParserFree(ctx);
    if (res) {
        return PM3_EINVARG;
    }

    uint8_t resolved_idm[8] = {0};
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, resolved_idm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint16_t nodes_le[FELICA_V2_MAX_NODES] = {0};
    for (size_t i = 0; i < count; i++) {
        nodes_le[i] = (uint16_t)(codes[i * 2] | (codes[i * 2 + 1] << 8));
    }

    felica_request_service_v2_key_versions_t kv;
    res = felica_request_service_v2_key_versions(FELICA_CONNECT | FELICA_NO_SELECT | FELICA_APPEND_CRC | FELICA_RAW,
                                                 resolved_idm, nodes_le, count, 0, &kv);
    DropField();
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No valid Request Service v2 response ( no answer, status error, or v2 not supported )");
        return res;
    }

    const felica_encryption_identifier_info_t *info = felica_encryption_identifier_get_info(kv.encryption_identifier);
    PrintAndLogEx(SUCCESS, "IDm............. %s", sprint_hex_inrow(resolved_idm, sizeof(resolved_idm)));
    PrintAndLogEx(SUCCESS, "Encryption id... %02X ( %s )", kv.encryption_identifier, info ? info->name : "unknown");
    PrintAndLogEx(INFO, "Node   AES    DES");
    for (size_t i = 0; i < count; i++) {
        char des[8] = "--";
        if (kv.has_des_key_versions) {
            snprintf(des, sizeof(des), "%04X", kv.des_key_versions_le[i]);
        }
        PrintAndLogEx(INFO, "%04X   %04X   %s", nodes_le[i], kv.aes_key_versions_le[i], des);
    }
    return PM3_SUCCESS;
}

static int CmdHFFelicaAuthentication1V2(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica auth1v2",
                  "Start AES mutual authentication with Authentication1 v2.\n"
                  "Raw mode sends --c1a as given and prints C1B, C2A and C3C, no keys needed.\n"
                  "Key mode uses card key H = K_group XOR K_ind, checks C1B and recovers R2.\n"
                  "Use -k to keep the field on for `hf felica auth2v2`.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica auth1v2 -c FFFF00000008 --c1a 00000000000000000000000000000000\n"
                  "hf felica auth1v2 -c 00000008 --kgroup 3925042E238282F085BCEE62593C2385 --kind 00000000000000000000000000000000 -k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("c", "code", "<hex>", "Node Code List ( little endian ), 1..32 codes"),
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_str0(NULL, "op", "<hex>", "operation parameter, 1 byte ( def 00 )"),
        arg_str0(NULL, "c1a", "<hex>", "raw C1A challenge, 16 bytes"),
        arg_str0(NULL, "kgroup", "<hex>", "AES group key, 16 bytes"),
        arg_str0(NULL, "kind", "<hex>", "AES individualisation code K_ind, 16 bytes"),
        arg_lit0("k", "keep", "keep field on for auth2v2"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t codes[FELICA_V2_MAX_NODES * 2] = {0};
    uint8_t count = 0;
    if (felica_v2_parse_node_list(ctx, 1, codes, &count) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t idm[8] = {0};
    int ilen = 0;
    uint8_t op[1] = {0};
    int oplen = 0;
    uint8_t c1a[FELICA_V2_BLOCK_LEN] = {0};
    int c1alen = 0;
    uint8_t kgroup[FELICA_V2_BLOCK_LEN] = {0};
    int kglen = 0;
    uint8_t kind[FELICA_V2_BLOCK_LEN] = {0};
    int kilen = 0;
    if (CLIParamHexToBuf(arg_get_str(ctx, 2), idm, sizeof(idm), &ilen) ||
            CLIParamHexToBuf(arg_get_str(ctx, 3), op, sizeof(op), &oplen) ||
            CLIParamHexToBuf(arg_get_str(ctx, 4), c1a, sizeof(c1a), &c1alen) ||
            CLIParamHexToBuf(arg_get_str(ctx, 5), kgroup, sizeof(kgroup), &kglen) ||
            CLIParamHexToBuf(arg_get_str(ctx, 6), kind, sizeof(kind), &kilen)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    bool keep = arg_get_lit(ctx, 7);
    bool verbose = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    const bool raw = (c1alen != 0);
    if (raw == (kglen != 0)) {
        PrintAndLogEx(ERR, "Give either --c1a ( raw ) or --kgroup ( key mode )");
        return PM3_EINVARG;
    }

    if ((raw && c1alen != FELICA_V2_BLOCK_LEN) || (raw == false && kglen != FELICA_V2_BLOCK_LEN) ||
            (kilen != 0 && kilen != FELICA_V2_BLOCK_LEN)) {
        PrintAndLogEx(ERR, "C1A, K_group and K_ind are 16 bytes each");
        return PM3_EINVARG;
    }

    // K_ind is derived per card by the issuer, out of spec
    if (raw == false && kilen == 0) {
        PrintAndLogEx(ERR, "Key mode needs " _YELLOW_("--kind") ", its derivation is not known");
        return PM3_EINVARG;
    }

    felica_v2_session_end(false);

    uint8_t resolved_idm[8] = {0};
    int res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, resolved_idm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    felica_v2_session_t *s = &felica_v2_session;
    uint8_t beta[FELICA_V2_BLOCK_LEN] = {0};
    if (raw == false) {
        uint8_t h[FELICA_V2_BLOCK_LEN];
        for (size_t i = 0; i < sizeof(h); i++) {
            h[i] = kgroup[i] ^ kind[i];
        }
        res = felica_v2_transform_keys(h, resolved_idm, s->alpha, beta);
        mbedtls_platform_zeroize(h, sizeof(h));
        if (res != PM3_SUCCESS ||
                pcrypto_rng_fill_oneshot(s->r1, sizeof(s->r1), "hf_felica_auth1v2") != PM3_SUCCESS ||
                felica_v2_aes_enc(s->alpha, s->r1, c1a)) {
            felica_v2_session_end(false);
            return PM3_ESOFT;
        }
    }

    // LEN 40 IDm op n nodes(LE) C1A
    uint8_t frame[2 + 8 + 2 + (FELICA_V2_MAX_NODES * 2) + FELICA_V2_BLOCK_LEN] = {0};
    uint16_t frame_len = (uint16_t)(28 + (count * 2));
    frame[0] = (uint8_t)frame_len;
    frame[1] = FELICA_AUTHENTICATION1_V2_REQ;
    memcpy(frame + 2, resolved_idm, 8);
    frame[10] = op[0];
    frame[11] = count;
    memcpy(frame + 12, codes, count * 2);
    memcpy(frame + 12 + (count * 2), c1a, FELICA_V2_BLOCK_LEN);

    if (verbose) {
        PrintAndLogEx(INFO, "C1A............ %s", sprint_hex_inrow(c1a, sizeof(c1a)));
    }

    uint8_t flags = FELICA_CONNECT | FELICA_NO_SELECT | FELICA_APPEND_CRC | FELICA_RAW;
    if (keep) {
        flags |= FELICA_NO_DISCONNECT;
    }

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(flags, frame_len, frame, verbose, FELICA_AUTHENTICATION1_V2_RES,
                                         FELICA_DEFAULT_TIMEOUT_MS, 0, 0, true, &resp, "authentication1 v2") != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No Authentication1 v2 response ( card refused the node list, or no AES )");
        felica_v2_session_end(true);
        return PM3_ERFTRANS;
    }

    // B2 4D LEN 41 IDm C1B C2A C3C
    const uint8_t *r = resp.data.asBytes;
    if (resp.length < 2 + FELICA_V2_AUTH1_RES_LEN || r[2] != FELICA_V2_AUTH1_RES_LEN || memcmp(r + 4, resolved_idm, 8) != 0) {
        PrintAndLogEx(ERR, "Got wrong frame format");
        felica_v2_session_end(true);
        return PM3_ESOFT;
    }

    const uint8_t *c1b = r + 12;
    const uint8_t *c2a = r + 28;
    memcpy(s->c3c, r + 44, FELICA_V2_C3C_LEN);

    PrintAndLogEx(SUCCESS, "Auth1 v2 response:");
    PrintAndLogEx(SUCCESS, "IDm............ %s", sprint_hex_inrow(r + 4, 8));
    PrintAndLogEx(SUCCESS, "C1B............ %s", sprint_hex_inrow(c1b, FELICA_V2_BLOCK_LEN));
    PrintAndLogEx(SUCCESS, "C2A............ %s", sprint_hex_inrow(c2a, FELICA_V2_BLOCK_LEN));
    PrintAndLogEx(SUCCESS, "C3C............ %s", sprint_hex_inrow(s->c3c, FELICA_V2_C3C_LEN));

    if (raw) {
        felica_v2_session_end(keep == false);
        return PM3_SUCCESS;
    }

    // beta' = beta XOR (C3C | 00*12)
    for (size_t i = 0; i < FELICA_V2_C3C_LEN; i++) {
        beta[i] ^= s->c3c[i];
    }

    uint8_t expected_c1b[FELICA_V2_BLOCK_LEN] = {0};
    if (felica_v2_aes_enc(beta, s->r1, expected_c1b) || memcmp(expected_c1b, c1b, FELICA_V2_BLOCK_LEN) != 0) {
        PrintAndLogEx(ERR, "C1B does not match, wrong keys");
        if (verbose) {
            PrintAndLogEx(INFO, "Expected C1B... %s", sprint_hex_inrow(expected_c1b, sizeof(expected_c1b)));
        }
        mbedtls_platform_zeroize(beta, sizeof(beta));
        felica_v2_session_end(true);
        return PM3_ESOFT;
    }

    res = felica_v2_aes_dec(beta, c2a, s->r2);
    mbedtls_platform_zeroize(beta, sizeof(beta));
    if (res || felica_v2_session_keys(s) != PM3_SUCCESS) {
        felica_v2_session_end(true);
        return PM3_ESOFT;
    }

    memcpy(s->idm, resolved_idm, sizeof(s->idm));
    s->auth1_ok = true;
    s->field_kept = keep;
    PrintAndLogEx(SUCCESS, "C1B ( " _GREEN_("ok") " ), card authenticated");
    if (keep) {
        PrintAndLogEx(HINT, "Hint: complete with `" _YELLOW_("hf felica auth2v2 -k") "`");
    } else {
        felica_v2_session_end(false);
        PrintAndLogEx(HINT, "Hint: use " _YELLOW_("-k") " to continue with `" _YELLOW_("hf felica auth2v2") "`");
    }
    return PM3_SUCCESS;
}

static int CmdHFFelicaAuthentication2V2(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica auth2v2",
                  "Complete AES mutual authentication with Authentication2 v2.\n"
                  "Needs a key mode `hf felica auth1v2 -k` right before. Use -k to keep the field on for readv2/writev2.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica auth2v2 -k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k", "keep", "keep field on for readv2/writev2"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool keep = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (felica_v2_session_ready(false) == false) {
        return PM3_EINVARG;
    }

    felica_v2_session_t *s = &felica_v2_session;

    // LEN 42 IDm C2B, C2B = AES_alpha(R2)
    uint8_t frame[FELICA_V2_AUTH2_REQ_LEN] = {FELICA_V2_AUTH2_REQ_LEN, FELICA_AUTHENTICATION2_V2_REQ};
    memcpy(frame + 2, s->idm, 8);
    if (felica_v2_aes_enc(s->alpha, s->r2, frame + 10)) {
        felica_v2_session_end(true);
        return PM3_ESOFT;
    }

    PacketResponseNG resp;
    if (felica_v2_session_send(frame, sizeof(frame), FELICA_AUTHENTICATION2_V2_RES, keep, verbose, &resp, "authentication2 v2") != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    // B2 4D LEN 43 TN Enc(IDi PMi) EncMAC
    uint8_t plain[FELICA_V2_SM_MAX_PLAIN] = {0};
    size_t plain_len = 0;
    uint16_t tn = 0;
    int res = felica_v2_sm_unwrap(s, resp.data.asBytes + 2, resp.length - 2, FELICA_AUTHENTICATION2_V2_RES, plain, &plain_len, &tn);
    if (res != PM3_SUCCESS || plain_len != 16) {
        PrintAndLogEx(ERR, "Auth2 v2 response MAC mismatch or bad length");
        felica_v2_session_end(true);
        return PM3_ESOFT;
    }

    s->tn = tn;
    s->auth2_ok = true;
    PrintAndLogEx(SUCCESS, "Auth2 v2 response:");
    PrintAndLogEx(SUCCESS, "TN............. %04X", tn);
    PrintAndLogEx(SUCCESS, "IDi............ %s", sprint_hex_inrow(plain, 8));
    PrintAndLogEx(SUCCESS, "PMi............ %s", sprint_hex_inrow(plain + 8, 8));
    PrintAndLogEx(SUCCESS, "Mutual authentication ( " _GREEN_("ok") " )");
    if (keep == false) {
        felica_v2_session_end(false);
    }
    return PM3_SUCCESS;
}

// sends Read/Write v2 with TN = last card TN + 1, returns the response plaintext
static int felica_v2_secure_exchange(uint8_t code, const uint8_t *plain, size_t plain_len, bool keep, bool verbose,
                                     uint8_t *out, size_t *out_len, const char *name) {
    felica_v2_session_t *s = &felica_v2_session;
    uint8_t frame[0xFF] = {0};
    uint16_t frame_len = 0;
    const uint16_t tn = (uint16_t)(s->tn + 1);
    if (felica_v2_sm_wrap(s, code, tn, plain, plain_len, frame, &frame_len) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Payload too long");
        return PM3_EINVARG;
    }

    PacketResponseNG resp;
    if (felica_v2_session_send(frame, frame_len, code + 1, keep, verbose, &resp, name) != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    uint16_t card_tn = 0;
    int res = felica_v2_sm_unwrap(s, resp.data.asBytes + 2, resp.length - 2, code + 1, out, out_len, &card_tn);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Response MAC mismatch or bad length");
        felica_v2_session_end(true);
        return PM3_ESOFT;
    }

    if (card_tn != (uint16_t)(tn + 1)) {
        PrintAndLogEx(WARNING, "Card TN %04X, expected %04X", card_tn, (uint16_t)(tn + 1));
    }
    s->tn = card_tn;
    if (keep == false) {
        felica_v2_session_end(false);
    }
    return PM3_SUCCESS;
}

static int CmdHFFelicaReadV2(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica readv2",
                  "Read blocks from authentication-required Services in an AES session ( Read v2 ).\n"
                  "Block list elements refer to the node list order of auth1v2.\n"
                  "Needs `hf felica auth2v2 -k` right before.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica readv2 -b 8000\n"
                  "hf felica readv2 -b 800080018002 -k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("b", "ble", "<hex>", "block list elements, 2 or 3 bytes each"),
        arg_lit0("k", "keep", "keep field on for further commands"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t plain[FELICA_V2_SM_MAX_PLAIN] = {0};
    int blelen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), plain + 1, sizeof(plain) - 1, &blelen);
    bool keep = arg_get_lit(ctx, 2);
    bool verbose = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);
    if (res || felica_v2_count_ble(plain + 1, blelen, plain) == false) {
        PrintAndLogEx(ERR, "Invalid block list");
        return PM3_EINVARG;
    }

    if (felica_v2_session_ready(true) == false) {
        return PM3_EINVARG;
    }

    uint8_t out[FELICA_V2_SM_MAX_PLAIN] = {0};
    size_t out_len = 0;
    res = felica_v2_secure_exchange(FELICA_READ_SECURE_V2_REQ, plain, 1 + blelen, keep, verbose, out, &out_len, "read v2");
    if (res != PM3_SUCCESS) {
        return res;
    }

    // SF1 SF2 [n data(16n)]
    if (out_len < 2) {
        PrintAndLogEx(ERR, "Short Read v2 response");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Status Flag1... %02X", out[0]);
    PrintAndLogEx(SUCCESS, "Status Flag2... %02X", out[1]);
    if (out[0] != 0x00 || out_len < 3) {
        return PM3_ESOFT;
    }

    const size_t n = out[2];
    if (out_len < 3 + (n * 16)) {
        PrintAndLogEx(ERR, "Short Read v2 response");
        return PM3_ESOFT;
    }

    for (size_t i = 0; i < n; i++) {
        PrintAndLogEx(SUCCESS, "%2zu | %s", i, sprint_hex(out + 3 + (i * 16), 16));
    }
    return PM3_SUCCESS;
}

static int CmdHFFelicaWriteV2(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica writev2",
                  "Write blocks to authentication-required Services in an AES session ( Write v2 ).\n"
                  "Block list elements refer to the node list order of auth1v2.\n"
                  "Needs `hf felica auth2v2 -k` right before.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica writev2 -b 8000 -d 000102030405060708090A0B0C0D0E0F"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("b", "ble", "<hex>", "block list elements, 2 or 3 bytes each"),
        arg_str1("d", "data", "<hex>", "block data, 16 bytes per block"),
        arg_lit0("k", "keep", "keep field on for further commands"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t ble[FELICA_V2_SM_MAX_PLAIN] = {0};
    int blelen = 0;
    uint8_t data[FELICA_V2_SM_MAX_PLAIN] = {0};
    int dlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), ble, sizeof(ble), &blelen);
    res |= CLIParamHexToBuf(arg_get_str(ctx, 2), data, sizeof(data), &dlen);
    bool keep = arg_get_lit(ctx, 3);
    bool verbose = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    uint8_t n = 0;
    if (res || felica_v2_count_ble(ble, blelen, &n) == false || dlen != n * 16 ||
            1 + blelen + dlen > (int)FELICA_V2_SM_MAX_PLAIN) {
        PrintAndLogEx(ERR, "Invalid block list or data length, need 16 bytes per block");
        return PM3_EINVARG;
    }

    if (felica_v2_session_ready(true) == false) {
        return PM3_EINVARG;
    }

    // n BLE data
    uint8_t plain[FELICA_V2_SM_MAX_PLAIN] = {0};
    plain[0] = n;
    memcpy(plain + 1, ble, blelen);
    memcpy(plain + 1 + blelen, data, dlen);

    uint8_t out[FELICA_V2_SM_MAX_PLAIN] = {0};
    size_t out_len = 0;
    res = felica_v2_secure_exchange(FELICA_WRITE_SECURE_V2_REQ, plain, 1 + blelen + dlen, keep, verbose, out, &out_len, "write v2");
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (out_len < 2) {
        PrintAndLogEx(ERR, "Short Write v2 response");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Status Flag1... %02X", out[0]);
    PrintAndLogEx(SUCCESS, "Status Flag2... %02X", out[1]);
    return (out[0] == 0x00) ? PM3_SUCCESS : PM3_ESOFT;
}

static int CmdHFFelicaGetSystemStatus(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica getsysstatus",
                  "Use this command to acquire the setup information in System ( Get System Status ).\n"
                  "The meaning of the returned flag and data is unknown, they are printed raw.",
                  "hf felica getsysstatus\n"
                  "hf felica getsysstatus --idm 11100910C11BC407"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), idm, sizeof(idm), &ilen);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);
    if (res) {
        return PM3_EINVARG;
    }

    // LEN 38 IDm reserved(2)
    uint8_t frame[12] = {sizeof(frame), FELICA_GET_SYSTEM_STATUS_REQ};
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, frame + 2);
    if (res != PM3_SUCCESS) {
        return res;
    }

    PacketResponseNG resp;
    if (send_felica_payload_with_retries(FELICA_CONNECT | FELICA_NO_SELECT | FELICA_APPEND_CRC | FELICA_RAW,
                                         sizeof(frame), frame, verbose, FELICA_GET_SYSTEM_STATUS_RES,
                                         FELICA_DEFAULT_TIMEOUT_MS, 0, 0, true, &resp, "get system status") != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Got no response from card");
        return PM3_ERFTRANS;
    }

    // B2 4D LEN 39 IDm SF1 SF2 [flag n data]
    const uint8_t *r = resp.data.asBytes;
    const size_t end = (size_t)r[2] + 2;
    if (resp.length < 14 || end > resp.length) {
        PrintAndLogEx(ERR, "Got wrong frame format");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "IDm............ %s", sprint_hex_inrow(r + 4, 8));
    PrintAndLogEx(SUCCESS, "Status Flag1... %02X", r[12]);
    PrintAndLogEx(SUCCESS, "Status Flag2... %02X", r[13]);
    if (r[12] != 0x00 || end < 16) {
        return PM3_SUCCESS;
    }

    const size_t n = r[15];
    PrintAndLogEx(SUCCESS, "Flag........... %02X", r[14]);
    if (16 + n > end) {
        PrintAndLogEx(WARNING, "Data length %zu exceeds frame", n);
        return PM3_ESOFT;
    }
    PrintAndLogEx(SUCCESS, "Data........... %s", n ? sprint_hex_inrow(r + 16, n) : "( none )");
    return PM3_SUCCESS;
}

/**
 * Command parser for wrunencrypted.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaWritePlain(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica wrbl",
                  "Use this command to write block data to authentication-not-required Service.\n\n"
                  " - Mode shall be Mode0.\n"
                  " - Un-/Ssuccessful == Status Flag1 and Flag2",
                  "hf felica wrbl --sn 01 --scl CB10 --bn 01 --ble 8001 -d 0102030405060708090A0B0C0D0E0F10\n"
                  "hf felica wrbl --idm 01100910c11bc407 --sn 01 --scl CB10 --bn 01 --ble 8001 -d 0102030405060708090A0B0C0D0E0F10\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("d", "data", "<hex>", "data, 16 hex bytes"),
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_str0(NULL, "sn",  "<hex>", "number of service"),
        arg_str0(NULL, "scl", "<hex>", "service code list"),
        arg_str0(NULL, "bn",  "<hex>", "number of block"),
        arg_str0(NULL, "ble", "<hex>", "block list element ( def 2|3 bytes )"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t userdata[16] = {0};
    int udlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), userdata, sizeof(userdata), &udlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t idm[8] = {0};
    int ilen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 2), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t sn[1] = {0};
    int snlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 3), sn, sizeof(sn), &snlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t scl[2] = {0};
    int scllen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 4), scl, sizeof(scl), &scllen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t bn[1] = {0};
    int bnlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 5), bn, sizeof(bn), &bnlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t ble[3] = {0};
    int blelen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 6), ble, sizeof(ble), &blelen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool verbose = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (verbose) {
        print_number_of_service_constraints();
        print_number_of_block_constraints();
        print_service_code_list_constraints();
        print_block_list_element_constraints();
        print_status_flag1_interpretation();
        print_status_flag2_interpration();
        return PM3_SUCCESS;
    }

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));
    data[0] = 0x20; // Static length
    data[1] = 0x08; // Command ID

    // Length (1)
    // Command ID (1)
    // IDm (8)
    // Number of Service (1)
    // Service Code List(2)
    // Number of Block(1)
    // Block List(3)
    // Block Data(16)

    uint16_t datalen = 32; // Length (1), Command ID (1), IDm (8), Number of Service (1), Service Code List(2), Number of Block(1), Block List(3), Block Data(16)
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, data + 2);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (blelen == 3) {
        datalen++;
    }

    // Number of Service 1, Service Code List 2, Number of Block 1, Block List Element 2, Data 16

    // Service Number 1 byte
    if (snlen) {
        data[10] = sn[0];
    }
    // Service Code List 2 bytes
    if (scllen) {
        data[11] = scl[0];
        data[12] = scl[1];
    }

    // Block number 1 byte
    if (bnlen) {
        data[13] = bn[0];
    }

    // Block List Element 2|3 bytes
    if (blelen) {
        memcpy(data + 14, ble, blelen);
    }

    // data to be written, 16 bytes
    if (udlen) {
        memcpy(data + 14 + blelen, userdata, sizeof(userdata));
    }

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);

    felica_status_response_t wr_noCry_resp;
    if (send_write_without_encryption(flags, datalen, data, 1, &wr_noCry_resp) == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "IDm............ %s", sprint_hex(wr_noCry_resp.frame_response.IDm, sizeof(wr_noCry_resp.frame_response.IDm)));
        PrintAndLogEx(SUCCESS, "Status Flag1... %s", sprint_hex(wr_noCry_resp.status_flags.status_flag1, sizeof(wr_noCry_resp.status_flags.status_flag1)));
        PrintAndLogEx(SUCCESS, "Status Flag2... %s\n", sprint_hex(wr_noCry_resp.status_flags.status_flag2, sizeof(wr_noCry_resp.status_flags.status_flag2)));
        if (wr_noCry_resp.status_flags.status_flag1[0] == 0x00 && wr_noCry_resp.status_flags.status_flag2[0] == 0x00) {
            PrintAndLogEx(SUCCESS, "Writing data successful!");
        } else {
            PrintAndLogEx(FAILED, "Something went wrong! Check status flags.");
        }
    }

    return PM3_SUCCESS;
}

static int CmdHFFelicaRead(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica read",
                  "Read blocks from authentication-required Services in a DES session ( Read 0x14 ).\n"
                  "Block list elements refer to the service list order of auth1.\n"
                  "Needs `hf felica auth2 -k` right before.\n"
                  _RED_("INCOMPLETE / EXPERIMENTAL COMMAND!!!"),
                  "hf felica read -b 8000\n"
                  "hf felica read -b 800080018100 -k"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("b", "ble", "<hex>", "block list elements, 2 or 3 bytes each"),
        arg_lit0("k", "keep", "keep field on for further commands"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t plain[0x100] = {0};
    int blelen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), plain + 1, sizeof(plain) - 1, &blelen);
    bool keep = arg_get_lit(ctx, 2);
    bool verbose = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);
    if (res || felica_v2_count_ble(plain + 1, blelen, plain) == false) {
        PrintAndLogEx(ERR, "Invalid block list");
        return PM3_EINVARG;
    }

    if (felica_des_session_ready(true) == false) {
        return PM3_EINVARG;
    }

    uint8_t out[0x100] = {0};
    size_t out_len = 0;
    res = felica_des_secure_exchange(FELICA_READ_SECURE_REQ, plain, 1 + blelen, keep, verbose, out, sizeof(out), &out_len, "read");
    if (res != PM3_SUCCESS) {
        return res;
    }

    // SF1 SF2 [n data(16n)]
    if (out_len < 2) {
        PrintAndLogEx(ERR, "Short Read response");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Status Flag1... %02X", out[0]);
    PrintAndLogEx(SUCCESS, "Status Flag2... %02X", out[1]);
    if (out[0] != 0x00 || out_len < 3) {
        return PM3_ESOFT;
    }

    const size_t n = out[2];
    if (out_len < 3 + (n * FELICA_BLK_SIZE)) {
        PrintAndLogEx(ERR, "Short Read response");
        return PM3_ESOFT;
    }

    for (size_t i = 0; i < n; i++) {
        PrintAndLogEx(SUCCESS, "%2zu | %s", i, sprint_hex(out + 3 + (i * FELICA_BLK_SIZE), FELICA_BLK_SIZE));
    }
    return PM3_SUCCESS;
}

/**
 * Command parser for rdunencrypted.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaReadPlain(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica rdbl",
                  "Use this command to read block data from authentication-not-required Service.\n\n"
                  " - Mode shall be Mode0.\n"
                  " - Successful == block data\n"
                  " - Unsuccessful == Status Flag1 and Flag2",
                  "hf felica rdbl --sn 01 --scl 8B00 --bn 01 --ble 8000\n"
                  "hf felica rdbl --sn 01 --scl 4B18 --bn 01 --ble 8000 -b\n"
                  "hf felica rdbl --idm 01100910c11bc407 --sn 01 --scl 8B00 --bn 01 --ble 8000\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("b", NULL, "get all block list elements 00 -> FF"),
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_lit0("l", "long", "use 3 byte block list element block number"),
        arg_str0(NULL, "sn",  "<hex>", "number of service"),
        arg_str0(NULL, "scl", "<hex>", "service code list"),
        arg_str0(NULL, "bn",  "<hex>", "number of block"),
        arg_str0(NULL, "ble", "<hex>", "block list element ( def 2|3 bytes )"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool all_block_list_elements = arg_get_lit(ctx, 1);

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t long_block_numbers = arg_get_lit(ctx, 3);

    uint8_t sn[1] = {0};
    int snlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 4), sn, sizeof(sn), &snlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t scl[2] = {0};
    int scllen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 5), scl, sizeof(scl), &scllen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t bn[1] = {0};
    int bnlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 6), bn, sizeof(bn), &bnlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t ble[3] = {0};
    int blelen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 7), ble, sizeof(ble), &blelen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool verbose = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);
    if (verbose) {
        print_number_of_service_constraints();
        print_number_of_block_constraints();
        print_service_code_list_constraints();
        print_block_list_element_constraints();
        print_status_flag1_interpretation();
        print_status_flag2_interpration();
        return PM3_SUCCESS;
    }

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));
    data[0] = 0x10; // Static length
    data[1] = 0x06; // Command ID

    uint16_t datalen = 16; // Length (1), Command ID (1), IDm (8), Number of Service (1), Service Code List(2), Number of Block(1), Block List(3)
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, data + 2);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (long_block_numbers) {
        datalen++;
    }

    // Number of Service 1, Service Code List 2, Number of Block 1, Block List Element 2|3
    if (snlen) {
        data[10] = sn[0];
    }
    if (scllen) {
        data[11] = scl[0];
        data[12] = scl[1];
    }
    if (bnlen) {
        data[13] = bn[0];
    }
    if (blelen)
        memcpy(data + 14, ble, blelen);

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);

    PrintAndLogEx(INFO, "block | data  ");
    PrintAndLogEx(INFO, "------+----------------------------------------");

    // main loop block reads
    if (all_block_list_elements) {

        const uint32_t last_blockno = long_block_numbers ? 0xFFFFU : 0xFFU;

        for (uint32_t i = 0x00; i <= last_blockno; i++) {
            if (long_block_numbers) {
                data[14] &= 0x7FU;
                data[15] = (uint8_t)(i & 0xFFU);
                data[16] = (uint8_t)((i >> 8) & 0xFFU);
            } else {
                data[14] |= 0x80U;
                data[15] = (uint8_t)(i & 0xFFU);
            }
            felica_read_without_encryption_response_t rd_noCry_resp;
            if ((send_read_without_encryption(flags, datalen, data, 0, &rd_noCry_resp) == PM3_SUCCESS)) {
                print_read_without_encryption_response(&rd_noCry_resp, (uint16_t)i);
            } else {
                break;
            }
        }
    } else {
        felica_read_without_encryption_response_t rd_noCry_resp;
        if (send_read_without_encryption(flags, datalen, data, 1, &rd_noCry_resp) == PM3_SUCCESS) {
            print_read_without_encryption_response(&rd_noCry_resp, bnlen ? bn[0] : 0);
        }
    }
    return PM3_SUCCESS;
}

/**
 * Command parser for rqresponse
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaRequestResponse(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica rqresponse",
                  "Use this command to verify the existence of a card and its Mode.\n"
                  " - current mode of the card is returned",
                  "hf felica rqresponse --idm 11100910C11BC407\n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    CLIParserFree(ctx);

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));
    data[0] = 0x0A; // Static length
    data[1] = 0x04; // Command ID

    uint8_t datalen = 10; // Length (1), Command ID (1), IDm (8)
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, data + 2);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);
    clear_and_send_command(flags, datalen, data, 0);

    PacketResponseNG resp;
    if (waitCmdFelica(false, &resp, true) == false) {
        PrintAndLogEx(ERR, "Got no response from card");
        return PM3_ERFTRANS;
    }

    felica_request_request_response_t rq_response;
    memcpy(&rq_response, (felica_request_request_response_t *)resp.data.asBytes, sizeof(felica_request_request_response_t));
    if (rq_response.frame_response.IDm[0] != 0) {
        PrintAndLogEx(SUCCESS, "Request Response");
        PrintAndLogEx(SUCCESS, "IDm...... %s", sprint_hex(rq_response.frame_response.IDm, sizeof(rq_response.frame_response.IDm)));
        PrintAndLogEx(SUCCESS, "  Mode... %s", sprint_hex(rq_response.mode, sizeof(rq_response.mode)));
    }

    return PM3_SUCCESS;
}

/**
 * Command parser for rqspecver
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaRequestSpecificationVersion(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica rqspecver",
                  "Use this command to acquire the version of card OS.\n"
                  "Response:\n"
                  " - Format version: Fixed value 00h. Provided only if Status Flag1 = 00h\n"
                  " - Basic version: Each value of version is expressed in BCD notation. Provided only if Status Flag1 = 00h\n"
                  " - Number of Option: number of entries in Option Version List.\n"
                  " - Option version list: BCD notation ( major.minor.patch ), little-endian, provided only if Status Flag1 = 00h",

                  "hf felica rqspecver\n"
                  "hf felica rqspecver -r 0001\n"
                  "hf felica rqspecver --idm 11100910C11BC407 \n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_str0("r", NULL, "<hex>", "set custom reserve"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t reserved[2] = {0, 0};
    int rlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 2), reserved, sizeof(reserved), &rlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool verbose = arg_get_lit(ctx, 3);
    if (verbose) {
        print_status_flag1_interpretation();
        print_status_flag2_interpration();
    }
    CLIParserFree(ctx);

    felica_request_specification_version_request_t request_specification_version_request;
    memset(&request_specification_version_request, 0, sizeof(request_specification_version_request));
    request_specification_version_request.length[0] = sizeof(request_specification_version_request);
    request_specification_version_request.command_code[0] = FELICA_REQUEST_SPECIFICATION_VERSION_REQ;

    if (rlen) {
        memcpy(request_specification_version_request.reserved, reserved, sizeof(reserved));
    }

    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE,
                                       request_specification_version_request.IDm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    felica_request_specification_version_info_t specification_version_info;
    uint8_t flags = FELICA_APPEND_CRC | FELICA_RAW;
    if (send_request_specification_version(flags, sizeof(request_specification_version_request),
                                           (uint8_t *)&request_specification_version_request,
                                           verbose,
                                           true, FELICA_DEFAULT_TIMEOUT_MS, 0,
                                           &specification_version_info) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Got no response from card");
        return PM3_ERFTRANS;
    }

    PrintAndLogEx(SUCCESS, "Got Request Response");
    PrintAndLogEx(SUCCESS, "IDm............ %s",
                  sprint_hex(request_specification_version_request.IDm, sizeof(request_specification_version_request.IDm)));
    PrintAndLogEx(SUCCESS, "Status Flag1... %s",
                  sprint_hex(specification_version_info.status_flags.status_flag1,
                             sizeof(specification_version_info.status_flags.status_flag1)));
    PrintAndLogEx(SUCCESS, "Status Flag2... %s",
                  sprint_hex(specification_version_info.status_flags.status_flag2,
                             sizeof(specification_version_info.status_flags.status_flag2)));

    if (specification_version_info.has_specification_version) {
        print_specification_versions(SUCCESS, &specification_version_info, true);

        if (specification_version_info.option_version_count < specification_version_info.number_of_option) {
            PrintAndLogEx(WARNING, "Truncated Option Version List: card returned %u entries, showing %zu",
                          specification_version_info.number_of_option,
                          specification_version_info.option_version_count);
        }
    }

    return PM3_SUCCESS;
}

/**
 * Command parser for resetmode
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaResetMode(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica resetmode",
                  "Use this command to reset Mode to Mode 0.",
                  "hf felica resetmode\n"
                  "hf felica resetmode -r 0001\n"
                  "hf felica resetmode --idm 11100910C11BC407 \n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_str0("r", NULL, "<hex>", "set custom reserve"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t reserved[2] = {0, 0};
    int rlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 2), reserved, sizeof(reserved), &rlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool verbose = arg_get_lit(ctx, 3);
    if (verbose) {
        print_status_flag1_interpretation();
        print_status_flag2_interpration();
    }
    CLIParserFree(ctx);

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));
    data[0] = 0x0C; // Static length
    data[1] = 0x3E; // Command ID

    if (rlen) {
        memcpy(data + 10, reserved, 2);
    } else {
        data[10] = 0x00; // Reserved Value
        data[11] = 0x00; // Reserved Value
    }

    uint16_t datalen = 12; // Length (1), Command ID (1), IDm (8), Reserved (2)
    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, data + 2);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);

    clear_and_send_command(flags, datalen, data, 0);

    PacketResponseNG resp;
    if (waitCmdFelica(false, &resp, true) == false) {
        PrintAndLogEx(ERR, "Got no response from card");
        return PM3_ERFTRANS;
    }

    felica_status_response_t reset_mode_response;
    memcpy(&reset_mode_response, (felica_status_response_t *)resp.data.asBytes, sizeof(felica_status_response_t));
    if (reset_mode_response.frame_response.IDm[0] != 0) {
        PrintAndLogEx(SUCCESS, "Request Response");
        PrintAndLogEx(SUCCESS, "IDm............ %s", sprint_hex(reset_mode_response.frame_response.IDm, sizeof(reset_mode_response.frame_response.IDm)));
        PrintAndLogEx(SUCCESS, "Status Flag1... %s", sprint_hex(reset_mode_response.status_flags.status_flag1, sizeof(reset_mode_response.status_flags.status_flag1)));
        PrintAndLogEx(SUCCESS, "Status Flag2... %s", sprint_hex(reset_mode_response.status_flags.status_flag2, sizeof(reset_mode_response.status_flags.status_flag2)));
    }
    return PM3_SUCCESS;
}

/**
 * Command parser for rqsyscode
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaRequestSystemCode(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica rqsyscode",
                  "Use this command to acquire System Code registered to the card."
                  "  - if a card is divided into more than one System, \n"
                  "    this command acquires System Code of each System existing in the card.",
                  "hf felica rqsyscode\n"
                  "hf felica rqsyscode --idm 11100910C11BC407 \n"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);


    felica_request_system_code_request_t request_system_code_request;
    memset(&request_system_code_request, 0, sizeof(request_system_code_request));
    request_system_code_request.length[0] = sizeof(request_system_code_request);
    request_system_code_request.command_code[0] = FELICA_REQUEST_SYSTEM_CODE_REQ;

    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, request_system_code_request.IDm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);
    felica_syscode_response_t system_code_response;
    if (send_request_system_code(flags,
                                 sizeof(request_system_code_request), (uint8_t *)&request_system_code_request,
                                 false,
                                 FELICA_DEFAULT_TIMEOUT_MS, FELICA_REQUEST_SYSTEM_CODE_ATTEMPTS - 1U, true,
                                 &system_code_response) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Got no response from card");
        return PM3_ERFTRANS;
    }

    if (system_code_response.frame_response.IDm[0] != 0) {
        PrintAndLogEx(INFO, "Systems........ " _GREEN_("%u"), system_code_response.number_of_systems[0]);

        for (size_t i = 0; i < system_code_response.number_of_systems[0]; i++) {
            felica_print_system_code_annotation(INFO, system_code_response.system_code_list + (i * 2));
        }
    }

    return PM3_SUCCESS;
}

/**
 * Command parser for rqservice.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica dump",
                  "Dump all existing Area Code and Service Code.\n"
                  "Services that need authentication are read with the DES group/user keysets\n"
                  "in `felica/group_user_keys.json` when their key versions match the card.\n",
                  "hf felica dump\n"
                  "hf felica dump --retry 5\n"
                  "hf felica dump --no-auth\n"
                  "hf felica dump --idm 11100910C11BC407\n"
                  "hf felica dump -f my-felica-dump\n"
                  "hf felica dump --ns\n"
                  "hf felica dump --selftest");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "no-auth", "read public services only, skip the keysets"),
        arg_u64_0("r", "retry", "<dec>", "number of retries"),
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_str0("f", "file", "<fn>", "Specify a filename for JSON dump file"),
        arg_lit0(NULL, "ns", "no save to file"),
        arg_lit0(NULL, "no-ic-optimizations", "attempt all commands even if the IC is known not to support them"),
        arg_lit0(NULL, "selftest", "Run the transit parsers self tests and exit"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool no_auth = arg_get_lit(ctx, 1);
    uint32_t retry_count = arg_get_u32_def(ctx, 2, FELICA_DEFAULT_RETRY_COUNT);
    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 3), idm, sizeof(idm), &ilen);
    char filename[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 4), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool nosave = arg_get_lit(ctx, 5);
    bool no_ic_optimizations = arg_get_lit(ctx, 6);
    bool selftest = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);
    if (res) {
        return PM3_EINVARG;
    }

    if (selftest) {
        return transit_felica_selftest();
    }

    // listed as always available so the self test runs offline
    if (IfPm3Felica() == false) {
        PrintAndLogEx(WARNING, "Only offline mode is available, use `" _YELLOW_("--selftest") "`");
        return PM3_ENOTTY;
    }

    const uint64_t dump_started_ms = msclock();
    res = felica_select_target_keep_field(idm, (size_t)ilen, idm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to abort discovery or dumping");

    felica_dump_metadata_t dump_metadata;
    felica_dump_collect_metadata(idm, &dump_metadata);

    uint8_t system_flags = FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    felica_discovered_system_list_t discovered_systems;
    felica_card_capabilities_t caps = {0};
    if (no_ic_optimizations == false) {
        felica_capabilities_apply_ic_annotation(&caps, last_known_card.iccode[0], last_known_card.iccode[1]);
    }
    res = discover_systems(system_flags, idm, &caps, retry_count, &discovered_systems);
    if (res != PM3_SUCCESS || discovered_systems.count == 0) {
        DropField();
        PrintAndLogEx(FAILED, "Unable to discover FeliCa systems.");
        // discovery can succeed and still find nothing, res is PM3_SUCCESS then
        return (res != PM3_SUCCESS) ? res : PM3_ESOFT;
    }

    PrintAndLogEx(INFO, "Discovered " _GREEN_("%u") " system(s).", (unsigned int)discovered_systems.count);

    uint32_t total_discovered_nodes = 0;
    uint32_t total_service_count = 0;
    uint32_t total_public_service_count = 0;
    int final_ret = PM3_SUCCESS;
    felica_dump_system_t dump_systems[FELICA_DISCOVERED_SYSTEM_MAX_COUNT] = {0};
    size_t dump_system_count = 0;

    for (size_t i = 0; i < discovered_systems.count; i++) {
        uint32_t discovered_nodes = 0;
        uint32_t service_count = 0;
        uint32_t public_service_count = 0;
        felica_dump_system_t *dump_system = &dump_systems[dump_system_count];
        const int ret = felica_dump_single_system(&discovered_systems.systems[i], dump_system,
                                                  retry_count, &discovered_nodes, &service_count, &public_service_count);

        if (ret == PM3_EOPABORTED) {
            DropField();
            felica_dump_system_free(dump_system);
            felica_dump_systems_free(dump_systems, dump_system_count);
            return ret;
        }

        if (ret != PM3_SUCCESS) {
            final_ret = ret;
            felica_dump_system_free(dump_system);
            continue;
        }

        dump_system_count++;
        total_discovered_nodes += discovered_nodes;
        total_service_count += service_count;
        total_public_service_count += public_service_count;
    }

    for (size_t i = 0; i < dump_system_count; i++) {
        if (felica_dump_collect_key_versions(&dump_systems[i], retry_count) == PM3_SUCCESS) {
            felica_dump_print_key_versions(&dump_systems[i]);
        }
    }

    uint32_t total_auth_service_count = 0;
    if (no_auth == false) {
        felica_auth_key_store_t auth_keys = {0};
        felica_auth_key_store_load(&auth_keys, false);
        for (size_t i = 0; i < dump_system_count; i++) {
            res = felica_dump_auth_system(&auth_keys, &dump_systems[i], &caps, retry_count, &total_auth_service_count);
            if (res != PM3_SUCCESS) {
                felica_auth_key_store_free(&auth_keys);
                DropField();
                felica_dump_systems_free(dump_systems, dump_system_count);
                return res;
            }
        }
        felica_auth_key_store_free(&auth_keys);
    }

    DropField();

    if (dump_system_count == 0) {
        felica_dump_systems_free(dump_systems, dump_system_count);
        return final_ret;
    }

    felica_dump_run_transit_parsers(dump_systems, dump_system_count);

    if (nosave) {
        PrintAndLogEx(INFO, "Called with no save option");
    } else {
        if (fnlen == 0) {
            snprintf(filename, sizeof(filename), "hf-felica-%s-dump", sprint_hex_inrow(idm, sizeof(idm)));
        }

        json_t *root = felica_dump_systems_json(dump_systems, dump_system_count, &dump_metadata);
        if (root == NULL) {
            felica_dump_systems_free(dump_systems, dump_system_count);
            return PM3_EMALLOC;
        }

        int save_res = saveFileJSONroot(filename, root, JSON_INDENT(2), true);
        json_decref(root);
        if (save_res != PM3_SUCCESS) {
            felica_dump_systems_free(dump_systems, dump_system_count);
            return save_res;
        }
    }

    felica_dump_systems_free(dump_systems, dump_system_count);

    const uint64_t dump_duration_ms = msclock() - dump_started_ms;
    PrintAndLogEx(SUCCESS, "Card dump complete in %" PRIu64 ".%03" PRIu64 " seconds. Dumped %u/%u system(s), discovered %" PRIu32 " node(s), visited %" PRIu32 " service(s), dumped %" PRIu32 " public, %" PRIu32 " authenticated service(s).",
                  dump_duration_ms / 1000U, dump_duration_ms % 1000U,
                  (unsigned int)dump_system_count, (unsigned int)discovered_systems.count,
                  total_discovered_nodes, total_service_count, total_public_service_count, total_auth_service_count);

    return PM3_SUCCESS;
}


/**
 * Command parser for rqservice.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaRequestService(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica rqservice",
                  "Use this command to verify the existence of Area and Service, and to acquire Key Version:\n"
                  "       - When the specified Area or Service exists, the card returns Key Version.\n"
                  "       - When the specified Area or Service does not exist, the card returns FFFFh as Key Version.\n"
                  "For Node Code List of a command packet, Area Code or Service Code of the target\n"
                  "of acquisition of Key Version shall be enumerated in Little Endian format.\n"
                  "If Key Version of System is the target of acquisition, FFFFh shall be specified\n"
                  "in the command packet.",
                  "hf felica rqservice --node 01 --code FFFF\n"
                  "hf felica rqservice -a --code FFFF\n"
                  "hf felica rqservice --idm 011204126417E405 --node 01 --code FFFF"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", "all", "auto node number mode, iterates through all nodes 1 < n < 32"),
        arg_str0("n", "node", "<hex>", "Number of Node"),
        arg_str0("c", "code", "<hex>", "Node Code List ( little endian )"),
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool all_nodes = arg_get_lit(ctx, 1);

    uint8_t node[1] = {0};
    int nlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), node, sizeof(node), &nlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t code[2] = {0, 0};
    int clen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 3), code, sizeof(code), &clen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t idm[8] = {0};
    int ilen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 4), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));

    if (all_nodes == false) {
        // Node Number
        if (nlen == 1) {
            memcpy(data + 10, node, sizeof(node));
        }

        // code
        if (clen == 2) {
            memcpy(data + 11, code, sizeof(code));
        }
    }

    uint8_t datalen = 13; // length (1) + CMD (1) + IDm(8) + Node Number (1) + Node Code List (2)

    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, data + 2);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW);

    data[0] = (datalen & 0xFF);
    data[1] = 0x02; // Service Request Command ID
    if (all_nodes) {

        // send 32 calls
        for (uint8_t i = 1; i < 32; i++) {
            data[10] = i;
            send_request_service(flags, datalen, data, 1);
        }

    } else {
        send_request_service(flags, datalen, data, 1);
    }

    return PM3_SUCCESS;
}

/**
 * Command parser for rqservice.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaDiscoverNodes(const char *Cmd) {
    /* -- CLI boilerplate (method-aware discovery) ------------------- */
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica discnodes",
                  "Dump all existing Area Code and Service Code.\n"
                  "Method: auto | request_code_list | search_service_code | request_service | read_without_encryption",
                  "hf felica discnodes\n"
                  "hf felica discnodes --retry 5\n"
                  "hf felica discnodes --method request_service\n"
                  "hf felica discnodes --idm 11100910C11BC407");
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("r", "retry", "<dec>", "number of retries"),
        arg_str0("m", "method", "<str>", "node discovery method"),
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint32_t retry_count = arg_get_u32_def(ctx, 1, FELICA_DISCOVER_DEFAULT_RETRY_COUNT);
    char method_str[64] = {0};
    int method_len = 0;
    int method_str_status = CLIParamStrToBuf(arg_get_str(ctx, 2), (uint8_t *)method_str, sizeof(method_str), &method_len);
    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 3), idm, sizeof(idm), &ilen);
    felica_node_discovery_method_t selected_method = FELICA_NODE_DISCOVERY_NONE;
    int method_parse_status = PM3_EINVARG;
    if (method_str_status == PM3_SUCCESS) {
        method_str[method_len] = '\0';
        method_parse_status = felica_parse_node_discovery_method(method_str, &selected_method);
    }
    CLIParserFree(ctx);
    if (res != PM3_SUCCESS) {
        return PM3_EINVARG;
    }
    if (method_str_status != PM3_SUCCESS || method_parse_status != PM3_SUCCESS) {
        return method_parse_status;
    }

    res = felica_select_target_keep_field(idm, (size_t)ilen, idm);
    if (res != PM3_SUCCESS) {
        return res;
    }
    const uint8_t *const pmm = (memcmp(last_known_card.IDm, idm, sizeof(idm)) == 0) ? last_known_card.PMm : NULL;

    PrintAndLogEx(HINT, "Area and service codes are printed in network order.");
    PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to abort discovery");

    // Do not set FELICA_CLEARTRACE here; auto discovery may try several methods
    // before finding the supported one, and the trace should include all probes.
    uint8_t flags = FELICA_CONNECT | FELICA_NO_SELECT | FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    felica_scsvcode_context_t scsv_ctx;
    memset(&scsv_ctx, 0, sizeof(scsv_ctx));
    scsv_ctx.area_end_stack[0] = 0xFFFF;

    uint32_t discovered_nodes = 0;
    felica_node_discovery_method_t used_method = FELICA_NODE_DISCOVERY_NONE;
    uint64_t discovery_started = msclock();
    int ret = felica_discover_nodes(idm, pmm, &flags, retry_count,
                                    selected_method,
                                    felica_scsvcode_discovery_visitor, &scsv_ctx,
                                    &used_method, &discovered_nodes);
    uint64_t discovery_duration_ms = msclock() - discovery_started;

    DropField();

    if (ret == PM3_EOPABORTED) {
        felica_scsvcode_print_footer(&scsv_ctx);
        PrintAndLogEx(WARNING, "Node discovery aborted by user after %" PRIu64 " ms. Discovered %" PRIu32 " node(s): %" PRIu32 " area(s), %" PRIu32 " service(s).",
                      discovery_duration_ms, discovered_nodes, scsv_ctx.area_count, scsv_ctx.service_count);
        return ret;
    }

    if (ret != PM3_SUCCESS) {
        if (selected_method != FELICA_NODE_DISCOVERY_NONE) {
            PrintAndLogEx(FAILED, "Node discovery failed with --method %s.", felica_node_discovery_method_cli_name(selected_method));
        } else {
            PrintAndLogEx(FAILED, "Unable to discover nodes using RequestCodeList/SearchServiceCode/RequestService/ReadWithoutEncryption.");
        }
        return ret;
    }

    felica_scsvcode_print_footer(&scsv_ctx);
    PrintAndLogEx(INFO, "Node discovery duration: %" PRIu64 " ms", discovery_duration_ms);

    PrintAndLogEx(SUCCESS, "Service code and area dump complete. Discovered %" PRIu32 " node(s): %" PRIu32 " area(s), %" PRIu32 " service(s).",
                  discovered_nodes, scsv_ctx.area_count, scsv_ctx.service_count);
    return PM3_SUCCESS;
}

/**
 * Command parser for scsvcode.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaDumpServiceArea(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica scsvcode",
                  "Dump all existing Area Code and Service Code.",
                  "hf felica scsvcode\n"
                  "hf felica scsvcode --retry 5\n"
                  "hf felica scsvcode --idm 11100910C11BC407");
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("r", "retry", "<dec>", "number of retries"),
        arg_str0(NULL, "idm", "<hex>", "use custom IDm"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint32_t retry_count = arg_get_u32_def(ctx, 1, FELICA_DEFAULT_RETRY_COUNT);
    uint8_t idm[8] = {0};
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), idm, sizeof(idm), &ilen);
    CLIParserFree(ctx);
    if (res) {
        return PM3_EINVARG;
    }

    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, idm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(HINT, "Area and service codes are printed in network order.");
    PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to abort discovery");

    uint8_t flags = FELICA_CONNECT | FELICA_CLEARTRACE | FELICA_NO_SELECT | FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    felica_scsvcode_context_t scsv_ctx;
    memset(&scsv_ctx, 0, sizeof(scsv_ctx));
    scsv_ctx.area_end_stack[0] = 0xFFFF;

    uint32_t discovered_nodes = 0;
    int ret = felica_discover_nodes(idm, NULL, &flags, retry_count,
                                    FELICA_NODE_DISCOVERY_SEARCH_SERVICE_CODE,
                                    felica_scsvcode_discovery_visitor, &scsv_ctx,
                                    NULL, &discovered_nodes);

    DropField();

    if (ret == PM3_EOPABORTED) {
        felica_scsvcode_print_footer(&scsv_ctx);
        PrintAndLogEx(WARNING, "Service code and area dump aborted by user. Discovered %" PRIu32 " node(s): %" PRIu32 " area(s), %" PRIu32 " service(s).",
                      discovered_nodes, scsv_ctx.area_count, scsv_ctx.service_count);
        return ret;
    }

    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Unable to discover nodes using SearchServiceCode.");
        return ret;
    }

    felica_scsvcode_print_footer(&scsv_ctx);
    PrintAndLogEx(SUCCESS, "Service code and area dump complete. Discovered %" PRIu32 " node(s): %" PRIu32 " area(s), %" PRIu32 " service(s).",
                  discovered_nodes, scsv_ctx.area_count, scsv_ctx.service_count);
    return PM3_SUCCESS;
}

static int CmdHFFelicaSniff(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica sniff",
                  "Sniff the communication between reader and tag\n"
                  "Use `hf felica list` to view collected data.",
                  "hf felica sniff\n"
                  "hf felica sniff -s 10"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("s", "samples", "<dec>", "stop after this many frames ( def 0 = no limit )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    struct p {
        uint32_t samples;
    } PACKED payload;

    payload.samples = arg_get_u32_def(ctx, 1, 0);
    CLIParserFree(ctx);

    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to abort sniffing");
    clearCommandBuffer();
    SendCommandNG(CMD_HF_FELICA_SNIFF, (uint8_t *)&payload, sizeof(payload));

    PacketResponseNG resp;

    bool keypress = kbd_enter_pressed();
    while (keypress == false) {
        keypress = kbd_enter_pressed();

        if (WaitForResponseTimeout(CMD_HF_FELICA_SNIFF, &resp, 500)) {
            break;
        }
    }

    if (keypress) {
        // inform device to break the sniff loop since client has exited
        SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
        WaitForResponse(CMD_HF_FELICA_SNIFF, &resp);
    }

    PrintAndLogEx(INFO, "Done!");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf felica list") "` to view captured tracelog");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("trace save -h") "` to save tracelog for later analysing");
    return PM3_SUCCESS;
}

typedef struct {
    uint8_t *model;
    size_t model_len;
    uint16_t system_count;
    uint16_t node_count;
    uint16_t block_count;
} felica_sim_model_t;

typedef struct {
    felica_sim_system_record_t *systems;
    felica_sim_node_record_t *nodes;
    felica_sim_block_record_t *blocks;
    uint8_t specification_version[FELICA_SIM_SPECIFICATION_VERSION_MAX_LEN];
    size_t specification_version_len;
    uint8_t product_information[FELICA_SIM_PRODUCT_INFORMATION_MAX_LEN];
    size_t product_information_len;
    uint8_t container_issue_information[FELICA_SIM_CONTAINER_ISSUE_INFORMATION_LEN];
    size_t container_issue_information_len;
    size_t system_count;
    size_t system_capacity;
    size_t node_count;
    size_t node_capacity;
    size_t block_count;
    size_t block_capacity;
} felica_sim_model_builder_t;

static void felica_sim_model_free(felica_sim_model_t *model) {
    if (model == NULL) {
        return;
    }
    free(model->model);
    memset(model, 0, sizeof(*model));
}

static void felica_sim_builder_free(felica_sim_model_builder_t *builder) {
    if (builder == NULL) {
        return;
    }
    free(builder->systems);
    free(builder->nodes);
    free(builder->blocks);
    memset(builder, 0, sizeof(*builder));
}

static int felica_sim_reserve(void **ptr, size_t *capacity, size_t elem_size, size_t needed) {
    if (needed <= *capacity) {
        return PM3_SUCCESS;
    }

    size_t new_capacity = (*capacity == 0) ? 16U : *capacity;
    while (new_capacity < needed) {
        if (new_capacity > (SIZE_MAX / 2U)) {
            return PM3_EOVFLOW;
        }
        new_capacity *= 2U;
    }

    if (new_capacity > (SIZE_MAX / elem_size)) {
        return PM3_EOVFLOW;
    }

    void *tmp = realloc(*ptr, new_capacity * elem_size);
    if (tmp == NULL) {
        return PM3_EMALLOC;
    }

    *ptr = tmp;
    *capacity = new_capacity;
    return PM3_SUCCESS;
}

static int felica_sim_builder_add_system(felica_sim_model_builder_t *builder, const felica_sim_system_record_t *system, size_t *index_out) {
    if (builder->system_count >= UINT16_MAX) {
        return PM3_EOVFLOW;
    }
    int ret = felica_sim_reserve((void **)&builder->systems, &builder->system_capacity, sizeof(*builder->systems), builder->system_count + 1U);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    if (index_out) {
        *index_out = builder->system_count;
    }
    builder->systems[builder->system_count++] = *system;
    return PM3_SUCCESS;
}

static int felica_sim_builder_add_node(felica_sim_model_builder_t *builder, const felica_sim_node_record_t *node, size_t *index_out) {
    if (builder->node_count >= UINT16_MAX) {
        return PM3_EOVFLOW;
    }
    int ret = felica_sim_reserve((void **)&builder->nodes, &builder->node_capacity, sizeof(*builder->nodes), builder->node_count + 1U);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    if (index_out) {
        *index_out = builder->node_count;
    }
    builder->nodes[builder->node_count++] = *node;
    return PM3_SUCCESS;
}

static int felica_sim_builder_add_block(felica_sim_model_builder_t *builder, const felica_sim_block_record_t *block) {
    if (builder->block_count >= UINT16_MAX) {
        return PM3_EOVFLOW;
    }
    int ret = felica_sim_reserve((void **)&builder->blocks, &builder->block_capacity, sizeof(*builder->blocks), builder->block_count + 1U);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    builder->blocks[builder->block_count++] = *block;
    return PM3_SUCCESS;
}

static bool felica_sim_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len) {
    if (hex == NULL || out == NULL || strlen(hex) != expected_len * 2U) {
        return false;
    }

    size_t len = 0;
    return hexstr_to_byte_array(hex, out, &len) && len == expected_len;
}

static bool felica_sim_parse_optional_hex_json(const json_t *value_json, uint8_t *out,
                                               size_t min_len, size_t max_len, size_t *out_len) {
    if (out == NULL || out_len == NULL || min_len > max_len) {
        return false;
    }

    *out_len = 0;
    if (value_json == NULL || json_is_null(value_json)) {
        return true;
    }
    if (json_is_string(value_json) == false) {
        return false;
    }

    const char *hex = json_string_value(value_json);
    const size_t hex_len = strlen(hex);
    if (hex_len == 0 || (hex_len & 1U)) {
        return false;
    }

    const size_t byte_len = hex_len / 2U;
    if (byte_len < min_len || byte_len > max_len) {
        return false;
    }

    size_t parsed_len = 0;
    if (hexstr_to_byte_array(hex, out, &parsed_len) == false || parsed_len != byte_len) {
        return false;
    }

    *out_len = byte_len;
    return true;
}

static bool felica_sim_validate_specification_version_data(const uint8_t *data, size_t data_len) {
    if (data_len == 0) {
        return true;
    }
    if (data == NULL || data_len < 4U) {
        return false;
    }

    const size_t expected_len = 4U + ((size_t)data[3] * 2U);
    return data_len == expected_len && data_len <= FELICA_SIM_SPECIFICATION_VERSION_MAX_LEN;
}

static bool felica_sim_parse_u16_be_hex(const char *hex, uint16_t *value_out) {
    uint8_t bytes[2] = {0};
    if (value_out == NULL || felica_sim_hex_to_bytes(hex, bytes, sizeof(bytes)) == false) {
        return false;
    }
    *value_out = ((uint16_t)bytes[0] << 8) | bytes[1];
    return true;
}

static uint16_t felica_sim_swap16(uint16_t value) {
    return (uint16_t)(((value & 0x00FFU) << 8) | ((value & 0xFF00U) >> 8));
}

static bool felica_sim_parse_key_version_json(const json_t *value_json, uint16_t *value_le_out, bool *has_value_out) {
    if (value_le_out == NULL || has_value_out == NULL) {
        return false;
    }

    *value_le_out = 0;
    *has_value_out = false;
    if (value_json == NULL || json_is_null(value_json)) {
        return true;
    }
    if (json_is_string(value_json) == false) {
        return false;
    }

    uint8_t bytes[2] = {0};
    if (felica_sim_hex_to_bytes(json_string_value(value_json), bytes, sizeof(bytes)) == false) {
        return false;
    }

    *value_le_out = bytes[0] | ((uint16_t)bytes[1] << 8);
    *has_value_out = true;
    return true;
}

static bool felica_sim_parse_encryption_identifier_json(const json_t *value_json, uint8_t *identifier_out) {
    if (identifier_out == NULL) {
        return false;
    }

    *identifier_out = 0;
    if (value_json == NULL || json_is_null(value_json)) {
        return true;
    }
    if (json_is_string(value_json) == false) {
        return false;
    }

    const char *identifier = json_string_value(value_json);
    for (size_t i = 0; i < ARRAYLEN(FELICA_ENCRYPTION_IDENTIFIER_INFO); i++) {
        if (strcmp(identifier, FELICA_ENCRYPTION_IDENTIFIER_INFO[i].name) == 0) {
            *identifier_out = FELICA_ENCRYPTION_IDENTIFIER_INFO[i].identifier;
            return true;
        }
    }

    uint8_t raw_identifier = 0;
    if (felica_sim_hex_to_bytes(identifier, &raw_identifier, sizeof(raw_identifier)) == false) {
        return false;
    }

    if (felica_encryption_identifier_get_info(raw_identifier) == NULL) {
        return false;
    }

    *identifier_out = raw_identifier;
    return true;
}

static const char *felica_sim_rwe_error_location_indication_name(uint8_t mode) {
    switch (mode) {
        case FELICA_SIM_RWE_ERROR_LOCATION_MASK:
            return "mask";
        case FELICA_SIM_RWE_ERROR_LOCATION_INDEX:
            return "index";
        case FELICA_SIM_RWE_ERROR_LOCATION_FLAG:
            return "flag";
        default:
            return "unknown";
    }
}

static bool felica_sim_parse_rwe_error_location_indication(const char *value, uint8_t *mode_out) {
    if (value == NULL || value[0] == '\0' || mode_out == NULL) {
        return false;
    }

    char mode[16] = {0};
    const size_t len = strlen(value);
    if (len >= sizeof(mode)) {
        return false;
    }

    for (size_t i = 0; i < len; i++) {
        mode[i] = (char)tolower((unsigned char)value[i]);
    }

    if (strcmp(mode, "mask") == 0 || strcmp(mode, "bitmask") == 0) {
        *mode_out = FELICA_SIM_RWE_ERROR_LOCATION_MASK;
        return true;
    }
    if (strcmp(mode, "index") == 0 || strcmp(mode, "number") == 0) {
        *mode_out = FELICA_SIM_RWE_ERROR_LOCATION_INDEX;
        return true;
    }
    if (strcmp(mode, "flag") == 0 || strcmp(mode, "ff") == 0) {
        *mode_out = FELICA_SIM_RWE_ERROR_LOCATION_FLAG;
        return true;
    }

    return false;
}

static int felica_sim_parse_metadata_json(felica_sim_model_builder_t *builder, const json_t *root) {
    if (builder == NULL || json_is_object(root) == false) {
        return PM3_EINVARG;
    }

    if (felica_sim_parse_optional_hex_json(json_object_get(root, "specification_version"),
                                           builder->specification_version,
                                           4U, sizeof(builder->specification_version),
                                           &builder->specification_version_len) == false ||
            felica_sim_validate_specification_version_data(builder->specification_version,
                                                           builder->specification_version_len) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: root has invalid specification_version");
        return PM3_EINVARG;
    }

    if (felica_sim_parse_optional_hex_json(json_object_get(root, "product_information"),
                                           builder->product_information,
                                           1U, sizeof(builder->product_information),
                                           &builder->product_information_len) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: root has invalid product_information");
        return PM3_EINVARG;
    }

    if (felica_sim_parse_optional_hex_json(json_object_get(root, "container_issue_information"),
                                           builder->container_issue_information,
                                           sizeof(builder->container_issue_information),
                                           sizeof(builder->container_issue_information),
                                           &builder->container_issue_information_len) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: root has invalid container_issue_information");
        return PM3_EINVARG;
    }

    return PM3_SUCCESS;
}

static bool felica_sim_node_duplicate_exists(const felica_sim_model_builder_t *builder, const felica_sim_system_record_t *system,
                                             uint8_t flags, uint16_t node_code_le, uint16_t end_code_le) {
    const uint8_t node_type = flags & FELICA_SIM_NODE_TYPE_MASK;
    const size_t end = (size_t)system->first_node + system->node_count;
    for (size_t i = system->first_node; i < end; i++) {
        const felica_sim_node_record_t *node = &builder->nodes[i];
        if ((node->flags & FELICA_SIM_NODE_TYPE_MASK) != node_type) {
            continue;
        }
        if (node->node_code_le == node_code_le &&
                (node_type != FELICA_SIM_NODE_TYPE_AREA || node->end_code_le == end_code_le)) {
            return true;
        }
    }
    return false;
}

static bool felica_sim_block_duplicate_exists(const felica_sim_model_builder_t *builder, const felica_sim_node_record_t *node,
                                              uint16_t block_number) {
    const size_t end = (size_t)node->first_block + node->block_count;
    for (size_t i = node->first_block; i < end; i++) {
        if (builder->blocks[i].block_number == block_number) {
            return true;
        }
    }
    return false;
}

static int felica_sim_parse_node_json(felica_sim_model_builder_t *builder, const json_t *node_json,
                                      size_t system_index, size_t node_json_index) {
    if (json_is_object(node_json) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu is not an object", node_json_index);
        return PM3_EINVARG;
    }

    json_t *type_json = json_object_get(node_json, "type");
    json_t *code_json = json_object_get(node_json, "code");
    json_t *des_key_json = json_object_get(node_json, "des_key_version");
    json_t *aes_key_json = json_object_get(node_json, "aes_key_version");
    json_t *data_json = json_object_get(node_json, "data");

    if (json_is_string(type_json) == false || json_is_string(code_json) == false || json_is_object(data_json) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu is missing type/code/data", node_json_index);
        return PM3_EINVARG;
    }

    const char *type = json_string_value(type_json);
    const bool is_area = strcmp(type, "area") == 0;
    const bool is_system = strcmp(type, "system") == 0;
    const uint8_t node_type = is_system ? FELICA_SIM_NODE_TYPE_SYSTEM :
                              is_area ? FELICA_SIM_NODE_TYPE_AREA :
                              FELICA_SIM_NODE_TYPE_SERVICE;
    if (is_area == false && is_system == false && strcmp(type, "service") != 0) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu has unknown type `%s`", node_json_index, type);
        return PM3_EINVARG;
    }

    const char *code_hex = json_string_value(code_json);
    const size_t code_len = strlen(code_hex);
    if ((is_area && code_len != 4U && code_len != 8U) || (is_area == false && code_len != 4U)) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu has invalid code length", node_json_index);
        return PM3_EINVARG;
    }

    char start_code_hex[5] = {0};
    memcpy(start_code_hex, code_hex, 4);
    uint16_t node_code_be = 0;
    if (felica_sim_parse_u16_be_hex(start_code_hex, &node_code_be) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu has invalid code", node_json_index);
        return PM3_EINVARG;
    }
    if (is_system && node_code_be != FELICA_SYSTEM_NODE) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system node %zu must use code FFFF", node_json_index);
        return PM3_EINVARG;
    }
    if (is_system == false && node_code_be == FELICA_SYSTEM_NODE) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: non-system node %zu uses reserved system code FFFF", node_json_index);
        return PM3_EINVARG;
    }

    felica_sim_node_record_t node = {
        .system_index = (uint16_t)system_index,
        .node_code_le = felica_sim_swap16(node_code_be),
        .end_code_le = is_area ? 0xFFFEU : 0,
        .first_block = (uint16_t)builder->block_count,
        .block_count = 0,
        .des_key_version_le = 0xFFFFU,
        .aes_key_version_le = 0xFFFFU,
        .flags = node_type,
        .reserved = 0,
    };

    if (is_area && code_len == 8U) {
        char end_code_hex[5] = {0};
        memcpy(end_code_hex, code_hex + 4, 4);
        uint16_t end_code_be = 0;
        if (felica_sim_parse_u16_be_hex(end_code_hex, &end_code_be) == false) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu has invalid area end code", node_json_index);
            return PM3_EINVARG;
        }
        node.end_code_le = felica_sim_swap16(end_code_be);
    }

    bool has_key_version = false;
    uint16_t key_version_le = 0;
    if (felica_sim_parse_key_version_json(des_key_json, &key_version_le, &has_key_version) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu has invalid DES key version", node_json_index);
        return PM3_EINVARG;
    }
    if (has_key_version) {
        node.des_key_version_le = key_version_le;
        node.flags |= FELICA_SIM_NODE_HAS_DES_KEY_VERSION;
    }

    key_version_le = 0;
    if (felica_sim_parse_key_version_json(aes_key_json, &key_version_le, &has_key_version) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: node %zu has invalid AES key version", node_json_index);
        return PM3_EINVARG;
    }
    if (has_key_version) {
        node.aes_key_version_le = key_version_le;
        node.flags |= FELICA_SIM_NODE_HAS_AES_KEY_VERSION;
    }

    if (is_system && (node.flags & (FELICA_SIM_NODE_HAS_DES_KEY_VERSION | FELICA_SIM_NODE_HAS_AES_KEY_VERSION)) == 0) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system node `%s` is missing key version data", code_hex);
        return PM3_EINVARG;
    }

    const felica_sim_system_record_t *system = &builder->systems[system_index];
    if (felica_sim_node_duplicate_exists(builder, system, node.flags, node.node_code_le, node.end_code_le)) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: duplicate node code `%s`", code_hex);
        return PM3_EINVARG;
    }

    if ((is_area || is_system) && json_object_size(data_json) != 0) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: non-service node `%s` unexpectedly has block data", code_hex);
        return PM3_EINVARG;
    }

    size_t node_index = 0;
    int ret = felica_sim_builder_add_node(builder, &node, &node_index);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    const char *block_number_hex = NULL;
    json_t *block_data_json = NULL;
    json_object_foreach(data_json, block_number_hex, block_data_json) {
        if (json_is_string(block_data_json) == false) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: block `%s` value is not a string", block_number_hex);
            return PM3_EINVARG;
        }

        uint16_t block_number = 0;
        if (felica_sim_parse_u16_be_hex(block_number_hex, &block_number) == false) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: invalid block number `%s`", block_number_hex);
            return PM3_EINVARG;
        }

        if (felica_sim_block_duplicate_exists(builder, &builder->nodes[node_index], block_number)) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: duplicate block `%s` in node `%s`", block_number_hex, code_hex);
            return PM3_EINVARG;
        }

        felica_sim_block_record_t block = {
            .node_index = (uint16_t)node_index,
            .block_number = block_number,
            .data = {0},
        };
        if (felica_sim_hex_to_bytes(json_string_value(block_data_json), block.data, sizeof(block.data)) == false) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: block `%s` is not 16 bytes", block_number_hex);
            return PM3_EINVARG;
        }

        ret = felica_sim_builder_add_block(builder, &block);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
        builder->nodes[node_index].block_count++;
    }

    builder->systems[system_index].node_count++;
    return PM3_SUCCESS;
}

static int felica_sim_parse_system_json(felica_sim_model_builder_t *builder, const json_t *system_json, size_t system_json_index) {
    if (json_is_object(system_json) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system %zu is not an object", system_json_index);
        return PM3_EINVARG;
    }

    json_t *code_json = json_object_get(system_json, "code");
    json_t *idm_json = json_object_get(system_json, "idm");
    json_t *pmm_json = json_object_get(system_json, "pmm");
    json_t *encryption_identifier_json = json_object_get(system_json, "encryption_identifier");
    json_t *nodes_json = json_object_get(system_json, "nodes");

    if (json_is_string(code_json) == false ||
            json_is_string(idm_json) == false ||
            json_is_string(pmm_json) == false ||
            json_is_array(nodes_json) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system %zu is missing code/idm/pmm/nodes", system_json_index);
        return PM3_EINVARG;
    }

    uint16_t system_code = 0;
    if (felica_sim_parse_u16_be_hex(json_string_value(code_json), &system_code) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system %zu has invalid system code", system_json_index);
        return PM3_EINVARG;
    }

    for (size_t i = 0; i < builder->system_count; i++) {
        if (builder->systems[i].system_code == system_code) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: duplicate system code `%04X`", system_code);
            return PM3_EINVARG;
        }
    }

    felica_sim_system_record_t system = {
        .system_code = system_code,
        .idm = {0},
        .pmm = {0},
        .encryption_identifier = 0,
        .reserved = 0,
        .first_node = (uint16_t)builder->node_count,
        .node_count = 0,
    };

    if (felica_sim_hex_to_bytes(json_string_value(idm_json), system.idm, sizeof(system.idm)) == false ||
            felica_sim_hex_to_bytes(json_string_value(pmm_json), system.pmm, sizeof(system.pmm)) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system %zu has invalid IDm or PMm", system_json_index);
        return PM3_EINVARG;
    }

    if (felica_sim_parse_encryption_identifier_json(encryption_identifier_json, &system.encryption_identifier) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system %zu has invalid encryption identifier", system_json_index);
        return PM3_EINVARG;
    }

    size_t system_index = 0;
    int ret = felica_sim_builder_add_system(builder, &system, &system_index);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    size_t node_index = 0;
    json_t *node_json = NULL;
    json_array_foreach(nodes_json, node_index, node_json) {
        ret = felica_sim_parse_node_json(builder, node_json, system_index, node_index);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }

    return PM3_SUCCESS;
}

static int felica_sim_model_finalize(const felica_sim_model_builder_t *builder, felica_sim_model_t *model_out) {
    const size_t systems_len = builder->system_count * sizeof(felica_sim_system_record_t);
    const size_t nodes_len = builder->node_count * sizeof(felica_sim_node_record_t);
    const size_t blocks_len = builder->block_count * sizeof(felica_sim_block_record_t);
    const size_t metadata_len = builder->specification_version_len +
                                builder->product_information_len +
                                builder->container_issue_information_len;
    const size_t model_len = sizeof(felica_sim_model_header_t) + systems_len + nodes_len + blocks_len + metadata_len;

    if (builder->system_count == 0 ||
            builder->system_count > FELICA_SYSTEM_CODE_MAX_COUNT ||
            builder->node_count > UINT16_MAX ||
            builder->block_count > UINT16_MAX ||
            builder->specification_version_len > UINT16_MAX ||
            builder->product_information_len > UINT16_MAX ||
            builder->container_issue_information_len > UINT16_MAX ||
            model_len > UINT32_MAX) {
        return PM3_EOVFLOW;
    }

    uint8_t *model = calloc(1, model_len);
    if (model == NULL) {
        return PM3_EMALLOC;
    }

    felica_sim_model_header_t *hdr = (felica_sim_model_header_t *)model;
    hdr->magic = FELICA_SIM_MODEL_MAGIC;
    hdr->version = FELICA_SIM_MODEL_VERSION;
    hdr->header_len = sizeof(*hdr);
    hdr->total_len = (uint32_t)model_len;
    hdr->model_crc = 0;
    hdr->system_count = (uint16_t)builder->system_count;
    hdr->node_count = (uint16_t)builder->node_count;
    hdr->block_count = (uint16_t)builder->block_count;
    hdr->system_offset = sizeof(*hdr);
    hdr->node_offset = hdr->system_offset + systems_len;
    hdr->block_offset = hdr->node_offset + nodes_len;
    hdr->metadata_offset = hdr->block_offset + blocks_len;
    hdr->specification_version_len = (uint16_t)builder->specification_version_len;
    hdr->product_information_len = (uint16_t)builder->product_information_len;
    hdr->container_issue_information_len = (uint16_t)builder->container_issue_information_len;
    hdr->reserved = 0;

    if (systems_len) {
        memcpy(model + hdr->system_offset, builder->systems, systems_len);
    }
    if (nodes_len) {
        memcpy(model + hdr->node_offset, builder->nodes, nodes_len);
    }
    if (blocks_len) {
        memcpy(model + hdr->block_offset, builder->blocks, blocks_len);
    }
    uint8_t *metadata = model + hdr->metadata_offset;
    size_t metadata_pos = 0;
    if (builder->specification_version_len) {
        memcpy(metadata + metadata_pos, builder->specification_version, builder->specification_version_len);
        metadata_pos += builder->specification_version_len;
    }
    if (builder->product_information_len) {
        memcpy(metadata + metadata_pos, builder->product_information, builder->product_information_len);
        metadata_pos += builder->product_information_len;
    }
    if (builder->container_issue_information_len) {
        memcpy(metadata + metadata_pos, builder->container_issue_information, builder->container_issue_information_len);
    }
    hdr->model_crc = Crc16ex(CRC_XMODEM, model, model_len);

    model_out->model = model;
    model_out->model_len = model_len;
    model_out->system_count = hdr->system_count;
    model_out->node_count = hdr->node_count;
    model_out->block_count = hdr->block_count;
    return PM3_SUCCESS;
}

static int felica_sim_model_from_json(json_t *root, felica_sim_model_t *model_out) {
    if (json_is_object(root) == false || model_out == NULL) {
        return PM3_EINVARG;
    }

    json_t *systems_json = json_object_get(root, "systems");
    if (json_is_array(systems_json) == false || json_array_size(systems_json) == 0) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: root must contain non-empty systems array");
        return PM3_EINVARG;
    }

    if (json_array_size(systems_json) > FELICA_SYSTEM_CODE_MAX_COUNT) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: system count exceeds %u", FELICA_SYSTEM_CODE_MAX_COUNT);
        return PM3_EOVFLOW;
    }

    felica_sim_model_builder_t builder = {0};
    int ret = felica_sim_parse_metadata_json(&builder, root);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    size_t system_index = 0;
    json_t *system_json = NULL;
    json_array_foreach(systems_json, system_index, system_json) {
        ret = felica_sim_parse_system_json(&builder, system_json, system_index);
        if (ret != PM3_SUCCESS) {
            felica_sim_builder_free(&builder);
            return ret;
        }
    }

    ret = felica_sim_model_finalize(&builder, model_out);
    felica_sim_builder_free(&builder);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Unable to build FeliCa simulator model");
    }
    return ret;
}

static int felica_sim_send_control(uint8_t subcommand, uint32_t total_len, uint32_t offset, uint16_t model_crc,
                                   const uint8_t *data, uint16_t data_len, uint32_t timeout_ms) {
    if (data_len > (g_conn.max_cmd_data_size - sizeof(felica_sim_upload_t))) {
        return PM3_EOVFLOW;
    }

    uint8_t packet[PM3_CMD_DATA_SIZE] = {0};
    felica_sim_upload_t *payload = (felica_sim_upload_t *)packet;
    payload->subcommand = subcommand;
    payload->total_len = total_len;
    payload->offset = offset;
    payload->model_crc = model_crc;
    payload->chunk_len = data_len;
    if (data_len && data) {
        memcpy(payload->data, data, data_len);
    }

    clearCommandBuffer();
    SendCommandNG(CMD_HF_FELICA_SIMULATE, packet, sizeof(*payload) + data_len);

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_HF_FELICA_SIMULATE, &resp, timeout_ms) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for simulator response");
        return PM3_ETIMEOUT;
    }

    return resp.status;
}

static int felica_sim_upload_model(const felica_sim_model_t *model) {
    const felica_sim_model_header_t *hdr = (const felica_sim_model_header_t *)model->model;
    int ret = felica_sim_send_control(FELICA_SIM_CLEAR, 0, 0, 0, NULL, 0, 5000);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Unable to clear FeliCa simulator state ( %d )", ret);
        return ret;
    }

    const uint16_t chunk_size = g_conn.max_cmd_data_size - sizeof(felica_sim_upload_t);
    uint32_t offset = 0;
    PrintAndLogEx(INFO, "Uploading simulator model");
    PrintAndLogEx(INFO, "." NOLF);
    fflush(stdout);

    g_conn.block_after_ACK = true;
    while (offset < model->model_len) {
        const uint16_t bytes_to_send = MIN(chunk_size, model->model_len - offset);
        if (offset + bytes_to_send >= model->model_len) {
            g_conn.block_after_ACK = false;
        }

        ret = felica_sim_send_control(FELICA_SIM_LOAD, (uint32_t)model->model_len, offset, hdr->model_crc,
                                      model->model + offset, bytes_to_send, 2500);
        if (ret != PM3_SUCCESS) {
            g_conn.block_after_ACK = false;
            PrintAndLogEx(FAILED, "Unable to upload simulator model at offset %" PRIu32 " ( %d )", offset, ret);
            return ret;
        }

        PrintAndLogEx(NORMAL, "." NOLF);
        fflush(stdout);
        offset += bytes_to_send;
    }
    g_conn.block_after_ACK = false;
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int felica_sim_start(const felica_sim_model_t *model, uint8_t rwe_error_location_indication) {
    const felica_sim_model_header_t *hdr = (const felica_sim_model_header_t *)model->model;
    uint8_t packet[sizeof(felica_sim_upload_t)] = {0};
    felica_sim_upload_t *payload = (felica_sim_upload_t *)packet;
    payload->subcommand = FELICA_SIM_START;
    payload->total_len = (uint32_t)model->model_len;
    payload->model_crc = hdr->model_crc;
    payload->rwe_error_location_indication = rwe_error_location_indication;

    PrintAndLogEx(INFO, "RWE error location indication.. " _YELLOW_("%s"),
                  felica_sim_rwe_error_location_indication_name(rwe_error_location_indication));
    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to abort simulation");
    PrintAndLogEx(INFO, "After abort, use " _YELLOW_("hf felica list") " to view captured simulator traffic");
    clearCommandBuffer();
    SendCommandNG(CMD_HF_FELICA_SIMULATE, packet, sizeof(packet));

    PacketResponseNG resp;
    bool abort_sent = false;
    for (;;) {
        if (abort_sent == false && kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(DEBUG, "\naborted via keyboard!");
            abort_sent = true;
            msleep(300);
        }

        if (WaitForResponseTimeout(CMD_HF_FELICA_SIMULATE, &resp, 1000)) {
            if (resp.status == PM3_EOPABORTED) {
                PrintAndLogEx(DEBUG, "Button pressed, user aborted");
                return PM3_SUCCESS;
            }
            if (resp.status != PM3_SUCCESS) {
                PrintAndLogEx(FAILED, "FeliCa simulator stopped with status %d", resp.status);
                return resp.status;
            }
            return PM3_SUCCESS;
        }
    }
}

// Rebuilds the systems of a `hf felica dump` JSON file
static int felica_dump_node_from_json(felica_dump_system_t *system, const json_t *node_json) {
    const char *type = json_string_value(json_object_get(node_json, "type"));
    const char *code = json_string_value(json_object_get(node_json, "code"));
    const json_t *data_json = json_object_get(node_json, "data");
    if (type == NULL || code == NULL || (strlen(code) != 4U && strlen(code) != 8U)) {
        return PM3_EINVARG;
    }

    felica_discovered_node_t node = { .type = FELICA_NODE_TYPE_SERVICE };
    if (strcmp(type, "system") == 0) {
        node.type = FELICA_NODE_TYPE_SYSTEM;
    } else if (strcmp(type, "area") == 0) {
        node.type = FELICA_NODE_TYPE_AREA;
    } else if (strcmp(type, "service") != 0) {
        return PM3_EINVARG;
    }

    // codes are stored in wire byte order
    char hex[5] = {0};
    uint16_t value = 0;
    memcpy(hex, code, 4);
    if (felica_sim_parse_u16_be_hex(hex, &value) == false) {
        return PM3_EINVARG;
    }
    node.node_code_le = BSWAP_16(value);
    if (strlen(code) == 8U) {
        memcpy(hex, code + 4, 4);
        if (felica_sim_parse_u16_be_hex(hex, &value) == false) {
            return PM3_EINVARG;
        }
        node.has_end_code = true;
        node.end_code_le = BSWAP_16(value);
    }

    felica_dump_node_t *dump_node = felica_dump_system_add_node(system, &node);
    if (dump_node == NULL) {
        return PM3_EMALLOC;
    }

    if (felica_sim_parse_key_version_json(json_object_get(node_json, "des_key_version"),
                                          &dump_node->des_key_version.value, &dump_node->des_key_version.has_value) == false ||
            felica_sim_parse_key_version_json(json_object_get(node_json, "aes_key_version"),
                                              &dump_node->aes_key_version.value, &dump_node->aes_key_version.has_value) == false) {
        return PM3_EINVARG;
    }

    const char *block_hex = NULL;
    json_t *block_json = NULL;
    json_object_foreach((json_t *)data_json, block_hex, block_json) {
        uint16_t block_number = 0;
        uint8_t data[FELICA_BLK_SIZE] = {0};
        if (felica_sim_parse_u16_be_hex(block_hex, &block_number) == false ||
                felica_sim_hex_to_bytes(json_string_value(block_json), data, sizeof(data)) == false) {
            return PM3_EINVARG;
        }
        int ret = felica_dump_node_add_block(dump_node, block_number, data);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }
    return PM3_SUCCESS;
}

static int felica_dump_systems_from_json(const json_t *root, felica_dump_system_t *systems, size_t *system_count) {
    *system_count = 0;
    const json_t *systems_json = json_object_get(root, "systems");
    if (json_is_array(systems_json) == false) {
        PrintAndLogEx(ERR, "Invalid FeliCa dump: no systems array");
        return PM3_EINVARG;
    }

    for (size_t i = 0; i < json_array_size(systems_json) && *system_count < FELICA_DISCOVERED_SYSTEM_MAX_COUNT; i++) {
        const json_t *system_json = json_array_get(systems_json, i);
        felica_dump_system_t *system = &systems[*system_count];
        memset(system, 0, sizeof(*system));

        const json_t *nodes_json = json_object_get(system_json, "nodes");
        if (felica_sim_parse_u16_be_hex(json_string_value(json_object_get(system_json, "code")), &system->system_code) == false ||
                felica_sim_hex_to_bytes(json_string_value(json_object_get(system_json, "idm")), system->idm, sizeof(system->idm)) == false ||
                json_is_array(nodes_json) == false) {
            PrintAndLogEx(ERR, "Invalid FeliCa dump: system %zu is missing code/idm/nodes", i);
            return PM3_EINVARG;
        }
        // older dumps may lack it
        (void)felica_sim_hex_to_bytes(json_string_value(json_object_get(system_json, "pmm")), system->pmm, sizeof(system->pmm));
        (*system_count)++;

        for (size_t j = 0; j < json_array_size(nodes_json); j++) {
            int ret = felica_dump_node_from_json(system, json_array_get(nodes_json, j));
            if (ret != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Invalid FeliCa dump: system %04X node %zu", system->system_code, j);
                return ret;
            }
        }
    }
    return PM3_SUCCESS;
}

static void felica_dump_print_system(const felica_dump_system_t *system) {
    const char *system_name = felica_get_json_string(felica_find_system_annotation(system->system_code), "name");
    PrintAndLogEx(NORMAL, "");
    if (system_name) {
        PrintAndLogEx(INFO, "--- " _CYAN_("System %04X") " ( %s ) ---------------------------", system->system_code, system_name);
    } else {
        PrintAndLogEx(INFO, "--- " _CYAN_("System %04X") " ---------------------------", system->system_code);
    }
    PrintAndLogEx(INFO, "IDm............ " _YELLOW_("%s"), sprint_hex_inrow(system->idm, sizeof(system->idm)));
    PrintAndLogEx(INFO, "PMm............ %s", sprint_hex_inrow(system->pmm, sizeof(system->pmm)));

    for (size_t i = 0; i < system->node_count; i++) {
        const felica_dump_node_t *node = &system->nodes[i];
        if (node->type != FELICA_NODE_TYPE_SERVICE) {
            continue;
        }
        char attrib_str[64] = {0};
        (void)felica_format_service_attribute(node->node_code_le, attrib_str, sizeof(attrib_str));
        PrintAndLogEx(INFO, "Service %04X %s", BSWAP_16(node->node_code_le), attrib_str);
        if (node->block_count == 0) {
            continue;
        }
        PrintAndLogEx(INFO, " block | data  ");
        PrintAndLogEx(INFO, "-------+----------------------------------------");
        for (size_t j = 0; j < node->block_count; j++) {
            PrintAndLogEx(INFO, "  %04X | %s  ", node->blocks[j].block_number, sprint_hex(node->blocks[j].data, FELICA_BLK_SIZE));
        }
    }
    felica_dump_print_key_versions(system);
}

static int CmdHFFelicaView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica view",
                  "Print a JSON dump file generated by `hf felica dump` and decode it with the transit parsers.",
                  "hf felica view -f hf-felica-0114000000000000-dump.json"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "JSON dump file"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    char filename[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    json_t *root = NULL;
    int ret = loadFileJSONroot(filename, (void **)&root, verbose);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    felica_dump_system_t systems[FELICA_DISCOVERED_SYSTEM_MAX_COUNT];
    size_t system_count = 0;
    ret = felica_dump_systems_from_json(root, systems, &system_count);
    json_decref(root);

    if (ret == PM3_SUCCESS) {
        for (size_t i = 0; i < system_count; i++) {
            felica_dump_print_system(&systems[i]);
        }
        felica_dump_run_transit_parsers(systems, system_count);
    }

    felica_dump_systems_free(systems, system_count);
    return ret;
}

static int CmdHFFelicaSim(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica sim",
                  "Emulate a FeliCa Standard card from a JSON dump generated by `hf felica dump`.",
                  "hf felica sim -f hf-felica-dump.json\n"
                  "hf felica sim -f hf-felica-dump --read-without-encryption-error-location-indication index\n"
                  "hf felica sim -f hf-felica-dump --read-without-encryption-error-location-indication flag -v"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "JSON dump file"),
        arg_str0(NULL, "read-without-encryption-error-location-indication",
                 "<mask|index|flag>", "Read Without Encryption error location indication ( default: mask )"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    char filename[FILE_PATH_SIZE] = {0};
    int filename_len = sizeof(filename) - 1;
    CLIGetStrWithReturn(ctx, 1, (uint8_t *)filename, &filename_len);
    uint8_t rwe_error_location_indication = FELICA_SIM_RWE_ERROR_LOCATION_MASK;
    struct arg_str *rwe_error_location_arg = arg_get_str(ctx, 2);
    const char *rwe_error_location = rwe_error_location_arg->count ? rwe_error_location_arg->sval[0] : NULL;
    if (rwe_error_location &&
            felica_sim_parse_rwe_error_location_indication(rwe_error_location, &rwe_error_location_indication) == false) {
        PrintAndLogEx(ERR, "Invalid RWE error location indication `%s`; expected mask, index, or flag", rwe_error_location);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    const bool verbose = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    json_t *root = NULL;
    int ret = loadFileJSONroot(filename, (void **)&root, verbose);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    felica_sim_model_t model = {0};
    ret = felica_sim_model_from_json(root, &model);
    json_decref(root);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    PrintAndLogEx(SUCCESS, "Prepared FeliCa Standard model: %u system(s), %u node(s), %u block(s), %zu byte(s)",
                  model.system_count, model.node_count, model.block_count, model.model_len);
    if (g_pm3_capabilities.bigbuf_size &&
            model.model_len + FELICA_SIM_RUNTIME_RESERVE > g_pm3_capabilities.bigbuf_size) {
        PrintAndLogEx(ERR, "Simulator model is too large for device BigBuf: %zu + %u reserve > %" PRIu32,
                      model.model_len, FELICA_SIM_RUNTIME_RESERVE, g_pm3_capabilities.bigbuf_size);
        felica_sim_model_free(&model);
        return PM3_EOVFLOW;
    }

    ret = felica_sim_upload_model(&model);
    if (ret == PM3_SUCCESS) {
        ret = felica_sim_start(&model, rwe_error_location_indication);
    }

    felica_sim_model_free(&model);
    PrintAndLogEx(INFO, "Done!");
    return ret;
}

// Lite-S service node over the shared Lite-S memory: user blocks, ID and D_ID
static int felica_sim_lite_add_service(felica_sim_model_builder_t *builder, size_t system_index, uint16_t service_code_le) {
    // NDEF attribute block: ver 1.0, Nbr 4, Nbw 1, Nmaxb 13, RW, Ln 0
    static const uint8_t ndef_attr[FELICA_BLK_SIZE] = {
        0x10, 0x04, 0x01, 0x00, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x23
    };

    const felica_sim_system_record_t *system = &builder->systems[system_index];
    felica_sim_node_record_t node = {
        .system_index = (uint16_t)system_index,
        .node_code_le = service_code_le,
        .end_code_le = 0,
        .first_block = (uint16_t)builder->block_count,
        .block_count = 0,
        .des_key_version_le = 0xFFFFU,
        .aes_key_version_le = 0xFFFFU,
        .flags = FELICA_SIM_NODE_TYPE_SERVICE,
        .reserved = 0,
    };

    size_t node_index = 0;
    int ret = felica_sim_builder_add_node(builder, &node, &node_index);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    for (uint16_t blk = 0; blk <= FELICA_BLK_NUMBER_D_ID; blk++) {
        if (blk > 0x0D && blk != FELICA_BLK_NUMBER_ID && blk != FELICA_BLK_NUMBER_D_ID) {
            continue;
        }

        felica_sim_block_record_t block = {
            .node_index = (uint16_t)node_index,
            .block_number = blk,
            .data = {0},
        };

        if (blk == 0) {
            memcpy(block.data, ndef_attr, sizeof(block.data));
        } else if (blk == FELICA_BLK_NUMBER_ID) {
            memcpy(block.data, system->idm, sizeof(system->idm));
        } else if (blk == FELICA_BLK_NUMBER_D_ID) {
            memcpy(block.data, system->idm, sizeof(system->idm));
            memcpy(block.data + FELICA_BLK_HALF, system->pmm, sizeof(system->pmm));
        }

        ret = felica_sim_builder_add_block(builder, &block);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
        builder->nodes[node_index].block_count++;
    }

    builder->systems[system_index].node_count++;
    return PM3_SUCCESS;
}

// empty NDEF formatted Lite-S, answers polling for 88B4 and 12FC
static int felica_sim_lite_model(const uint8_t *idm, felica_sim_model_t *model_out) {
    static const uint8_t lite_pmm[8] = {0x00, 0xF1, 0x00, 0x00, 0x00, 0x01, 0x43, 0x00};
    static const uint16_t system_codes[] = {FELICA_SYSTEM_CODE_FELICA_LITE, FELICA_SYSTEM_CODE_NFC_TYPE3};

    felica_sim_model_builder_t builder = {0};
    int ret = PM3_SUCCESS;

    for (size_t i = 0; i < ARRAYLEN(system_codes); i++) {
        felica_sim_system_record_t system = {
            .system_code = system_codes[i],
            .idm = {0},
            .pmm = {0},
            .encryption_identifier = 0,
            .reserved = 0,
            .first_node = (uint16_t)builder.node_count,
            .node_count = 0,
        };
        memcpy(system.idm, idm, sizeof(system.idm));
        memcpy(system.pmm, lite_pmm, sizeof(system.pmm));

        size_t system_index = 0;
        ret = felica_sim_builder_add_system(&builder, &system, &system_index);
        if (ret != PM3_SUCCESS) {
            break;
        }

        ret = felica_sim_lite_add_service(&builder, system_index, FELICA_LITE_NDEF_SERVICE_CODE_LE);
        if (ret != PM3_SUCCESS) {
            break;
        }

        ret = felica_sim_lite_add_service(&builder, system_index, FELICA_LITE_PRIMARY_SERVICE_CODE_LE);
        if (ret != PM3_SUCCESS) {
            break;
        }
    }

    if (ret == PM3_SUCCESS) {
        ret = felica_sim_model_finalize(&builder, model_out);
    }

    felica_sim_builder_free(&builder);
    return ret;
}

static int CmdHFFelicaSimLite(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica litesim",
                  "Emulate an empty NDEF formatted FeliCa Lite-S card.\n"
                  "Runs on the `hf felica sim` engine, answers polling for system code 88B4 and 12FC.",
                  "hf felica litesim -u 1122334455667788"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str1("u", "uid", "<hex>", "IDm, 8 hex bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    uint8_t idm[8] = {0};
    int idm_len = 0;
    CLIGetHexWithReturn(ctx, 1, idm, &idm_len);
    CLIParserFree(ctx);

    if (idm_len != sizeof(idm)) {
        PrintAndLogEx(ERR, "IDm must be 8 hex bytes");
        return PM3_EINVARG;
    }

    felica_sim_model_t model = {0};
    int ret = felica_sim_lite_model(idm, &model);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Unable to build FeliCa Lite-S model");
        return ret;
    }

    PrintAndLogEx(INFO, "FeliCa Lite-S IDm.. " _YELLOW_("%s"), sprint_hex_inrow(idm, sizeof(idm)));

    ret = felica_sim_upload_model(&model);
    if (ret == PM3_SUCCESS) {
        ret = felica_sim_start(&model, FELICA_SIM_RWE_ERROR_LOCATION_MASK);
    }

    felica_sim_model_free(&model);
    PrintAndLogEx(INFO, "Done!");
    return ret;
}

static int felica_make_block_list(uint16_t *out, const uint8_t *blk_numbers, const size_t length) {
    if (length > 4) {
        PrintAndLogEx(ERR, "felica_make_block_list: exceeds max size");
        return PM3_EINVARG;
    }

    uint16_t tmp[4];
    memset(tmp, 0, sizeof(tmp));

    for (size_t i = 0; i < length; i++) {
        tmp[i] = (uint16_t)(blk_numbers[i] << 8) | 0x80;
    }
    memcpy(out, tmp, length * sizeof(uint16_t));

    return PM3_SUCCESS;
}

static int read_without_encryption(
    const uint8_t *idm,
    const uint8_t num,
    const uint8_t *blk_numbers,
    uint8_t *out,
    uint16_t *n) {

    felica_read_request_haeder_t request = {
        .command_code = { 0x06 },
        .number_of_service = { 1 },
        .service_code_list = { 0x00B },
        .number_of_block = { num },
    };
    memcpy(request.IDm, idm, sizeof(request.IDm));

    uint16_t svc[num];
    int ret = felica_make_block_list(svc, blk_numbers, num);
    if (ret) {
        return PM3_EINVARG;
    }

    size_t hdr_size = sizeof(request);
    uint16_t size = hdr_size + sizeof(svc) + 1;
    *n = size;

    memcpy(out, &(uint8_t) { size }, sizeof(uint8_t));
    memcpy(out + 1, &request, hdr_size);
    memcpy(out + hdr_size + 1, &svc, sizeof(svc));

    return PM3_SUCCESS;
}

static bool check_write_req_data(const felica_write_request_haeder_t *hdr, const uint8_t datalen) {
    if (!hdr || !datalen)
        return false;

    uint8_t num = *(hdr->number_of_block);
    if (num != 1 && num != 2)
        return false;

    // Check Block data size
    if (num * 16 != datalen)
        return false;

    return true;
}

static int write_without_encryption(
    const uint8_t *idm,
    uint8_t num,
    uint8_t *blk_numbers,
    const uint8_t *data,
    size_t datalen,
    uint8_t *out,
    uint16_t *n) {

    felica_write_request_haeder_t hdr = {
        .command_code = { 0x08 },
        .number_of_service = { 1 },
        .service_code_list = { 0x009 },
        .number_of_block = { num },
    };
    memcpy(hdr.IDm, idm, sizeof(hdr.IDm));

    uint8_t dl = (uint8_t)(datalen);

    if (check_write_req_data(&hdr, dl) == false) {
        PrintAndLogEx(FAILED, "invalid request");
        return PM3_EINVARG;
    }

    uint16_t blk[num];
    int ret = felica_make_block_list(blk, blk_numbers, num);
    if (ret) {
        return PM3_EINVARG;
    }


    size_t hdr_size = sizeof(hdr);
    size_t offset = hdr_size + (num * 2) + 1;

    uint8_t size = hdr_size + sizeof(blk) + dl + 1;
    *n = size;

    memcpy(out, &(uint8_t) { size }, sizeof(uint8_t));
    memcpy(out + 1, &hdr, hdr_size);
    memcpy(out + hdr_size + 1, &blk, sizeof(blk));
    memcpy(out + offset, data, dl);

    return PM3_SUCCESS;
}

static int parse_multiple_block_data(const uint8_t *data, const size_t datalen, uint8_t *out, uint8_t *outlen) {
    if (datalen < 3) {
        PrintAndLogEx(ERR, "\ndata size must be at least 3 bytes");
        return PM3_EINVARG;
    }

    felica_status_response_t res;
    memcpy(&res, data, sizeof(res));

    uint8_t empty[8] = {0};

    if (!memcmp(res.frame_response.IDm, empty, sizeof(empty))) {
        PrintAndLogEx(ERR, "internal error");
        return PM3_ERFTRANS;
    }


    if (res.status_flags.status_flag1[0] != 0x00 || res.status_flags.status_flag2[0] != 0x00) {
        PrintAndLogEx(ERR, "error status");
        return PM3_ERFTRANS;
    }

    size_t res_size = sizeof(res);

    uint8_t num = 0;
    memcpy(&num, data + res_size, sizeof(uint8_t));
    res_size++;

    memcpy(out, data + res_size, num * FELICA_BLK_SIZE);

    if (outlen) {
        *outlen = num * FELICA_BLK_SIZE;
    }

    return PM3_SUCCESS;
}

static int felica_auth_context_init(
    mbedtls_des3_context *ctx,
    const uint8_t *rc,
    const size_t rclen,
    const uint8_t *key,
    const size_t keylen,
    felica_auth_context_t *auth_ctx) {

    int ret = PM3_SUCCESS;

    uint8_t rev_rc[16], rev_key[16];
    uint8_t encrypted_sk[16], rev_sk[16];
    uint8_t iv[8] = {0};

    if (!ctx || !auth_ctx || rclen != 16 || keylen != 16) {
        PrintAndLogEx(ERR, "\nfelica_auth_context_init: invalid parameters");
        return PM3_EINVARG;
    }

    SwapEndian64ex(rc, sizeof(rev_rc), 8, rev_rc);
    memcpy(auth_ctx->random_challenge, rev_rc, sizeof(auth_ctx->random_challenge));

    SwapEndian64ex(key, sizeof(rev_key), 8, rev_key);

    if (mbedtls_des3_set2key_enc(ctx, rev_key) != 0) {
        ret = PM3_ECRYPTO;
        goto cleanup;
    }

    if (mbedtls_des3_crypt_cbc(ctx, MBEDTLS_DES_ENCRYPT, 16, iv, rev_rc, encrypted_sk) != 0) {
        ret = PM3_ECRYPTO;
        goto cleanup;
    }

    SwapEndian64ex(encrypted_sk, sizeof(encrypted_sk), 8, rev_sk);

    memcpy(auth_ctx->session_key, rev_sk, sizeof(auth_ctx->session_key));

cleanup:
    mbedtls_platform_zeroize(rev_rc, sizeof(rev_rc));
    mbedtls_platform_zeroize(rev_key, sizeof(rev_key));
    mbedtls_platform_zeroize(iv, sizeof(iv));
    mbedtls_platform_zeroize(encrypted_sk, sizeof(encrypted_sk));
    mbedtls_platform_zeroize(rev_sk, sizeof(rev_sk));

    return ret;
}

static void felica_auth_context_free(felica_auth_context_t *auth_ctx) {
    if (!auth_ctx) {
        return;
    }

    mbedtls_platform_zeroize(auth_ctx->session_key, sizeof(auth_ctx->session_key));
    mbedtls_platform_zeroize(auth_ctx->random_challenge, sizeof(auth_ctx->random_challenge));
}

static int felica_generate_mac(
    mbedtls_des3_context *ctx,
    const felica_auth_context_t *auth_ctx,
    const uint8_t *initialize_block,
    const uint8_t *block_data,
    const size_t length,
    bool use_read_key,
    uint8_t *mac) {

    int ret = PM3_SUCCESS;

    uint8_t rev_sk[FELICA_BLK_SIZE];
    uint8_t iv[8], rev_block[8], out[8];

    if (!ctx || !auth_ctx || !initialize_block || !block_data || !mac) {
        return PM3_EINVARG;
    }

    if (length % FELICA_BLK_HALF != 0) {
        return PM3_EINVARG;
    }

    uint8_t sk[FELICA_BLK_SIZE];

    if (use_read_key == false) {
        memcpy(sk, auth_ctx->session_key + 8, 8);
        memcpy(sk + 8, auth_ctx->session_key, 8);
    } else {
        memcpy(sk, auth_ctx->session_key, sizeof(auth_ctx->session_key));
    }

    SwapEndian64ex(sk, sizeof(sk), 8, rev_sk);

    memcpy(iv, auth_ctx->random_challenge, sizeof(iv));

    SwapEndian64ex(initialize_block, sizeof(rev_block), 8, rev_block);

    if (mbedtls_des3_set2key_enc(ctx, rev_sk) != 0) {
        ret = PM3_ECRYPTO;
        goto cleanup;
    }

    for (int i = 0; i <= length; i += 8) {
        if (mbedtls_des3_crypt_cbc(ctx, MBEDTLS_DES_ENCRYPT, sizeof(rev_block), iv, rev_block, out) != 0) {
            ret = PM3_ECRYPTO;
            goto cleanup;
        }
        memcpy(iv, out, sizeof(iv));
        SwapEndian64ex(block_data + i, 8, 8, rev_block);
    }

    SwapEndian64ex(out, FELICA_BLK_HALF, 8, mac);

cleanup:
    mbedtls_platform_zeroize(sk, sizeof(sk));
    mbedtls_platform_zeroize(rev_sk, sizeof(rev_sk));
    mbedtls_platform_zeroize(iv, sizeof(iv));
    mbedtls_platform_zeroize(out, sizeof(out));
    mbedtls_platform_zeroize(rev_block, sizeof(rev_block));

    return ret;
}

static int write_with_mac(
    mbedtls_des3_context *ctx,
    const felica_auth_context_t *auth_ctx,
    const uint8_t *counter,
    const uint8_t blk_number,
    const uint8_t *block_data,
    uint8_t *out) {

    uint8_t initialize_blk[FELICA_BLK_HALF];
    memset(initialize_blk, 0, sizeof(initialize_blk));

    uint8_t wcnt[3];
    memcpy(wcnt, counter, 3);

    memcpy(initialize_blk, wcnt, sizeof(wcnt));
    initialize_blk[4] = blk_number;
    initialize_blk[6] = 0x91;

    uint8_t mac[FELICA_BLK_HALF];

    int ret = felica_generate_mac(ctx, auth_ctx, initialize_blk, block_data, FELICA_BLK_SIZE, false, mac);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    uint8_t payload[FELICA_BLK_SIZE * 2];
    memset(payload, 0, sizeof(payload));

    memcpy(payload, block_data, FELICA_BLK_SIZE);
    memcpy(payload + FELICA_BLK_SIZE, mac, sizeof(mac));
    memcpy(payload + FELICA_BLK_SIZE + sizeof(mac), wcnt, sizeof(wcnt));

    memcpy(out, payload, sizeof(payload));

    return PM3_SUCCESS;
}

static int felica_internal_authentication(
    const uint8_t *idm,
    const uint8_t *rc,
    const size_t rclen,
    mbedtls_des3_context *ctx,
    const felica_auth_context_t *auth_ctx,
    bool verbose) {

    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));

    uint8_t blk_numbers[1] = {FELICA_BLK_NUMBER_RC};

    uint16_t datalen = 0;

    int ret = write_without_encryption(idm, (uint8_t)sizeof(blk_numbers), blk_numbers, rc, rclen, data, &datalen);
    if (ret) {
        return PM3_ERFTRANS;
    }

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW | FELICA_NO_DISCONNECT);

    felica_status_response_t res;
    if (send_write_without_encryption(flags, datalen, data, false, &res) != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (res.status_flags.status_flag1[0] != 0x00 || res.status_flags.status_flag2[0] != 0x00) {
        PrintAndLogEx(ERR, "\nError RC Write");
        return PM3_ERFTRANS;
    }

    memset(data, 0, sizeof(data));

    uint8_t blk_numbers2[2] = {FELICA_BLK_NUMBER_ID, FELICA_BLK_NUMBER_MACA};

    ret = read_without_encryption(idm, (uint8_t)sizeof(blk_numbers2), blk_numbers2, data, &datalen);
    if (ret) {
        return PM3_ERFTRANS;
    }

    felica_read_without_encryption_response_t rd_resp;
    memset(&rd_resp, 0, sizeof(rd_resp));

    ret = send_read_without_encryption(flags, datalen, data, false, &rd_resp);
    if (ret) {
        return PM3_ERFTRANS;
    }

    uint8_t pd[FELICA_BLK_SIZE * sizeof(blk_numbers2)];
    memset(pd, 0, sizeof(pd));

    uint8_t pd_len = 0;
    ret = parse_multiple_block_data((const uint8_t *)&rd_resp, sizeof(rd_resp), pd, &pd_len);
    if (ret || pd_len != sizeof(pd)) {
        return PM3_ERFTRANS;
    }

    uint8_t id_blk[FELICA_BLK_SIZE];
    memcpy(id_blk, pd, FELICA_BLK_SIZE);

    uint8_t mac_blk[FELICA_BLK_SIZE];
    memcpy(mac_blk, pd + FELICA_BLK_SIZE, FELICA_BLK_SIZE);

    uint8_t initialize_blk[8];
    memset(initialize_blk, 0xFF, sizeof(initialize_blk));

    initialize_blk[0] = FELICA_BLK_NUMBER_ID;
    initialize_blk[1] = 0x00;
    initialize_blk[2] = FELICA_BLK_NUMBER_MACA;
    initialize_blk[3] = 0x00;

    uint8_t mac[FELICA_BLK_HALF];

    ret = felica_generate_mac(ctx, auth_ctx, initialize_blk, id_blk, sizeof(id_blk), true, mac);
    if (ret) {
        return PM3_ERFTRANS;
    }

    if (verbose) {
        PrintAndLogEx(SUCCESS, "MAC_A: %s", sprint_hex(mac, sizeof(mac)));
    }

    if (memcmp(mac_blk, mac, FELICA_BLK_HALF) != 0) {
        PrintAndLogEx(ERR, "\nInternal Authenticate: " _RED_("Failed"));
        return PM3_ERFTRANS;
    }

    PrintAndLogEx(SUCCESS, "Internal Authenticate: " _GREEN_("OK"));

    return PM3_SUCCESS;
}

static int felica_external_authentication(
    const uint8_t *idm,
    mbedtls_des3_context *ctx,
    const felica_auth_context_t *auth_ctx,
    bool keep) {

    // staging buffer for one CMD_HF_FELICA_COMMAND payload
    uint8_t data[PM3_CMD_DATA_SIZE - sizeof(felica_raw_cmd_t)];
    memset(data, 0, sizeof(data));

    uint8_t flags = (FELICA_APPEND_CRC | FELICA_RAW | FELICA_NO_DISCONNECT);

    uint16_t datalen = 0;

    uint8_t blk_numbers[1] = {FELICA_BLK_NUMBER_WCNT};

    int ret = read_without_encryption(idm, (uint8_t)sizeof(blk_numbers), blk_numbers, data, &datalen);
    if (ret) {
        return PM3_ERFTRANS;
    }

    felica_read_without_encryption_response_t rd_resp;
    memset(&rd_resp, 0, sizeof(rd_resp));

    ret = send_read_without_encryption(flags, datalen, data, false, &rd_resp);
    if (ret) {
        return PM3_ERFTRANS;
    }

    uint8_t wcnt_blk[FELICA_BLK_SIZE];
    uint8_t wcnt_len = 0;
    ret = parse_multiple_block_data((const uint8_t *)&rd_resp, sizeof(rd_resp), wcnt_blk, &wcnt_len);
    if (ret || wcnt_len != sizeof(wcnt_blk)) {
        return PM3_ERFTRANS;
    }

    uint8_t ext_auth[FELICA_BLK_SIZE];
    memset(ext_auth, 0, sizeof(ext_auth));

    ext_auth[0] = 1; // After Authenticate

    uint8_t mac_w[FELICA_BLK_SIZE * 2];

    ret = write_with_mac(ctx, auth_ctx, wcnt_blk, FELICA_BLK_NUMBER_STATE, ext_auth, mac_w);
    if (ret) {
        return PM3_ERFTRANS;
    }

    uint8_t blk_numbers2[2] = {FELICA_BLK_NUMBER_STATE, FELICA_BLK_NUMBER_MACA};

    ret = write_without_encryption(idm, (uint8_t)sizeof(blk_numbers2), blk_numbers2, mac_w, sizeof(mac_w), data, &datalen);
    if (ret) {
        return PM3_ERFTRANS;
    }

    if (keep == false) {
        flags &= ~FELICA_NO_DISCONNECT;
    }

    felica_status_response_t res;
    if (send_write_without_encryption(flags, datalen, data, false, &res) != PM3_SUCCESS) {
        return PM3_ERFTRANS;
    }

    if (res.status_flags.status_flag1[0] != 0x00 || res.status_flags.status_flag2[0] != 0x00) {
        PrintAndLogEx(ERR, "\nExternal Authenticate: " _RED_("Failed"));
        return PM3_ERFTRANS;
    }

    PrintAndLogEx(SUCCESS, "External Authenticate: " _GREEN_("OK"));

    return PM3_SUCCESS;
}

static int felica_mutual_authentication(
    const uint8_t *idm,
    const uint8_t *rc,
    const size_t rclen,
    const uint8_t *key,
    const size_t keylen,
    bool keep,
    bool verbose) {

    int ret = PM3_SUCCESS;

    mbedtls_des3_context des3_ctx;
    mbedtls_des3_init(&des3_ctx);

    felica_auth_context_t auth_ctx;

    ret = felica_auth_context_init(&des3_ctx, rc, rclen, key, keylen, &auth_ctx);
    if (ret) {
        goto cleanup;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Session Key(SK): %s", sprint_hex(auth_ctx.session_key, sizeof(auth_ctx.session_key)));
    }

    ret = felica_internal_authentication(idm, rc, rclen, &des3_ctx, &auth_ctx, verbose);
    if (ret) {
        goto cleanup;
    }

    ret = felica_external_authentication(idm, &des3_ctx, &auth_ctx, keep);
    if (ret) {
        goto cleanup;
    }

cleanup:
    mbedtls_des3_free(&des3_ctx);
    felica_auth_context_free(&auth_ctx);

    return ret;
}

/**
 * Command parser for liteauth.
 * @param Cmd input data of the user.
 * @return client result code.
 */
static int CmdHFFelicaAuthenticationLite(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica liteauth",
                  "Authenticate",
                  "hf felica liteauth --idm 11100910C11BC407\n"
                  "hf felica liteauth --key 46656c69436130313233343536616263\n"
                  "hf felica liteauth --key 46656c69436130313233343536616263 -k\n"
                  "hf felica liteauth -c 701185c59f8d30afeab8e4b3a61f5cc4 --key 46656c69436130313233343536616263"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "key", "<hex>", "set card key, 16 bytes"),
        arg_str0("c", NULL, "<hex>", "set random challenge, 16 bytes"),
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_lit0("k", NULL, "keep signal field ON after receive"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t key[FELICA_BLK_SIZE];
    memset(key, 0, sizeof(key));
    int keylen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), key, sizeof(key), &keylen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t rc[FELICA_BLK_SIZE];
    memset(rc, 0, sizeof(rc));
    int rclen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 2), rc, sizeof(rc), &rclen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t idm[8];
    memset(idm, 0, sizeof(idm));
    int ilen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 3), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool keep_field_on = arg_get_lit(ctx, 4);

    CLIParserFree(ctx);

    res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, idm);
    if (res != PM3_SUCCESS) {
        return res;
    }

    int ret = PM3_SUCCESS;

    PrintAndLogEx(INFO, "Card Key: %s", sprint_hex(key, sizeof(key)));
    PrintAndLogEx(INFO, "Random Challenge(RC): %s", sprint_hex(rc, sizeof(rc)));

    PrintAndLogEx(SUCCESS, "FeliCa lite - auth started");

    ret = felica_mutual_authentication(idm, rc, sizeof(rc), key, sizeof(key), keep_field_on, true);
    if (ret) {
        return PM3_EINVARG;
    }

    return PM3_SUCCESS;
}

static void printSep(void) {
    PrintAndLogEx(INFO, "------------------------------------------------------------------------------------");
}

// block number, status flag 1 and 2, data
#define FELICA_LITE_DUMP_REC_LEN (3 + FELICA_BLK_SIZE)

static uint16_t PrintFliteBlock(uint16_t tracepos, uint8_t *trace, uint16_t tracelen) {
    if (tracepos + FELICA_LITE_DUMP_REC_LEN > tracelen)
        return tracelen;

    trace += tracepos;
    uint8_t blocknum = trace[0];
    uint8_t status1 = trace[1];
    uint8_t status2 = trace[2];

    // no data in the answer
    if (status1 != 0x00) {
        PrintAndLogEx(NORMAL, "block number %02x, status: %02x %02x ( " _YELLOW_("refused") " )", blocknum, status1, status2);
        return tracepos + FELICA_LITE_DUMP_REC_LEN;
    }

    char line[110] = {0};
    for (int j = 0; j < 16; j++) {
        snprintf(line + (j * 4), sizeof(line) - 1 - (j * 4), "%02x  ", trace[j + 3]);
    }

    PrintAndLogEx(NORMAL, "block number %02x, status: %02x %02x", blocknum, status1, status2);
    switch (blocknum) {
        case 0x00:
            PrintAndLogEx(NORMAL,  "S_PAD0: %s", line);
            break;
        case 0x01:
            PrintAndLogEx(NORMAL,  "S_PAD1: %s", line);
            break;
        case 0x02:
            PrintAndLogEx(NORMAL,  "S_PAD2: %s", line);
            break;
        case 0x03:
            PrintAndLogEx(NORMAL,  "S_PAD3: %s", line);
            break;
        case 0x04:
            PrintAndLogEx(NORMAL,  "S_PAD4: %s", line);
            break;
        case 0x05:
            PrintAndLogEx(NORMAL,  "S_PAD5: %s", line);
            break;
        case 0x06:
            PrintAndLogEx(NORMAL,  "S_PAD6: %s", line);
            break;
        case 0x07:
            PrintAndLogEx(NORMAL,  "S_PAD7: %s", line);
            break;
        case 0x08:
            PrintAndLogEx(NORMAL,  "S_PAD8: %s", line);
            break;
        case 0x09:
            PrintAndLogEx(NORMAL,  "S_PAD9: %s", line);
            break;
        case 0x0a:
            PrintAndLogEx(NORMAL,  "S_PAD10: %s", line);
            break;
        case 0x0b:
            PrintAndLogEx(NORMAL,  "S_PAD11: %s", line);
            break;
        case 0x0c:
            PrintAndLogEx(NORMAL,  "S_PAD12: %s", line);
            break;
        case 0x0d:
            PrintAndLogEx(NORMAL,  "S_PAD13: %s", line);
            break;
        case 0x0E: {
            uint32_t regA = trace[3] | trace[4] << 8 | trace[5] << 16 | trace[6] << 24;
            uint32_t regB = trace[7] | trace[8] << 8 | trace[9] << 16 | trace[10] << 24;
            line[0] = 0;
            for (int j = 0; j < 8; j++)
                snprintf(line + (j * 2), sizeof(line) - 1 - (j * 2), "%02x", trace[j + 11]);

            PrintAndLogEx(NORMAL,  "REG: regA: %d regB: %d regC: %s ", regA, regB, line);
        }
        break;
        case 0x80:
            PrintAndLogEx(NORMAL,  "Random Challenge, WO:  %s ", line);
            break;
        case 0x81:
            PrintAndLogEx(NORMAL,  "MAC, only set on dual read:  %s ", line);
            break;
        case 0x82: {
            char idd[20];
            char idm[20];
            for (int j = 0; j < 8; j++)
                snprintf(idd + (j * 2), sizeof(idd) - 1 - (j * 2), "%02x", trace[j + 3]);

            for (int j = 0; j < 6; j++)
                snprintf(idm + (j * 2), sizeof(idm) - 1 - (j * 2), "%02x", trace[j + 13]);

            PrintAndLogEx(NORMAL,  "ID Block, IDd: 0x%s DFC: 0x%02x%02x Arb: %s ", idd, trace[11], trace [12], idm);
        }
        break;
        case 0x83: {
            char idm[20];
            char pmm[20];
            for (int j = 0; j < 8; j++)
                snprintf(idm + (j * 2), sizeof(idm) - 1 - (j * 2), "%02x", trace[j + 3]);

            for (int j = 0; j < 8; j++)
                snprintf(pmm + (j * 2), sizeof(pmm) - 1 - (j * 2), "%02x", trace[j + 11]);

            PrintAndLogEx(NORMAL,  "DeviceId:  IDm: 0x%s PMm: 0x%s ", idm, pmm);
        }
        break;
        case 0x84:
            PrintAndLogEx(NORMAL,  "SER_C: 0x%02x%02x ", trace[3], trace[4]);
            break;
        case 0x85:
            PrintAndLogEx(NORMAL,  "SYS_Cl 0x%02x%02x ", trace[3], trace[4]);
            break;
        case 0x86:
            PrintAndLogEx(NORMAL,  "CKV ( key version ): 0x%02x%02x ", trace[3], trace[4]);
            break;
        case 0x87:
            PrintAndLogEx(NORMAL,  "CK ( card key ), WO:   %s ", line);
            break;
        case 0x88: {
            PrintAndLogEx(NORMAL,  "Memory Configuration ( MC ):");
            PrintAndLogEx(NORMAL,  "MAC needed to write state: %s", trace[3 + 12] ? "on" : "off");
            //order might be off here...
            PrintAndLogEx(NORMAL,  "Write with MAC for S_PAD  : %s ", sprint_bin(trace + 3 + 10, 2));
            PrintAndLogEx(NORMAL,  "Write with AUTH for S_PAD : %s ", sprint_bin(trace + 3 + 8, 2));
            PrintAndLogEx(NORMAL,  "Read after AUTH for S_PAD : %s ", sprint_bin(trace + 3 + 6, 2));
            PrintAndLogEx(NORMAL,  "MAC needed to write CK and CKV: %s", trace[3 + 5] ? "on" : "off");
            PrintAndLogEx(NORMAL,  "RF parameter: %02x", (trace[3 + 4] & 0x7));
            PrintAndLogEx(NORMAL,  "Compatible with NDEF: %s", trace[3 + 3] ? "yes" : "no");
            PrintAndLogEx(NORMAL,  "Memory config writable : %s", (trace[3 + 2] == 0xff) ? "yes" : "no");
            PrintAndLogEx(NORMAL,  "RW access for S_PAD : %s ", sprint_bin(trace + 3, 2));
        }
        break;
        case 0x90: {
            PrintAndLogEx(NORMAL,  "Write counter, RO:   %02x %02x %02x ", trace[3], trace[4], trace[5]);
        }
        break;
        case 0x91: {
            PrintAndLogEx(NORMAL,  "MAC_A, RW ( auth ):   %s ", line);
        }
        break;
        case 0x92:
            PrintAndLogEx(NORMAL,  "State:");
            PrintAndLogEx(NORMAL,  "Polling disabled: %s", trace[3 + 8] ? "yes" : "no");
            PrintAndLogEx(NORMAL,  "Authenticated: %s", trace[3] ? "yes" : "no");
            break;
        case 0xa0:
            PrintAndLogEx(NORMAL,  "CRC of all blocks match : %s", (trace[3 + 2] == 0xff) ? "no" : "yes");
            break;
        default:
            PrintAndLogEx(WARNING,  "INVALID %d: %s", blocknum, line);
            break;
    }
    return tracepos + FELICA_LITE_DUMP_REC_LEN;
}

static int CmdHFFelicaDumpLite(const char *Cmd) {

    /*
    iceman 2021,
    Why does this command say it dumps a FeliCa lite card
    and then tries to print a trace?!?
    Is this a trace list or a FeliCa dump cmd?
    */


    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica litedump",
                  "Dump ISO/18092 FeliCa Lite tag.  It will timeout after 200sec",
                  "hf felica litedump"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "idm", "<hex>", "set custom IDm"),
        arg_str0(NULL, "key", "<hex>", "set card key, 16 bytes"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t idm[8];
    memset(idm, 0, sizeof(idm));
    int ilen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), idm, sizeof(idm), &ilen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t key[FELICA_BLK_SIZE];
    memset(key, 0, sizeof(key));
    int keylen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 2), key, sizeof(key), &keylen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    CLIParserFree(ctx);

    if (keylen != 0) {
        res = felica_ensure_target_present(idm, (size_t)ilen, FELICA_IDM_RESOLVE_STANDALONE, idm);
        if (res != PM3_SUCCESS) {
            return res;
        }

        uint8_t rc[FELICA_BLK_SIZE] = {0};

        int ret = felica_mutual_authentication(idm, rc, sizeof(rc), key, sizeof(key), true, false);
        if (ret) {
            PrintAndLogEx(WARNING, "Authenticate Failed");
        }
    }

    PrintAndLogEx(NORMAL, "");

    PrintAndLogEx(SUCCESS, "FeliCa lite - dump started");

    clearCommandBuffer();
    SendCommandNG(CMD_HF_FELICALITE_DUMP, NULL, 0);
    PacketResponseNG resp;

    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to abort dumping");

    uint8_t timeout = 0;
    while (WaitForResponseTimeout(CMD_HF_FELICALITE_DUMP, &resp, 2000) == false) {

        if (kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(DEBUG, "\naborted via keyboard!");
            return PM3_EOPABORTED;
        }

        timeout++;
        PrintAndLogEx(INPLACE, "% 3i", timeout);

        fflush(stdout);
        if (kbd_enter_pressed()) {
            PrintAndLogEx(WARNING, "\naborted via keyboard!\n");
            DropField();
            return PM3_EOPABORTED;
        }
        if (timeout > 10) {
            PrintAndLogEx(WARNING, "\ntimeout while waiting for reply");
            DropField();
            return PM3_ETIMEOUT;
        }
    }

    PrintAndLogEx(NORMAL, "");

    if (resp.status == PM3_EOPABORTED) {
        PrintAndLogEx(WARNING, "Button pressed, aborted");
        return PM3_EOPABORTED;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "FeliCa lite dump failed ( %d )", resp.status);
        return resp.status;
    }

    if (resp.length < sizeof(felica_lite_dump_resp_t)) {
        PrintAndLogEx(WARNING, "Unexpected dump response length");
        return PM3_ESOFT;
    }

    felica_lite_dump_resp_t *dump_resp = (felica_lite_dump_resp_t *)resp.data.asBytes;
    if (dump_resp->completed == 0) {
        PrintAndLogEx(WARNING, "Button pressed, aborted");
        return PM3_EOPABORTED;
    }

    uint16_t tracelen = dump_resp->tracelen;
    if (tracelen == 0) {
        PrintAndLogEx(WARNING, "No trace data! Maybe not a FeliCa Lite card?");
        return PM3_ESOFT;
    }

    uint8_t *trace = calloc(tracelen, sizeof(uint8_t));
    if (trace == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    if (GetFromDevice(BIG_BUF, trace, tracelen, 0, NULL, 0, NULL, 2500, false) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        free(trace);
        return PM3_ETIMEOUT;
    }

    // the device leaves bytes of earlier answers in the data of a refused block
    for (uint32_t i = 0; i + FELICA_LITE_DUMP_REC_LEN <= tracelen; i += FELICA_LITE_DUMP_REC_LEN) {
        if (trace[i + 1] != 0x00) {
            memset(trace + i + 3, 0, FELICA_BLK_SIZE);
        }
    }

    PrintAndLogEx(SUCCESS, "Recorded Activity ( trace len = %"PRIu32" bytes )", (uint32_t)tracelen);
    print_hex_break(trace, tracelen, 32);
    printSep();

    uint16_t tracepos = 0;
    while (tracepos < tracelen)
        tracepos = PrintFliteBlock(tracepos, trace, tracelen);

    printSep();

    free(trace);
    return PM3_SUCCESS;
}

static int CmdHFFelicaCmdRaw(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica raw",
                  "Send raw hex data to tag",
                  "hf felica raw -cs 20\n"
                  "hf felica raw -cs 2008\n"
                  "hw dbg -4; hf felica raw -acp 00ffff0000  -> measure antenna envelope, for reading distance"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  NULL, "active signal field ON without select"),
        arg_lit0("c",  NULL, "calculate and append CRC"),
        arg_lit0("k",  NULL, "keep signal field ON after receive"),
        arg_u64_0("n", NULL, "<dec>", "number of bits"),
        arg_lit0("p",  "probe", "report antenna envelope instead of decoding ( needs `hw dbg -4` )"),
        arg_lit0("r",  NULL, "do not read response"),
        arg_lit0("s",  NULL, "active signal field ON with select"),
        arg_str1(NULL, NULL, "<hex>", "raw bytes to send"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool active = arg_get_lit(ctx, 1);
    bool crc = arg_get_lit(ctx, 2);
    bool keep_field_on = arg_get_lit(ctx, 3);
    uint16_t numbits = arg_get_u32_def(ctx, 4, 0) & 0xFFFF;
    bool probe = arg_get_lit(ctx, 5);
    bool reply = (arg_get_lit(ctx, 6) == false);
    bool active_select = arg_get_lit(ctx, 7);

    int datalen = 0;
    uint8_t data[PM3_CMD_DATA_SIZE];
    memset(data, 0, sizeof(data));

    CLIGetHexWithReturn(ctx, 8, data, &datalen);
    CLIParserFree(ctx);

    uint8_t flags = 0;

    if (crc) {
        flags |= FELICA_APPEND_CRC;
    }

    if (probe) {
        flags |= FELICA_PROBE;
    }

    if (active || active_select) {
        flags |= FELICA_CONNECT | FELICA_CLEARTRACE;
        if (active) {
            flags |= FELICA_NO_SELECT;
        }
    }

    if (keep_field_on) {
        flags |= FELICA_NO_DISCONNECT;
    }

    if (datalen > 0) {
        flags |= FELICA_RAW;
    }

    // FeliCa length byte includes itself, so raw payload must be <= 254 bytes.
    if (datalen > 254) {
        PrintAndLogEx(FAILED, "FeliCa raw payload too long ( %d ). Max is 254 bytes.", datalen);
        return PM3_EINVARG;
    }

    // Max transport buffer is PM3_CMD_DATA_SIZE
    datalen = (datalen > g_conn.max_cmd_data_size) ? g_conn.max_cmd_data_size : datalen;

    PrintAndLogEx(SUCCESS, "Data: %s", sprint_hex(data, datalen));

    clear_and_send_command_ex(flags, datalen, data, numbits, false, false);

    if (reply) {

        if (active_select) {
            PrintAndLogEx(SUCCESS, "Active select wait for FeliCa.");
            PacketResponseNG resp_IDm;
            if (waitCmdFelica(true, &resp_IDm, true) == false) {
                return PM3_ERFTRANS;
            }
        }

        if (datalen) {
            PacketResponseNG resp_frame;
            if (waitCmdFelica(false, &resp_frame, true) == false) {
                return PM3_ERFTRANS;
            }
        }
    }
    return PM3_SUCCESS;
}

// NFC Forum Type 3 Tag, block 0 is the attribute block, see TI SLOA227B 5.2.2.3
// version, max blocks per read, max blocks per write, NDEF blocks[2], unused[4], write flag, RW flag,
// message length[3], checksum[2]
static uint16_t felica_ndef_checksum(const uint8_t *attr) {
    uint16_t sum = 0;
    for (int i = 0; i < 14; i++) {
        sum += attr[i];
    }
    return sum;
}

static void felica_print_ndef_attributes(const uint8_t *attr) {
    const char *rwflag = (attr[10] == 0x00) ? "read only" : ((attr[10] == 0x01) ? "read/write" : "RFU");

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Attribute block: " _YELLOW_("%s"), sprint_hex_inrow(attr, FELICA_BLK_SIZE));
    PrintAndLogEx(SUCCESS, "  %02X: version %u.%u", attr[0], attr[0] >> 4, attr[0] & 0x0F);
    PrintAndLogEx(SUCCESS, "  %02X: max blocks per read", attr[1]);
    PrintAndLogEx(SUCCESS, "  %02X: max blocks per write", attr[2]);
    PrintAndLogEx(SUCCESS, "  %02X%02X: NDEF Memory Size: %u bytes", attr[3], attr[4], MemBeToUint2byte(attr + 3) * FELICA_BLK_SIZE);
    PrintAndLogEx(SUCCESS, "  %02X: last write %s", attr[9], (attr[9] == 0x00) ? "finished" : _RED_("not finished"));
    PrintAndLogEx(SUCCESS, "  %02X: %s", attr[10], rwflag);
    PrintAndLogEx(SUCCESS, "  %02X%02X%02X: NDEF message length: %u bytes", attr[11], attr[12], attr[13], MemBeToUint3byte(attr + 11));
    PrintAndLogEx(SUCCESS, "  %02X%02X: checksum ( %s )", attr[14], attr[15], (felica_ndef_checksum(attr) == MemBeToUint2byte(attr + 14)) ? _GREEN_("ok") : _RED_("fail"));
}

static int felica_read_ndef_block(uint8_t flags, const uint8_t *idm, uint16_t blockno, uint8_t *data) {
    // block numbers above 255 need a 3 byte element
    uint8_t ble[3] = {(blockno > 0xFF) ? 0x00 : 0x80, blockno & 0xFF, blockno >> 8};
    size_t n = 0;
    return felica_read_service_block_for_node(flags, idm, FELICA_SERVICE_ATTRIBUTE_RANDOM_RO_WITHOUT_KEY,
                                              ble, (blockno > 0xFF) ? 3 : 2, data, FELICA_BLK_SIZE, &n);
}

int CmdHFFelicaNdefRead(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf felica ndefread",
                  "Print NFC Data Exchange Format ( NDEF ) from an NFC Forum Type 3 tag",
                  "hf felica ndefread\n"
                  "hf felica ndefread -v                -> show the attribute block too\n"
                  "hf felica ndefread -f myfilename     -> save raw NDEF to file"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Save raw NDEF to file"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    uint8_t flags = FELICA_NO_SELECT | FELICA_NO_DISCONNECT | FELICA_APPEND_CRC | FELICA_RAW;
    uint8_t idm[8] = {0};
    if (send_polling(flags | FELICA_CONNECT | FELICA_CLEARTRACE, FELICA_SYSTEM_CODE_NFC_TYPE3, FELICA_POLLING_REQUEST_NO_DATA,
                     FELICA_DEFAULT_TIMEOUT_MS, FELICA_OPTIONAL_CMD_RETRIES, false, idm, NULL, NULL) != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(WARNING, "No FeliCa tag with NDEF system " _YELLOW_("%04X") " found", FELICA_SYSTEM_CODE_NFC_TYPE3);
        return PM3_ESOFT;
    }

    uint8_t attr[FELICA_BLK_SIZE] = {0};
    int res = felica_read_ndef_block(flags, idm, 0, attr);
    if (res != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(ERR, "Error: can't read the attribute block");
        return res;
    }

    if (verbose) {
        felica_print_ndef_attributes(attr);
    }

    if ((attr[0] >> 4) != 1) {
        DropField();
        PrintAndLogEx(ERR, "Error: tag didn't contain a NDEF attribute block, version 1");
        return PM3_ESOFT;
    }

    if (felica_ndef_checksum(attr) != MemBeToUint2byte(attr + 14)) {
        PrintAndLogEx(WARNING, "Attribute block checksum ( " _RED_("fail") " )");
    }

    if (attr[9] != 0x00) {
        PrintAndLogEx(WARNING, "The last write was not finished, the message can be damaged");
    }

    uint32_t len = MemBeToUint3byte(attr + 11);
    uint32_t blocks = (len + FELICA_BLK_SIZE - 1) / FELICA_BLK_SIZE;
    if (blocks > MemBeToUint2byte(attr + 3)) {
        PrintAndLogEx(WARNING, "NDEF message is bigger than the NDEF memory size");
    }

    if (len == 0) {
        DropField();
        PrintAndLogEx(INFO, "No NDEF message");
        return PM3_SUCCESS;
    }

    if (blocks > 0xFFFF) {
        DropField();
        PrintAndLogEx(ERR, "Error: NDEF message length %u is not possible", len);
        return PM3_EOVFLOW;
    }

    uint8_t *mem = calloc((blocks * FELICA_BLK_SIZE) + 1, sizeof(uint8_t));
    if (mem == NULL) {
        DropField();
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    for (uint32_t i = 0; i < blocks; i++) {

        if (kbd_enter_pressed()) {
            PrintAndLogEx(INFO, "Aborted by user");
            res = PM3_EOPABORTED;
            break;
        }

        // the message starts in block 1
        res = felica_read_ndef_block(flags, idm, i + 1, mem + (i * FELICA_BLK_SIZE));
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Error: can't read block %u", i + 1);
            break;
        }
    }
    DropField();

    if (res == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Found NDEF message ( " _YELLOW_("%u") " bytes )", len);
        res = NDEFRecordsDecodeAndPrint(mem, len, verbose);
        pm3_save_dump(filename, mem, len, jsfNDEF);
    }

    free(mem);
    return res;
}

static command_t CommandTable[] = {
    {"-----------",     CmdHelp,                          AlwaysAvailable, "----------------------- " _CYAN_("General") " -----------------------"},
    {"help",            CmdHelp,                          AlwaysAvailable, "This help"},
    {"list",            CmdHFFelicaList,                  AlwaysAvailable, "List ISO 18092/FeliCa history"},
    {"-----------",     CmdHelp,                          AlwaysAvailable, "----------------------- " _CYAN_("Operations") " -----------------------"},
    {"info",            CmdHFFelicaInfo,                  IfPm3Felica,     "Tag information"},
    {"ndefread",        CmdHFFelicaNdefRead,              IfPm3Felica,     "Read NDEF from an NFC Forum Type 3 tag"},
    {"raw",             CmdHFFelicaCmdRaw,                IfPm3Felica,     "Send raw hex data to tag"},
    {"rdbl",            CmdHFFelicaReadPlain,             IfPm3Felica,     "read block data from authentication-not-required Service."},
    {"reader",          CmdHFFelicaReader,                IfPm3Felica,     "Act like an ISO18092/FeliCa reader"},
    {"sniff",           CmdHFFelicaSniff,                 IfPm3Felica,     "Sniff ISO 18092/FeliCa traffic"},
    {"wrbl",            CmdHFFelicaWritePlain,            IfPm3Felica,     "write block data to an authentication-not-required Service."},
    {"-----------",     CmdHelp,                          AlwaysAvailable, "----------------------- " _CYAN_("FeliCa SEAC") " -----------------------"},
    {"seacauth1",       CmdHFFelicaSeacAuth1,             IfPm3Felica,     "FeliCa SEAC Authentication1"},
    {"seacauth2",       CmdHFFelicaSeacAuth2,             IfPm3Felica,     "FeliCa SEAC Polling + Authentication1 + Authentication2"},
    {"seacraw",         CmdHFFelicaSeacRaw,               IfPm3Felica,     "Send raw FeliCa SEAC frames in one field"},
    {"-----------",     CmdHelp,                          AlwaysAvailable, "----------------------- " _CYAN_("FeliCa Standard") " -----------------------"},
    {"dump",            CmdHFFelicaDump,                  AlwaysAvailable, "Wait for and try dumping FeliCa"},
    {"discnodes",       CmdHFFelicaDiscoverNodes,         IfPm3Felica,     "discover Area Code and Service Code nodes."},
    {"sim",             CmdHFFelicaSim,                   IfPm3Felica,     "Emulate FeliCa Standard from dump file"},
    {"view",            CmdHFFelicaView,                  AlwaysAvailable, "Display content from tag dump file"},
    {"rqservice",       CmdHFFelicaRequestService,        IfPm3Felica,     "verify the existence of Area and Service, and to acquire Key Version."},
    {"rqresponse",      CmdHFFelicaRequestResponse,       IfPm3Felica,     "verify the existence of a card and its Mode."},
    {"scsvcode",        CmdHFFelicaDumpServiceArea,       IfPm3Felica,     "acquire Area Code and Service Code."},
    {"rqsyscode",       CmdHFFelicaRequestSystemCode,     IfPm3Felica,     "acquire System Code registered to the card."},
    {"auth1",           CmdHFFelicaAuthentication1,       IfPm3Felica,     "authenticate a card. Start mutual authentication with Auth1"},
    {"auth2",           CmdHFFelicaAuthentication2,       IfPm3Felica,     "allow a card to authenticate a Reader/Writer. Complete mutual authentication"},
    {"read",            CmdHFFelicaRead,                  IfPm3Felica,     "read Block Data from authentication-required Service ( DES )."},
    //{"write",         CmdHFFelicaNotImplementedYet,     IfPm3Felica,     "write Block Data to an authentication-required Service."},
    {"rqservicev2",     CmdHFFelicaRequestServiceV2,      IfPm3Felica,     "verify the existence of Area or Service, and to acquire Key Version."},
    {"getsysstatus",    CmdHFFelicaGetSystemStatus,       IfPm3Felica,     "acquire the setup information in System."},
    {"rqspecver",       CmdHFFelicaRequestSpecificationVersion, IfPm3Felica,  "acquire the version of card OS."},
    {"resetmode",       CmdHFFelicaResetMode,             IfPm3Felica,     "reset Mode to Mode 0."},
    {"auth1v2",         CmdHFFelicaAuthentication1V2,     IfPm3Felica,     "authenticate a card ( AES )."},
    {"auth2v2",         CmdHFFelicaAuthentication2V2,     IfPm3Felica,     "allow a card to authenticate a Reader/Writer ( AES )."},
    {"readv2",          CmdHFFelicaReadV2,                IfPm3Felica,     "read Block Data from authentication-required Service ( AES )."},
    {"writev2",         CmdHFFelicaWriteV2,               IfPm3Felica,     "write Block Data to authentication-required Service ( AES )."},
    //{"uprandomid",    CmdHFFelicaNotImplementedYet,     IfPm3Felica,     "update Random ID (IDr)."},
    {"-----------",     CmdHelp,                          AlwaysAvailable, "----------------------- " _CYAN_("FeliCa Light") " -----------------------"},
    {"litesim",         CmdHFFelicaSimLite,               IfPm3Felica,     "Emulate empty NDEF FeliCa Lite-S tag"},
    {"liteauth",        CmdHFFelicaAuthenticationLite,    IfPm3Felica,     "authenticate a card."},
    {"litedump",        CmdHFFelicaDumpLite,              IfPm3Felica,     "Wait for and try dumping FelicaLite"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFFelica(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
