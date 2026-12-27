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
// KS X 6924 (T-Money, Snapper+) protocol implementation
//-----------------------------------------------------------------------------

#ifndef __KSX6924CORE_H__
#define __KSX6924CORE_H__

#include <stddef.h>
#include <stdint.h>
#include "cmdhf14a.h"
#include "emv/emvcore.h"

// Convenience structure for representing a date. Actual on-card format is in
// _ksx6924_internal_date_t.
struct ksx6924_date {
    uint16_t year;
    uint8_t month;
    uint8_t day;
};

// Convenience structure for representing purse information.  Actual on-card
// format is in _ksx6924_internal_purse_info_t.
struct ksx6924_purse_info {
    uint8_t cardType;
    uint8_t alg;
    uint8_t vk;
    uint8_t idCenter;
    uint8_t csn[17]; // hex digits + null terminator
    uint64_t idtr;
    struct ksx6924_date issueDate;
    struct ksx6924_date expiryDate;
    uint8_t userCode;
    uint8_t disRate;
    uint32_t balMax;
    uint16_t bra;
    uint32_t mmax;
    uint8_t tcode;
    uint8_t ccode;
    uint8_t rfu[8];
    uint8_t len;     // bytes the card sent, fields past it are zero
};

// Convenience structure for representing purse information.  Actual on-card
// format is in _ksx6924_initialize_card_response_t.
struct ksx6924_initialize_card_response {
    uint8_t ALGep;
    uint8_t VKep;
    uint32_t BALep;
    uint8_t IDcenter;
    uint8_t IDep[17]; // hex digits + null terminator
    uint32_t NTep;
    uint8_t Sign1[4];
};

// Get card type description
const char *KSX6924LookupCardType(uint8_t key, const char *defaultValue);

// Get encryption algorithm description
const char *KSX6924LookupAlg(uint8_t key, const char *defaultValue);

// Get IDCenter (issuer ID) description
const char *KSX6924LookupTMoneyIDCenter(uint8_t key, const char *defaultValue);

// Get UserCode (ticket type) description
const char *KSX6924LookupTMoneyUserCode(uint8_t key, const char *defaultValue);

// Get DisRate (discount type) description
const char *KSX6924LookupTMoneyDisRate(uint8_t key, const char *defaultValue);

// Get TCode (telecom carrier ID) description
const char *KSX6924LookupTMoneyTCode(uint8_t key, const char *defaultValue);

// Get CCode (credit card company ID) description
const char *KSX6924LookupTMoneyCCode(uint8_t key, const char *defaultValue);

// Parses purse info in FCI tag b0
bool KSX6924ParsePurseInfo(
    const uint8_t *purseInfo, size_t purseLen, struct ksx6924_purse_info *ret);

// Prints out a ksx6924_purse_info
void KSX6924PrintPurseInfo(const struct ksx6924_purse_info *purseInfo);

#define KSX6924_AID_MAX 16
#define KSX6924_PURSE_MIN_LEN 31    // cardType .. balMax

// Brand name of a main ADF AID, defaultValue when unknown
const char *KSX6924LookupBrand(const uint8_t *aid, size_t aid_len, const char *defaultValue);

// Config DF FCI: main ADF from tag 4F, balance command header from tag 11
// (balance_hdr left as is when absent); true when an ADF was found
bool KSX6924ParseConfigFCI(const uint8_t *fci, size_t fci_len, uint8_t *adf, size_t *adf_len, uint8_t *balance_hdr);

#define KSX6924_FILES_MAX 16

// Config DF tag 9F10, 3 bytes per file: type << 5 | SFI, max length; returns the file count
size_t KSX6924ParseConfigFiles(const uint8_t *fci, size_t fci_len, uint8_t *files, size_t max_files);

// "SFI 04 type 4 max 52, ..." for count files as KSX6924ParseConfigFiles wrote them
void KSX6924ConfigFilesStr(char *out, size_t outlen, const uint8_t *files, size_t count);

// AID of the last selected ADF, 0 when none
size_t KSX6924SelectedADF(const uint8_t **aid);

// Selects the Config DF, then the main ADF it names, else D4100000030001
int KSX6924Select(
    bool ActivateField, bool LeaveFieldON,
    uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw);

// Selects the KS X 6924 application, returns true on success
bool KSX6924TrySelect(void);

// Gets the balance from a KS X 6924 card. Application must be already
// selected.
bool KSX6924GetBalance(uint32_t *result);

// Perform transaction initialization.
bool KSX6924InitializeCard(uint8_t mpda1, uint8_t mpda2, uint8_t mpda3, uint8_t mpda4, uint8_t *result, size_t *result_len);

// Parses Initialize Card response
bool KSX6924ParseInitializeCardResponse(const uint8_t *initCardResponse, size_t resp_len, struct ksx6924_initialize_card_response *ret);

// Prints out a Initialize Card response
void KSX6924PrintInitializeCardResponse(const struct ksx6924_initialize_card_response *response);

// Proprietary get record command. Function unknown.
// result must be 10 bytes long.
bool KSX6924ProprietaryGetRecord(uint8_t id, uint8_t *result, size_t result_len);

#endif /* __KSX6924CORE_H__ */

