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

#ifndef FILEUTILS_H
#define FILEUTILS_H

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <stdarg.h>
#include "ui.h"
#include "emv/emvjson.h"
#include "mifare/mifare4.h"
#include "mifare/mifarehost.h"
#include "cmdhfmfu.h"

#include "protocols.h"    // iclass defines
#include "cmdhftopaz.h"   // TOPAZ defines
#include "mifare/mifaredefault.h"     // MFP / AES defines
#include "iso15.h"        // iso15_tag_t
#include "desfire.h"      // desfire_app_keys_t

// keys recovered from a DESFire PICC by `hf mfdes chk`,  one entry per application
typedef struct {
    iso14a_card_select_t card_info;
    uint8_t appcount;
    desfire_app_keys_t app[DESFIRE_MAX_APP_COUNT];
} desfire_keys_dump_t;

//-----------------------------------------------------------------------------
// DESFire card image,  as written by `hf mfdes dump` and read back by
// `hf mfdes view`.  See doc/mfdes_dump_format.md for the on-disk JSON schema.
//
// Contents of a file live in a heap buffer hanging off desfire_dump_file_t,
// so the image can hold real file sizes without a multi-megabyte struct.
// Whoever fills or loads one of these owns those buffers -- release them with
// desfire_dump_free() before dropping the image.
//-----------------------------------------------------------------------------

// keys of one application.  The key type is a property of the application, not
// of the individual key, so it lives in desfire_dump_app_t.
//
// A key version is readable without knowing the key, so the two are tracked
// separately: `versionknown` without `present` is the normal case for a key we
// found but could not recover
typedef struct {
    uint8_t present[DESFIRE_MAX_KEY_COUNT];         // 1 = we have the key value
    uint8_t versionknown[DESFIRE_MAX_KEY_COUNT];    // 1 = we read the key version
    uint8_t version[DESFIRE_MAX_KEY_COUNT];
    uint8_t key[DESFIRE_MAX_KEY_COUNT][DESFIRE_MAX_KEY_SIZE];
} desfire_dump_keys_t;

typedef struct {
    uint8_t num;                // file number,  0x00 ... 0x1F
    uint16_t isofid;            // ISO file id,  0 = none
    uint8_t type;               // raw file type byte,  0x00 ... 0x05
    uint8_t commmode;           // raw file communication mode
    uint16_t accessrights;      // raw access rights word
    uint8_t addrights_len;
    uint16_t addrights[16];     // additional access rights

    uint32_t size;              // standard / backup data file size
    uint32_t lowerlimit;        // value file
    uint32_t upperlimit;
    uint32_t value;
    uint8_t limitedcredit;
    uint32_t recordsize;        // record file
    uint32_t maxrecords;
    uint32_t currecords;

    bool settings_ok;           // file settings were read

    // read_ok false means "we could not read it",  which is not the same as
    // "the file is empty".  Never fill `data` with zeros to paper over it,  a
    // simulator would then confidently answer with contents the card never had.
    bool read_ok;
    uint32_t datalen;
    uint8_t *data;              // heap,  NULL when read_ok is false
} desfire_dump_file_t;

// One application.  The PICC level is an application too -- AID 000000 -- and
// uses this same struct, so key settings and keys are always stated against an
// AID instead of floating loose at card level
typedef struct {
    uint32_t aid;
    uint16_t isofid;
    uint8_t dfname[16];
    uint8_t dfnamelen;

    uint8_t keysettings;
    uint8_t numkeysraw;
    uint8_t numkeys;
    uint8_t keytype;            // DesfireCryptoAlgorithm, one per application
    bool settings_ok;           // key settings were read
    bool auth_ok;               // we authenticated to this application

    desfire_dump_keys_t keys;

    uint8_t filecount;
    desfire_dump_file_t files[DESFIRE_MAX_FILE_COUNT];
} desfire_dump_app_t;

typedef struct {
    // card identity only.  Anything key related belongs to an application
    iso14a_card_select_t card_info;

    // GetVersion answers in three frames and the frames are not the same shape
    // across generations -- D40 and EV1 close with UID||BatchNo[5]||CW||Year
    // while EV3 re-cuts it as UID||BatchNo[3]||TypeID[2]||CW||Year -- so each is
    // kept raw and separate rather than parsed into fields.
    // HW/SW frames 7 bytes each: vendor, type, subtype, major, minor, storage,
    // protocol.  Major+minor identify the generation, see prime.c
    uint8_t versionhw[7];
    uint8_t versionhwlen;
    uint8_t versionsw[7];
    uint8_t versionswlen;
    uint8_t versionprod[14];    // UID and production details
    uint8_t versionprodlen;
    uint8_t signature[56];      // NXP originality signature
    uint8_t signaturelen;

    uint32_t freemem;
    bool freemem_ok;

    desfire_dump_app_t picc;    // AID 000000,  written as Applications.000000

    bool applist_refused;       // the card did not give its application list

    // real applications only,  the PICC is not counted here
    uint8_t appcount;
    desfire_dump_app_t app[DESFIRE_MAX_APP_COUNT];
} desfire_dump_t;

// release the per-file heap buffers inside an image.  Safe on a NULL pointer
// and safe to call twice.  Does not free the image itself.
void desfire_dump_free(desfire_dump_t *dump);

typedef union {
    void *v;
    uint8_t *bytes;
    mfu_dump_t *mfu;
    topaz_tag_t *topaz;
    iso14a_mf_extdump_t *mfc;
    iso14a_mf_dump_ev1_t *mfc_ev1;
    iso15_tag_t *iso15;
    desfire_keys_dump_t *mfdes;
    desfire_dump_t *mfdesdump;
} udata_t;

typedef enum {
    jsfRaw,
    jsfCardMemory,
    jsfMfc_v2,
    jsfMfc_v3,
    jsfMfuMemory,
    jsfHitag1,
    jsfHitag2,
    jsfHitagS,
    jsfHitagU,
    jsfHitag3,
    jsfHitagAes,
    jsfHitagPro,
    jsfIclass,
    jsf14b,
    jsf14b_v2,
    jsf14b_ct,
    jsf15,
    jsf15_v2,
    jsf15_v3,
    jsf15_v4,
    jsf15_v5,
    jsfLegic,
    jsfLegic_v2,
    jsfT55x7,
    jsfT5555,
    jsfMfPlusKeys,
    jsfCustom,
    jsfMfDesfireKeys,
    jsfMfDesfireKeys_v2,
    jsfMfDesfire_v1,
    jsfEM4x05,
    jsfEM4x69,
    jsfEM4x50,
    jsfFido,
    jsfFudan,
    jsfTopaz,
    jsfLto,
    jsfCryptorf,
    jsfNDEF,
    jsfFM11RF08SNonces,
    jsfFM11RF08SNoncesWithData
} JSONFileType;

typedef enum {
    BIN = 0,
    EML,
    JSON,
    DICTIONARY,
    MCT,
    FLIPPER,
    TAGINFO,
    BRUCE,
} DumpFileType_t;

typedef enum {
    MFU_DF_UNKNOWN,
    MFU_DF_PLAINBIN,
    MFU_DF_OLDBIN,
    MFU_DF_NEWBIN
} mfu_df_e;

typedef enum {
    NFC_DF_UNKNOWN,
    NFC_DF_MFC,
    NFC_DF_MFU,
    NFC_DF_MFDES,
    NFC_DF_14_3A,
    NFC_DF_14_3B,
    NFC_DF_14_4A,
    NFC_DF_15,
    NFC_DF_PICOPASS,
} nfc_df_e;

typedef enum {
    ISO15_DF_UNKNOWN,
    ISO15_DF_V4_BIN,
    ISO15_DF_V5_BIN
} iso15_df_e;

int fileExists(const char *filename);

/**
 * @brief Check whether a path exists and is a directory.
 */
bool path_is_directory(const char *path);

/**
 * @brief Check whether a path exists and is a regular file.
 */
bool path_is_regular_file(const char *path);

/**
 * @brief Create a directory. Its parent must exist.
 */
bool path_create_directory(const char *path);

/**
 * @brief Check whether a path is absolute.
 */
bool path_is_absolute(const char *path);

/**
 * @brief Expand a leading "~" into the user home directory.
 *
 * The pm3 prompt is not a shell, so "~" reaches the client verbatim.
 * Returns a newly allocated string which the caller must free, NULL on failure.
 * "~user/..." is not supported and is returned unchanged.
 */
char *path_expand_homedir(const char *path);

/**
 * @brief Return the final path component, or an empty string for NULL input.
 */
const char *path_basename(const char *path);

/**
 * @brief Copy the final path component without its last file extension.
 */
void path_basename_without_ext(const char *path, char *out, size_t out_len);

/**
 * @brief Recursively collect regular file paths under a directory into fixed-size slots.
 *
 * A max_depth of 0 scans only dirpath and does not descend into subdirectories.
 */
int collect_file_paths_recursive(const char *dirpath, char *paths, size_t path_len,
                                 size_t max_paths, size_t *count, bool include_hidden, size_t max_depth);

/**
 * @brief Resolve a resources subdirectory and recursively collect regular file paths from it.
 *
 * A max_depth of 0 scans only the resolved resource_dir and does not descend into subdirectories.
 */
int collect_resource_file_paths(const char *resource_dir, char *paths, size_t path_len,
                                size_t max_paths, size_t *count, bool include_hidden, size_t max_depth);

// set a path in the path list g_session.defaultPaths
bool setDefaultPath(savePaths_t pathIndex, const char *path);

char *newfilenamemcopy(const char *preferredName, const char *suffix);
char *newfilenamemcopyEx(const char *preferredName, const char *suffix, savePaths_t e_save_path);
void truncate_filename(char *fn,  uint16_t maxlen);


/**
 * @brief Utility function to save data to a binary file. This method takes a preferred name, but if that
 * file already exists, it tries with another name until it finds something suitable.
 * E.g. dumpdata-15.bin
 *
 * @param preferredName
 * @param suffix the file suffix. Including the ".".
 * @param data The binary data to write to the file
 * @param datalen the length of the data
 * @return 0 for ok, 1 for failz
 */
int saveFile(const char *preferredName, const char *suffix, const void *data, size_t datalen);
int saveFileEx(const char *preferredName, const char *suffix, const void *data, size_t datalen, savePaths_t e_save_path);
// as saveFile, but writes the exact name and overwrites it
int saveFileOverwrite(const char *preferredName, const char *suffix, const void *data, size_t datalen, bool verbose);

/**
 * @brief Utility function to save data to a text file. This method takes a preferred name, but if that
 * file already exists, it tries with another name until it finds something suitable.
 * E.g. dumpdata-15.txt
 *
 * @param preferredName
 * @param suffix the file suffix. Including the ".".
 * @param data The binary data to write to the file
 * @param datalen the length of the data
 * @return 0 for ok, 1 for failz
 */
int saveFileTXT(const char *preferredName, const char *suffix, const void *data, size_t datalen, savePaths_t e_save_path);
// appends text to the exact name, no save path
int appendFileTXT(const char *preferredName, const char *text);

// One 8-bit sample on one named signal of a VCD waveform.
typedef struct {
    uint64_t ns;   // timestamp, nanoseconds, non-decreasing across the array
    uint8_t chan;  // index into chan_names[] passed to saveFileVCD()
    uint8_t value; // 8-bit vector value
} vcd_sample_t;

/**
 * @brief Utility function to save a set of timestamped 8-bit samples as a VCD
 * file (PulseView, GTKWave, ...). This method takes a preferred name, but if
 * that file already exists, it tries with another name until it finds
 * something suitable. E.g. dumpdata-15.vcd
 *
 * @param preferredName
 * @param scope the VCD $scope module name, e.g. "cep"
 * @param chan_names signal names, one per channel index used in samples[].chan
 * @param n_chan number of entries in chan_names (max 26)
 * @param samples the samples, in non-decreasing timestamp order
 * @param n number of entries in samples
 * @return 0 for ok, 1 for failz
 */
int saveFileVCD(const char *preferredName, const char *scope, const char **chan_names, uint8_t n_chan,
                const vcd_sample_t *samples, uint32_t n);

/** STUB
 * @brief Utility function to save JSON data to a file. This method takes a preferred name, but if that
 * file already exists, it tries with another name until it finds something suitable.
 * E.g. dumpdata-15.json
 *
 * @param preferredName
 * @param ftype type of file.
 * @param data The binary data to write to the file
 * @param datalen the length of the data
 * @return 0 for ok, 1 for failz
 */
int saveFileJSON(const char *preferredName, JSONFileType ftype, uint8_t *data, size_t datalen, void (*callback)(json_t *));
int saveFileJSONex(const char *preferredName, JSONFileType ftype, uint8_t *data, size_t datalen, bool verbose, void (*callback)(json_t *), savePaths_t e_save_path);
int saveFileJSONroot(const char *preferredName, void *root, size_t flags, bool verbose);
int saveFileJSONrootEx(const char *preferredName, const void *root, size_t flags, bool verbose, bool overwrite, savePaths_t e_save_path);
int prepareJSON(json_t *root, JSONFileType ftype, uint8_t *data, size_t datalen, bool verbose, void (*callback)(json_t *));
char *sprintJSON(JSONFileType ftype, uint8_t *data, size_t datalen, bool verbose, void (*callback)(json_t *));
/** STUB
 * @brief Utility function to save WAVE data to a file. This method takes a preferred name, but if that
 * file already exists, it tries with another name until it finds something suitable.
 * E.g. dumpdata-15.wav
 *
 * @param preferredName
 * @param data The binary data to write to the file
 * @param datalen the length of the data
 * @return 0 for ok
 */
int saveFileWAVE(const char *preferredName, const int *data, size_t datalen);

/** STUB
 * @brief Utility function to save PM3 data to a file. This method takes a preferred name, but if that
 * file already exists, it tries with another name until it finds something suitable.
 * E.g. dump_trace.pm3
 *
 * @param preferredName
 * @param data The binary data to write to the file
 * @param datalen the length of the data
 * @return 0 for ok
 */
int saveFilePM3(const char *preferredName, int *data, size_t datalen);

/**
 * @brief Utility function to save a keydump into a binary file.
 *
 * @param preferredName
 * @param sectorsCnt the used sectors
 * @param e_sector the keys in question
 * @return 0 for ok, 1 for failz
 */
int createMfcKeyDump(const char *preferredName, uint8_t sectorsCnt, const sector_t *e_sector);

/**
 * @brief Utility function to load data from a binary file. This method takes a preferred name.
 * E.g. dumpdata-15.bin,  tries to search for it,  and allocated memory.
 *
 * @param preferredName
 * @param suffix the file suffix. Including the ".".
 * @param data The data array to store the loaded bytes from file
 * @param datalen the number of bytes loaded from file
 * @return PM3_SUCCESS for ok, PM3_E* for failz
*/
int loadFile_safe(const char *preferredName, const char *suffix, void **pdata, size_t *datalen);
int loadFile_safeEx(const char *preferredName, const char *suffix, void **pdata, size_t *datalen, bool verbose);

/**
 * @brief Check data against the hash in a sha512sum style file, prints the integrity status
 * @param sha512filename the .sha512.txt file
 * @param data the data to check
 * @param datalen length of the data
 * @return PM3_SUCCESS if the hash matches
 */
int checkFileSHA512(const char *sha512filename, uint8_t *data, size_t datalen);

/**
 * @brief Path of the <name>.sha512.txt next to a .bin image, searched like loadFile_safe(filename, ".bin")
 * @param filename the image, suffix optional
 * @param sha512filename buffer for the path
 * @param len size of the buffer
 * @return true if the image was found
 */
bool getFileSHA512Path(const char *filename, char *sha512filename, size_t len);

/**
 * @brief Utility function to load a text file. This method takes a preferred name.
 * E.g. dumpdata-15.json,  tries to search for it,  and allocated memory.
 *
 * @param preferredName
 * @param suffix the file suffix. Including the ".".
 * @param data The data array to store the loaded bytes from file
 * @param datalen the number of bytes loaded from file
 * @return PM3_SUCCESS for ok, PM3_E* for failz
*/
int loadFile_TXTsafe(const char *preferredName, const char *suffix, void **pdata, size_t *datalen, bool verbose);

// graph samples from a .pm3 text file, one value per line, or a binary file of byte + 127 values.
// searches the traces folder
int loadFilePM3(const char *preferredName, bool is_bin, int *data, size_t maxdatalen, size_t *datalen);

// for APIs that take a FILE *, the caller closes it
FILE *openFileRead(const char *path);

/**
 * @brief  Utility function to load data from a textfile (EML). This method takes a preferred name.
 * E.g. dumpdata-15.txt
 *
 * @param preferredName
 * @param data The data array to store the loaded bytes from file
 * @param datalen the number of bytes loaded from file
 * @return 0 for ok, 1 for failz
*/
int loadFileEML_safe(const char *preferredName, void **pdata, size_t *datalen);

/**
 * @brief  Utility function to load data from a textfile (MCT). This method takes a preferred name.
 * E.g. dumpdata-15.mct
 *
 * @param preferredName
 * @param data The data array to store the loaded bytes from file
 * @param datalen the number of bytes loaded from file
 * @return 0 for ok, 1 for failz
*/
int loadFileMCT_safe(const char *preferredName, void **pdata, size_t *datalen);

/**
 * @brief  Utility function to load data from a textfile (NFC). This method takes a preferred name.
 * E.g. dumpdata-15.nfc
 *
 * @param preferredName
 * @param data The data array to store the loaded bytes from file
 * @param maxdatalen maximum size of data array in bytes
 * @param datalen the number of bytes loaded from file
 * @param ft
 * @return 0 for ok, 1 for failz
*/
int loadFileNFC_safe(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, nfc_df_e ft);

/**
 * @brief  Utility function to load data from a JSON textfile. This method takes a preferred name.
 * E.g. dumpdata-15.json
 *
 * @param preferredName
 * @param data The data array to store the loaded bytes from file
 * @param maxdatalen maximum size of data array in bytes
 * @param datalen the number of bytes loaded from file
 * @return 0 for ok, 1 for failz
*/
int loadFileJSON(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, void (*callback)(json_t *));
int loadFileJSONex(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, bool verbose, void (*callback)(json_t *));
int loadFileJSONroot(const char *preferredName, void **proot, bool verbose);
// as loadFileJSONroot, from the resources dir, root must be an array
int loadFileJSONrootArray(const char *preferredName, void **proot, bool verbose);

/**
 * @brief  Utility function to load data from a DICTIONARY textfile. This method takes a preferred name.
 * E.g. mfc_default_keys.dic
 *
 * @param preferredName
 * @param data The data array to store the loaded bytes from file
 * @param datalen the number of bytes loaded from file. may be NULL
 * @param keylen  the number of bytes a key per row is
 * @param keycnt key count that lays in data. may be NULL
 * @return 0 for ok, 1 for failz
*/
int loadFileDICTIONARY(const char *preferredName, void *data, size_t *datalen, uint8_t keylen, uint32_t *keycnt);

/**
 * @brief  Utility function to load data from a DICTIONARY textfile. This method takes a preferred name.
 * E.g. mfc_default_keys.dic
 * can be executed several times for big dictionaries and checks length of buffer
 *
 * @param preferredName
 * @param data The data array to store the loaded bytes from file
 * @param maxdatalen maximum size of data array in bytes
 * @param datalen the number of bytes loaded from file. may be NULL
 * @param keylen  the number of bytes a key per row is
 * @param keycnt key count that lays in data. may be NULL
 * @param startFilePosition  start position in dictionary file. used for big dictionaries.
 * @param endFilePosition in case we have keys in file and maxdatalen reached it returns current key position in file. may be NULL
 * @param verbose print messages if true
 * @return 0 for ok, 1 for failz
*/
int loadFileDICTIONARYEx(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, uint8_t keylen, uint32_t *keycnt,
                         size_t startFilePosition, size_t *endFilePosition, bool verbose);

/**
 * @brief  Utility function to load data safely from a DICTIONARY textfile. This method takes a preferred name.
 * E.g. mfc_default_keys.dic
 *
 * @param preferredName
 * @param pdata A pointer to a pointer  (for reverencing the loaded dictionary)
 * @param keylen  the number of bytes a key per row is
 * @return 0 for ok, 1 for failz
*/
int loadFileDICTIONARY_safe(const char *preferredName, void **pdata, uint8_t keylen, uint32_t *keycnt);

/**
 * @brief  Utility function to load data safely from a DICTIONARY textfile. This method takes a preferred name.
 * E.g. mfc_default_keys.dic
 *
 * @param preferredName
 * @param suffix
  * @param pdata A pointer to a pointer  (for reverencing the loaded dictionary)
 * @param keylen  the number of bytes a key per row is
 * @param verbose print messages if true
 * @return 0 for ok, 1 for failz
*/
int loadFileDICTIONARY_safe_ex(const char *preferredName, const char *suffix, void **pdata, uint8_t keylen, uint32_t *keycnt, bool verbose);

/**
 * @brief  Utility function to load tag memory from a NXP TagInfo XML export. This method takes a preferred name.
 * E.g. dumpdata-15.xml
 *
 * @param preferredName
 * @param suffix the file suffix. Including the "."
 * @param pdata A pointer to a pointer (for referencing the loaded dump data)
 * @param datalen the number of bytes loaded from file
 * @return PM3_SUCCESS for ok, PM3_E* for failz
*/
int loadFileXML_safe(const char *preferredName, const char *suffix, void **pdata, size_t *datalen);

// one scan of a NXP TagInfo XML export or text report
typedef struct {
    char date[24];
    char ic[80];
    char uid[48];
    uint8_t *data;       // memory by block address, NULL when the scan has none
    size_t datalen;
    size_t blocksize;
    size_t unreadable;   // XX / -- bytes, stored as 00
    size_t missing;      // blocks not in the scan, stored as 00
} taginfo_scan_t;

// every scan of a TagInfo file, free with taginfo_free_scans
int taginfo_load_scans(const char *fn, taginfo_scan_t **scans, size_t *count);
void taginfo_free_scans(taginfo_scan_t *scans, size_t count);
void taginfo_print_gaps(const taginfo_scan_t *sc);

int loadFileBinaryKey(const char *preferredName, const char *suffix, void **keya, void **keyb, size_t *alen, size_t *blen, bool verbose);

/**
 * @brief  Utility function to check and convert plain mfu dump format to new mfu binary format.
 * plain dumps doesn't have any extra data, like version, signature etc.
 * @param dump pointer to loaded dump to check and convert format
 * @param dumplen the number of bytes loaded dump and converted
 * @param verbose - extra debug output
 * @return PM3_SUCCESS for ok, PM3_ESOFT for fails
*/
int convert_mfu_dump_format(uint8_t **dump, size_t *dumplen, bool verbose);

/**
 * @brief Convert an ISO15693 dump to the current iso15_tag_t revision.
 * A .bin has no version field, only a length, so the length selects the layout.
 * A dump that already is the current revision is left untouched.
 * @param dump pointer to loaded dump, replaced on conversion
 * @param dumplen the number of bytes loaded, updated on conversion
 * @param verbose - extra debug output
 * @return PM3_SUCCESS for ok, PM3_ESOFT for an unrecognised length
*/
int convert_15_dump_format(uint8_t **dump, size_t *dumplen, bool verbose);

/**
 * @brief Convert a Topaz dump to a topaz_tag_t followed by its dynamic memory, as the json loader fills it.
 * A .bin or an .eml holds the memory alone, or a topaz_tag_t saved as it is.
 * @param dump pointer to loaded dump, replaced on conversion
 * @param dumplen the number of bytes loaded, updated on conversion
 * @param has_hr set to whether the dump held HR0 HR1, may be NULL
 * @param verbose - extra debug output
 * @return PM3_SUCCESS for ok, PM3_ESOFT for an unrecognised length
*/
int convert_topaz_dump_format(uint8_t **dump, size_t *dumplen, bool *has_hr, bool verbose);
mfu_df_e detect_mfu_dump_format(uint8_t **dump, bool verbose);
int detect_nfc_dump_format(const char *preferredName, nfc_df_e *dump_type, bool verbose);

int searchAndList(const char *pm3dir, const char *ext);
int searchFile(char **foundpath, const char *pm3dir, const char *searchname, const char *suffix, bool silent);


/**
 * @brief detects if file is of a supported filetype based on extension
 * @param filename
 * @return
 */
DumpFileType_t get_filetype(const char *filename);


/**
 * @brief load dump file into a data array dynamically allocated
 * @param fn
 * @param pdump pointer to loaded dump
 * @param dumplen the number of bytes loaded from dump file
 * @param maxdumplen maximum size of data array in bytes (JSON files)
 * @return PM3_SUCCESS if OK
 */
int pm3_load_dump(const char *fn, void **pdump, size_t *dumplen, size_t maxdumplen);


/** STUB
 * @brief Utility function to save data to three file files (BIN/JSON).
 * It also tries to save according to user preferences set dump folder paths.
 * E.g. dumpdata.bin
 * E.g. dumpdata.json
 *
 * @param fn
 * @param d The binary data to write to the file
 * @param n the length of the data
 * @param jsft json format type for the different memory cards (MFC, MFUL, LEGIC, 14B, 15, ICLASS etc)
 * @return PM3_SUCCESS if OK
 */
int pm3_save_dump(const char *fn, uint8_t *d, size_t n, JSONFileType jsft);
// as pm3_save_dump, but lets the caller add fields the raw dump cannot carry,
// such as the Hitag u UID and ICR which arrive separately from the pages
// HITAG3 / HITAG AES dump json callback helper: Card.Key (null without a key), unread words to null.
// unread is [HITAG3_SEGMENTS][HITAG3_GROUPS][HITAG3_GROUP_WORDS], non-zero = not read
void hitag3_json_extra(json_t *root, const uint8_t *key, size_t keylen, const uint8_t *unread, int groups);
// reverse of hitag3_json_extra: FileType, Card.Key (keylen 0 if null), words not stored set in unread
void hitag3_json_meta(json_t *root, char *ftype, size_t ftypelen, uint8_t *key, size_t keymax, size_t *keylen, uint8_t *unread);
// HITAG PRO, same pair.  unread is [HITAGPRO_SEGMENTS][HITAGPRO_BLOCKS], non-zero = block not read
void hitagpro_json_extra(json_t *root, const uint8_t *key, size_t keylen, const uint8_t *unread);
void hitagpro_json_meta(json_t *root, char *ftype, size_t ftypelen, uint8_t *key, size_t keymax, size_t *keylen, uint8_t *unread);
int pm3_save_dump_cb(const char *fn, uint8_t *d, size_t n, JSONFileType jsft, void (*callback)(json_t *));
int pm3_save_dump_json(const char *fn, uint8_t *d, size_t n, JSONFileType jsft);

/** STUB
 * @brief Utility function to save data to three file files (BIN/JSON).
 * It also tries to save according to user preferences set dump folder paths.
 * E.g. dumpdata.bin
 * E.g. dumpdata.json
 *
 * This function is dedicated for MIFARE CLASSIC dumps.  Checking for 4 or 7 byte UID in indata.
 * Saves the corrected data in the json file
 *
 * @param fn
 * @param d The binary data to write to the file
 * @param n the length of the data
 * @param jsft json format type for the different memory cards (MFC, MFUL, LEGIC, 14B, 15, ICLASS etc)
 * @return PM3_SUCCESS if OK
 */
int pm3_save_mf_dump(const char *fn, uint8_t *d, size_t n, JSONFileType jsft);

/** STUB
 * @brief Utility function to save FM11RF08S recovery data.
 *
 * @param fn
 * @param d iso14a_fm11rf08s_nonces_with_data_t structure
 * @param n the length of the structure
 * @param with_data does the structure contain data blocks?
 * @return PM3_SUCCESS if OK
 */
int pm3_save_fm11rf08s_nonces(const char *fn, iso14a_fm11rf08s_nonces_with_data_t *d, bool with_data);


/**
 * Inserts a line into a text file only if it does not already exist.
 * Returns PM3_SUCCES or, PM3_EFILE;
 *
 * @param filepath Path to the file.
 * @param keystr     Line to insert (should not contain a trailing newline).
 */
int insert_line_if_not_exists(const char *preferredName, const char *keystr);

#endif // FILEUTILS_H
