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

// this define is needed for scandir/alphasort to work
#define _GNU_SOURCE
#include "fileutils.h"
#include "preferences.h"

#include <dirent.h>
#include <ctype.h>
#include <stddef.h>

#include "pm3_cmd.h"
#include "commonutil.h"
#include "proxmark3.h"
#include "util.h"
#include "cmdhficlass.h"  // pagemap
#include "iclass_cmd.h"
#include "iso15.h"
#include "hitag.h"
#include "crypto/libpcrypto.h"  // sha512hash

#ifdef _WIN32
#include "scandir.h"
#include <direct.h>
#endif

#define PATH_MAX_LENGTH 200

struct wave_info_t {
    char signature[4];
    uint32_t filesize;
    char type[4];
    struct {
        char tag[4];
        uint32_t size;
        uint16_t codec;
        uint16_t nb_channel;
        uint32_t sample_per_sec;
        uint32_t byte_per_sec;
        uint16_t block_align;
        uint16_t bit_per_sample;
    } PACKED format;
    struct {
        char tag[4];
        uint32_t size;
    } PACKED audio_data;
} PACKED;

/**
 * @brief detects if file is of a supported filetype based on extension
 * @param filename
 * @return o
 */
DumpFileType_t get_filetype(const char *filename) {
    // assume unknown file is BINARY
    DumpFileType_t o = BIN;
    if (filename == NULL) {
        return o;
    }

    size_t len = strlen(filename);
    if (len > 4) {
        //  check if valid file extension and attempt to load data
        char *s = str_dup(filename);
        str_lower(s);

        if (str_endswith(s, "bin")) {
            o = BIN;
        } else if (str_endswith(s, "eml")) {
            o = EML;
        } else if (str_endswith(s, "json")) {
            o = JSON;
        } else if (str_endswith(s, "dic")) {
            o = DICTIONARY;
        } else if (str_endswith(s, "mct")) {
            o = MCT;
        } else if (str_endswith(s, "nfc")) {
            o = FLIPPER;
        } else if (str_endswith(s, "picopass")) {
            o = FLIPPER;
        } else if (str_endswith(s, "xml")) {
            o = TAGINFO;
        } else if (str_endswith(s, "rfid")) {
            o = BRUCE;
        } else {
            // mfd, trc, trace is binary
            o = BIN;
            // log is text
            // .pm3 is text values of signal data
        }

        free(s);
    }
    return o;
}

/**
 * @brief checks if a file exists
 * @param filename
 * @return
 */
int fileExists(const char *filename) {

#ifdef _WIN32
    struct _stat st;
    int result = _stat(filename, &st);
#else
    struct stat st;
    int result = stat(filename, &st);
#endif
    return result == 0;
}

/**
 * @brief checks if path is directory.
 * @param filename
 * @return
 */
bool path_is_directory(const char *path) {
    if (path == NULL) {
        return false;
    }
#ifdef _WIN32
    struct _stat st;
    if (_stat(path, &st) == -1)
        return false;
#else
    struct stat st;
//    stat(filename, &st);
    if (lstat(path, &st) == -1)
        return false;
#endif
    return S_ISDIR(st.st_mode) != 0;
}

bool path_is_regular_file(const char *path) {
    if (path == NULL) {
        return false;
    }
#ifdef _WIN32
    struct _stat st;
    if (_stat(path, &st) == -1)
        return false;
#else
    struct stat st;
    if (stat(path, &st) == -1)
        return false;
#endif
    return S_ISREG(st.st_mode) != 0;
}

bool path_create_directory(const char *path) {
    if (path == NULL) {
        return false;
    }
#ifdef _WIN32
    return _mkdir(path) == 0;
#else
    return mkdir(path, 0700) == 0;
#endif
}

/**
 * @brief checks if path is an absolute path.
 * @param path
 * @return
 */
bool path_is_absolute(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }

    if ((path[0] == '/') || (path[0] == '\\')) {
        return true;
    }

#ifdef _WIN32
    // drive letter,  "C:/..." or "C:\..."
    if (isalpha((unsigned char)path[0]) && (path[1] == ':') && ((path[2] == '/') || (path[2] == '\\'))) {
        return true;
    }
#endif
    return false;
}

/**
 * @brief expands a leading "~" into the user home directory.
 *
 * The pm3 prompt is not a shell, so nobody expands "~" for us and it wouldotherwise be taken as a directory named "~".
 *
 * "~user/..." is not supported and is returned unchanged.
 *
 * @param path
 * @return newly allocated string, caller must free.  NULL on failure
 */
char *path_expand_homedir(const char *path) {
    if (path == NULL) {
        return NULL;
    }

    // only a leading "~", "~/" or "~\" is expanded
    if ((path[0] != '~') || ((path[1] != '\0') && (path[1] != '/') && (path[1] != '\\'))) {
        return str_dup(path);
    }

    const char *user_path = get_my_user_directory();
    if (user_path == NULL) {
        return str_dup(path);
    }

    // skip the "~" and the path separators directly after it
    const char *tail = path + 1;
    while ((*tail == '/') || (*tail == '\\')) {
        tail++;
    }

    bool sep = ((*tail != '\0') &&
                (str_endswith(user_path, "/") == false) &&
                (str_endswith(user_path, "\\") == false));

    size_t n = strlen(user_path) + (sep ? strlen(PATHSEP) : 0) + strlen(tail) + 1;
    char *res = (char *)calloc(n, sizeof(uint8_t));
    if (res == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return NULL;
    }

    snprintf(res, n, "%s%s%s", user_path, sep ? PATHSEP : "", tail);
    return res;
}

const char *path_basename(const char *path) {
    if (path == NULL) {
        return "";
    }

    const char *base = strrchr(path, '/');
    const char *base_win = strrchr(path, '\\');
    if (base == NULL || (base_win != NULL && base_win > base)) {
        base = base_win;
    }
    return (base == NULL) ? path : (base + 1);
}

void path_basename_without_ext(const char *path, char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return;
    }
    out[0] = '\0';

    const char *base = path_basename(path);
    if (base[0] == '\0') {
        return;
    }

    snprintf(out, out_len, "%s", base);
    char *dot = strrchr(out, '.');
    if (dot != NULL && dot != out) {
        *dot = '\0';
    }
}

// the extension of the last path component, leading dot included, or NULL when
// there is none.   "dumps/vg20180106.mfd" -> ".mfd",   "dumps/vg20180106" -> NULL
static const char *path_extension(const char *path) {
    const char *base = path_basename(path);
    const char *dot = strrchr(base, '.');
    if ((dot == NULL) || (dot == base) || (dot[1] == '\0')) {
        return NULL;
    }
    return dot;
}

static bool path_has_extension(const char *path) {
    return (path_extension(path) != NULL);
}

// true when two extensions denote the same kind of file, ie ".mfd" and ".bin"
// are both binary.  Classified with get_filetype() so the save path and the
// load path can never drift apart.
static bool same_filetype(const char *ext_a, const char *ext_b) {
    if (ext_a == NULL || ext_b == NULL) {
        return false;
    }
    char a[64] = {0};
    char b[64] = {0};
    snprintf(a, sizeof(a), "dump%s", ext_a);
    snprintf(b, sizeof(b), "dump%s", ext_b);
    return (get_filetype(a) == get_filetype(b));
}

static int qsort_path_cmp(const void *a, const void *b) {
    const char *pa = (const char *)a;
    const char *pb = (const char *)b;
    return strcmp(pa, pb);
}

static char *path_list_slot(char *paths, size_t path_len, size_t index) {
    return paths + (index * path_len);
}

int collect_file_paths_recursive(const char *dirpath, char *paths, size_t path_len,
                                 size_t max_paths, size_t *count, bool include_hidden, size_t max_depth) {
    if (dirpath == NULL || paths == NULL || path_len == 0 || count == NULL) {
        return PM3_EINVARG;
    }

    DIR *dir = opendir(dirpath);
    if (dir == NULL) {
        return PM3_EFILE;
    }

    struct dirent *entry = NULL;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 ||
                (include_hidden == false && entry->d_name[0] == '.')) {
            continue;
        }

        char *fullpath = calloc(path_len, sizeof(char));
        if (fullpath == NULL) {
            closedir(dir);
            return PM3_EMALLOC;
        }
        const char *sep = "";
        size_t dir_len = strlen(dirpath);
        if (dir_len > 0 && dirpath[dir_len - 1] != '/' && dirpath[dir_len - 1] != '\\') {
            sep = PATHSEP;
        }
        if (snprintf(fullpath, path_len, "%s%s%s", dirpath, sep, entry->d_name) >= (int)path_len) {
            free(fullpath);
            continue;
        }

        if (path_is_directory(fullpath)) {
            if (max_depth == 0) {
                free(fullpath);
                continue;
            }
            int res = collect_file_paths_recursive(fullpath, paths, path_len, max_paths, count, include_hidden, max_depth - 1);
            free(fullpath);
            if (res != PM3_SUCCESS) {
                closedir(dir);
                return res;
            }
            continue;
        }

        if (!path_is_regular_file(fullpath)) {
            free(fullpath);
            continue;
        }
        if (*count >= max_paths) {
            free(fullpath);
            closedir(dir);
            return PM3_EOVFLOW;
        }
        if (snprintf(path_list_slot(paths, path_len, *count), path_len, "%s", fullpath) >= (int)path_len) {
            free(fullpath);
            continue;
        }
        free(fullpath);
        (*count)++;
    }

    closedir(dir);
    return PM3_SUCCESS;
}

int collect_resource_file_paths(const char *resource_dir, char *paths, size_t path_len,
                                size_t max_paths, size_t *count, bool include_hidden, size_t max_depth) {
    if (resource_dir == NULL || resource_dir[0] == '\0' || paths == NULL || path_len == 0 || count == NULL) {
        return PM3_EINVARG;
    }

    char *rootdir = NULL;
    int res = searchFile(&rootdir, RESOURCES_SUBDIR, resource_dir, "", true);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (!path_is_directory(rootdir)) {
        free(rootdir);
        return PM3_EFILE;
    }

    *count = 0;
    res = collect_file_paths_recursive(rootdir, paths, path_len, max_paths, count, include_hidden, max_depth);
    free(rootdir);
    if (res != PM3_SUCCESS) {
        return res;
    }

    qsort(paths, *count, path_len, qsort_path_cmp);
    return PM3_SUCCESS;
}

bool setDefaultPath(savePaths_t pathIndex, const char *path) {

    if (pathIndex < spItemCount) {

        if ((path == NULL) && (g_session.defaultPaths[pathIndex] != NULL)) {
            free(g_session.defaultPaths[pathIndex]);
            g_session.defaultPaths[pathIndex] = NULL;
        }

        if (path == NULL) {
            return false;
        }

        size_t len = strlen(path);

        char *tmp = (char *)realloc(g_session.defaultPaths[pathIndex], len + 1);
        if (tmp == NULL) {
            // keep the old path.  Dropping it would leave a NULL in defaultPaths[]
            // for every later file search to walk over
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            return false;
        }

        g_session.defaultPaths[pathIndex] = tmp;
        strcpy(g_session.defaultPaths[pathIndex], path);
        return true;
    }
    return false;
}

static char *filenamemcopy(const char *preferredName, const char *suffix) {
    if (preferredName == NULL) return NULL;
    if (suffix == NULL) return NULL;

    char *expanded = path_expand_homedir(preferredName);
    if (expanded == NULL) {
        return NULL;
    }

    char *fileName = (char *) calloc(strlen(expanded) + strlen(suffix) + 1, sizeof(uint8_t));
    if (fileName == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(expanded);
        return NULL;
    }

    strcpy(fileName, expanded);
    free(expanded);

    if (str_endswith(fileName, suffix)) {
        return fileName;
    }

    strcat(fileName, suffix);
    return fileName;
}

static size_t path_size(savePaths_t a) {
    if (a >= spItemCount) {
        return 0;
    }
    return strlen(g_session.defaultPaths[a]);
}

char *newfilenamemcopy(const char *preferredName, const char *suffix) {
    return newfilenamemcopyEx(preferredName, suffix, spDefault);
}

char *newfilenamemcopyEx(const char *preferredName, const char *suffix, savePaths_t e_save_path) {
    if (preferredName == NULL || suffix == NULL) {
        return NULL;
    }

    char *expanded = path_expand_homedir(preferredName);
    if (expanded == NULL) {
        return NULL;
    }

    // 1: null terminator
    // 16: room for filenum to ensure new filename
    // save_path_len + strlen(PATHSEP):  the user preference save paths
    //const size_t len = p_namelen + strlen(suffix) + 1 + 16 + save_path_len + strlen(PATHSEP);
    size_t len = FILE_PATH_SIZE;

    char *fileName = (char *) calloc(len, sizeof(uint8_t));
    if (fileName == NULL) {
        free(expanded);
        return NULL;
    }

    char *pfn = fileName;

    // if given path is not an absolute path
    if (path_is_absolute(expanded) == false) {
        // user preference save paths
        size_t save_path_len = path_size(e_save_path);
        if (save_path_len && save_path_len < (FILE_PATH_SIZE - strlen(PATHSEP))) {
            snprintf(pfn, len, "%s%s", g_session.defaultPaths[e_save_path], PATHSEP);
            pfn += save_path_len + strlen(PATHSEP);
            len -= save_path_len + strlen(PATHSEP);
        }
    }

    // strip the extension the name came with, if any, and decide which one to write.
    // An extension of the same kind as the file we are about to write is the user's
    // choice, keep it,  `-f card.mfd` saves the binary as card.mfd.
    // Any other is swapped for ours, so the same `-f card.mfd` saves the json as
    // card.json instead of card.mfd.json
    size_t p_namelen = strlen(expanded);
    const char *ext = suffix;

    const char *p_ext = path_extension(expanded);
    if (p_ext != NULL) {
        if (same_filetype(p_ext, suffix)) {
            ext = p_ext;
        }
        p_namelen -= strlen(p_ext);
    }

    // modify filename.  len is what is left of fileName from pfn onwards
    snprintf(pfn, len, "%.*s%s", (int)p_namelen, expanded, ext);

    int num = 1;
    // check complete path/filename if exists
    while (fileExists(fileName)) {
        // modify filename
        snprintf(pfn, len, "%.*s-%03d%s", (int)p_namelen, expanded, num, ext);
        num++;
    }

    free(expanded);
    return fileName;
}

// trunacate down a filename to LEN size
void truncate_filename(char *fn, uint16_t maxlen) {
    if (fn == NULL || maxlen < 5) {
        return;
    }

    // Check if the filename is already shorter than or equal to the desired length
    if (strlen(fn) <= maxlen) {
        return;
    }

    // If there's no extension or it's too long, just truncate the filename
    fn[maxlen - 3] = '\0';
    strcat(fn, "...");
}

// --------- SAVE FILES
int saveFile(const char *preferredName, const char *suffix, const void *data, size_t datalen) {
    return saveFileEx(preferredName, suffix, data, datalen, spDefault);
}
// takes ownership of fileName
static int save_file_binary(char *fileName, const void *data, size_t datalen, bool verbose) {
    // Opening file for writing in binary mode
    FILE *f = fopen(fileName, "wb");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    size_t written = fwrite(data, 1, datalen, f);
    // fclose() flushes, a full disk shows up there
    if (fclose(f) != 0 || written != datalen) {
        PrintAndLogEx(FAILED, "error, can't save the file `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    if (verbose) {
        PrintAndLogEx(SUCCESS, "Saved " _YELLOW_("%zu") " bytes to binary file `" _YELLOW_("%s") "`", datalen, fileName);
    }
    free(fileName);
    return PM3_SUCCESS;
}

int saveFileEx(const char *preferredName, const char *suffix, const void *data, size_t datalen, savePaths_t e_save_path) {
    if (data == NULL || datalen == 0) {
        return PM3_EINVARG;
    }

    char *fileName = newfilenamemcopyEx(preferredName, suffix, e_save_path);
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }

    // We should have a valid filename now, e.g. dumpdata-3.bin
    return save_file_binary(fileName, data, datalen, true);
}

// exact name, no save path, no -001 numbering, overwrites
int saveFileOverwrite(const char *preferredName, const char *suffix, const void *data, size_t datalen, bool verbose) {
    if (data == NULL || datalen == 0) {
        return PM3_EINVARG;
    }

    char *fileName = filenamemcopy(preferredName, suffix);
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }
    return save_file_binary(fileName, data, datalen, verbose);
}

int saveFileTXT(const char *preferredName, const char *suffix, const void *data, size_t datalen, savePaths_t e_save_path) {
    if (data == NULL || datalen == 0) {
        return PM3_EINVARG;
    }

    char *fileName = newfilenamemcopyEx(preferredName, suffix, e_save_path);
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }

    // We should have a valid filename now, e.g. dumpdata-3.txt

    // Opening file for writing in text mode
    FILE *f = fopen(fileName, "w");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    fwrite(data, 1, datalen, f);
    fflush(f);
    fclose(f);
    PrintAndLogEx(SUCCESS, "Saved " _YELLOW_("%zu") " bytes to text file `" _YELLOW_("%s") "`", datalen, fileName);
    free(fileName);
    return PM3_SUCCESS;
}

int saveFileVCD(const char *preferredName, const char *scope, const char **chan_names, uint8_t n_chan,
                const vcd_sample_t *samples, uint32_t n) {
    if (samples == NULL || n == 0 || chan_names == NULL || n_chan == 0 || n_chan > 26) {
        return PM3_EINVARG;
    }

    char *fileName = newfilenamemcopyEx(preferredName, ".vcd", spTrace);
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }

    FILE *f = fopen(fileName, "w");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }

    fprintf(f, "$date today $end\n");
    fprintf(f, "$timescale 1 ns $end\n");
    fprintf(f, "$scope module %s $end\n", scope);
    for (uint8_t i = 0; i < n_chan; i++) {
        fprintf(f, "$var wire 8 %c %s $end\n", (char)('a' + i), chan_names[i]);
    }
    fprintf(f, "$upscope $end\n");
    fprintf(f, "$enddefinitions $end\n");
    fprintf(f, "$dumpvars\n");
    for (uint8_t i = 0; i < n_chan; i++) {
        fprintf(f, "bz %c\n", (char)('a' + i));
    }
    fprintf(f, "$end\n");

    for (uint32_t i = 0; i < n; i++) {
        if (samples[i].chan >= n_chan) {
            continue;
        }
        fprintf(f, "#%" PRIu64 "\n", samples[i].ns);
        // 8-bit vector, MSB first.
        fputc('b', f);
        for (int bit = 7; bit >= 0; bit--) {
            fputc((samples[i].value >> bit) & 1 ? '1' : '0', f);
        }
        fprintf(f, " %c\n", (char)('a' + samples[i].chan));
    }

    if (fclose(f) != 0) {
        PrintAndLogEx(FAILED, "error, can't save the file `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    PrintAndLogEx(SUCCESS, "Saved " _YELLOW_("%u") " samples to VCD file `" _YELLOW_("%s") "` ( view in PulseView/GTKWave )", n, fileName);
    free(fileName);
    return PM3_SUCCESS;
}

// Writes the iso15_tag_t body of a `15693 v4` or `15693 v5` JSON.
//
// The two revisions differ in exactly one field: v4 stored pagesCount in a byte,
// v5 in two, once 0xA0 pages stopped being enough for an SLIX2. Everything else
// is identical, so the width is a parameter rather than a second copy.
//
// pagesCount is serialized little endian, byte for byte what an x86 client
// writes out of the struct, so dumps stay readable across hosts.
static void json15_save_tag(json_t *root, const iso15_tag_t *tag, size_t pagescount_len) {

    char path[PATH_MAX_LENGTH] = {0};
    uint8_t pagescount[2] = { tag->pagesCount & 0xFF, (tag->pagesCount >> 8) & 0xFF };

    JsonSaveBufAsHexCompact(root, "$.Card.uid", (uint8_t *)tag->uid, sizeof(tag->uid));
    JsonSaveBufAsHexCompact(root, "$.Card.dsfid", (uint8_t *)&tag->dsfid, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.dsfidlock", (uint8_t *)&tag->dsfidLock, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.afi", (uint8_t *)&tag->afi, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.afilock", (uint8_t *)&tag->afiLock, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.bytesperpage", (uint8_t *)&tag->bytesPerPage, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.pagescount", pagescount, pagescount_len);
    JsonSaveBufAsHexCompact(root, "$.Card.ic", (uint8_t *)&tag->ic, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.locks", (uint8_t *)tag->locks, tag->pagesCount);
    JsonSaveBufAsHexCompact(root, "$.Card.random", (uint8_t *)tag->random, sizeof(tag->random));
    JsonSaveBufAsHexCompact(root, "$.Card.privacypasswd", (uint8_t *)tag->privacyPasswd, sizeof(tag->privacyPasswd));
    JsonSaveBufAsHexCompact(root, "$.Card.state", (uint8_t *)&tag->state, 1);

    for (uint16_t i = 0 ; i < tag->pagesCount ; i++) {

        if (((i + 1) * tag->bytesPerPage) > ISO15693_TAG_MAX_SIZE) {
            break;
        }

        snprintf(path, sizeof(path), "$.blocks.%u", i);
        JsonSaveBufAsHexCompact(root
                                , path
                                , (uint8_t *)&tag->data[i * tag->bytesPerPage]
                                , tag->bytesPerPage
                               );
    }
}

//-----------------------------------------------------------------------------
// DESFire card image (jsfMfDesfire_v1) helpers.
// Token spellings match what the `hf mfdes` CLI already accepts, so a value
// read out of a dump file can be handed straight back to a command.
//-----------------------------------------------------------------------------
static const char *desfire_algo_name(uint8_t algo) {
    static const char *tbl[] = {"des", "2tdea", "3tdea", "aes"};
    return (algo < ARRAYLEN(tbl)) ? tbl[algo] : "unknown";
}

static const char *desfire_comm_mode_name(uint8_t mode) {
    static const char *tbl[] = {"plain", "mac", "plain_rfu", "encrypt"};
    return (mode < ARRAYLEN(tbl)) ? tbl[mode] : "unknown";
}

static const char *desfire_file_type_name(uint8_t type) {
    static const char *tbl[] = {
        "standard", "backup", "value", "linear_record", "cyclic_record", "transaction_mac"
    };
    return (type < ARRAYLEN(tbl)) ? tbl[type] : "unknown";
}

// JsonSaveBufAsHexCompact() runs through sprint_hex_inrow(), which silently
// truncates past ~4 kbyte.  File contents get that big,  so build the hex
// string in a right-sized heap buffer instead
static int desfire_json_save_hex(json_t *root, const char *path, const uint8_t *data, size_t datalen) {

    if (data == NULL || datalen == 0) {
        return PM3_EINVARG;
    }

    char *hex = calloc((datalen * 2) + 1, sizeof(uint8_t));
    if (hex == NULL) {
        return PM3_EMALLOC;
    }

    for (size_t i = 0; i < datalen; i++) {
        snprintf(hex + (i * 2), 3, "%02X", data[i]);
    }

    int res = JsonSaveStr(root, path, hex);
    free(hex);
    return res;
}

// JsonSaveHex() goes through JsonSaveBufAsHex(),  which space-separates the
// bytes.  Everything else in this format is compact,  so keep 2-byte fields that
// way too
static int desfire_json_save_u16(json_t *root, const char *path, uint16_t value) {
    uint8_t b[2] = { value >> 8, value & 0xFF };
    return JsonSaveBufAsHexCompact(root, path, b, sizeof(b));
}

static uint8_t desfire_algo_keylen(uint8_t algo) {
    switch (algo) {
        case T_DES:
            return DES_KEY_LEN;
        case T_3DES:
            return T2DES_KEY_LEN;
        case T_3K3DES:
            return T3DES_KEY_LEN;
        case T_AES:
            return AES_KEY_LEN;
        default:
            return 0;
    }
}

// A key entry exists as soon as we know anything about the key.  "Version"
// without "Key" is the normal shape for a key we saw but could not recover --
// a missing "Key" never means the key is all zeros
static void desfire_json_save_keys(json_t *root, const char *prefix, uint8_t algo, const desfire_dump_keys_t *keys) {

    char path[PATH_MAX_LENGTH] = {0};
    uint8_t keylen = desfire_algo_keylen(algo);

    for (uint8_t keyno = 0; keyno < DESFIRE_MAX_KEY_COUNT; keyno++) {

        if (keys->versionknown[keyno]) {
            snprintf(path, sizeof(path), "%s.Keys.%u.Version", prefix, keyno);
            JsonSaveBufAsHexCompact(root, path, (uint8_t *)&keys->version[keyno], 1);
        }

        if (keys->present[keyno] && keylen) {
            snprintf(path, sizeof(path), "%s.Keys.%u.Key", prefix, keyno);
            JsonSaveBufAsHexCompact(root, path, (uint8_t *)keys->key[keyno], keylen);
        }
    }
}

// The PICC level is application 000000 and takes the same path through here
static void desfire_json_save_app(json_t *root, char *path, size_t pathlen, const desfire_dump_app_t *app) {

    char apath[32] = {0};  // $.Applications.XXXXXXXX
    snprintf(apath, sizeof(apath), "$.Applications.%06X", app->aid);

    if (app->isofid != 0) {
        snprintf(path, pathlen, "%s.ISOFileID", apath);
        desfire_json_save_u16(root, path, app->isofid);
    }

    if (app->dfnamelen > 0) {
        snprintf(path, pathlen, "%s.DFName", apath);
        JsonSaveBufAsHexCompact(root, path, (uint8_t *)app->dfname, app->dfnamelen);
    }

    if (app->settings_ok) {
        snprintf(path, pathlen, "%s.KeySettings", apath);
        JsonSaveBufAsHexCompact(root, path, (uint8_t *)&app->keysettings, 1);
        snprintf(path, pathlen, "%s.NumKeysRaw", apath);
        JsonSaveBufAsHexCompact(root, path, (uint8_t *)&app->numkeysraw, 1);
        snprintf(path, pathlen, "%s.NumKeys", apath);
        JsonSaveInt(root, path, app->numkeys);
        snprintf(path, pathlen, "%s.KeyType", apath);
        JsonSaveStr(root, path, desfire_algo_name(app->keytype));
    }

    snprintf(path, pathlen, "%s.Authenticated", apath);
    JsonSaveBoolean(root, path, app->auth_ok);

    desfire_json_save_keys(root, apath, app->keytype, &app->keys);

    uint8_t filecount = app->filecount;
    if (filecount > DESFIRE_MAX_FILE_COUNT) {
        filecount = DESFIRE_MAX_FILE_COUNT;
    }

    for (uint8_t n = 0; n < filecount; n++) {

        const desfire_dump_file_t *f = &app->files[n];
        char fpath[48] = {0};  // <apath>.Files.XX
        snprintf(fpath, sizeof(fpath), "%s.Files.%02X", apath, f->num);

        if (f->settings_ok) {
            snprintf(path, pathlen, "%s.Type", fpath);
            JsonSaveStr(root, path, desfire_file_type_name(f->type));
            snprintf(path, pathlen, "%s.TypeRaw", fpath);
            JsonSaveBufAsHexCompact(root, path, (uint8_t *)&f->type, 1);
            snprintf(path, pathlen, "%s.CommMode", fpath);
            JsonSaveStr(root, path, desfire_comm_mode_name(f->commmode));
            snprintf(path, pathlen, "%s.AccessRights", fpath);
            desfire_json_save_u16(root, path, f->accessrights);

            for (uint8_t a = 0; a < f->addrights_len && a < ARRAYLEN(f->addrights); a++) {
                snprintf(path, pathlen, "%s.AdditionalAccessRights.%u", fpath, a);
                desfire_json_save_u16(root, path, f->addrights[a]);
            }
        }

        if (f->isofid != 0) {
            snprintf(path, pathlen, "%s.ISOFileID", fpath);
            desfire_json_save_u16(root, path, f->isofid);
        }

        switch (f->type) {
            case 0x00:
            case 0x01: {
                snprintf(path, pathlen, "%s.FileSize", fpath);
                JsonSaveInt(root, path, f->size);
                break;
            }
            case 0x02: {
                snprintf(path, pathlen, "%s.LowerLimit", fpath);
                JsonSaveInt(root, path, f->lowerlimit);
                snprintf(path, pathlen, "%s.UpperLimit", fpath);
                JsonSaveInt(root, path, f->upperlimit);
                snprintf(path, pathlen, "%s.LimitedCredit", fpath);
                JsonSaveBufAsHexCompact(root, path, (uint8_t *)&f->limitedcredit, 1);
                if (f->read_ok) {
                    snprintf(path, pathlen, "%s.Value", fpath);
                    JsonSaveInt(root, path, f->value);
                }
                break;
            }
            case 0x03:
            case 0x04: {
                snprintf(path, pathlen, "%s.RecordSize", fpath);
                JsonSaveInt(root, path, f->recordsize);
                snprintf(path, pathlen, "%s.MaxRecords", fpath);
                JsonSaveInt(root, path, f->maxrecords);
                snprintf(path, pathlen, "%s.CurRecords", fpath);
                JsonSaveInt(root, path, f->currecords);
                break;
            }
            default: {
                break;
            }
        }

        // "Read" says whether we got the contents.  A reader must not
        // treat a missing "Data" as an empty file
        snprintf(path, pathlen, "%s.Read", fpath);
        JsonSaveBoolean(root, path, f->read_ok);

        if (f->read_ok == false || f->data == NULL || f->datalen == 0) {
            continue;
        }

        if (f->type == 0x03 || f->type == 0x04) {
            // record files are stored one hex string per record
            uint32_t reclen = f->recordsize;
            if (reclen == 0 || (f->datalen % reclen) != 0) {
                snprintf(path, pathlen, "%s.Data", fpath);
                desfire_json_save_hex(root, path, f->data, f->datalen);
            } else {
                for (uint32_t r = 0; r < f->datalen / reclen; r++) {
                    snprintf(path, pathlen, "%s.Records.%u", fpath, r);
                    desfire_json_save_hex(root, path, f->data + (r * reclen), reclen);
                }
            }
        } else if (f->type != 0x02) {
            snprintf(path, pathlen, "%s.Data", fpath);
            desfire_json_save_hex(root, path, f->data, f->datalen);
        }
    }
}

static uint8_t desfire_algo_from_name(const char *name) {
    if (name == NULL) {
        return T_DES;
    }
    for (uint8_t i = 0; i < DESFIRE_MAX_ALGO_COUNT; i++) {
        if (strcmp(name, desfire_algo_name(i)) == 0) {
            return i;
        }
    }
    return T_DES;
}

static uint8_t desfire_comm_mode_from_name(const char *name) {
    if (name == NULL) {
        return 0;
    }
    for (uint8_t i = 0; i < 4; i++) {
        if (strcmp(name, desfire_comm_mode_name(i)) == 0) {
            return i;
        }
    }
    return 0;
}

static uint32_t json_load_int(json_t *root, const char *path, uint32_t def) {
    json_t *elm = json_path_get((const json_t *)root, path);
    if (json_is_integer(elm) == false) {
        return def;
    }
    return (uint32_t)json_integer_value(elm);
}

static const char *json_load_str(json_t *root, const char *path) {
    json_t *elm = json_path_get((const json_t *)root, path);
    if (json_is_string(elm) == false) {
        return NULL;
    }
    return json_string_value(elm);
}

// read a hex string of unknown length into a freshly allocated buffer.
// *dst stays NULL when the element is missing or empty
static int desfire_json_load_hex_alloc(json_t *root, const char *path, uint8_t **dst, uint32_t *dstlen) {

    *dst = NULL;
    *dstlen = 0;

    const char *hex = json_load_str(root, path);
    if (hex == NULL) {
        return PM3_SUCCESS;
    }

    size_t n = strlen(hex) / 2;
    if (n == 0) {
        return PM3_SUCCESS;
    }

    uint8_t *buf = calloc(n, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(ERR, "loadFileJSONex: failed to allocate %zu bytes for `%s`", n, path);
        return PM3_EMALLOC;
    }

    size_t len = 0;
    if (JsonLoadBufAsHex(root, path, buf, n, &len) != 0) {
        free(buf);
        return PM3_SUCCESS;
    }

    *dst = buf;
    *dstlen = len;
    return PM3_SUCCESS;
}

// record files are stored one hex string per record.  Concatenate them back
// into the flat buffer the rest of the client works with
static int desfire_json_load_records(json_t *root, desfire_dump_file_t *f) {

    char path[PATH_MAX_LENGTH] = {0};

    // a record file we could not split stays a flat "Data" blob
    json_t *recs = json_path_get((const json_t *)root, "$.Records");
    if (json_is_object(recs) == false && json_is_array(recs) == false) {
        return desfire_json_load_hex_alloc(root, "$.Data", &f->data, &f->datalen);
    }

    // a record file cannot hold more records than the PICC has bytes,  so the
    // container size is the bound.  Records must be contiguous from 0
    size_t bound = json_is_array(recs) ? json_array_size(recs) : json_object_size(recs);

    uint32_t count = 0;
    uint32_t reclen = 0;
    for (uint32_t r = 0; r < bound; r++) {
        snprintf(path, sizeof(path), "$.Records.%u", r);
        const char *hex = json_load_str(root, path);
        if (hex == NULL) {
            break;
        }
        if (r == 0) {
            reclen = strlen(hex) / 2;
        }
        count++;
    }

    if (count == 0 || reclen == 0) {
        return PM3_SUCCESS;
    }

    uint8_t *buf = calloc((size_t)count * reclen, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(ERR, "loadFileJSONex: failed to allocate %u bytes of record data", count * reclen);
        return PM3_EMALLOC;
    }

    for (uint32_t r = 0; r < count; r++) {
        snprintf(path, sizeof(path), "$.Records.%u", r);
        size_t len = 0;
        JsonLoadBufAsHex(root, path, buf + ((size_t)r * reclen), reclen, &len);
    }

    f->data = buf;
    f->datalen = count * reclen;
    if (f->recordsize == 0) {
        f->recordsize = reclen;
    }
    return PM3_SUCCESS;
}

static void desfire_json_load_keys(json_t *root, uint8_t algo, desfire_dump_keys_t *keys) {

    char path[PATH_MAX_LENGTH] = {0};
    uint8_t keylen = desfire_algo_keylen(algo);

    for (uint8_t keyno = 0; keyno < DESFIRE_MAX_KEY_COUNT; keyno++) {

        size_t len = 0;
        snprintf(path, sizeof(path), "$.Keys.%u.Version", keyno);
        if (JsonLoadBufAsHex(root, path, &keys->version[keyno], 1, &len) == 0 && len == 1) {
            keys->versionknown[keyno] = 1;
        }

        if (keylen == 0) {
            continue;
        }

        len = 0;
        snprintf(path, sizeof(path), "$.Keys.%u.Key", keyno);
        if (JsonLoadBufAsHex(root, path, keys->key[keyno], keylen, &len) == 0 && len == keylen) {
            keys->present[keyno] = 1;
        }
    }
}

// read one application, PICC included, out of the Applications object
static int desfire_json_load_app(json_t *japp, const char *aidstr, desfire_dump_app_t *app) {

    char path[PATH_MAX_LENGTH] = {0};
    uint8_t tmp[2] = {0};
    size_t len = 0;

    app->aid = strtoul(aidstr, NULL, 16) & 0xFFFFFF;

    JsonLoadBufAsHex(japp, "$.ISOFileID", tmp, sizeof(tmp), &len);
    if (len == 2) {
        app->isofid = (tmp[0] << 8) | tmp[1];
    }

    len = 0;
    JsonLoadBufAsHex(japp, "$.DFName", app->dfname, sizeof(app->dfname), &len);
    app->dfnamelen = len;

    len = 0;
    JsonLoadBufAsHex(japp, "$.KeySettings", &app->keysettings, 1, &len);
    app->settings_ok = (len == 1);
    JsonLoadBufAsHex(japp, "$.NumKeysRaw", &app->numkeysraw, 1, &len);
    app->numkeys = json_load_int(japp, "$.NumKeys", 0);
    app->keytype = desfire_algo_from_name(json_load_str(japp, "$.KeyType"));
    app->auth_ok = json_is_true(json_path_get((const json_t *)japp, "$.Authenticated"));

    desfire_json_load_keys(japp, app->keytype, &app->keys);

    json_t *files = json_object_get(japp, "Files");
    if (json_is_object(files) == false) {
        return PM3_SUCCESS;
    }

    const char *fidstr = NULL;
    json_t *jfile = NULL;

    json_object_foreach(files, fidstr, jfile) {

        if (app->filecount >= DESFIRE_MAX_FILE_COUNT) {
            PrintAndLogEx(WARNING, "loadFileJSONex: more than %d files in application %06X, ignoring the rest", DESFIRE_MAX_FILE_COUNT, app->aid);
            break;
        }

        desfire_dump_file_t *f = &app->files[app->filecount];
        f->num = strtoul(fidstr, NULL, 16) & 0xFF;

        len = 0;
        JsonLoadBufAsHex(jfile, "$.TypeRaw", &f->type, 1, &len);
        f->settings_ok = (len == 1);

        f->commmode = desfire_comm_mode_from_name(json_load_str(jfile, "$.CommMode"));

        len = 0;
        JsonLoadBufAsHex(jfile, "$.AccessRights", tmp, sizeof(tmp), &len);
        if (len == 2) {
            f->accessrights = (tmp[0] << 8) | tmp[1];
        }

        len = 0;
        JsonLoadBufAsHex(jfile, "$.ISOFileID", tmp, sizeof(tmp), &len);
        if (len == 2) {
            f->isofid = (tmp[0] << 8) | tmp[1];
        }

        for (uint8_t a = 0; a < ARRAYLEN(f->addrights); a++) {
            snprintf(path, sizeof(path), "$.AdditionalAccessRights.%u", a);
            len = 0;
            JsonLoadBufAsHex(jfile, path, tmp, sizeof(tmp), &len);
            if (len != 2) {
                break;
            }
            f->addrights[a] = (tmp[0] << 8) | tmp[1];
            f->addrights_len = a + 1;
        }

        f->size = json_load_int(jfile, "$.FileSize", 0);
        f->lowerlimit = json_load_int(jfile, "$.LowerLimit", 0);
        f->upperlimit = json_load_int(jfile, "$.UpperLimit", 0);
        f->value = json_load_int(jfile, "$.Value", 0);
        f->recordsize = json_load_int(jfile, "$.RecordSize", 0);
        f->maxrecords = json_load_int(jfile, "$.MaxRecords", 0);
        f->currecords = json_load_int(jfile, "$.CurRecords", 0);
        JsonLoadBufAsHex(jfile, "$.LimitedCredit", &f->limitedcredit, 1, &len);

        f->read_ok = json_is_true(json_path_get((const json_t *)jfile, "$.Read"));

        app->filecount++;

        if (f->read_ok == false) {
            continue;
        }

        // value files carry their payload in "Value", nothing else to load
        if (f->type == 0x02) {
            continue;
        }

        if (f->type == 0x03 || f->type == 0x04) {
            if (desfire_json_load_records(jfile, f) != PM3_SUCCESS) {
                return PM3_EMALLOC;
            }
            continue;
        }

        if (desfire_json_load_hex_alloc(jfile, "$.Data", &f->data, &f->datalen) != PM3_SUCCESS) {
            return PM3_EMALLOC;
        }
    }

    return PM3_SUCCESS;
}

void desfire_dump_free(desfire_dump_t *dump) {

    if (dump == NULL) {
        return;
    }

    for (uint8_t i = 0; i < DESFIRE_MAX_APP_COUNT; i++) {
        for (uint8_t n = 0; n < DESFIRE_MAX_FILE_COUNT; n++) {
            free(dump->app[i].files[n].data);
            dump->app[i].files[n].data = NULL;
            dump->app[i].files[n].datalen = 0;
        }
    }
}

#define JSON_HITAG3_WORD_PATH   "$.segments.%d.groups.%d.words.%d"

void hitag3_json_extra(json_t *root, const uint8_t *key, size_t keylen, const uint8_t *unread, int groups) {
    if (key && keylen) {
        JsonSaveBufAsHexCompact(root, "$.Card.Key", (uint8_t *)key, keylen);
    } else {
        JsonSaveJsonObject(root, "$.Card.Key", json_null());
    }

    char path[PATH_MAX_LENGTH] = {0};
    for (int s = 0; s < HITAG3_SEGMENTS; s++) {
        for (int g = 0; g < groups && g < HITAG3_GROUPS; g++) {
            for (int w = 0; w < HITAG3_GROUP_WORDS; w++) {
                if (unread[(s * HITAG3_GROUPS + g) * HITAG3_GROUP_WORDS + w]) {
                    snprintf(path, sizeof(path), JSON_HITAG3_WORD_PATH, s, g, w);
                    JsonSaveJsonObject(root, path, json_null());
                }
            }
        }
    }
}

void hitag3_json_meta(json_t *root, char *ftype, size_t ftypelen, uint8_t *key, size_t keymax, size_t *keylen, uint8_t *unread) {
    *keylen = 0;
    if (ftypelen) {
        ftype[0] = '\0';
    }

    memset(unread, 0, HITAG3_SEGMENTS * HITAG3_GROUPS * HITAG3_GROUP_WORDS);
    if (root == NULL) {
        return;
    }

    const char *s = json_load_str(root, "$.FileType");
    if (s && ftypelen) {
        snprintf(ftype, ftypelen, "%s", s);
    }

    JsonLoadBufAsHex(root, "$.Card.Key", key, keymax, keylen);

    char path[PATH_MAX_LENGTH] = {0};
    for (int sg = 0; sg < HITAG3_SEGMENTS; sg++) {
        for (int g = 0; g < HITAG3_GROUPS; g++) {
            for (int w = 0; w < HITAG3_GROUP_WORDS; w++) {
                snprintf(path, sizeof(path), JSON_HITAG3_WORD_PATH, sg, g, w);
                if (json_is_string(json_path_get((const json_t *)root, path)) == false) {
                    unread[(sg * HITAG3_GROUPS + g) * HITAG3_GROUP_WORDS + w] = 1;
                }
            }
        }
    }
}

#define JSON_HITAGPRO_PAGE_PATH "$.segments.%d.blocks.%d.pages.%d"

// data bytes after the config, from the size bytes in config pages 0..1
static size_t hitagpro_data_len(const uint8_t *cfg) {
    size_t n = 0;
    for (int s = 0; s < HITAGPRO_SEGMENTS; s++) {
        n += (cfg[s] & 0x1F) * HITAGPRO_BLOCK_PAGES * HITAGPRO_PAGE_SIZE;
    }
    return n;
}

void hitagpro_json_extra(json_t *root, const uint8_t *key, size_t keylen, const uint8_t *unread) {
    if (key && keylen) {
        JsonSaveBufAsHexCompact(root, "$.Card.Key", (uint8_t *)key, keylen);
    } else {
        JsonSaveJsonObject(root, "$.Card.Key", json_null());
    }

    char path[PATH_MAX_LENGTH] = {0};
    for (int s = 0; s < HITAGPRO_SEGMENTS; s++) {
        for (int b = 0; b < HITAGPRO_BLOCKS; b++) {
            if (unread[s * HITAGPRO_BLOCKS + b] == 0) {
                continue;
            }

            for (int p = 0; p < HITAGPRO_BLOCK_PAGES; p++) {
                snprintf(path, sizeof(path), JSON_HITAGPRO_PAGE_PATH, s, b, p);
                JsonSaveJsonObject(root, path, json_null());
            }
        }
    }
}

void hitagpro_json_meta(json_t *root, char *ftype, size_t ftypelen, uint8_t *key, size_t keymax, size_t *keylen, uint8_t *unread) {
    *keylen = 0;
    if (ftypelen) {
        ftype[0] = '\0';
    }

    memset(unread, 0, HITAGPRO_SEGMENTS * HITAGPRO_BLOCKS);
    if (root == NULL) {
        return;
    }

    const char *s = json_load_str(root, "$.FileType");
    if (s && ftypelen) {
        snprintf(ftype, ftypelen, "%s", s);
    }

    JsonLoadBufAsHex(root, "$.Card.Key", key, keymax, keylen);

    // a block with any page missing or null counts as not read
    char path[PATH_MAX_LENGTH] = {0};
    for (int sg = 0; sg < HITAGPRO_SEGMENTS; sg++) {
        for (int b = 0; b < HITAGPRO_BLOCKS; b++) {
            for (int p = 0; p < HITAGPRO_BLOCK_PAGES; p++) {
                snprintf(path, sizeof(path), JSON_HITAGPRO_PAGE_PATH, sg, b, p);
                if (json_is_string(json_path_get((const json_t *)root, path)) == false) {
                    unread[sg * HITAGPRO_BLOCKS + b] = 1;
                    break;
                }
            }
        }
    }
}

int prepareJSON(json_t *root, JSONFileType ftype, uint8_t *data, size_t datalen, bool verbose, void (*callback)(json_t *)) {
    if (ftype != jsfCustom) {
        if (data == NULL || datalen == 0) {
            return PM3_EINVARG;
        }
    }

    char path[PATH_MAX_LENGTH] = {0};

    JsonSaveStr(root, "Created", "proxmark3");
    switch (ftype) {
        case jsfRaw: {
            JsonSaveStr(root, "FileType", "raw");
            JsonSaveBufAsHexCompact(root, "raw", data, datalen);
            break;
        }
        case jsfMfc_v2: {

            iso14a_mf_extdump_t xdump;
            memcpy(&xdump, data, sizeof(iso14a_mf_extdump_t));

            JsonSaveStr(root, "FileType", "mfc v2");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", xdump.card_info.uid, xdump.card_info.uidlen);
            JsonSaveBufAsHexCompact(root, "$.Card.ATQA", xdump.card_info.atqa, 2);
            JsonSaveBufAsHexCompact(root, "$.Card.SAK", &(xdump.card_info.sak), 1);
            for (size_t i = 0; i < (xdump.dumplen / MFBLOCK_SIZE); i++) {

                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE], MFBLOCK_SIZE);
                if (mfIsSectorTrailer(i)) {
                    snprintf(path, sizeof(path), "$.SectorKeys.%d.KeyA", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE], 6);

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.KeyB", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE + 10], 6);

                    uint8_t *adata = &xdump.dump[i * MFBLOCK_SIZE + 6];
                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditions", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE + 6], 4);

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i - 3);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(0, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i - 2);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(1, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i - 1);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(2, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(3, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.UserData", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &adata[3], 1);
                }
            }
            break;
        }
        case jsfMfc_v3: {

            iso14a_mf_dump_ev1_t xdump;
            memcpy(&xdump, data, sizeof(iso14a_mf_dump_ev1_t));

            JsonSaveStr(root, "FileType", "mfc v3");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", xdump.card.ev1.uid, xdump.card.ev1.uidlen);
            JsonSaveBufAsHexCompact(root, "$.Card.ATQA", xdump.card.ev1.atqa, 2);
            JsonSaveBufAsHexCompact(root, "$.Card.SAK", &(xdump.card.ev1.sak), 1);
            JsonSaveBufAsHexCompact(root, "$.Card.ATS", xdump.card.ev1.ats, sizeof(xdump.card.ev1.ats_len));
            JsonSaveBufAsHexCompact(root, "$.Card.SIGNATURE", xdump.card.ev1.signature, sizeof(xdump.card.ev1.signature));

            for (size_t i = 0; i < (xdump.dumplen / MFBLOCK_SIZE); i++) {

                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE], MFBLOCK_SIZE);
                if (mfIsSectorTrailer(i)) {
                    snprintf(path, sizeof(path), "$.SectorKeys.%d.KeyA", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE], 6);

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.KeyB", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE + 10], 6);

                    uint8_t *adata = &xdump.dump[i * MFBLOCK_SIZE + 6];
                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditions", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * MFBLOCK_SIZE + 6], 4);

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i - 3);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(0, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i - 2);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(1, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i - 1);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(2, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.block%zu", mfSectorNum(i), i);
                    JsonSaveStr(root, path, mfGetAccessConditionsDesc(3, adata));

                    snprintf(path, sizeof(path), "$.SectorKeys.%d.AccessConditionsText.UserData", mfSectorNum(i));
                    JsonSaveBufAsHexCompact(root, path, &adata[3], 1);
                }
            }
            break;
        }
        case jsfFudan: {
            iso14a_mf_extdump_t xdump;
            memcpy(&xdump, data, sizeof(iso14a_mf_extdump_t));

            JsonSaveStr(root, "FileType", "fudan");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", xdump.card_info.uid, xdump.card_info.uidlen);
            JsonSaveBufAsHexCompact(root, "$.Card.ATQA", xdump.card_info.atqa, 2);
            JsonSaveBufAsHexCompact(root, "$.Card.SAK", &(xdump.card_info.sak), 1);
            for (size_t i = 0; i < (xdump.dumplen / 4); i++) {

                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &xdump.dump[i * 4], 4);
            }
            break;
        }
        case jsfMfuMemory: {
            mfu_dump_t tmp;
            memcpy(&tmp, data, sizeof(mfu_dump_t));

            uint8_t uid[7] = {0};
            memcpy(uid, tmp.data, 3);
            memcpy(uid + 3, tmp.data + 4, 4);

            JsonSaveStr(root, "FileType", "mfu");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", uid, sizeof(uid));
            JsonSaveBufAsHexCompact(root, "$.Card.Version", tmp.version, sizeof(tmp.version));
            JsonSaveBufAsHexCompact(root, "$.Card.TBO_0", tmp.tbo, sizeof(tmp.tbo));
            JsonSaveBufAsHexCompact(root, "$.Card.TBO_1", tmp.tbo1, sizeof(tmp.tbo1));
            JsonSaveBufAsHexCompact(root, "$.Card.Signature", tmp.signature, sizeof(tmp.signature));
            for (uint8_t i = 0; i < 3; i ++) {
                snprintf(path, sizeof(path), "$.Card.Counter%d", i);
                JsonSaveBufAsHexCompact(root, path, tmp.counter_tearing[i], 3);
                snprintf(path, sizeof(path), "$.Card.Tearing%d", i);
                JsonSaveBufAsHexCompact(root, path, tmp.counter_tearing[i] + 3, 1);
            }

            // size of header 56b

            size_t len = (datalen - MFU_DUMP_PREFIX_LENGTH) / MFU_BLOCK_SIZE;

            for (size_t i = 0; i < len; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, tmp.data + (i * MFU_BLOCK_SIZE), MFU_BLOCK_SIZE);
            }
            break;
        }
        // Hitag 1 and Hitag 2 both start with the UID in block 0.  Hitag 2 also
        // carries its configuration in block 3, so record it when the dump is
        // long enough to hold one.
        case jsfHitag1:
        case jsfHitag2: {
            JsonSaveStr(root, "FileType", (ftype == jsfHitag1) ? "hitag1" : "hitag2");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data, HITAG_UID_SIZE);

            if ((ftype == jsfHitag2) && (datalen >= 16)) {
                JsonSaveBufAsHexCompact(root, "$.Card.Config", data + 12, HITAG_BLOCK_SIZE);
            }

            JsonSaveInt(root, "$.Card.Blocks", (int)(datalen / HITAG_BLOCK_SIZE));

            for (size_t i = 0; i < (datalen / HITAG_BLOCK_SIZE); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * HITAG_BLOCK_SIZE), HITAG_BLOCK_SIZE);
            }
            break;
        }
        // Hitag S keeps the UID in page 0 and the configuration in page 1
        case jsfHitagS: {
            JsonSaveStr(root, "FileType", "hitags");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data + (HITAGS_UID_PADR * HITAGS_PAGE_SIZE), HITAG_UID_SIZE);

            if (datalen >= ((HITAGS_CONFIG_PADR + 1) * HITAGS_PAGE_SIZE)) {
                JsonSaveBufAsHexCompact(root, "$.Card.Config", data + (HITAGS_CONFIG_PADR * HITAGS_PAGE_SIZE), HITAGS_PAGE_SIZE);
            }

            JsonSaveInt(root, "$.Card.Blocks", (int)(datalen / HITAGS_PAGE_SIZE));

            for (size_t i = 0; i < (datalen / HITAGS_PAGE_SIZE); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * HITAGS_PAGE_SIZE), HITAGS_PAGE_SIZE);
            }
            break;
        }
        // Hitag u has a 6 byte UID and an ICR that the tag reports separately from
        // its pages, so neither can be recovered from `data`.  The caller supplies
        // them through the save callback, see pm3_save_dump_cb().
        case jsfHitagU: {
            JsonSaveStr(root, "FileType", "hitagu");
            JsonSaveInt(root, "$.Card.Blocks", (int)(datalen / HITAGU_BLOCK_SIZE));

            for (size_t i = 0; i < (datalen / HITAGU_BLOCK_SIZE); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * HITAGU_BLOCK_SIZE), HITAGU_BLOCK_SIZE);
            }
            break;
        }
        // HITAG3 / HITAG AES: UID, then per segment its groups of 8 words; the group count
        // follows from the length.  The caller adds the key and nulls unread words, see hitag3_json_extra()
        case jsfHitag3:
        case jsfHitagAes: {
            const size_t row = HITAG3_SEGMENTS * HITAG3_GROUP_WORDS * HITAG3_WORD_SIZE;
            if ((datalen < HITAG3_UID_SIZE + row) || ((datalen - HITAG3_UID_SIZE) % row) ||
                    ((datalen - HITAG3_UID_SIZE) / row > HITAG3_GROUPS)) {
                return PM3_EINVARG;
            }
            const int groups = (int)((datalen - HITAG3_UID_SIZE) / row);

            JsonSaveStr(root, "FileType", (ftype == jsfHitag3) ? "hitag3" : "hitagaes");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data, HITAG3_UID_SIZE);
            JsonSaveInt(root, "$.Card.Segments", HITAG3_SEGMENTS);
            JsonSaveInt(root, "$.Card.GroupsRead", groups);

            uint8_t *word = data + HITAG3_UID_SIZE;
            for (int s = 0; s < HITAG3_SEGMENTS; s++) {
                for (int g = 0; g < groups; g++) {
                    for (int w = 0; w < HITAG3_GROUP_WORDS; w++, word += HITAG3_WORD_SIZE) {
                        snprintf(path, sizeof(path), JSON_HITAG3_WORD_PATH, s, g, w);
                        JsonSaveBufAsHexCompact(root, path, word, HITAG3_WORD_SIZE);
                    }
                }
            }
            break;
        }
        // HITAG PRO: UID, config pages 0..4, then each segment's blocks as its size byte says.
        // The caller adds the key and nulls unread blocks, see hitagpro_json_extra()
        case jsfHitagPro: {
            const size_t hdr = HITAGPRO_UID_SIZE + HITAGPRO_CFG_PAGES * HITAGPRO_PAGE_SIZE;
            if ((datalen < hdr) || (datalen != hdr + hitagpro_data_len(data + HITAGPRO_UID_SIZE))) {
                return PM3_EINVARG;
            }

            JsonSaveStr(root, "FileType", "hitagpro");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data, HITAGPRO_UID_SIZE);

            const uint8_t *cfg = data + HITAGPRO_UID_SIZE;
            for (int p = 0; p < HITAGPRO_CFG_PAGES; p++) {
                snprintf(path, sizeof(path), "$.config.pages.%d", p);
                JsonSaveBufAsHexCompact(root, path, (uint8_t *)cfg + p * HITAGPRO_PAGE_SIZE, HITAGPRO_PAGE_SIZE);
            }

            uint8_t *page = data + hdr;
            for (int s = 0; s < HITAGPRO_SEGMENTS; s++) {
                for (int b = 0; b < (cfg[s] & 0x1F); b++) {
                    for (int p = 0; p < HITAGPRO_BLOCK_PAGES; p++, page += HITAGPRO_PAGE_SIZE) {
                        snprintf(path, sizeof(path), JSON_HITAGPRO_PAGE_PATH, s, b, p);
                        JsonSaveBufAsHexCompact(root, path, page, HITAGPRO_PAGE_SIZE);
                    }
                }
            }
            break;
        }
        case jsfIclass: {

            picopass_hdr_t hdr;
            memcpy(&hdr, data, sizeof(picopass_hdr_t));

            JsonSaveStr(root, "FileType", "iclass");
            JsonSaveBufAsHexCompact(root, "$.Card.CSN", hdr.csn, sizeof(hdr.csn));
            JsonSaveBufAsHexCompact(root, "$.Card.Configuration", (uint8_t *)&hdr.conf, sizeof(hdr.conf));

            uint8_t pagemap = get_pagemap(&hdr);
            if (pagemap == PICOPASS_NON_SECURE_PAGEMODE) {
                picopass_ns_hdr_t ns_hdr;
                memcpy(&ns_hdr, data, sizeof(picopass_ns_hdr_t));
                JsonSaveBufAsHexCompact(root, "$.Card.AIA", ns_hdr.app_issuer_area, sizeof(ns_hdr.app_issuer_area));
            } else {
                JsonSaveBufAsHexCompact(root, "$.Card.Epurse", hdr.epurse, sizeof(hdr.epurse));
                JsonSaveBufAsHexCompact(root, "$.Card.Kd", hdr.key_d, sizeof(hdr.key_d));
                JsonSaveBufAsHexCompact(root, "$.Card.Kc", hdr.key_c, sizeof(hdr.key_c));
                JsonSaveBufAsHexCompact(root, "$.Card.AIA", hdr.app_issuer_area, sizeof(hdr.app_issuer_area));
            }

            for (size_t i = 0; i < (datalen / PICOPASS_BLOCK_SIZE); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * PICOPASS_BLOCK_SIZE), PICOPASS_BLOCK_SIZE);
            }

            break;
        }
        case jsfT55x7: {
            JsonSaveStr(root, "FileType", "t55x7");
            uint8_t conf[4] = {0};
            memcpy(conf, data, 4);
            JsonSaveBufAsHexCompact(root, "$.Card.ConfigBlock", conf, sizeof(conf));

            for (size_t i = 0; i < (datalen / 4); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * 4), 4);
            }
            break;
        }
        case jsf14b_v2: {
            JsonSaveStr(root, "FileType", "14b v2");
            for (size_t i = 0; i < datalen / 4; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 4], 4);
            }
            break;
        }
        case jsf14b_ct: {
            JsonSaveStr(root, "FileType", "14b ct");
            // block 0 = product code, fab code. blocks 3-4 = UID
            if (datalen >= 10) {
                JsonSaveBufAsHexCompact(root, "$.Card.UID", data + 6, 4);
                JsonSaveBufAsHexCompact(root, "$.Card.ProductCode", data, 1);
                JsonSaveBufAsHexCompact(root, "$.Card.FabCode", data + 1, 1);
            }
            for (size_t i = 0; i < datalen / 2; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 2], 2);
            }
            break;
        }
        // handles ISO15693 in iso15_tag_t format
        case jsf15_v4:
        case jsf15_v5: {
            JsonSaveStr(root, "FileType", (ftype == jsf15_v5) ? "15693 v5" : "15693 v4");
            json15_save_tag(root, (iso15_tag_t *)data, (ftype == jsf15_v5) ? 2 : 1);
            break;
        }
        case jsfLegic_v2: {
            JsonSaveStr(root, "FileType", "legic v2");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data, 4);
            size_t i = 0;
            for (; i < datalen / 16; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 16], 16);
            }
            if (datalen % 16) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 16], (datalen % 16));
            }
            break;
        }
        case jsfT5555: {
            JsonSaveStr(root, "FileType", "t5555");
            uint8_t conf[4] = {0};
            memcpy(conf, data, 4);
            JsonSaveBufAsHexCompact(root, "$.Card.ConfigBlock", conf, sizeof(conf));

            for (size_t i = 0; i < (datalen / 4); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * 4), 4);
            }
            break;
        }
        case jsfEM4x05: {
            JsonSaveStr(root, "FileType", "EM4205/EM4305");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data + (1 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Config", data + (4 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Protection1", data + (14 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Protection2", data + (15 * 4), 4);

            for (size_t i = 0; i < (datalen / 4); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * 4), 4);
            }
            break;
        }
        case jsfEM4x69: {
            JsonSaveStr(root, "FileType", "EM4469/EM4569");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data + (1 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Protection", data + (3 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Config", data + (4 * 4), 4);

            for (size_t i = 0; i < (datalen / 4); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * 4), 4);
            }
            break;
        }
        case jsfEM4x50: {
            JsonSaveStr(root, "FileType", "EM4X50");
            JsonSaveBufAsHexCompact(root, "$.Card.Protection", data + (1 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Config", data + (2 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.Serial", data + (32 * 4), 4);
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data + (33 * 4), 4);

            for (size_t i = 0; i < (datalen / 4); i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * 4), 4);
            }
            break;
        }
        case jsfMfPlusKeys: {
            JsonSaveStr(root, "FileType", "mfpkeys");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", &data[0], 7);
            JsonSaveBufAsHexCompact(root, "$.Card.SAK", &data[10], 1);
            JsonSaveBufAsHexCompact(root, "$.Card.ATQA", &data[11], 2);
            uint8_t atslen = data[13];
            if (atslen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.ATS", &data[14], atslen);
            }

            uint8_t vdata[2][64][17] = {{{0}}};
            memcpy(vdata, data + (14 + atslen), 2 * 64 * 17);

            for (size_t i = 0; i < datalen; i++) {
                if (vdata[0][i][0]) {
                    snprintf(path, sizeof(path), "$.SectorKeys.%zu.KeyA", i);
                    JsonSaveBufAsHexCompact(root, path, &vdata[0][i][1], AES_KEY_LEN);
                }

                if (vdata[1][i][0]) {
                    snprintf(path, sizeof(path), "$.SectorKeys.%zu.KeyB", i);
                    JsonSaveBufAsHexCompact(root, path, &vdata[1][i][1], AES_KEY_LEN);
                }
            }
            break;
        }
        case jsfMfDesfireKeys: {
            JsonSaveStr(root, "FileType", "mfdes");
            JsonSaveBufAsHexCompact(root, "$.Card.UID", &data[0], 7);
            JsonSaveBufAsHexCompact(root, "$.Card.SAK", &data[10], 1);
            JsonSaveBufAsHexCompact(root, "$.Card.ATQA", &data[11], 2);
            uint8_t datslen = data[13];
            if (datslen > 0)
                JsonSaveBufAsHexCompact(root, "$.Card.ATS", &data[14], datslen);

            uint8_t dvdata[4][0xE][24 + 1] = {{{0}}};
            memcpy(dvdata, &data[14 + datslen], 4 * 0xE * (24 + 1));

            for (int i = 0; i < (int)datalen; i++) {

                if (dvdata[0][i][0]) {
                    snprintf(path, sizeof(path), "$.DES.%d.Key", i);
                    JsonSaveBufAsHexCompact(root, path, &dvdata[0][i][1], DES_KEY_LEN);
                }

                if (dvdata[1][i][0]) {
                    snprintf(path, sizeof(path), "$.3DES.%d.Key", i);
                    JsonSaveBufAsHexCompact(root, path, &dvdata[1][i][1], T2DES_KEY_LEN);
                }
                if (dvdata[2][i][0]) {
                    snprintf(path, sizeof(path), "$.AES.%d.Key", i);
                    JsonSaveBufAsHexCompact(root, path, &dvdata[2][i][1], AES_KEY_LEN);
                }
                if (dvdata[3][i][0]) {
                    snprintf(path, sizeof(path), "$.K3KDES.%d.Key", i);
                    JsonSaveBufAsHexCompact(root, path, &dvdata[3][i][1], T3DES_KEY_LEN);
                }
            }
            break;
        }
        case jsfMfDesfireKeys_v2: {

            // key lengths and names, indexed by DesfireCryptoAlgorithm
            static const char *algo_name[DESFIRE_MAX_ALGO_COUNT] = {"DES", "2TDEA", "3TDEA", "AES"};
            static const uint8_t algo_keylen[DESFIRE_MAX_ALGO_COUNT] = {
                DES_KEY_LEN, T2DES_KEY_LEN, T3DES_KEY_LEN, AES_KEY_LEN
            };

            desfire_keys_dump_t *dump = (desfire_keys_dump_t *)(void *)data;

            JsonSaveStr(root, "FileType", "mfdes v2");

            if (dump->card_info.uidlen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.UID", dump->card_info.uid, dump->card_info.uidlen);
                JsonSaveBufAsHexCompact(root, "$.Card.SAK", &dump->card_info.sak, 1);
                JsonSaveBufAsHexCompact(root, "$.Card.ATQA", dump->card_info.atqa, 2);
                if (dump->card_info.ats_len > 0) {
                    JsonSaveBufAsHexCompact(root, "$.Card.ATS", dump->card_info.ats, dump->card_info.ats_len);
                }
            }

            uint8_t appcount = dump->appcount;
            if (appcount > DESFIRE_MAX_APP_COUNT) {
                appcount = DESFIRE_MAX_APP_COUNT;
            }

            for (uint8_t i = 0; i < appcount; i++) {

                desfire_app_keys_t *app = &dump->app[i];

                for (uint8_t algo = 0; algo < DESFIRE_MAX_ALGO_COUNT; algo++) {

                    for (uint8_t keyno = 0; keyno < DESFIRE_MAX_KEY_COUNT; keyno++) {

                        if (app->keys[algo][keyno][0] == 0) {
                            continue;
                        }

                        snprintf(path, sizeof(path), "$.Applications.%06X.%s.%u.Key",
                                 app->aid, algo_name[algo], keyno);

                        JsonSaveBufAsHexCompact(root, path, &app->keys[algo][keyno][1], algo_keylen[algo]);
                    }
                }
            }
            break;
        }
        case jsfMfDesfire_v1: {

            if (datalen != sizeof(desfire_dump_t)) {
                return PM3_EINVARG;
            }

            const desfire_dump_t *dump = (const desfire_dump_t *)(const void *)data;

            JsonSaveStr(root, "FileType", "mfdes v1");
            JsonSaveInt(root, "$.Version", 1);

            // $.Card is card identity only.  Key settings and keys belong to an
            // application, and the PICC level is application 000000
            if (dump->card_info.uidlen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.UID", (uint8_t *)dump->card_info.uid, dump->card_info.uidlen);
                JsonSaveBufAsHexCompact(root, "$.Card.ATQA", (uint8_t *)dump->card_info.atqa, 2);
                JsonSaveBufAsHexCompact(root, "$.Card.SAK", (uint8_t *)&dump->card_info.sak, 1);
                if (dump->card_info.ats_len > 0) {
                    JsonSaveBufAsHexCompact(root, "$.Card.ATS", (uint8_t *)dump->card_info.ats, dump->card_info.ats_len);
                }
            }

            if (dump->versionhwlen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.VersionHW", (uint8_t *)dump->versionhw, dump->versionhwlen);
            }

            if (dump->versionswlen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.VersionSW", (uint8_t *)dump->versionsw, dump->versionswlen);
            }

            if (dump->versionprodlen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.VersionProd", (uint8_t *)dump->versionprod, dump->versionprodlen);
            }

            if (dump->signaturelen > 0) {
                JsonSaveBufAsHexCompact(root, "$.Card.Signature", (uint8_t *)dump->signature, dump->signaturelen);
            }

            if (dump->freemem_ok) {
                JsonSaveInt(root, "$.Card.FreeMem", dump->freemem);
            }

            if (dump->applist_refused) {
                JsonSaveBoolean(root, "$.Card.AppListRefused", true);
            }

            desfire_json_save_app(root, path, sizeof(path), &dump->picc);

            uint8_t appcount = dump->appcount;
            if (appcount > DESFIRE_MAX_APP_COUNT) {
                appcount = DESFIRE_MAX_APP_COUNT;
            }

            for (uint8_t i = 0; i < appcount; i++) {
                desfire_json_save_app(root, path, sizeof(path), &dump->app[i]);
            }
            break;
        }
        case jsfCustom: {
            (*callback)(root);
            break;
        }
        // The memory of a Topaz tag. HR0 HR1 are not in it, the caller supplies
        // them through the save callback, see pm3_save_dump_cb().
        case jsfTopaz: {
            if ((datalen < TOPAZ_STATIC_MEMORY) || (datalen % TOPAZ_BLOCK_SIZE)) {
                return PM3_EINVARG;
            }

            JsonSaveStr(root, "FileType", "topaz");
            // UID0 - UID6, the first 7 bytes of block 0
            JsonSaveBufAsHexCompact(root, "$.Card.UID", data, 7);
            // two bytes, little endian, as it has always been written
            uint8_t size[2] = { (uint8_t)(datalen & 0xFF), (uint8_t)((datalen >> 8) & 0xFF) };
            JsonSaveBufAsHexCompact(root, "$.Card.Size", size, sizeof(size));

            for (size_t i = 0; i < datalen / TOPAZ_BLOCK_SIZE; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, data + (i * TOPAZ_BLOCK_SIZE), TOPAZ_BLOCK_SIZE);
            }
            break;
        }
        case jsfLto: {
            JsonSaveStr(root, "FileType", "lto");
            for (size_t i = 0; i < datalen / 32; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 32], 32);
            }
            break;
        }
        case jsfCryptorf: {
            JsonSaveStr(root, "FileType", "cryptorf");
            for (size_t i = 0; i < datalen / 8; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 8], 8);
            }
            break;
        }
        case jsfNDEF: {
            JsonSaveStr(root, "FileType", "ndef");
            JsonSaveInt(root, "Ndef.Size", datalen);
            size_t i = 0;
            for (; i < datalen / 16; i++) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 16], 16);
            }
            if (datalen % 16) {
                snprintf(path, sizeof(path), "$.blocks.%zu", i);
                JsonSaveBufAsHexCompact(root, path, &data[i * 16], (datalen % 16));
            }
            break;
        }
        case jsfFM11RF08SNonces:
        case jsfFM11RF08SNoncesWithData: {
            if (datalen != sizeof(iso14a_fm11rf08s_nonces_with_data_t)) {
                return PM3_EINVARG;
            }
            iso14a_fm11rf08s_nonces_with_data_t *p = (iso14a_fm11rf08s_nonces_with_data_t *)data;
            if (ftype == jsfFM11RF08SNoncesWithData) {
                JsonSaveStr(root, "FileType", "fm11rf08s_nonces_with_data");
            } else {
                JsonSaveStr(root, "FileType", "fm11rf08s_nonces");
            }
            for (uint16_t sec = 0; sec < MIFARE_1K_MAXSECTOR + 1; sec++) {
                uint8_t par2[2];
                uint8_t par;
                uint16_t real_sec = sec;
                if (sec == MIFARE_1K_MAXSECTOR) {
                    real_sec = 32; // advanced verification method block
                }
                snprintf(path, sizeof(path), "$.nt.%u.a", real_sec);
                JsonSaveBufAsHexCompact(root, path, p->nt[sec][0], 4);
                snprintf(path, sizeof(path), "$.nt.%u.b", real_sec);
                JsonSaveBufAsHexCompact(root, path, p->nt[sec][1], 4);
                snprintf(path, sizeof(path), "$.nt_enc.%u.a", real_sec);
                JsonSaveBufAsHexCompact(root, path, p->nt_enc[sec][0], 4);
                snprintf(path, sizeof(path), "$.nt_enc.%u.b", real_sec);
                JsonSaveBufAsHexCompact(root, path, p->nt_enc[sec][1], 4);

                snprintf(path, sizeof(path), "$.par_err.%u.a", real_sec);
                par = p->par_err[sec][0];
                par2[0] = (((par >> 3) & 1) << 4) | ((par >> 2) & 1);
                par2[1] = (((par >> 1) & 1) << 4) | ((par >> 0) & 1);
                JsonSaveBufAsHexCompact(root, path, par2, 2);
                snprintf(path, sizeof(path), "$.par_err.%u.b", real_sec);
                par = p->par_err[sec][1];
                par2[0] = (((par >> 3) & 1) << 4) | ((par >> 2) & 1);
                par2[1] = (((par >> 1) & 1) << 4) | ((par >> 0) & 1);
                JsonSaveBufAsHexCompact(root, path, par2, 2);
            }
            if (ftype == jsfFM11RF08SNoncesWithData) {
                for (uint16_t blk = 0; blk < MIFARE_1K_MAXBLOCK; blk++) {
                    snprintf(path, sizeof(path), "$.blocks.%u", blk);
                    JsonSaveBufAsHexCompact(root, path, p->blocks[blk], MFBLOCK_SIZE);
                }
            }
            break;
        }
        // no action
        case jsfFido:
            break;
        // depricated
        case jsfCardMemory:
        case jsf14b:
        case jsf15:
        case jsf15_v2:
        case jsf15_v3:
        case jsfLegic:
        default:
            break;
    }

    // the fields the dump does not hold, see pm3_save_dump_cb(). jsfCustom has called it already
    if ((callback != NULL) && (ftype != jsfCustom)) {
        (*callback)(root);
    }
    return PM3_SUCCESS;
}

// dump file (normally,  we also got preference file, etc)
int saveFileJSON(const char *preferredName, JSONFileType ftype, uint8_t *data, size_t datalen, void (*callback)(json_t *)) {
    return saveFileJSONex(preferredName, ftype, data, datalen, true, callback, spDump);
}

int saveFileJSONex(const char *preferredName, JSONFileType ftype, uint8_t *data, size_t datalen, bool verbose, void (*callback)(json_t *), savePaths_t e_save_path) {

    int retval = PM3_SUCCESS;

    json_t *root = json_object();
    retval = prepareJSON(root, ftype, data, datalen, verbose, callback);
    if (retval != PM3_SUCCESS) {
        return retval;
    }
    retval = saveFileJSONrootEx(preferredName, root, JSON_INDENT(2), verbose, false, e_save_path);
    json_decref(root);
    return retval;
}

int saveFileJSONroot(const char *preferredName, void *root, size_t flags, bool verbose) {
    return saveFileJSONrootEx(preferredName, root, flags, verbose, false, spDump);
}

int saveFileJSONrootEx(const char *preferredName, const void *root, size_t flags, bool verbose, bool overwrite, savePaths_t e_save_path) {
    if (root == NULL) {
        return PM3_EINVARG;
    }

    char *filename = NULL;
    if (overwrite)
        filename = filenamemcopy(preferredName, ".json");
    else
        filename = newfilenamemcopyEx(preferredName, ".json", e_save_path);

    if (filename == NULL)
        return PM3_EMALLOC;

    int res = json_dump_file(root, filename, flags);

    if (res == 0) {
        if (verbose) {
            PrintAndLogEx(SUCCESS, "Saved to json file " _YELLOW_("%s"), filename);
        }
        free(filename);
        return PM3_SUCCESS;
    } else {
        PrintAndLogEx(FAILED, "error, can't save the file `" _YELLOW_("%s") "`", filename);
    }
    free(filename);
    return PM3_EFILE;
}

char *sprintJSON(JSONFileType ftype, uint8_t *data, size_t datalen, bool verbose, void (*callback)(json_t *)) {

    json_t *root = json_object();
    if (prepareJSON(root, ftype, data, datalen, verbose, callback) != PM3_SUCCESS) {
        return NULL;
    }
    char *s = json_dumps(root, JSON_INDENT(2));
    json_decref(root);
    return s;
}

// wave file of trace,
int saveFileWAVE(const char *preferredName, const int *data, size_t datalen) {

    if (data == NULL || datalen == 0) {
        return PM3_EINVARG;
    }

    char *fileName = newfilenamemcopyEx(preferredName, ".wav", spTrace);
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }

    int retval = PM3_SUCCESS;

    struct wave_info_t wave_info = {
        .signature = "RIFF",
        .filesize = sizeof(wave_info) - sizeof(wave_info.signature) - sizeof(wave_info.filesize) + datalen,
        .type = "WAVE",
        .format.tag = "fmt ",
        .format.size = sizeof(wave_info.format) - sizeof(wave_info.format.tag) - sizeof(wave_info.format.size),
        .format.codec = 1, // PCM
        .format.nb_channel = 1,
        .format.sample_per_sec = 125000,  // TODO update for other tag types
        .format.byte_per_sec = 125000,    // TODO update for other tag types
        .format.block_align = 1,
        .format.bit_per_sample = 8,
        .audio_data.tag = "data",
        .audio_data.size = datalen,
    };

    FILE *wave_file = fopen(fileName, "wb");
    if (!wave_file) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", fileName);
        retval = PM3_EFILE;
        goto out;
    }

    fwrite(&wave_info, sizeof(wave_info), 1, wave_file);

    for (int i = 0; i < datalen; i++) {
        uint8_t sample = data[i] + 128;
        fwrite(&sample, 1, 1, wave_file);
    }

    fclose(wave_file);

    PrintAndLogEx(SUCCESS, "Saved " _YELLOW_("%zu") " bytes to wave file `" _YELLOW_("%s") "`", 2 * datalen, fileName);

out:
    free(fileName);
    return retval;
}

// Signal trace file, PM3
int saveFilePM3(const char *preferredName, int *data, size_t datalen) {

    if (data == NULL || datalen == 0) {
        return PM3_EINVARG;
    }

    char *fileName = newfilenamemcopyEx(preferredName, ".pm3", spTrace);
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }

    int retval = PM3_SUCCESS;

    FILE *f = fopen(fileName, "w");
    if (!f) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", fileName);
        retval = PM3_EFILE;
        goto out;
    }

    for (uint32_t i = 0; i < datalen; i++) {
        fprintf(f, "%d\n", data[i]);
    }

    fflush(f);
    fclose(f);
    PrintAndLogEx(SUCCESS, "Saved " _YELLOW_("%zu") " bytes to PM3 file `" _YELLOW_("%s") "`", datalen, fileName);

out:
    free(fileName);
    return retval;
}

// key file dump
int createMfcKeyDump(const char *preferredName, uint8_t sectorsCnt, const sector_t *e_sector) {

    if (e_sector == NULL) return PM3_EINVARG;

    char *fileName = newfilenamemcopyEx(preferredName, ".bin", spDump);
    if (fileName == NULL) return PM3_EMALLOC;

    FILE *f = fopen(fileName, "wb");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "could not create file `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    PrintAndLogEx(SUCCESS, "Generating binary key file");

    uint8_t empty[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t tmp[6] = {0, 0, 0, 0, 0, 0};

    for (int i = 0; i < sectorsCnt; i++) {
        if (e_sector[i].foundKey[0])
            num_to_bytes(e_sector[i].Key[0], sizeof(tmp), tmp);
        else
            memcpy(tmp, empty, sizeof(tmp));
        fwrite(tmp, 1, sizeof(tmp), f);
    }

    for (int i = 0; i < sectorsCnt; i++) {
        if (e_sector[i].foundKey[1])
            num_to_bytes(e_sector[i].Key[1], sizeof(tmp), tmp);
        else
            memcpy(tmp, empty, sizeof(tmp));
        fwrite(tmp, 1, sizeof(tmp), f);
    }

    fflush(f);
    fclose(f);
    PrintAndLogEx(SUCCESS, "Found keys have been dumped to `" _YELLOW_("%s") "`", fileName);
    PrintAndLogEx(INFO, "--[ " _YELLOW_("FFFFFFFFFFFF") " ]-- has been inserted for unknown keys where " _YELLOW_("res") " is " _RED_("0"));
    free(fileName);
    return PM3_SUCCESS;
}

// exact name, creates the file if missing
int appendFileTXT(const char *preferredName, const char *text) {
    if (text == NULL) {
        return PM3_EINVARG;
    }

    char *fileName = filenamemcopy(preferredName, "");
    if (fileName == NULL) {
        return PM3_EMALLOC;
    }

    FILE *f = fopen(fileName, "a");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    size_t len = strlen(text);
    size_t written = fwrite(text, 1, len, f);
    if (fclose(f) != 0 || written != len) {
        PrintAndLogEx(FAILED, "error, can't save the file `" _YELLOW_("%s") "`", fileName);
        free(fileName);
        return PM3_EFILE;
    }
    free(fileName);
    return PM3_SUCCESS;
}

// --------- LOAD FILES
int loadFile_safe(const char *preferredName, const char *suffix, void **pdata, size_t *datalen) {
    return loadFile_safeEx(preferredName, suffix, pdata, datalen, true);
}
int loadFile_safeEx(const char *preferredName, const char *suffix, void **pdata, size_t *datalen, bool verbose) {

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, suffix, false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }
    free(path);

    // get filesize in order to malloc memory
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0) {
        PrintAndLogEx(FAILED, "error, when getting filesize");
        fclose(f);
        return PM3_EFILE;
    }

    *pdata = calloc(fsize, sizeof(uint8_t));
    if (*pdata == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        fclose(f);
        return PM3_EMALLOC;
    }

    size_t bytes_read = fread(*pdata, 1, fsize, f);

    fclose(f);

    if (bytes_read != fsize) {
        PrintAndLogEx(FAILED, "error, bytes read mismatch file size");
        free(*pdata);
        *pdata = NULL;
        return PM3_EFILE;
    }

    *datalen = bytes_read;

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%zu") " bytes from binary file `" _YELLOW_("%s") "`", bytes_read, preferredName);
    }
    return PM3_SUCCESS;
}

bool getFileSHA512Path(const char *filename, char *sha512filename, size_t len) {

    char *path = NULL;
    if (searchFile(&path, RESOURCES_SUBDIR, filename, ".bin", true) != PM3_SUCCESS) {
        return false;
    }

    size_t baselen = strlen(path);
    if (str_endswith(path, ".bin") || str_endswith(path, ".BIN")) {
        baselen -= strlen(".bin");
    }
    snprintf(sha512filename, len, "%.*s.sha512.txt", (int)baselen, path);
    free(path);
    return true;
}

int checkFileSHA512(const char *sha512filename, uint8_t *data, size_t datalen) {

    const char *err = NULL;
    int res = PM3_ESOFT;
    char *hashstring = NULL;
    size_t sha512_size = 0;

    // silent search, the status line below reports a missing file
    char *sha512path = NULL;
    if ((searchFile(&sha512path, RESOURCES_SUBDIR, sha512filename, "", true) != PM3_SUCCESS) ||
            (loadFile_safeEx(sha512path, "", (void **)&hashstring, &sha512_size, false) != PM3_SUCCESS)) {
        err = "SHA-512 file not found or locked.";
        res = PM3_EFILE;
    } else if (sha512_size < 128) {
        err = "SHA-512 file wrong size";
    } else {
        // sha512sum format, the hash is the first 128 chars
        char hexstr[129] = {0};
        memcpy(hexstr, hashstring, 128);

        int hash1n = 0;
        uint8_t hash_1[64] = {0};
        uint8_t hash_2[64] = {0};
        if (param_gethex_ex(hexstr, 0, hash_1, &hash1n) || (hash1n != 128)) {
            err = "Couldn't read SHA-512 file, expected 128 hex chars";
        } else if (sha512hash(data, datalen, hash_2)) {
            err = "Couldn't calculate SHA-512 of firmware";
        } else if (memcmp(hash_1, hash_2, sizeof(hash_2)) == 0) {
            res = PM3_SUCCESS;
        }
    }
    free(sha512path);
    free(hashstring);

    if (res == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "Checking integrity  " _YELLOW_("%s") " ( " _GREEN_("ok") " )", sha512filename);
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "Checking integrity  " _YELLOW_("%s") " ( " _RED_("fail") " )", sha512filename);
    // a hash mismatch needs no reason, the fail says it
    if (err) {
        PrintAndLogEx(FAILED, "%s", err);
    }
    return res;
}

int loadFile_TXTsafe(const char *preferredName, const char *suffix, void **pdata, size_t *datalen, bool verbose) {

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, suffix, false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }
    free(path);

    // get filesize in order to malloc memory
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0) {
        PrintAndLogEx(FAILED, "error, when getting filesize");
        fclose(f);
        return PM3_EFILE;
    }

    *pdata = calloc(fsize, sizeof(uint8_t));
    if (*pdata == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        fclose(f);
        return PM3_EMALLOC;
    }

    size_t bytes_read = fread(*pdata, 1, fsize, f);

    fclose(f);

    if (bytes_read != fsize) {
        PrintAndLogEx(FAILED, "error, bytes read mismatch file size");
        free(*pdata);
        *pdata = NULL;
        return PM3_EFILE;
    }

    *datalen = bytes_read;

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%zu") " bytes from text file `" _YELLOW_("%s") "`", bytes_read, preferredName);
    }
    return PM3_SUCCESS;
}

int loadFilePM3(const char *preferredName, bool is_bin, int *data, size_t maxdatalen, size_t *datalen) {
    if (data == NULL || datalen == NULL) {
        return PM3_EINVARG;
    }

    char *path = NULL;
    if (searchFile(&path, TRACES_SUBDIR, preferredName, ".pm3", true) != PM3_SUCCESS) {
        if (searchFile(&path, TRACES_SUBDIR, preferredName, "", false) != PM3_SUCCESS) {
            return PM3_EFILE;
        }
    }

    FILE *f = fopen(path, is_bin ? "rb" : "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "couldn't open `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }
    free(path);

    size_t n = 0;
    if (is_bin) {
        uint8_t val;
        while ((n < maxdatalen) && fread(&val, 1, 1, f)) {
            data[n++] = val - 127;
        }
    } else {
        char line[80];
        while ((n < maxdatalen) && fgets(line, sizeof(line), f)) {
            data[n++] = atoi(line);
        }
    }
    fclose(f);

    *datalen = n;
    return PM3_SUCCESS;
}

FILE *openFileRead(const char *path) {
    if (path == NULL) {
        return NULL;
    }
    return fopen(path, "r");
}

// Loads a text file of hex lines, skipping lines that start with skip_char.
static int load_hex_text_safe(const char *preferredName, char skip_char, const char *label, void **pdata, size_t *datalen) {
    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, "", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }
    free(path);

    // get filesize in order to malloc memory
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0) {
        PrintAndLogEx(FAILED, "error, when getting filesize");
        fclose(f);
        return PM3_EFILE;
    }

    *pdata = calloc(fsize, sizeof(uint8_t));
    if (*pdata == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        fclose(f);
        return PM3_EMALLOC;
    }

    // 128 + 2 newline chars + 1 null terminator
    char line[131];
    memset(line, 0, sizeof(line));
    uint8_t buf[64] = {0x00};
    size_t counter = 0;
    int retval = PM3_SUCCESS, hexlen = 0;

    uint8_t *tmp = (uint8_t *)*pdata;

    while (!feof(f)) {

        memset(line, 0, sizeof(line));

        if (fgets(line, sizeof(line), f) == NULL) {
            if (feof(f))
                break;

            fclose(f);
            PrintAndLogEx(FAILED, "file reading error");
            free(*pdata);
            *pdata = NULL;
            return PM3_EFILE;
        }

        if (line[0] == skip_char)
            continue;

        str_cleanrn(line, sizeof(line));

        res = param_gethex_to_eol(line, 0, buf, sizeof(buf), &hexlen);
        if (res == 0) {
            memcpy(tmp + counter, buf, hexlen);
            counter += hexlen;
        } else {
            retval = PM3_ESOFT;
        }
    }
    fclose(f);
    PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%zu") " bytes from %s file `" _YELLOW_("%s") "`", counter, label, preferredName);

    // a line that is not hex fails the load, and the caller gets no buffer
    if (retval != PM3_SUCCESS) {
        free(*pdata);
        *pdata = NULL;
        return retval;
    }

    // realloc to 0 frees the buffer
    if (counter == 0) {
        free(*pdata);
        *pdata = NULL;
        return PM3_ESOFT;
    }

    uint8_t *newdump = realloc(*pdata, counter);
    if (newdump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(*pdata);
        *pdata = NULL;
        return PM3_EMALLOC;
    } else {
        *pdata = newdump;
    }

    if (datalen)
        *datalen = counter;

    return retval;
}

int loadFileEML_safe(const char *preferredName, void **pdata, size_t *datalen) {
    return load_hex_text_safe(preferredName, '#', "text", pdata, datalen);
}

int loadFileMCT_safe(const char *preferredName, void **pdata, size_t *datalen) {
    // skip lines like "+Sector:"
    return load_hex_text_safe(preferredName, '+', "MCT", pdata, datalen);
}

// Convert a run of "XX XX XX ..." hex text into bytes.
//
// `head` is the part of the line the caller already has, `more` says whether the
// line continued past the caller's buffer, in which case the rest is pulled from
// `f` one character at a time and converted as it goes.  That keeps the caller's
// line buffer small: an ISO15693 "Data Content" line carries the whole tag and
// runs to several thousand characters.
//
// Returns the number of bytes the text held, which may be larger than `destlen`.
// Only the first `destlen` bytes are stored, so the caller can spot an overflow.
static size_t hexstream_to_bytes(FILE *f, const char *head, bool more, uint8_t *dest, size_t destlen) {

    size_t cnt = 0;
    int hi = -1;

    for (;;) {

        int c;
        if (*head) {
            c = (unsigned char) * head++;
        } else if (more) {
            c = fgetc(f);
        } else {
            break;
        }

        if ((c == EOF) || (c == '\n') || (c == '\r')) {
            break;
        }

        if (isxdigit(c) == 0) {
            // separator
            continue;
        }

        int v = (c <= '9') ? (c - '0') : ((c | 0x20) - 'a' + 10);

        if (hi < 0) {
            hi = v;
            continue;
        }

        if (cnt < destlen) {
            dest[cnt] = (hi << 4) | v;
        }
        cnt++;
        hi = -1;
    }

    return cnt;
}

int loadFileNFC_safe(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, nfc_df_e ft) {

    if (data == NULL) {
        return PM3_EINVARG;
    }

    *datalen = 0;
    int retval = PM3_SUCCESS;

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, "", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }
    free(path);

    // 256 + 2 newline chars + 1 null terminator
    char line[256 + 2 + 1];
    memset(line, 0, sizeof(line));

    udata_t udata = (udata_t)data;
    int n = 0;
    uint32_t counter = 0;
    size_t iso15_datalen = 0;

    while (!feof(f)) {

        memset(line, 0, sizeof(line));

        if (fgets(line, sizeof(line), f) == NULL) {
            if (feof(f)) {
                break;
            }
            fclose(f);
            PrintAndLogEx(FAILED, "file reading error");
            return PM3_EFILE;
        }

        if (line[0] == '#') {
            continue;
        }

        // did this fgets reach the end of the line, or is the line longer than
        // the buffer?  ISO15693 puts a whole tag on its "Data Content" line.
        bool line_truncated = ((strchr(line, '\n') == NULL) && (feof(f) == false));

        str_cleanrn(line, sizeof(line));
        str_lower(line);

        if (str_startswith(line, "uid:")) {
            if (ft == NFC_DF_MFC) {
//                param_gethex_to_eol(line + 4, 0, udata.mfc->card_info.uid, sizeof(udata.mfc->card_info.uid), &n);
            } else if (ft == NFC_DF_15) {
                // iso15_tag_t keeps the UID in transmission order (LSB first),
                // Flipper writes it the way it is displayed (MSB first).
                param_gethex_to_eol(line + 4, 0, udata.iso15->uid, sizeof(udata.iso15->uid), &n);
                reverse_array(udata.iso15->uid, sizeof(udata.iso15->uid));
            }
            continue;
        }

        if (ft == NFC_DF_15) {

            if (str_startswith(line, "dsfid:")) {
                uint8_t v = 0;
                param_gethex_to_eol(line + 6, 0, &v, sizeof(v), &n);
                udata.iso15->dsfid = v;
                continue;
            }

            if (str_startswith(line, "afi:")) {
                uint8_t v = 0;
                param_gethex_to_eol(line + 4, 0, &v, sizeof(v), &n);
                udata.iso15->afi = v;
                continue;
            }

            if (str_startswith(line, "ic reference:")) {
                uint8_t v = 0;
                param_gethex_to_eol(line + 13, 0, &v, sizeof(v), &n);
                udata.iso15->ic = v;
                continue;
            }

            // Flipper writes the block count in decimal but the block size in hex
            if (str_startswith(line, "block count:")) {
                int v = 0;
                sscanf(line, "block count: %d", &v);
                udata.iso15->pagesCount = v;
                continue;
            }

            if (str_startswith(line, "block size:")) {
                uint8_t v = 0;
                param_gethex_to_eol(line + 11, 0, &v, sizeof(v), &n);
                udata.iso15->bytesPerPage = v;
                continue;
            }

            if (str_startswith(line, "data content:")) {
                iso15_datalen = hexstream_to_bytes(f, line + 13, line_truncated
                                                   , udata.iso15->data
                                                   , sizeof(udata.iso15->data));
                continue;
            }

            if (str_startswith(line, "password privacy:")) {
                param_gethex_to_eol(line + 17, 0, udata.iso15->privacyPasswd, sizeof(udata.iso15->privacyPasswd), &n);
                continue;
            }
        }

        if (str_startswith(line, "atqa:")) {
            if (ft == NFC_DF_MFC) {
//                param_gethex_to_eol(line + 5, 0, udata.mfc->card_info.atqa, sizeof(udata.mfc->card_info.atqa), &n);
            }
            continue;
        }

        if (str_startswith(line, "sak:")) {
            if (ft == NFC_DF_MFC) {
                int sak = 0;
                sscanf(line, "sak: %d", &sak);
//                udata.mfc->card_info.sak = sak & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "signature:")) {
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                param_gethex_to_eol(line + 11, 0, udata.mfu->signature, sizeof(udata.mfu->signature), &n);
            }
            continue;
        }

        if (str_startswith(line, "mifare version:")) {
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                param_gethex_to_eol(line + 16, 0, udata.mfu->version, sizeof(udata.mfu->version), &n);
            }
            continue;
        }

        if (str_startswith(line, "counter 0:")) {
            int no = 0;
            sscanf(line, "counter 0: %d", &no);
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                udata.mfu->counter_tearing[0][0] = no & 0xFF;
                udata.mfu->counter_tearing[0][1] = no & 0xFF;
                udata.mfu->counter_tearing[0][2] = no & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "tearing 0:")) {
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                uint32_t b = 0;
                sscanf(line, "tearing 0: %02x", &b);
                udata.mfu->counter_tearing[0][3] = b & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "counter 1:")) {
            int no = 0;
            sscanf(line, "counter 1: %d", &no);
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                udata.mfu->counter_tearing[1][0] = no & 0xFF;
                udata.mfu->counter_tearing[1][1] = no & 0xFF;
                udata.mfu->counter_tearing[1][2] = no & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "tearing 1:")) {
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                uint32_t b = 0;
                sscanf(line, "tearing 1: %02x", &b);
                udata.mfu->counter_tearing[1][3] = b & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "counter 2:")) {
            int no = 0;
            sscanf(line, "counter 2: %d", &no);
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                udata.mfu->counter_tearing[2][0] = no & 0xFF;
                udata.mfu->counter_tearing[2][1] = no & 0xFF;
                udata.mfu->counter_tearing[2][2] = no & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "tearing 2:")) {
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                uint32_t b = 0;
                sscanf(line, "tearing 2: %02x", &b);
                udata.mfu->counter_tearing[2][3] = b & 0xFF;
            }
            continue;
        }

        if (str_startswith(line, "pages total:")) {
            sscanf(line, "pages total: %d", &n);
            if (ft == NFC_DF_MFC) {
            } else if (ft == NFC_DF_MFU) {
                udata.mfu->pages = n;
            }
            continue;
        }

        // Page 0: 04 10 56 CA
        if (str_startswith(line, "page ")) {
            int pageno = 0;
            sscanf(line, "page %d:", &pageno);

            if (strcmp(line, "??") == 0) {
                PrintAndLogEx(INFO, "missing data detected in page %i,  skipping...", pageno);
                continue;
            }

            if (((pageno * MFU_BLOCK_SIZE) + MFU_BLOCK_SIZE) > maxdatalen) {
                continue;
            }

            char *p = line;
            while (*p++ != ':') {};
            p++;

            if (ft == NFC_DF_MFU) {
                n = 0;
                param_gethex_to_eol(p, 0, udata.mfu->data + (pageno * MFU_BLOCK_SIZE), MFU_BLOCK_SIZE, &n);
                *datalen += MFU_BLOCK_SIZE;
            }
            continue;
        }

        // Block 0: 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF
        if (str_startswith(line, "block ")) {
            int blockno = 0;
            sscanf(line, "block %d:", &blockno);

            if (strcmp(line, "??") == 0) {
                PrintAndLogEx(INFO, "missing data detected in block %i,  skipping...", blockno);
                continue;
            }

            if (((blockno * MFBLOCK_SIZE) + MFBLOCK_SIZE) > maxdatalen) {
                continue;
            }

            char *p = line;
            while (*p++ != ':') {};
            p++;

            if (ft == NFC_DF_MFC) {
                uint8_t block[MFBLOCK_SIZE] = {0};
                param_gethex_to_eol(p, 0, block, MFBLOCK_SIZE, &n);
                memcpy(&udata.bytes[(blockno * MFBLOCK_SIZE)], block, MFBLOCK_SIZE);
                counter += MFBLOCK_SIZE;
            } else if (ft == NFC_DF_PICOPASS) {
                uint8_t block[PICOPASS_BLOCK_SIZE] = {0};
                param_gethex_to_eol(p, 0, block, PICOPASS_BLOCK_SIZE, &n);
                memcpy(&udata.bytes[(blockno * PICOPASS_BLOCK_SIZE)], block, PICOPASS_BLOCK_SIZE);
                counter += PICOPASS_BLOCK_SIZE;
            }
            continue;
        }
    }

    // add header length
    if (ft == NFC_DF_MFC || ft == NFC_DF_PICOPASS) {
        *datalen = counter;
    } else if (ft == NFC_DF_MFU) {
        *datalen += MFU_DUMP_PREFIX_LENGTH;
    } else if (ft == NFC_DF_15) {

        if ((udata.iso15->pagesCount == 0) || (udata.iso15->bytesPerPage == 0)) {
            fclose(f);
            PrintAndLogEx(FAILED, "missing block count / block size in `" _YELLOW_("%s") "`", preferredName);
            return PM3_ESOFT;
        }

        if (udata.iso15->pagesCount > ISO15693_TAG_MAX_PAGES) {
            fclose(f);
            PrintAndLogEx(FAILED, "block count ( %u ) exceeds max ( %u )"
                          , udata.iso15->pagesCount
                          , ISO15693_TAG_MAX_PAGES);
            return PM3_ESOFT;
        }

        uint32_t expected = (uint32_t)udata.iso15->pagesCount * udata.iso15->bytesPerPage;
        if (expected > ISO15693_TAG_MAX_SIZE) {
            fclose(f);
            PrintAndLogEx(FAILED, "tag memory ( %u bytes ) exceeds max ( %u bytes )"
                          , expected
                          , ISO15693_TAG_MAX_SIZE);
            return PM3_ESOFT;
        }

        if (iso15_datalen > sizeof(udata.iso15->data)) {
            fclose(f);
            PrintAndLogEx(FAILED, "data content ( %zu bytes ) exceeds max ( %zu bytes )"
                          , iso15_datalen
                          , sizeof(udata.iso15->data));
            return PM3_ESOFT;
        }

        if (iso15_datalen != expected) {
            PrintAndLogEx(WARNING, "data content is %zu bytes, header says %u x %u = %u bytes"
                          , iso15_datalen
                          , udata.iso15->pagesCount
                          , udata.iso15->bytesPerPage
                          , expected);
        }

        *datalen = sizeof(iso15_tag_t);
    }

    fclose(f);
    PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%zu") " bytes from NFC file `" _YELLOW_("%s") "`", *datalen, preferredName);
    return retval;
}

static int load_file_sanity(char *s, uint32_t datalen, int i, size_t len) {
    if (len == 0) {
        PrintAndLogEx(DEBUG, "WARNING: json %s block %d has zero-length data", s, i);
        PrintAndLogEx(DEBUG, "File parsing stopped");
        return false;
    } else if (len != datalen) {
        PrintAndLogEx(WARNING, "WARNING: json %s block %d only has %zu bytes", s, i, len);
        PrintAndLogEx(INFO, "Expected %d - padding with zeros", datalen);
    }
    return true;
}

int loadFileJSON(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, void (*callback)(json_t *)) {
    return loadFileJSONex(preferredName, data, maxdatalen, datalen, true, callback);
}
// Loads one metadata field of an iso15_tag_t.
//
// JsonLoadBufAsHex writes whatever it managed to parse *before* it bails, so a
// caller that discards the return value keeps a half-written field. Dumps in the
// wild carry a two byte `pagescount` from when that member was a uint16_t; the
// old code took the first byte of it ("0001" -> 0) and then tripped over its own
// layout check with a message that pointed nowhere near the real problem.
//
// A malformed value is always fatal. A missing key is only fatal for the fields
// the memory layout is computed from.
static int json15_load_field(json_t *root, const char *path, uint8_t *dst, size_t len, size_t *datalen, bool required) {

    int res = JsonLoadBufAsHex(root, path, dst, len, datalen);
    if (res == 0) {
        return PM3_SUCCESS;
    }

    // do not leave a partial value behind
    memset(dst, 0, len);

    if (res == 1) {
        if (required == false) {
            return PM3_SUCCESS;
        }
        PrintAndLogEx(ERR, "loadFileJSONex: `" _YELLOW_("%s") "` is missing", path);
    } else {
        PrintAndLogEx(ERR, "loadFileJSONex: `" _YELLOW_("%s") "` is not a %zu byte hex value", path, len);
    }
    return PM3_EFILE;
}

int loadFileJSONex(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, bool verbose, void (*callback)(json_t *)) {

    if (data == NULL) {
        return PM3_EINVARG;
    }

    *datalen = 0;
    int retval = PM3_SUCCESS;

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, ".json", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);

    if (!root) {
        free(path);
        PrintAndLogEx(ERR, "error, json " _YELLOW_("%s") " error on line %d: %s", preferredName, error.line, error.text);
        retval = PM3_ESOFT;
        goto out;
    }

    if (!json_is_object(root)) {
        free(path);
        PrintAndLogEx(ERR, "error, invalid json " _YELLOW_("%s") " format. root must be an object.", preferredName);
        retval = PM3_ESOFT;
        goto out;
    }

    if (verbose) {
        PrintAndLogEx(SUCCESS, "loaded `" _YELLOW_("%s") "`", path);
    }

    free(path);

    char ctype[100] = {0};
    JsonLoadStr(root, "$.FileType", ctype);

    // Proxmark3 settings file.  Nothing to do except call the callback function
    if (!strcmp(ctype, "settings")) {
        goto out;
    }

    udata_t udata = (udata_t)data;

    size_t len = 0;
    char blocks[PATH_MAX_LENGTH] = {0};

    if (!strcmp(ctype, "raw")) {
        JsonLoadBufAsHex(root, "$.raw", udata.bytes, maxdatalen, datalen);
        goto out;
    }

    // depricated mfcard
    if (!strcmp(ctype, "mfcard") || !strcmp(ctype, "mfc v2")) {
        size_t sptr = 0;
        // load blocks (i) from 0..N, but check sptr against total data length, not `i`
        for (int i = 0; sptr < maxdatalen; i++) {
            if (sptr + MFBLOCK_SIZE > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            uint8_t block[MFBLOCK_SIZE] = {0}; // ensure zero-filled when partial block of data read
            JsonLoadBufAsHex(root, blocks, block, MFBLOCK_SIZE, &len);
            if (load_file_sanity(ctype, MFBLOCK_SIZE, i, len) == false) {
                break;
            }

            memcpy(&udata.bytes[sptr], block, MFBLOCK_SIZE);
            sptr += MFBLOCK_SIZE; // always increment pointer by the full block size, even if only partial data read from dump file
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "mfc v3")) {

        JsonLoadBufAsHex(root, "$.Card.UID", udata.mfc_ev1->card.ev1.uid, udata.mfc_ev1->card.ev1.uidlen, datalen);
        JsonLoadBufAsHex(root, "$.Card.ATQA", udata.mfc_ev1->card.ev1.atqa, 2, datalen);
        JsonLoadBufAsHex(root, "$.Card.SAK", &(udata.mfc_ev1->card.ev1.sak), 1, datalen);
        JsonLoadBufAsHex(root, "$.Card.ATS", udata.mfc_ev1->card.ev1.ats, sizeof(udata.mfc_ev1->card.ev1.ats_len), datalen);
        JsonLoadBufAsHex(root, "$.Card.SIGNATURE", udata.mfc_ev1->card.ev1.signature, sizeof(udata.mfc_ev1->card.ev1.signature), datalen);

        *datalen = MFU_DUMP_PREFIX_LENGTH;

        size_t sptr = 0;
        // load blocks (i) from 0..N, but check sptr against total data length, not `i`
        for (int i = 0; sptr < maxdatalen; i++) {
            if (sptr + MFBLOCK_SIZE > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            uint8_t block[MFBLOCK_SIZE] = {0}; // ensure zero-filled when partial block of data read
            JsonLoadBufAsHex(root, blocks, block, MFBLOCK_SIZE, &len);

            if (load_file_sanity(ctype, MFBLOCK_SIZE, i, len) == false) {
                break;
            }

            memcpy(&udata.bytes[sptr], block, MFBLOCK_SIZE);
            sptr += MFBLOCK_SIZE; // always increment pointer by the full block size, even if only partial data read from dump file
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "fudan")) {
        size_t sptr = 0;
        for (int i = 0; i < maxdatalen; i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);

            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "mfu")) {

        JsonLoadBufAsHex(root, "$.Card.Version", udata.mfu->version, sizeof(udata.mfu->version), datalen);
        JsonLoadBufAsHex(root, "$.Card.TBO_0", udata.mfu->tbo, sizeof(udata.mfu->tbo), datalen);
        JsonLoadBufAsHex(root, "$.Card.TBO_1", udata.mfu->tbo1, sizeof(udata.mfu->tbo1), datalen);
        JsonLoadBufAsHex(root, "$.Card.Signature", udata.mfu->signature, sizeof(udata.mfu->signature), datalen);
        JsonLoadBufAsHex(root, "$.Card.Counter0", &udata.mfu->counter_tearing[0][0], 3, datalen);
        JsonLoadBufAsHex(root, "$.Card.Tearing0", &udata.mfu->counter_tearing[0][3], 1, datalen);
        JsonLoadBufAsHex(root, "$.Card.Counter1", &udata.mfu->counter_tearing[1][0], 3, datalen);
        JsonLoadBufAsHex(root, "$.Card.Tearing1", &udata.mfu->counter_tearing[1][3], 1, datalen);
        JsonLoadBufAsHex(root, "$.Card.Counter2", &udata.mfu->counter_tearing[2][0], 3, datalen);
        JsonLoadBufAsHex(root, "$.Card.Tearing2", &udata.mfu->counter_tearing[2][3], 1, datalen);
        *datalen = MFU_DUMP_PREFIX_LENGTH;

        size_t sptr = 0;
        for (int i = 0; i < 256; i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.mfu->data[sptr], MFU_BLOCK_SIZE, &len);

            if (load_file_sanity(ctype, MFU_BLOCK_SIZE, i, len) == false) {
                break;
            }

            sptr += len;
            udata.mfu->pages++;
        }
        // remove one, since pages indicates a index rather than number of available pages
        --udata.mfu->pages;

        *datalen += sptr;
        goto out;
    }

    // The four Hitag flavours share one block layout on disk and differ only in
    // how many blocks they carry, so one reader serves all of them.  A file
    // written before the per-flavour types existed says only "hitag" and cannot
    // say which tag it came from - treat those as Hitag 2 and tell the user.
    if (!strcmp(ctype, "hitag")) {
        PrintAndLogEx(WARNING, "`" _YELLOW_("hitag") "` is the legacy dump type and does not record which tag it came from");
        PrintAndLogEx(INFO, "Reading it as " _YELLOW_("Hitag 2") ", re-dump the tag to get a versioned file");
    }

    if (!strcmp(ctype, "hitag") ||
            !strcmp(ctype, "hitag1") ||
            !strcmp(ctype, "hitag2") ||
            !strcmp(ctype, "hitags") ||
            !strcmp(ctype, "hitagu")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 4); i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);
            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }

            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    // same layout as the .bin: UID, then per segment its groups.  Words stored as null load as 00
    if (!strcmp(ctype, "hitag3") || !strcmp(ctype, "hitagaes")) {
        const uint32_t groups = json_load_int(root, "$.Card.GroupsRead", 0);
        if (groups < 1 || groups > HITAG3_GROUPS) {
            PrintAndLogEx(ERR, "loadFileJSONex: invalid Card.GroupsRead");
            retval = PM3_ESOFT;
            goto out;
        }

        const size_t total = HITAG3_UID_SIZE + (HITAG3_SEGMENTS * groups * HITAG3_GROUP_WORDS * HITAG3_WORD_SIZE);
        if (total > maxdatalen) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, file needs %zu", maxdatalen, total);
            retval = PM3_EMALLOC;
            goto out;
        }

        memset(udata.bytes, 0, total);
        JsonLoadBufAsHex(root, "$.Card.UID", udata.bytes, HITAG3_UID_SIZE, &len);
        if (len != HITAG3_UID_SIZE) {
            PrintAndLogEx(ERR, "loadFileJSONex: invalid Card.UID");
            retval = PM3_ESOFT;
            goto out;
        }

        size_t sptr = HITAG3_UID_SIZE;
        for (int s = 0; s < HITAG3_SEGMENTS; s++) {
            for (int g = 0; g < (int)groups; g++) {
                for (int w = 0; w < HITAG3_GROUP_WORDS; w++, sptr += HITAG3_WORD_SIZE) {
                    snprintf(blocks, sizeof(blocks), JSON_HITAG3_WORD_PATH, s, g, w);
                    // 1 = missing or null, a word not read
                    if (JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], HITAG3_WORD_SIZE, &len) != 1 && len != HITAG3_WORD_SIZE) {
                        PrintAndLogEx(ERR, "loadFileJSONex: invalid word, segment %d group %d word %d", s, g, w);
                        retval = PM3_ESOFT;
                        goto out;
                    }
                }
            }
        }

        *datalen = sptr;
        goto out;
    }

    // same layout as the .bin: UID, config, then the blocks the config's size bytes give.  Null pages load as 00
    if (!strcmp(ctype, "hitagpro")) {
        const size_t hdr = HITAGPRO_UID_SIZE + HITAGPRO_CFG_PAGES * HITAGPRO_PAGE_SIZE;
        if (hdr > maxdatalen) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, file needs %zu", maxdatalen, hdr);
            retval = PM3_EMALLOC;
            goto out;
        }

        memset(udata.bytes, 0, hdr);
        JsonLoadBufAsHex(root, "$.Card.UID", udata.bytes, HITAGPRO_UID_SIZE, &len);
        if (len != HITAGPRO_UID_SIZE) {
            PrintAndLogEx(ERR, "loadFileJSONex: invalid Card.UID");
            retval = PM3_ESOFT;
            goto out;
        }

        uint8_t *cfg = udata.bytes + HITAGPRO_UID_SIZE;
        for (int p = 0; p < HITAGPRO_CFG_PAGES; p++) {
            snprintf(blocks, sizeof(blocks), "$.config.pages.%d", p);
            JsonLoadBufAsHex(root, blocks, cfg + p * HITAGPRO_PAGE_SIZE, HITAGPRO_PAGE_SIZE, &len);
            if (len != HITAGPRO_PAGE_SIZE) {
                PrintAndLogEx(ERR, "loadFileJSONex: invalid config page %d", p);
                retval = PM3_ESOFT;
                goto out;
            }
        }

        const size_t total = hdr + hitagpro_data_len(cfg);
        if (total > maxdatalen) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, file needs %zu", maxdatalen, total);
            retval = PM3_EMALLOC;
            goto out;
        }

        memset(udata.bytes + hdr, 0, total - hdr);
        size_t sptr = hdr;
        for (int s = 0; s < HITAGPRO_SEGMENTS; s++) {
            for (int b = 0; b < (cfg[s] & 0x1F); b++) {
                for (int p = 0; p < HITAGPRO_BLOCK_PAGES; p++, sptr += HITAGPRO_PAGE_SIZE) {
                    snprintf(blocks, sizeof(blocks), JSON_HITAGPRO_PAGE_PATH, s, b, p);
                    // 1 = missing or null, a page not read
                    if (JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], HITAGPRO_PAGE_SIZE, &len) != 1 && len != HITAGPRO_PAGE_SIZE) {
                        PrintAndLogEx(ERR, "loadFileJSONex: invalid page, segment %d block %d page %d", s, b, p);
                        retval = PM3_ESOFT;
                        goto out;
                    }
                }
            }
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "iclass")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / PICOPASS_BLOCK_SIZE); i++) {
            if (sptr + PICOPASS_BLOCK_SIZE > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], PICOPASS_BLOCK_SIZE, &len);
            if (load_file_sanity(ctype, PICOPASS_BLOCK_SIZE, i, len) == false) {
                break;
            }

            sptr += len;
        }
        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "t55x7")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 4); i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);
            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }

            sptr += len;
        }
        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "EM4205/EM4305")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 4); i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);
            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }

            sptr += len;
        }
        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "EM4469/EM4569")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 4); i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);
            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }

            sptr += len;
        }
        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "EM4X50")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 4); i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);
            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }

            sptr += len;
        }
        *datalen = sptr;
        goto out;
    }

    // depricated
    if (!strcmp(ctype, "15693")) {
        PrintAndLogEx(WARNING, "loadFileJSONex: loading deprecated 15693 format");
        // will set every metadata to 0 except 1st UID byte to E0 and memory layout
        iso15_tag_t *tag = (iso15_tag_t *)udata.bytes;
        tag->uid[7] = 0xE0;
        tag->bytesPerPage = 4;
        JsonLoadBufAsHex(root, "$.raw", tag->data
                         , MIN(maxdatalen, ISO15693_TAG_MAX_SIZE)
                         , datalen
                        );

        if (*datalen > ISO15693_TAG_MAX_SIZE) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen"
                          , ISO15693_TAG_MAX_SIZE
                          , ISO15693_TAG_MAX_SIZE
                          , *datalen
                          , *datalen
                         );
            retval = PM3_EMALLOC;
            goto out;
        }
        tag->pagesCount = *datalen / 4;
        if (tag->pagesCount > ISO15693_TAG_MAX_PAGES) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxpagecount=%d ( %04x )   pagecount=%u ( %04x ) -- exceeded maxpagecount"
                          , ISO15693_TAG_MAX_PAGES
                          , ISO15693_TAG_MAX_PAGES
                          , tag->pagesCount
                          , tag->pagesCount
                         );
            retval = PM3_EMALLOC;
            goto out;
        }
        *datalen = sizeof(iso15_tag_t);
        goto out;
    }

    // depricated: handles ISO15693 w blocksize of 4 bytes.
    if (!strcmp(ctype, "15693 v2")) {
        PrintAndLogEx(WARNING, "loadFileJSONex: loading deprecated 15693 v2 format");
        // will set every metadata to 0 except 1st UID byte to E0 and memory layout
        iso15_tag_t *tag = (iso15_tag_t *)udata.bytes;
        tag->uid[7] = 0xE0;
        tag->bytesPerPage = 4;
        size_t sptr = 0;

        for (uint32_t i = 0; i < (maxdatalen / 4) ; i++) {
            if (((i + 1) * 4) > ISO15693_TAG_MAX_SIZE) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen"
                              , maxdatalen
                              , maxdatalen
                              , i
                              , i
                              , sptr
                              , sptr
                             );

                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%u", i);
            JsonLoadBufAsHex(root, blocks, &tag->data[sptr], 4, &len);
            if (load_file_sanity(ctype, tag->bytesPerPage, i, len) == false) {
                break;
            }
            sptr += len;
        }

        tag->pagesCount = sptr / 4;
        if (tag->pagesCount > ISO15693_TAG_MAX_PAGES) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxpagecount=%d ( %04x )   pagecount=%u ( %04x ) -- exceeded maxpagecount"
                          , ISO15693_TAG_MAX_PAGES
                          , ISO15693_TAG_MAX_PAGES
                          , tag->pagesCount
                          , tag->pagesCount
                         );
            retval = PM3_EMALLOC;
            goto out;
        }

        *datalen = sizeof(iso15_tag_t);
        goto out;
    }
    // depricated: handles ISO15693 w blocksize of 8 bytes.
    if (!strcmp(ctype, "15693 v3")) {
        PrintAndLogEx(WARNING, "loadFileJSONex: loading deprecated 15693 v3 format");
        // will set every metadata to 0 except 1st UID byte to E0 and memory layout
        iso15_tag_t *tag = (iso15_tag_t *)udata.bytes;
        tag->uid[7] = 0xE0;
        tag->bytesPerPage = 8;
        size_t sptr = 0;

        for (uint32_t i = 0; i < (maxdatalen / 8) ; i++) {
            if (((i + 1) * 8) > ISO15693_TAG_MAX_SIZE) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen"
                              , maxdatalen
                              , maxdatalen
                              , i
                              , i
                              , sptr
                              , sptr
                             );

                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%u", i);
            JsonLoadBufAsHex(root, blocks, &tag->data[sptr], 8, &len);
            if (load_file_sanity(ctype, tag->bytesPerPage, i, len) == false) {
                break;
            }
            sptr += len;
        }

        tag->pagesCount = sptr / 8;
        if (tag->pagesCount > ISO15693_TAG_MAX_PAGES) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxpagecount=%d ( %04x )   pagecount=%u ( %04x ) -- exceeded maxpagecount"
                          , ISO15693_TAG_MAX_PAGES
                          , ISO15693_TAG_MAX_PAGES
                          , tag->pagesCount
                          , tag->pagesCount
                         );
            retval = PM3_EMALLOC;
            goto out;
        }

        *datalen = sizeof(iso15_tag_t);
        goto out;
    }

    if (!strcmp(ctype, "15693 v4") || !strcmp(ctype, "15693 v5")) {

        bool is_v5 = (strcmp(ctype, "15693 v5") == 0);
        if (is_v5 == false) {
            PrintAndLogEx(WARNING, "loadFileJSONex: loading deprecated 15693 v4 format");
        }

        if (maxdatalen < sizeof(iso15_tag_t)) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, need %zu for an iso15_tag_t"
                          , maxdatalen
                          , sizeof(iso15_tag_t)
                         );
            retval = PM3_EMALLOC;
            goto out;
        }

        iso15_tag_t *tag = (iso15_tag_t *)udata.bytes;

        // pagesCount is the only field the two revisions disagree on: one byte
        // in v4, two in v5, little endian. The width belongs to the format, so
        // it is taken from the FileType and a value of the wrong width is an
        // error, not something to accommodate. Read into a scratch buffer and
        // assemble, so a v4 file cannot leave the high byte of a uint16_t
        // member holding whatever the caller's buffer had in it.
        uint8_t pagescount[2] = {0};

        const struct {
            const char *path;
            uint8_t *dst;
            size_t len;
            bool required;
        } hdr[] = {
            { "$.Card.uid",          tag->uid,                          sizeof(tag->uid), true  },
            { "$.Card.dsfid",        &tag->dsfid,                       1,                false },
            { "$.Card.dsfidlock", (uint8_t *) &tag->dsfidLock,        1,                false },
            { "$.Card.afi",          &tag->afi,                         1,                false },
            { "$.Card.afilock", (uint8_t *) &tag->afiLock,          1,                false },
            { "$.Card.bytesperpage", &tag->bytesPerPage,                1,                true  },
            { "$.Card.pagescount",   pagescount,                        is_v5 ? 2 : 1,    true  },
        };

        for (size_t n = 0; n < ARRAYLEN(hdr); n++) {
            retval = json15_load_field(root, hdr[n].path, hdr[n].dst, hdr[n].len, datalen, hdr[n].required);
            if (retval != PM3_SUCCESS) {
                goto out;
            }
        }

        tag->pagesCount = pagescount[0] | (pagescount[1] << 8);

        if ((tag->pagesCount > ISO15693_TAG_MAX_PAGES) ||
                ((tag->pagesCount * tag->bytesPerPage) > ISO15693_TAG_MAX_SIZE) ||
                (tag->pagesCount == 0) ||
                (tag->bytesPerPage == 0)) {
            PrintAndLogEx(ERR, "loadFileJSONex: pagesCount=%u ( %04x )  bytesPerPage=%u ( %04x ) -- invalid tag memory layout"
                          , tag->pagesCount
                          , tag->pagesCount
                          , tag->bytesPerPage
                          , tag->bytesPerPage
                         );
            retval = PM3_EMALLOC;
            goto out;
        }

        const struct {
            const char *path;
            uint8_t *dst;
            size_t len;
        } rest[] = {
            { "$.Card.ic",            &tag->ic,                   1                          },
            { "$.Card.locks",         tag->locks,                 tag->pagesCount            },
            { "$.Card.random",        tag->random,                sizeof(tag->random)        },
            { "$.Card.privacypasswd", tag->privacyPasswd,         sizeof(tag->privacyPasswd) },
            { "$.Card.state", (uint8_t *) &tag->state,     1                          },
        };

        for (size_t n = 0; n < ARRAYLEN(rest); n++) {
            retval = json15_load_field(root, rest[n].path, rest[n].dst, rest[n].len, datalen, false);
            if (retval != PM3_SUCCESS) {
                goto out;
            }
        }

        size_t sptr = 0;
        for (uint16_t i = 0; i < tag->pagesCount ; i++) {

            if (((i + 1) * tag->bytesPerPage) > ISO15693_TAG_MAX_SIZE) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen"
                              , maxdatalen
                              , maxdatalen
                              , i
                              , i
                              , sptr
                              , sptr
                             );

                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &tag->data[sptr], tag->bytesPerPage, &len);
            if (load_file_sanity(ctype, tag->bytesPerPage, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sizeof(iso15_tag_t);
        goto out;
    }

    if (!strcmp(ctype, "legic v2")) {
        size_t sptr = 0;
        for (int i = 0; i < 64; i++) {
            if (sptr + 16 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 16, &len);
            if (load_file_sanity(ctype, 16, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    // depricated
    if (!strcmp(ctype, "legic")) {
        JsonLoadBufAsHex(root, "$.raw", udata.bytes, maxdatalen, datalen);
        goto out;
    }

    if (!strcmp(ctype, "topaz")) {

        // the reader fills a topaz_tag_t
        if (maxdatalen < sizeof(topaz_tag_t)) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, a topaz dump takes %zu -- exceeded maxdatalen", maxdatalen, sizeof(topaz_tag_t));
            retval = PM3_EMALLOC;
            goto out;
        }

        topaz_tag_t *tag = udata.topaz;
        memset(tag, 0, sizeof(topaz_tag_t));

        JsonLoadBufAsHex(root, "$.Card.UID", tag->uid, sizeof(tag->uid), &len);

        // H0R1 is the key the writer uses
        JsonLoadBufAsHex(root, "$.Card.H0R1", tag->HR01, sizeof(tag->HR01), &len);
        if (len != sizeof(tag->HR01)) {
            PrintAndLogEx(ERR, "loadFileJSONex: `" _YELLOW_("$.Card.H0R1") "` is missing");
            retval = PM3_EFILE;
            goto out;
        }

        uint8_t size[2] = {0};
        JsonLoadBufAsHex(root, "$.Card.Size", size, sizeof(size), &len);
        tag->size = (len == sizeof(size)) ? MemLeToUint2byte(size) : 0;

        // the json of a dynamic memory tag written from its memory, as if it were
        // a topaz_tag_t, came out shifted and has the size of no Topaz memory
        if ((tag->size < TOPAZ_STATIC_MEMORY) || (tag->size % TOPAZ_BLOCK_SIZE)) {
            PrintAndLogEx(ERR, "loadFileJSONex: `" _YELLOW_("$.Card.Size") "` is %u, not the size of a Topaz memory", tag->size);
            PrintAndLogEx(HINT, "Hint: such a json of a dynamic memory tag is unusable, use its .bin");
            retval = PM3_EFILE;
            goto out;
        }

        // the dynamic memory, block 0x0F and up, follows the topaz_tag_t
        size_t dynlen = tag->size - TOPAZ_STATIC_MEMORY;
        if (maxdatalen < sizeof(topaz_tag_t) + dynlen) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, a topaz dump takes %zu -- exceeded maxdatalen", maxdatalen, sizeof(topaz_tag_t) + dynlen);
            retval = PM3_EMALLOC;
            goto out;
        }
        uint8_t *dynamic = udata.bytes + sizeof(topaz_tag_t);

        size_t sptr = 0;
        for (int i = 0; i < (tag->size / TOPAZ_BLOCK_SIZE); i++) {

            uint8_t *block;
            if (i < (TOPAZ_STATIC_MEMORY / TOPAZ_BLOCK_SIZE)) {
                block = &tag->data_blocks[i][0];
            } else {
                block = &dynamic[(i * TOPAZ_BLOCK_SIZE) - TOPAZ_STATIC_MEMORY];
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, block, TOPAZ_BLOCK_SIZE, &len);
            if (load_file_sanity(ctype, TOPAZ_BLOCK_SIZE, i, len) == false) {
                break;
            }

            sptr += len;
        }

        if (sptr != tag->size) {
            PrintAndLogEx(ERR, "loadFileJSONex: %zu bytes of blocks, `" _YELLOW_("$.Card.Size") "` says %u", sptr, tag->size);
            retval = PM3_EFILE;
            goto out;
        }

        // the topaz_tag_t, then the dynamic memory
        *datalen = sizeof(topaz_tag_t) + dynlen;
        goto out;
    }

    if (!strcmp(ctype, "mfpkeys")) {

        JsonLoadBufAsHex(root, "$.Card.UID", udata.bytes, 7, datalen);
        JsonLoadBufAsHex(root, "$.Card.SAK", udata.bytes + 10, 1, datalen);
        JsonLoadBufAsHex(root, "$.Card.ATQA", udata.bytes + 11, 2, datalen);
        uint8_t atslen = udata.bytes[13];
        if (atslen > 0) {
            JsonLoadBufAsHex(root, "$.Card.ATS", udata.bytes + 14, atslen, datalen);
        }

        size_t sptr = (14 + atslen);

        // memcpy(vdata, udata.bytes + (14 + atslen), 2 * 64 * 17);
        for (int i = 0; i < 64; i++) {

            if ((sptr + (AES_KEY_LEN * 2)) > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                break;
            }

            size_t offset = (14 + atslen) + (i * 2 * AES_KEY_LEN);

            snprintf(blocks, sizeof(blocks), "$.SectorKeys.%d.KeyA", i);
            JsonLoadBufAsHex(root, blocks, udata.bytes + offset, AES_KEY_LEN, datalen);

            snprintf(blocks, sizeof(blocks), "$.SectorKeys.%d.KeyB", i);
            JsonLoadBufAsHex(root, blocks, udata.bytes + offset + AES_KEY_LEN, AES_KEY_LEN, datalen);

            sptr += (2 * AES_KEY_LEN);
        }
        *datalen += sptr;
        goto out;
    }

    if (!strcmp(ctype, "mfdes")) {
        JsonLoadBufAsHex(root, "$.Card.UID", udata.bytes, 7, datalen);
        JsonLoadBufAsHex(root, "$.Card.SAK", udata.bytes + 10, 1, datalen);
        JsonLoadBufAsHex(root, "$.Card.ATQA", udata.bytes + 11, 2, datalen);
        uint8_t atslen = udata.bytes[13];
        if (atslen > 0) {
            JsonLoadBufAsHex(root, "$.Card.ATS", udata.bytes + 14, atslen, datalen);
        }

//        size_t sptr = (14 + atslen);
//         uint8_t dvdata[4][0xE][24 + 1] = {{{0}}};

        /*
        for (int i = 0; i < (int)datalen; i++) {
            char path[PATH_MAX_LENGTH] = {0};

            if (dvdata[0][i][0]) {
                snprintf(path, sizeof(path), "$.DES.%d.Key", i);
                JsonSaveBufAsHexCompact(root, path, &dvdata[0][i][1], DES_KEY_LEN);
            }

            if (dvdata[1][i][0]) {
                snprintf(path, sizeof(path), "$.3DES.%d.Key", i);
                JsonSaveBufAsHexCompact(root, path, &dvdata[1][i][1], T2DES_KEY_LEN);
            }
            if (dvdata[2][i][0]) {
                snprintf(path, sizeof(path), "$.AES.%d.Key", i);
                JsonSaveBufAsHexCompact(root, path, &dvdata[2][i][1], AES_KEY_LEN);
            }
            if (dvdata[3][i][0]) {
                snprintf(path, sizeof(path), "$.K3KDES.%d.Key", i);
                JsonSaveBufAsHexCompact(root, path, &dvdata[3][i][1], T3DES_KEY_LEN);
            }
        }
        */
//        memcpy(&data[14 + atslen], dvdata, 4 * 0xE * (24 + 1));

        goto out;
    }

    if (!strcmp(ctype, "mfdes v1")) {

        if (maxdatalen < sizeof(desfire_dump_t)) {
            PrintAndLogEx(ERR, "loadFileJSONex: buffer too small for a DESFire card image. %zu < %zu", maxdatalen, sizeof(desfire_dump_t));
            retval = PM3_EMALLOC;
            goto out;
        }

        desfire_dump_t *dump = udata.mfdesdump;
        memset(dump, 0, sizeof(desfire_dump_t));

        len = 0;
        JsonLoadBufAsHex(root, "$.Card.UID", dump->card_info.uid, sizeof(dump->card_info.uid), &len);
        dump->card_info.uidlen = len;

        JsonLoadBufAsHex(root, "$.Card.ATQA", dump->card_info.atqa, sizeof(dump->card_info.atqa), &len);
        JsonLoadBufAsHex(root, "$.Card.SAK", &dump->card_info.sak, 1, &len);

        len = 0;
        JsonLoadBufAsHex(root, "$.Card.ATS", dump->card_info.ats, sizeof(dump->card_info.ats), &len);
        dump->card_info.ats_len = len;

        len = 0;
        JsonLoadBufAsHex(root, "$.Card.VersionHW", dump->versionhw, sizeof(dump->versionhw), &len);
        dump->versionhwlen = len;

        len = 0;
        JsonLoadBufAsHex(root, "$.Card.VersionSW", dump->versionsw, sizeof(dump->versionsw), &len);
        dump->versionswlen = len;

        len = 0;
        JsonLoadBufAsHex(root, "$.Card.VersionProd", dump->versionprod, sizeof(dump->versionprod), &len);
        dump->versionprodlen = len;

        len = 0;
        JsonLoadBufAsHex(root, "$.Card.Signature", dump->signature, sizeof(dump->signature), &len);
        dump->signaturelen = len;

        json_t *jfree = json_path_get(root, "$.Card.FreeMem");
        if (json_is_integer(jfree)) {
            dump->freemem = json_integer_value(jfree);
            dump->freemem_ok = true;
        }

        json_t *jrefused = json_path_get(root, "$.Card.AppListRefused");
        dump->applist_refused = json_is_true(jrefused);

        dump->picc.aid = 0x000000;

        json_t *apps = json_object_get(root, "Applications");
        if (json_is_object(apps) == false) {
            *datalen = sizeof(desfire_dump_t);
            goto out;
        }

        const char *aidstr = NULL;
        json_t *japp = NULL;

        json_object_foreach(apps, aidstr, japp) {

            // AID 000000 is the PICC level, it is not one of the applications
            uint32_t aid = strtoul(aidstr, NULL, 16) & 0xFFFFFF;
            desfire_dump_app_t *app = NULL;

            if (aid == 0x000000) {
                app = &dump->picc;
            } else {
                if (dump->appcount >= DESFIRE_MAX_APP_COUNT) {
                    PrintAndLogEx(WARNING, "loadFileJSONex: more than %d applications in file, ignoring the rest", DESFIRE_MAX_APP_COUNT);
                    break;
                }
                app = &dump->app[dump->appcount];
                dump->appcount++;
            }

            if (desfire_json_load_app(japp, aidstr, app) != PM3_SUCCESS) {
                retval = PM3_EMALLOC;
                goto out;
            }
        }

        *datalen = sizeof(desfire_dump_t);
        goto out;
    }

    if (!strcmp(ctype, "mfdes v2")) {

        if (maxdatalen < sizeof(desfire_keys_dump_t)) {
            PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu, need %zu for a mfdes v2 dump", maxdatalen, sizeof(desfire_keys_dump_t));
            retval = PM3_EMALLOC;
            goto out;
        }

        JsonLoadBufAsHex(root, "$.Card.UID", udata.mfdes->card_info.uid, sizeof(udata.mfdes->card_info.uid), &len);
        udata.mfdes->card_info.uidlen = len;
        JsonLoadBufAsHex(root, "$.Card.SAK", &udata.mfdes->card_info.sak, 1, &len);
        JsonLoadBufAsHex(root, "$.Card.ATQA", udata.mfdes->card_info.atqa, 2, &len);
        JsonLoadBufAsHex(root, "$.Card.ATS", udata.mfdes->card_info.ats, sizeof(udata.mfdes->card_info.ats), &len);
        udata.mfdes->card_info.ats_len = len;

        // key lengths indexed by DesfireCryptoAlgorithm
        static const char *algo_name[DESFIRE_MAX_ALGO_COUNT] = {"DES", "2TDEA", "3TDEA", "AES"};
        static const uint8_t algo_keylen[DESFIRE_MAX_ALGO_COUNT] = {
            DES_KEY_LEN, T2DES_KEY_LEN, T3DES_KEY_LEN, AES_KEY_LEN
        };

        json_t *apps = json_object_get(root, "Applications");
        if (json_is_object(apps)) {

            const char *aidstr = NULL;
            json_t *value = NULL;

            json_object_foreach(apps, aidstr, value) {

                if (udata.mfdes->appcount >= DESFIRE_MAX_APP_COUNT) {
                    PrintAndLogEx(WARNING, "loadFileJSONex: more than %d applications in file, ignoring the rest", DESFIRE_MAX_APP_COUNT);
                    break;
                }

                desfire_app_keys_t *app = &udata.mfdes->app[udata.mfdes->appcount];
                app->aid = strtoul(aidstr, NULL, 16) & 0xFFFFFF;

                for (uint8_t algo = 0; algo < DESFIRE_MAX_ALGO_COUNT; algo++) {

                    for (uint8_t keyno = 0; keyno < DESFIRE_MAX_KEY_COUNT; keyno++) {

                        snprintf(blocks, sizeof(blocks), "$.%s.%u.Key", algo_name[algo], keyno);

                        len = 0;
                        JsonLoadBufAsHex(value, blocks, &app->keys[algo][keyno][1], algo_keylen[algo], &len);
                        if (len == algo_keylen[algo]) {
                            app->keys[algo][keyno][0] = 0x01;
                        }
                    }
                }

                udata.mfdes->appcount++;
            }
        }

        *datalen = sizeof(desfire_keys_dump_t);
        goto out;
    }

    if (!strcmp(ctype, "14b v2")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 4); i++) {
            if (sptr + 4 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 4, &len);
            if (load_file_sanity(ctype, 4, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "14b ct")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 2); i++) {
            if (sptr + 2 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 2, &len);
            if (load_file_sanity(ctype, 2, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "lto")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 32); i++) {
            if (sptr + 32 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 32, &len);
            if (load_file_sanity(ctype, 32, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "cryptorf")) {
        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 8); i++) {
            if (sptr + 8 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 8, &len);
            if (load_file_sanity(ctype, 8, i, len) == false) {
                break;
            }
            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    if (!strcmp(ctype, "ndef")) {

        /*
        // when we will read and return extra values from NDEF json
        json_error_t up_error = {0};
        int i1 = 0;
        size_t ndefsize = 0;
        if (json_unpack_ex(root, &up_error, 0, "{s:i}", "Ndef.Size", &i1) == 0) {
            ndefsize = i1;
        }
        */

        size_t sptr = 0;
        for (int i = 0; i < (maxdatalen / 16); i++) {
            if (sptr + 16 > maxdatalen) {
                PrintAndLogEx(ERR, "loadFileJSONex: maxdatalen=%zu ( %04zx )   block ( i )=%4d ( %04x )   sptr=%zu ( %04zx ) -- exceeded maxdatalen", maxdatalen, maxdatalen, i, i, sptr, sptr);
                retval = PM3_EMALLOC;
                goto out;
            }

            snprintf(blocks, sizeof(blocks), "$.blocks.%d", i);
            JsonLoadBufAsHex(root, blocks, &udata.bytes[sptr], 16, &len);
            if (load_file_sanity(ctype, 16, i, len) == false) {
                break;
            }

            sptr += len;
        }

        *datalen = sptr;
        goto out;
    }

    // Nothing above claimed this file. Falling through to `out` used to return
    // PM3_SUCCESS with datalen 0, which reads to the caller as "loaded, empty".
    PrintAndLogEx(ERR, "loadFileJSONex: unsupported FileType `" _YELLOW_("%s") "`", ctype);
    PrintAndLogEx(HINT, "Hint: File may have been written by a newer client version");
    retval = PM3_EFILE;

out:
    if (callback != NULL) {
        (*callback)(root);
    }

    json_decref(root);
    return retval;
}

int loadFileJSONroot(const char *preferredName, void **proot, bool verbose) {
    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, ".json", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);

    int retval = PM3_SUCCESS;
    if (root == NULL) {
        PrintAndLogEx(ERR, "ERROR: json " _YELLOW_("%s") " error on line %d: %s", preferredName, error.line, error.text);
        retval = PM3_ESOFT;
    } else if (json_is_object(root) == false) {
        PrintAndLogEx(ERR, "ERROR: Invalid json " _YELLOW_("%s") " format. root must be an object.", preferredName);
        retval = PM3_ESOFT;
    }

    if (retval == PM3_ESOFT) {
        json_decref(root);
    } else {
        if (verbose) {
            PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%s"), path);
        }
        *proot = root;
    }

    free(path);

    return retval;
}

int loadFileJSONrootArray(const char *preferredName, void **proot, bool verbose) {
    json_t **root = (json_t **)proot;
    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, ".json", true);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    int retval = PM3_SUCCESS;
    json_error_t error;

    *root = json_load_file(path, 0, &error);
    if (!*root) {
        PrintAndLogEx(ERR, "json ( %s ) error on line %d: %s", path, error.line, error.text);
        retval = PM3_ESOFT;
        goto out;
    }

    if (!json_is_array(*root)) {
        PrintAndLogEx(ERR, "Invalid json ( %s ) format. root must be an array.", path);
        json_decref(*root);
        *root = NULL;
        retval = PM3_ESOFT;
        goto out;
    }

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Loaded file `" _YELLOW_("%s") "` " _GREEN_("%zu") " records ( " _GREEN_("ok") " )"
                      , path
                      , json_array_size(*root)
                     );
    }

out:
    free(path);
    return retval;
}

// iceman:  todo - move all unsafe functions like this from client source.
int loadFileDICTIONARY(const char *preferredName, void *data, size_t *datalen, uint8_t keylen, uint32_t *keycnt) {
    // t5577 == 4 bytes
    // mifare == 6 bytes
    // mf plus == 16 bytes
    // mf desfire == 3des3k 24 bytes
    // iclass == 8 bytes
    // default to 6 bytes.
    if (keylen != 4 && keylen != 6 && keylen != 8 && keylen != 16 && keylen != 24) {
        keylen = 6;
    }

    return loadFileDICTIONARYEx(preferredName, data, 0, datalen, keylen, keycnt, 0, NULL, true);
}

// this function handles exceptional large dictionaries,
// using start position and end position parameters.
int loadFileDICTIONARYEx(const char *preferredName, void *data, size_t maxdatalen, size_t *datalen, uint8_t keylen, uint32_t *keycnt,
                         size_t startFilePosition, size_t *endFilePosition, bool verbose) {

    if (data == NULL) {
        return PM3_EINVARG;
    }

    if (endFilePosition) {
        *endFilePosition = 0;
    }

    char *path;
    if (searchFile(&path, DICTIONARIES_SUBDIR, preferredName, ".dic", false) != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    // double up since its chars
    keylen <<= 1;

    char line[255];
    uint32_t vkeycnt = 0;
    size_t counter = 0;
    int retval = PM3_SUCCESS;

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }

    if (startFilePosition) {
        if (fseek(f, startFilePosition, SEEK_SET) < 0) {
            fclose(f);
            free(path);
            return PM3_EFILE;
        }
    }

    uint8_t *udata = (uint8_t *)data;

    // read file
    while (!feof(f)) {

        long filepos = ftell(f);

        if (!fgets(line, sizeof(line), f)) {
            if (endFilePosition) {
                *endFilePosition = 0;
            }
            break;
        }

        // smaller keys than expected is skipped
        if (strlen(line) < keylen) {
            continue;
        }

        // a longer run of hex than asked for is a key of a different size, not
        // this key with something appended.  A comment or trailing whitespace
        // after the key is still fine
        if (isxdigit((unsigned char)line[keylen])) {
            continue;
        }

        // add null terminator
        line[keylen] = 0;

        // The line start with # is comment, skip
        if (line[0] == '#') {
            continue;
        }

        if (!CheckStringIsHEXValue(line)) {
            continue;
        }

        // cant store more data
        if (maxdatalen && (counter + (keylen >> 1) > maxdatalen)) {
            retval = 1;
            if (endFilePosition) {
                *endFilePosition = filepos;
            }
            break;
        }

        if (hex_to_bytes(line, udata + counter, keylen >> 1) != (keylen >> 1)) {
            continue;
        }

        vkeycnt++;
        memset(line, 0, sizeof(line));
        counter += (keylen >> 1);
    }

    fclose(f);

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Loaded " _GREEN_("%2d") " keys from dictionary file `" _YELLOW_("%s") "`", vkeycnt, path);
    }

    if (datalen) {
        *datalen = counter;
    }

    if (keycnt) {
        *keycnt = vkeycnt;
    }

    free(path);
    return retval;
}


int loadFileDICTIONARY_safe(const char *preferredName, void **pdata, uint8_t keylen, uint32_t *keycnt) {
    return loadFileDICTIONARY_safe_ex(preferredName, ".dic", pdata, keylen, keycnt, true);
}

int loadFileDICTIONARY_safe_ex(const char *preferredName, const char *suffix, void **pdata, uint8_t keylen, uint32_t *keycnt, bool verbose) {

    int retval = PM3_SUCCESS;

    char *path;
    if (searchFile(&path, DICTIONARIES_SUBDIR, preferredName, suffix, false) != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    // t5577 == 4bytes
    // mifare == 6 bytes
    // mf plus == 16 bytes
    // mf desfire == 3des3k 24 bytes
    // iclass == 8 bytes
    // default to 6 bytes.
    if (keylen != 4 && keylen != 5 && keylen != 6 && keylen != 8 && keylen != 12 && keylen != 16 && keylen != 24) {
        keylen = 6;
    }

    size_t block_size = 1000 * keylen;

    // double up since its chars
    keylen <<= 1;

    char line[255];

    // allocate some space for the dictionary
    *pdata = calloc(block_size, sizeof(uint8_t));
    if (*pdata == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(path);
        return PM3_EFILE;
    }
    size_t mem_size = block_size;

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(*pdata);
        *pdata = NULL;
        retval = PM3_EFILE;
        goto out;
    }

    // read file
    while (fgets(line, sizeof(line), f)) {

        // check if we have enough space (if not allocate more)
        if ((*keycnt * (keylen >> 1)) >= mem_size) {

            mem_size += block_size;

            uint8_t *tmp = (uint8_t *)realloc(*pdata, mem_size);
            if (tmp == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                free(*pdata);
                *pdata = NULL;
                retval = PM3_EFILE;
                fclose(f);
                goto out;
            }

            *pdata = tmp;
            memset((uint8_t *)*pdata + (mem_size - block_size), 0, block_size);
        }

        // The line start with # is comment, skip
        if (line[0] == '#') {
            continue;
        }

        // remove newline/linefeed
        str_cleanrn(line, strlen(line));
        str_trim(line);

        // smaller keys than expected is skipped
        if (strlen(line) < keylen) {
            continue;
        }

        char *pos = strstr(line, "#");
        if (pos) {
            // we found a inline comment,  add a null terminator, until we hit hexadecimal char
            while (isxdigit(pos[0]) == 0) {
                pos[0] = 0x00;
                --pos;
            }
        }

        // larger keys than expected is skipped
        if (strlen(line) > keylen) {
            PrintAndLogEx(INFO, "too long line (%zu) ... %s", strlen(line), line);
            continue;
        }

        if (CheckStringIsHEXValue(line) == false) {
            continue;
        }

        int ret = hex_to_bytes(line, (uint8_t *)*pdata + (*keycnt * (keylen >> 1)),  keylen >> 1);
        if (ret != (keylen >> 1)) {
            PrintAndLogEx(INFO, "hex to bytes wrong  %i", ret);
            continue;
        }

        (*keycnt)++;

        memset(line, 0, sizeof(line));
    }
    fclose(f);

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Loaded " _GREEN_("%d") " keys from dictionary file `" _YELLOW_("%s") "`", *keycnt, path);
    }

out:
    free(path);
    return retval;
}

int loadFileBinaryKey(const char *preferredName, const char *suffix, void **keya, void **keyb, size_t *alen, size_t *blen, bool verbose) {

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, suffix, false);
    if (res != PM3_SUCCESS) {
        return PM3_ENOFILE;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }

    // get filesize in order to malloc memory
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0) {
        PrintAndLogEx(FAILED, "error, when getting filesize");
        fclose(f);
        free(path);
        return PM3_EFILE;
    }

    // Half is KEY A,  half is KEY B
    fsize /= 2;

    *keya = calloc(fsize, sizeof(uint8_t));
    if (*keya == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        fclose(f);
        free(path);
        return PM3_EMALLOC;
    }

    *alen = fread(*keya, 1, fsize, f);

    *keyb = calloc(fsize, sizeof(uint8_t));
    if (*keyb == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        fclose(f);
        free(*keya);
        free(path);
        return PM3_EMALLOC;
    }

    *blen = fread(*keyb, 1, fsize, f);
    fclose(f);

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Loaded binary key file `" _YELLOW_("%s") "`", path);
    }
    free(path);
    return PM3_SUCCESS;
}

mfu_df_e detect_mfu_dump_format(uint8_t **dump, bool verbose) {

    mfu_df_e retval = MFU_DF_UNKNOWN;
    uint8_t bcc0, bcc1;
    uint8_t ct = 0x88;

    // detect new
    mfu_dump_t *new = (mfu_dump_t *)*dump;
    bcc0 = ct ^ new->data[0] ^ new->data[1] ^ new->data[2];
    bcc1 = new->data[4] ^ new->data[5] ^ new->data[6] ^ new->data[7];
    if (bcc0 == new->data[3] && bcc1 == new->data[8]) {
        retval = MFU_DF_NEWBIN;
    }

    // Memory layout is different for NTAG I2C 1K/2K plus
    // Sak 00, atqa 44 00
    if (0 ==  new->data[7] &&  0x44 == new->data[8] &&  0x00 == new->data[9]) {
        retval = MFU_DF_NEWBIN;
    }

    // detect old
    if (retval == MFU_DF_UNKNOWN) {
        old_mfu_dump_t *old = (old_mfu_dump_t *)*dump;
        bcc0 = ct ^ old->data[0] ^ old->data[1] ^ old->data[2];
        bcc1 = old->data[4] ^ old->data[5] ^ old->data[6] ^ old->data[7];
        if (bcc0 == old->data[3] && bcc1 == old->data[8]) {
            retval = MFU_DF_OLDBIN;
        }
    }

    // detect plain
    if (retval == MFU_DF_UNKNOWN) {
        const uint8_t *plain = *dump;
        bcc0 = ct ^ plain[0] ^ plain[1] ^ plain[2];
        bcc1 = plain[4] ^ plain[5] ^ plain[6] ^ plain[7];
        if ((bcc0 == plain[3]) && (bcc1 == plain[8])) {
            retval = MFU_DF_PLAINBIN;
        }
    }

    if (verbose) {
        switch (retval) {
            case MFU_DF_NEWBIN:
                PrintAndLogEx(INFO, "Detected " _GREEN_("new") " mfu dump format");
                break;
            case MFU_DF_OLDBIN:
                PrintAndLogEx(INFO, "Detected " _GREEN_("old") " mfu dump format");
                break;
            case MFU_DF_PLAINBIN:
                PrintAndLogEx(INFO, "Detected " _GREEN_("plain") " mfu dump format");
                break;
            case MFU_DF_UNKNOWN:
                PrintAndLogEx(WARNING, "Failed to detected mfu dump format");
                break;
        }
    }
    return retval;
}

int detect_nfc_dump_format(const char *preferredName, nfc_df_e *dump_type, bool verbose) {

    *dump_type = NFC_DF_UNKNOWN;

    char *path;
    int res = searchFile(&path, RESOURCES_SUBDIR, preferredName, "", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }
    free(path);

    char line[256];
    memset(line, 0, sizeof(line));

    while (!feof(f)) {

        memset(line, 0, sizeof(line));

        if (fgets(line, sizeof(line), f) == NULL) {
            if (feof(f)) {
                break;
            }

            fclose(f);
            PrintAndLogEx(FAILED, "file reading error");
            return PM3_EFILE;
        }

        str_cleanrn(line, sizeof(line));
        str_lower(line);

        // older Flipper files name the exact chip, the current format writes
        // the family name instead
        if (str_startswith(line, "device type: ntag") ||
                str_startswith(line, "device type: mifare ultralight")) {
            *dump_type = NFC_DF_MFU;
            break;
        }
        if (str_startswith(line, "device type: mifare classic")) {
            *dump_type = NFC_DF_MFC;
            break;
        }
        if (str_startswith(line, "device type: mifare desfire")) {
            *dump_type = NFC_DF_MFDES;
            break;
        }
        if (str_startswith(line, "device type: iso14443-3a")) {
            *dump_type = NFC_DF_14_3A;
            break;
        }
        if (str_startswith(line, "device type: iso14443-3b")) {
            *dump_type = NFC_DF_14_3B;
            break;
        }
        if (str_startswith(line, "device type: iso14443-4a")) {
            *dump_type = NFC_DF_14_4A;
            break;
        }
        if (str_startswith(line, "device type: iso15693")) {
            *dump_type = NFC_DF_15;
            break;
        }
        if (str_startswith(line, "filetype: flipper picopass device")) {
            *dump_type = NFC_DF_PICOPASS;
            break;
        }

    }
    fclose(f);

    if (verbose) {

        switch (*dump_type) {
            case NFC_DF_MFU:
                PrintAndLogEx(INFO, "Detected MIFARE Ultralight / NTAG based dump format");
                break;
            case NFC_DF_MFC:
                PrintAndLogEx(INFO, "Detected MIFARE Classic based dump format");
                break;
            case NFC_DF_MFDES:
                PrintAndLogEx(INFO, "Detected MIFARE DESFire based dump format");
                break;
            case NFC_DF_14_3A:
                PrintAndLogEx(INFO, "Detected ISO14443-3A based dump format. No data available");
                break;
            case NFC_DF_14_3B:
                PrintAndLogEx(INFO, "Detected ISO14443-3B based dump format. No data available");
                break;
            case NFC_DF_14_4A:
                PrintAndLogEx(INFO, "Detected ISO14443-4A based dump format. No data available");
                break;
            case NFC_DF_PICOPASS:
                PrintAndLogEx(INFO, "Detected PICOPASS based dump format");
                break;
            case NFC_DF_15:
                PrintAndLogEx(INFO, "Detected ISO15693 based dump format");
                break;
            case NFC_DF_UNKNOWN:
                PrintAndLogEx(WARNING, "Failed to detected dump format");
                break;
        }
    }
    return PM3_SUCCESS;
}

static int convert_plain_mfu_dump(uint8_t **dump, size_t *dumplen, bool verbose) {

    mfu_dump_t *mfu = (mfu_dump_t *) calloc(sizeof(mfu_dump_t), sizeof(uint8_t));
    if (mfu == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    memcpy(mfu->data, *dump, *dumplen);

    mfu->pages = *dumplen / 4 - 1;

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Plain mfu dump format was converted to " _GREEN_("%d") " blocks", mfu->pages + 1);
    }

    free(*dump);
    *dump = (uint8_t *)mfu;
    *dumplen += MFU_DUMP_PREFIX_LENGTH ;
    return PM3_SUCCESS;
}

static int convert_old_mfu_dump(uint8_t **dump, size_t *dumplen, bool verbose) {
    /*  For reference
    typedef struct {
        uint8_t version[8];
        uint8_t tbo[2];
        uint8_t tearing[3];
        uint8_t pack[2];
        uint8_t tbo1[1];
        uint8_t signature[32];
        uint8_t data[1024];
    } PACKED old_mfu_dump_t;
    */

    // convert old format
    old_mfu_dump_t *old_mfu_dump = (old_mfu_dump_t *)*dump;

    size_t old_data_len = *dumplen - OLD_MFU_DUMP_PREFIX_LENGTH;
    size_t new_dump_len = old_data_len + MFU_DUMP_PREFIX_LENGTH;

    mfu_dump_t *mfu_dump = (mfu_dump_t *) calloc(sizeof(mfu_dump_t), sizeof(uint8_t));
    if (mfu_dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    memcpy(mfu_dump->version, old_mfu_dump->version, sizeof(mfu_dump->version));
    memcpy(mfu_dump->tbo, old_mfu_dump->tbo, sizeof(mfu_dump->tbo));
    memcpy(mfu_dump->signature, old_mfu_dump->signature, sizeof(mfu_dump->signature));

    mfu_dump->tbo1[0] = old_mfu_dump->tbo1[0];

    for (int i = 0; i < 3; i++) {
        mfu_dump->counter_tearing[i][3] = old_mfu_dump->tearing[i];
    }

    memcpy(mfu_dump->data, old_mfu_dump->data, sizeof(mfu_dump->data));
    mfu_dump->pages = old_data_len / 4 - 1;

    // Add PACK to last block of memory.
    memcpy(mfu_dump->data + (mfu_dump->pages * 4 + MFU_DUMP_PREFIX_LENGTH), old_mfu_dump->pack, 2);

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Old mfu dump format was converted to " _GREEN_("%d") " blocks", mfu_dump->pages + 1);
    }

    free(*dump);
    *dump = (uint8_t *)mfu_dump;
    *dumplen = new_dump_len;
    return PM3_SUCCESS;
}

int convert_mfu_dump_format(uint8_t **dump, size_t *dumplen, bool verbose) {

    if (!dump || !dumplen || *dumplen < OLD_MFU_DUMP_PREFIX_LENGTH) {
        return PM3_EINVARG;
    }

    mfu_df_e res = detect_mfu_dump_format(dump, verbose);

    switch (res) {
        case MFU_DF_NEWBIN:
            return PM3_SUCCESS;
        case MFU_DF_OLDBIN:
            return convert_old_mfu_dump(dump, dumplen, verbose);
        case MFU_DF_PLAINBIN:
            return convert_plain_mfu_dump(dump, dumplen, verbose);
        case MFU_DF_UNKNOWN:
        default:
            return PM3_ESOFT;
    }
}

// Every iso15_tag_t revision carries the same fields in the same order and
// differs only in the width of pagesCount and the length of locks[]. A .bin has
// no version field, so its length is its version -- and a conversion is a matter
// of reading the fields at the right offsets, not one struct type per revision.
//
//    bytes   pagesCount   locks[]   note
//    2139    u8           0x40
//    2235    u8           0xA0      ISO15_V4_DUMP_LENGTH, iso15_tag_v4_t
//    2236    u16          0xA0      pagesCount widened first
//    2331    u16          0xFF      then locks[], briefly to 0xFF
//    2332    u16          0x100     ISO15_V5_DUMP_LENGTH, the current struct
//
// The two lengths that have a struct to compare against are asserted below, so a
// future edit to iso15_tag_t cannot drift away from this table unnoticed.
_Static_assert(sizeof(iso15_tag_t) == ISO15_V5_DUMP_LENGTH, "iso15_tag_t is not ISO15_V5_DUMP_LENGTH bytes");
_Static_assert(sizeof(iso15_tag_v4_t) == ISO15_V4_DUMP_LENGTH, "iso15_tag_v4_t is not ISO15_V4_DUMP_LENGTH bytes");

static const struct {
    size_t len;
    uint8_t pagescount_sz;
    uint16_t locks_sz;
} g_iso15_layouts[] = {
    { 2139,                 1, 0x40  },
    { ISO15_V4_DUMP_LENGTH, 1, 0xA0  },
    { 2236,                 2, 0xA0  },
    { 2331,                 2, 0xFF  },
    { ISO15_V5_DUMP_LENGTH, 2, 0x100 },
};

// Upgrades a raw iso15_tag_t dump to the current struct revision. A dump that
// already is the current revision passes through untouched, so this is safe to
// call on any buffer that came out of pm3_load_dump().
int convert_15_dump_format(uint8_t **dump, size_t *dumplen, bool verbose) {

    if ((dump == NULL) || (*dump == NULL) || (dumplen == NULL)) {
        return PM3_EINVARG;
    }

    if (*dumplen == ISO15_V5_DUMP_LENGTH) {
        return PM3_SUCCESS;
    }

    size_t n = 0;
    for (; n < ARRAYLEN(g_iso15_layouts); n++) {
        if (g_iso15_layouts[n].len == *dumplen) {
            break;
        }
    }

    if (n == ARRAYLEN(g_iso15_layouts)) {
        PrintAndLogEx(FAILED, "Unsupported ISO15693 dump length ( %zu bytes )", *dumplen);
        PrintAndLogEx(HINT, "Hint: Known lengths are 2139, %d, 2236, 2331 and %d bytes"
                      , ISO15_V4_DUMP_LENGTH
                      , ISO15_V5_DUMP_LENGTH
                     );
        return PM3_ESOFT;
    }

    uint8_t pagescount_sz = g_iso15_layouts[n].pagescount_sz;
    uint16_t locks_sz = g_iso15_layouts[n].locks_sz;

    iso15_tag_t *tag = (iso15_tag_t *)calloc(1, sizeof(iso15_tag_t));
    if (tag == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    const uint8_t *old = *dump;
    size_t o = 0;

    memcpy(tag->uid, old + o, sizeof(tag->uid));
    o += sizeof(tag->uid);

    tag->dsfid = old[o++];
    tag->dsfidLock = (old[o++] != 0);
    tag->afi = old[o++];
    tag->afiLock = (old[o++] != 0);
    tag->bytesPerPage = old[o++];

    tag->pagesCount = old[o];
    if (pagescount_sz == 2) {
        tag->pagesCount |= (old[o + 1] << 8);
    }
    o += pagescount_sz;

    tag->ic = old[o++];

    // a shorter locks[] leaves the tail of the current one zeroed
    memcpy(tag->locks, old + o, MIN(locks_sz, sizeof(tag->locks)));
    o += locks_sz;

    memcpy(tag->data, old + o, sizeof(tag->data));
    o += sizeof(tag->data);
    memcpy(tag->random, old + o, sizeof(tag->random));
    o += sizeof(tag->random);
    memcpy(tag->privacyPasswd, old + o, sizeof(tag->privacyPasswd));
    o += sizeof(tag->privacyPasswd);

    // the state enumerators have never been renumbered, so the value carries over
    memcpy(&tag->state, old + o, sizeof(tag->state));
    o += sizeof(tag->state);

    tag->expectFast = (old[o++] != 0);
    tag->expectFsk = (old[o++] != 0);

    free(*dump);
    *dump = (uint8_t *)tag;
    *dumplen = ISO15_V5_DUMP_LENGTH;

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Converted ISO15693 dump, " _YELLOW_("%zu") " byte layout -> " _GREEN_("v5")
                      "  ( pagesCount u%u, locks[0x%X] )"
                      , g_iso15_layouts[n].len
                      , pagescount_sz * 8
                      , locks_sz
                     );
    }

    return PM3_SUCCESS;
}

// a topaz_tag_t saved as it is, as the .bin of a static memory tag: 152 bytes
// with 64 bit pointers, 140 with 32 bit ones. The fields before them are the same
#define TOPAZ_TAG_BIN_LEN64     152
#define TOPAZ_TAG_BIN_LEN32     140

int convert_topaz_dump_format(uint8_t **dump, size_t *dumplen, bool *has_hr, bool verbose) {

    if ((dump == NULL) || (*dump == NULL) || (dumplen == NULL)) {
        return PM3_EINVARG;
    }

    bool hr_unused = false;
    if (has_hr == NULL) {
        has_hr = &hr_unused;
    }
    *has_hr = false;

    size_t len = *dumplen;
    const size_t head = offsetof(topaz_tag_t, dynamic_memory);

    uint16_t size = 0;
    if (len >= head) {
        size = MemLeToUint2byte(*dump + offsetof(topaz_tag_t, size));
    }
    bool size_ok = (size >= TOPAZ_STATIC_MEMORY) && (size <= TOPAZ_DUMP_MAX_SIZE) && ((size % TOPAZ_BLOCK_SIZE) == 0);

    // already a topaz_tag_t and its dynamic memory: a json, or a .bin of this client
    if (size_ok && (len == sizeof(topaz_tag_t) + size - TOPAZ_STATIC_MEMORY)) {
        // the pointers it was saved with mean nothing here
        memset(*dump + head, 0, sizeof(topaz_tag_t) - head);
        *has_hr = true;
        if (verbose) {
            PrintAndLogEx(INFO, "Topaz dump, " _YELLOW_("%u") " bytes of memory", size);
        }
        return PM3_SUCCESS;
    }

    const uint8_t *mem = *dump;
    size_t memlen = len;
    uint8_t hr01[2] = {0};

    if ((size == TOPAZ_STATIC_MEMORY) && ((len == TOPAZ_TAG_BIN_LEN64) || (len == TOPAZ_TAG_BIN_LEN32))) {
        // a topaz_tag_t of a client with the other pointer size
        memcpy(hr01, *dump, sizeof(hr01));
        mem = *dump + offsetof(topaz_tag_t, data_blocks);
        memlen = TOPAZ_STATIC_MEMORY;
        *has_hr = true;
    } else if ((len < TOPAZ_STATIC_MEMORY) || (len > TOPAZ_DUMP_MAX_SIZE) || (len % TOPAZ_BLOCK_SIZE)) {
        PrintAndLogEx(FAILED, "Unsupported Topaz dump length ( %zu bytes )", len);
        PrintAndLogEx(HINT, "Hint: A Topaz memory is %u to %u bytes, in steps of %u",
                      TOPAZ_STATIC_MEMORY, TOPAZ_DUMP_MAX_SIZE, TOPAZ_BLOCK_SIZE);
        return PM3_ESOFT;
    }

    // the memory alone has no HR0 HR1, they stay zero
    size_t newlen = sizeof(topaz_tag_t) + memlen - TOPAZ_STATIC_MEMORY;
    uint8_t *conv = calloc(newlen, sizeof(uint8_t));
    if (conv == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    topaz_tag_t *tag = (topaz_tag_t *)(void *)conv;
    memcpy(tag->HR01, hr01, sizeof(tag->HR01));
    memcpy(tag->uid, mem, sizeof(tag->uid));
    tag->size = (uint16_t)memlen;
    memcpy(tag->data_blocks, mem, TOPAZ_STATIC_MEMORY);
    memcpy(conv + sizeof(topaz_tag_t), mem + TOPAZ_STATIC_MEMORY, memlen - TOPAZ_STATIC_MEMORY);

    if (verbose) {
        PrintAndLogEx(INFO, "Topaz dump of " _YELLOW_("%zu") " bytes, " _YELLOW_("%zu") " bytes of memory", len, memlen);
    }

    free(*dump);
    *dump = conv;
    *dumplen = newlen;
    return PM3_SUCCESS;
}

static int filelist(const char *path, const char *ext, uint8_t last, bool tentative, uint8_t indent, uint16_t strip) {
    struct dirent **namelist;
    int n;

    n = scandir(path, &namelist, NULL, alphasort);
    if (n == -1) {

        if (tentative == false) {

            for (uint8_t j = 0; j < indent; j++) {
                PrintAndLogEx(NORMAL, "%s   " NOLF, ((last >> j) & 1) ? " " : "│");
            }
            PrintAndLogEx(NORMAL, "%s── "_GREEN_("%s"), last ? "└" : "├", &path[strip]);
        }
        return PM3_EFILE;
    }

    for (uint8_t j = 0; j < indent; j++) {
        PrintAndLogEx(NORMAL, "%s   " NOLF, ((last >> j) & 1) ? " " : "│");
    }

    PrintAndLogEx(NORMAL, "%s── "_GREEN_("%s"), last ? "└" : "├", &path[strip]);

    int res = PM3_SUCCESS;
    size_t path_len = strlen(path);
    for (int i = 0; i < n; i++) {

        if (strcmp(namelist[i]->d_name, ".") == 0 || strcmp(namelist[i]->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(namelist[i]->d_name);
        char *fullpath = calloc(path_len + name_len + 2, sizeof(char));
        if (fullpath == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            res = PM3_EMALLOC;
            break;
        }
        memcpy(fullpath, path, path_len);
        memcpy(fullpath + path_len, namelist[i]->d_name, name_len + 1);

        if (path_is_directory(fullpath)) {

            fullpath[path_len + name_len] = '/';
            fullpath[path_len + name_len + 1] = '\0';

            filelist(fullpath, ext, last + ((i == n - 1) << (indent + 1)), tentative, indent + 1, path_len);
        } else {

            if ((ext == NULL) || ((str_endswith(namelist[i]->d_name, ext)))) {

                for (uint8_t j = 0; j < indent + 1; j++) {
                    PrintAndLogEx(NORMAL, "%s   " NOLF, ((last >> j) & 1) ? " " : "│");
                }
                PrintAndLogEx(NORMAL, "%s── %-21s", i == n - 1 ? "└" : "├", namelist[i]->d_name);
            }
        }
        free(fullpath);
    }
    for (int i = 0; i < n; i++) {
        free(namelist[i]);
    }
    free(namelist);
    return res;
}

int searchAndList(const char *pm3dir, const char *ext) {
    // display in same order as searched by searchFile
    // try pm3 dirs in current workdir (dev mode)
    if (get_my_executable_directory() != NULL) {
        char script_directory_path[strlen(get_my_executable_directory()) + strlen(pm3dir) + 1];
        strcpy(script_directory_path, get_my_executable_directory());
        strcat(script_directory_path, pm3dir);
        filelist(script_directory_path, ext, false, true, 0, 0);
    }
    // try pm3 dirs in user .proxmark3 (user mode)
    const char *user_path = get_my_user_directory();
    if (user_path != NULL) {
        char script_directory_path[strlen(user_path) + strlen(PM3_USER_DIRECTORY) + strlen(pm3dir) + 1];
        strcpy(script_directory_path, user_path);
        strcat(script_directory_path, PM3_USER_DIRECTORY);
        strcat(script_directory_path, pm3dir);
        filelist(script_directory_path, ext, false, false, 0, 0);
    }
    // try pm3 dirs in pm3 installation dir (install mode)
    const char *exec_path = get_my_executable_directory();
    if (exec_path != NULL) {
        char script_directory_path[strlen(exec_path) + strlen(PM3_SHARE_RELPATH) + strlen(pm3dir) + 1];
        strcpy(script_directory_path, exec_path);
        strcat(script_directory_path, PM3_SHARE_RELPATH);
        strcat(script_directory_path, pm3dir);
        filelist(script_directory_path, ext, true, false, 0, 0);
    }
    return PM3_SUCCESS;
}

static int searchFinalFile(char **foundpath, const char *pm3dir, const char *searchname, bool silent) {

    if ((foundpath == NULL) || (pm3dir == NULL) || (searchname == NULL)) {
        return PM3_ESOFT;
    }

    // explicit absolute (/) or relative path (./) => try only to match it directly
    char *filename = calloc(strlen(searchname) + 1, sizeof(char));
    if (filename == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    strcpy(filename, searchname);
    if ((g_debugMode == 2) && (!silent)) {
        PrintAndLogEx(INFO, "pm3dir...... %s", pm3dir);
        PrintAndLogEx(INFO, "Searching... %s", filename);
    }

    // try implicit relative path
    PrintAndLogEx(DEBUG, "Searching implicit relative paths");
    if (fileExists(filename)) {
        *foundpath = filename;
        if ((g_debugMode == 2) && (!silent)) {
            PrintAndLogEx(INFO, "Found %s", *foundpath);
        }
        return PM3_SUCCESS;
    }

    if (((strlen(filename) > 1) && (filename[0] == '/')) ||
            ((strlen(filename) > 2) && (filename[0] == '.') && (filename[1] == '/'))) {
        goto out;
    }

    // try the session paths
    PrintAndLogEx(DEBUG, "Searching preferences paths");
    for (int i = 0; i < spItemCount; i++) {

        if (g_session.defaultPaths[i] == NULL) {
            continue;
        }

        size_t sn = strlen(g_session.defaultPaths[i]) + strlen(filename) + strlen(PATHSEP) + 1;
        char *default_path = calloc(sn, sizeof(char));
        if (default_path == NULL) {
            goto out;
        }

        snprintf(default_path, sn, "%s%s%s", g_session.defaultPaths[i], PATHSEP, filename);

        if ((g_debugMode == 2) && (!silent)) {
            PrintAndLogEx(INFO, "Searching %s", default_path);
        }

        if (fileExists(default_path)) {
            free(filename);
            *foundpath = default_path;
            if ((g_debugMode == 2) && (!silent)) {
                PrintAndLogEx(INFO, "Found %s", *foundpath);
            }
            return PM3_SUCCESS;
        } else {
            free(default_path);
        }
    }

    // try pm3 dirs in user .proxmark3 (user mode)
    PrintAndLogEx(DEBUG, "Searching user .proxmark3 paths");
    const char *user_path = get_my_user_directory();
    if (user_path != NULL) {
        char *path = calloc(strlen(user_path) + strlen(PM3_USER_DIRECTORY) + strlen(pm3dir) + strlen(filename) + 1, sizeof(char));
        if (path == NULL) {
            goto out;
        }

        strcpy(path, user_path);
        strcat(path, PM3_USER_DIRECTORY);
        strcat(path, pm3dir);
        strcat(path, filename);

        if ((g_debugMode == 2) && (!silent)) {
            PrintAndLogEx(INFO, "Searching %s", path);
        }

        if (fileExists(path)) {
            free(filename);
            *foundpath = path;
            if ((g_debugMode == 2) && (!silent)) {
                PrintAndLogEx(INFO, "Found %s", *foundpath);
            }
            return PM3_SUCCESS;
        } else {
            free(path);
        }
    }

    // try pm3 dirs in current client workdir (dev mode)
    PrintAndLogEx(DEBUG, "Searching current workdir paths");
    const char *exec_path = get_my_executable_directory();
    if ((exec_path != NULL) &&
            ((strcmp(DICTIONARIES_SUBDIR, pm3dir) == 0) ||
             (strcmp(LUA_LIBRARIES_SUBDIR, pm3dir) == 0) ||
             (strcmp(LUA_SCRIPTS_SUBDIR, pm3dir) == 0) ||
             (strcmp(CMD_SCRIPTS_SUBDIR, pm3dir) == 0) ||
             (strcmp(PYTHON_SCRIPTS_SUBDIR, pm3dir) == 0) ||
             (strcmp(RESOURCES_SUBDIR, pm3dir) == 0))) {
        char *path = calloc(strlen(exec_path) + strlen(pm3dir) + strlen(filename) + 1, sizeof(char));
        if (path == NULL) {
            goto out;
        }

        strcpy(path, exec_path);
        strcat(path, pm3dir);
        strcat(path, filename);

        if ((g_debugMode == 2) && (!silent)) {
            PrintAndLogEx(INFO, "Searching %s", path);
        }

        if (fileExists(path)) {
            free(filename);
            *foundpath = path;
            if ((g_debugMode == 2) && (!silent)) {
                PrintAndLogEx(INFO, "Found %s", *foundpath);
            }
            return PM3_SUCCESS;
        } else {
            free(path);
        }
    }

    // try pm3 dirs in current repo workdir (dev mode)
    PrintAndLogEx(DEBUG, "Searching PM3 dirs in current workdir");
    if ((exec_path != NULL) &&
            ((strcmp(TRACES_SUBDIR, pm3dir) == 0) ||
             (strcmp(FIRMWARES_SUBDIR, pm3dir) == 0) ||
             (strcmp(BOOTROM_SUBDIR, pm3dir) == 0) ||
             (strcmp(FULLIMAGE_SUBDIR, pm3dir) == 0))) {
        char *path = calloc(strlen(exec_path) + strlen(ABOVE) + strlen(pm3dir) + strlen(filename) + 1, sizeof(char));
        if (path == NULL) {
            goto out;
        }

        strcpy(path, exec_path);
        strcat(path, ABOVE);
        strcat(path, pm3dir);
        strcat(path, filename);

        if ((g_debugMode == 2) && (!silent)) {
            PrintAndLogEx(INFO, "Searching %s", path);
        }

        if (fileExists(path)) {
            free(filename);
            *foundpath = path;
            if ((g_debugMode == 2) && (!silent)) {
                PrintAndLogEx(INFO, "Found %s", *foundpath);
            }
            return PM3_SUCCESS;
        } else {
            free(path);
        }
    }

    // try pm3 dirs in pm3 installation dir (install mode)
    PrintAndLogEx(DEBUG, "Searching PM3 installation dir paths");
    if (exec_path != NULL) {
        char *path = calloc(strlen(exec_path) + strlen(PM3_SHARE_RELPATH) + strlen(pm3dir) + strlen(filename) + 1, sizeof(char));
        if (path == NULL) {
            goto out;
        }

        strcpy(path, exec_path);
        strcat(path, PM3_SHARE_RELPATH);
        strcat(path, pm3dir);
        strcat(path, filename);

        if ((g_debugMode == 2) && (!silent)) {
            PrintAndLogEx(INFO, "Searching %s", path);
        }

        if (fileExists(path)) {
            free(filename);
            *foundpath = path;
            if ((g_debugMode == 2) && (!silent)) {
                PrintAndLogEx(INFO, "Found %s", *foundpath);
            }
            return PM3_SUCCESS;
        } else {
            free(path);
        }
    }
out:
    free(filename);
    return PM3_EFILE;
}

int searchFile(char **foundpath, const char *pm3dir, const char *searchname, const char *suffix, bool silent) {

    if (foundpath == NULL) {
        return PM3_EINVARG;
    }

    if (searchname == NULL || strlen(searchname) == 0) {
        return PM3_EINVARG;
    }

    char *filename = filenamemcopy(searchname, suffix);
    if (filename == NULL) {
        return PM3_EMALLOC;
    }

    if (strlen(filename) == 0) {
        free(filename);
        return PM3_EFILE;
    }

    if (path_is_directory(filename)) {
        free(filename);
        return PM3_EINVARG;
    }

    // the given name already carries an extension of its own, ie `-f dump.mfd`
    // while the caller asks for ".bin".  Honour what the user typed before
    // falling back to dump.mfd.bin
    int res = PM3_EFILE;
    char *asis = NULL;
    if (path_has_extension(searchname) && (str_endswith(searchname, suffix) == false)) {

        asis = filenamemcopy(searchname, "");
        if (asis == NULL) {
            free(filename);
            return PM3_EMALLOC;
        }

        if ((strlen(asis) == 0) || path_is_directory(asis)) {
            free(asis);
            asis = NULL;
        } else {
            res = searchFinalFile(foundpath, pm3dir, asis, silent);
        }
    }

    if (res != PM3_SUCCESS) {
        res = searchFinalFile(foundpath, pm3dir, filename, silent);
    }

    // no extension and none found with ours, take the name as typed, ie `-f dump` for `dump`
    if ((res == PM3_EFILE) && (asis == NULL) && (strlen(suffix) > 0) && (path_has_extension(searchname) == false)) {

        asis = filenamemcopy(searchname, "");
        if (asis == NULL) {
            free(filename);
            return PM3_EMALLOC;
        }

        res = searchFinalFile(foundpath, pm3dir, asis, silent);
        if ((res == PM3_SUCCESS) && path_is_directory(*foundpath)) {
            free(*foundpath);
            *foundpath = NULL;
            res = PM3_EFILE;
        }
    }

    if (res != PM3_SUCCESS) {
        if ((res == PM3_EFILE) && (!silent)) {
            if (asis != NULL) {
                PrintAndLogEx(FAILED, "Error - can't find `" _YELLOW_("%s") "` nor `" _YELLOW_("%s") "`", asis, filename);
            } else {
                PrintAndLogEx(FAILED, "Error - can't find `" _YELLOW_("%s") "`", filename);
            }
        }
    }

    free(asis);
    free(filename);
    return res;
}

/**
 * Inserts a line into a text file only if it does not already exist.
 * Returns PM3_SUCCES or, PM3_EFILE;
 *
 * @param filepath Path to the file.
 * @param keystr     Line to insert (should not contain a trailing newline).
 */
int insert_line_if_not_exists(const char *preferredName, const char *keystr) {

    char *path;
    int res = searchFile(&path, DICTIONARIES_SUBDIR, preferredName, ".dic", false);
    if (res != PM3_SUCCESS) {
        return PM3_EFILE;
    }

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }

    // Maximum line length we assume (adjust as necessary for your use case)
    char line[255];
    bool key_exists = false;

    char *keystrdup = str_dup(keystr);
    str_upper(keystrdup);

    // First pass: check if the line exists
    while (fgets(line, sizeof(line), f)) {

        // The line start with # is comment, skip
        if (line[0] == '#') {
            continue;
        }

        // Remove trailing newline for comparison
        line[strcspn(line, "\n")] = '\0';

        // UPPER CASE
        str_upper(line);

        key_exists = str_startswith(line, keystrdup);
        if (key_exists) {
            fclose(f);
            free(path);
            PrintAndLogEx(INFO, "already in there...");
            return PM3_SUCCESS;
        }
    }

    fclose(f);


    // Reopen for appending if line doesn't exist
    f = fopen(path, "a");
    if (f == NULL) {
        PrintAndLogEx(WARNING, "file not found or locked `" _YELLOW_("%s") "`", path);
        free(path);
        return PM3_EFILE;
    }

    free(path);

    // Append the line with a newline
    if (fprintf(f, "%s\n", keystrdup) < 0) {
        PrintAndLogEx(WARNING, "error writing to file");
        fclose(f);
        return PM3_EFILE;
    }

    fclose(f);
    return PM3_SUCCESS;
}

// NXP TagInfo exports, XML and text report, no XML library.
// A file can hold several scans, the first one with memory is loaded.
// Blocks are placed by address, so a skipped sector can not shift the rest.
typedef struct {
    uint32_t addr;
    uint8_t len;
    uint8_t data[64];
} taginfo_blk_t;

typedef struct {
    taginfo_blk_t *blk;
    size_t cnt;
    size_t cap;
    size_t unreadable;
} taginfo_mem_t;

typedef enum {
    TAGINFO_XML,
    TAGINFO_XML_V1,
    TAGINFO_TXT,
} taginfo_fmt_t;

static void taginfo_add(taginfo_mem_t *m, uint32_t addr, const uint8_t *d, size_t len) {
    if (len == 0 || len > sizeof(m->blk[0].data) || addr > 0xFFFF) {
        return;
    }

    if (m->cnt == m->cap) {
        size_t ncap = (m->cap) ? m->cap * 2 : 64;
        taginfo_blk_t *n = realloc(m->blk, ncap * sizeof(taginfo_blk_t));
        if (n == NULL) {
            return;
        }
        m->blk = n;
        m->cap = ncap;
    }

    m->blk[m->cnt].addr = addr;
    m->blk[m->cnt].len = (uint8_t)len;
    memcpy(m->blk[m->cnt].data, d, len);
    m->cnt++;
}

// DESFire / NTAG 424 files are listed by byte offset, [00] [10] .., not as blocks
static void taginfo_drop_files(taginfo_mem_t *m) {
    if (m->cnt > 1 && m->blk[0].len >= 16 && m->blk[1].addr == m->blk[0].addr + m->blk[0].len) {
        m->cnt = 0;
        m->unreadable = 0;
    }
}

// lays the blocks out by address, block size is the widest block
static int taginfo_layout(const taginfo_mem_t *m, taginfo_scan_t *sc) {

    size_t width = 0;
    uint32_t maxaddr = 0;
    for (size_t i = 0; i < m->cnt; i++) {
        width = MAX(width, m->blk[i].len);
        maxaddr = MAX(maxaddr, m->blk[i].addr);
    }

    size_t nblk = (size_t)maxaddr + 1;
    uint8_t *out = calloc(nblk * width, sizeof(uint8_t));
    bool *seen = calloc(nblk, sizeof(bool));
    if (out == NULL || seen == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(out);
        free(seen);
        return PM3_EMALLOC;
    }

    for (size_t i = 0; i < m->cnt; i++) {
        memcpy(out + (m->blk[i].addr * width), m->blk[i].data, m->blk[i].len);
        seen[m->blk[i].addr] = true;
    }

    sc->missing = 0;
    for (size_t i = 0; i < nblk; i++) {
        if (seen[i] == false) {
            sc->missing++;
        }
    }
    free(seen);

    sc->data = out;
    sc->datalen = nblk * width;
    sc->blocksize = width;
    sc->unreadable = m->unreadable;
    return PM3_SUCCESS;
}

void taginfo_print_gaps(const taginfo_scan_t *sc) {
    if (sc->unreadable) {
        PrintAndLogEx(WARNING, "%zu unreadable byte%s ( " _YELLOW_("XX") " or " _YELLOW_("--") " ) stored as 00", sc->unreadable, (sc->unreadable == 1) ? "" : "s");
    }

    if (sc->missing) {
        PrintAndLogEx(WARNING, "%zu block%s not in the scan, stored as 00", sc->missing, (sc->missing == 1) ? "" : "s");
    }
}

// first line of [s, e), trimmed
static void taginfo_copy(char *dst, size_t dstlen, const char *s, const char *e) {
    while (s < e && isspace((unsigned char)*s)) {
        s++;
    }

    const char *eol = s;
    while (eol < e && *eol != '\r' && *eol != '\n') {
        eol++;
    }

    while (eol > s && isspace((unsigned char)eol[-1])) {
        eol--;
    }
    snprintf(dst, dstlen, "%.*s", (int)(eol - s), s);
}

// appends a scan, its memory laid out when it has any
static int taginfo_push(taginfo_scan_t **scans, size_t *count, taginfo_scan_t *sc, const taginfo_mem_t *m) {
    if (m->cnt) {
        int res = taginfo_layout(m, sc);
        if (res != PM3_SUCCESS) {
            return res;
        }
    }

    taginfo_scan_t *n = realloc(*scans, (*count + 1) * sizeof(taginfo_scan_t));
    if (n == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(sc->data);
        return PM3_EMALLOC;
    }

    n[*count] = *sc;
    *scans = n;
    (*count)++;
    return PM3_SUCCESS;
}

void taginfo_free_scans(taginfo_scan_t *scans, size_t count) {
    for (size_t i = 0; scans && i < count; i++) {
        free(scans[i].data);
    }
    free(scans);
}

// 4.x and later: <scan> root, memory as <block><address>n</address><data>hex</data>.
// 1.x: <InfoDump> root, memory as <Data unit="page"><Page index=n>hex</Page>.
// <content> and <Value> hold prose (UID, ATQA as text) and are never harvested
static bool xml_ieq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

// case insensitive search for `n` in d[0..len), NULL when absent
static const char *taginfo_txt_find(const char *d, size_t len, const char *n) {
    size_t nl = strlen(n);
    for (size_t i = 0; i + nl <= len; i++) {
        if (xml_ieq(d + i, n, nl)) {
            return d + i;
        }
    }
    return NULL;
}

// whole name compared, so <date> does not match <data>
static bool xml_is_element(const char *s, const char *name) {
    size_t l = 0;
    while (s[l] && s[l] != '>' && s[l] != '/' && isspace((unsigned char)s[l]) == 0) {
        l++;
    }
    return (l == strlen(name) && xml_ieq(s, name, l));
}

// '<' of the next start tag, or close tag, `name` in [from, end), NULL when none
static const char *xml_find(const char *from, const char *end, const char *name, bool close) {
    for (const char *p = from; p < end && (p = memchr(p, '<', (size_t)(end - p))) != NULL; p++) {
        const char *n = p + 1;
        if (close) {
            if (*n != '/') {
                continue;
            }
            n++;
        }

        if (xml_is_element(n, name)) {
            return p;
        }
    }
    return NULL;
}

// text of the first `name` element in [from, end)
static bool xml_text(const char *from, const char *end, const char *name, const char **ts, const char **te) {
    const char *p = xml_find(from, end, name, false);
    if (p == NULL) {
        return false;
    }

    const char *gt = memchr(p, '>', (size_t)(end - p));
    if (gt == NULL || gt[-1] == '/') {
        return false;
    }

    const char *c = xml_find(gt + 1, end, name, true);
    if (c == NULL) {
        return false;
    }

    *ts = gt + 1;
    *te = c;
    return true;
}

// any non hex char separates bytes, a separator inside a byte is an error
static int xml_append_hex(const char *s, const char *end, uint8_t *dest, size_t destlen, size_t *dstidx) {
    int hi = -1;
    for (const char *p = s; p < end; p++) {
        int v = hexchar_to_dec(*p);
        if (v < 0) {
            if (hi >= 0) {
                return PM3_ESOFT;
            }
            continue;
        }

        if (hi < 0) {
            hi = v;
            continue;
        }

        if (*dstidx >= destlen) {
            return PM3_EOVFLOW;
        }
        dest[(*dstidx)++] = (uint8_t)((hi << 4) | v);
        hi = -1;
    }
    return (hi >= 0) ? PM3_ESOFT : PM3_SUCCESS;
}

static bool xml_hex(const char *from, const char *end, const char *name, uint8_t *dest, size_t destlen, size_t *len) {
    const char *ts, *te;
    *len = 0;
    if (xml_text(from, end, name, &ts, &te) == false) {
        return false;
    }
    return (xml_append_hex(ts, te, dest, destlen, len) == PM3_SUCCESS && *len);
}

static bool xml_number(const char *from, const char *end, const char *name, long *v) {
    const char *ts, *te;
    if (xml_text(from, end, name, &ts, &te) == false) {
        return false;
    }

    char buf[16] = {0};
    size_t l = MIN((size_t)(te - ts), sizeof(buf) - 1);
    memcpy(buf, ts, l);
    char *ep = NULL;
    *v = strtol(buf, &ep, 10);
    return (ep != buf);
}

// memory blocks of one 4.x <scan>
static void xml_taginfo_scan(const char *s, const char *se, taginfo_mem_t *m) {

    for (const char *b = s; (b = xml_find(b, se, "block", false)) != NULL;) {

        const char *be = xml_find(b + 1, se, "block", true);
        if (be == NULL) {
            be = se;
        }

        const char *gt = memchr(b, '>', (size_t)(be - b));

        // NDEF and DESFire file views carry file offsets, not memory addresses
        bool file = (gt == NULL);
        for (const char *q = b; gt && q < gt; q++) {
            if (xml_ieq(q, "type=\"File\"", 11) || xml_ieq(q, "type=\"DesFire\"", 14)) {
                file = true;
                break;
            }
        }

        long addr = 0;
        uint8_t d[64];
        size_t dlen = 0;
        if (file == false && xml_number(b, be, "address", &addr) && addr >= 0 && xml_hex(b, be, "data", d, sizeof(d), &dlen)) {

            // MIFARE Classic trailer, keys TagInfo found but could not read back
            uint8_t key[6];
            size_t klen = 0;
            if (dlen == 16 && xml_hex(b, be, "keyA", key, sizeof(key), &klen) && klen == 6) {
                memcpy(d, key, 6);
            }

            if (dlen == 16 && xml_hex(b, be, "keyB", key, sizeof(key), &klen) && klen == 6) {
                memcpy(d + 10, key, 6);
            }

            taginfo_add(m, (uint32_t)addr, d, dlen);
        }

        if (be == se) {
            break;
        }
        b = be + 1;
    }
    taginfo_drop_files(m);
}

static int xml_taginfo4_parse(const char *doc, const char *docend, taginfo_scan_t **scans, size_t *count) {

    for (const char *s = doc; (s = xml_find(s, docend, "scan", false)) != NULL;) {

        const char *se = xml_find(s + 1, docend, "scan", true);
        if (se == NULL) {
            se = docend;
        }

        taginfo_scan_t sc = {0};
        const char *ts, *te;
        if (xml_text(s, se, "date", &ts, &te)) {
            taginfo_copy(sc.date, sizeof(sc.date), ts, te);
        }

        if (xml_text(s, se, "uid", &ts, &te)) {
            taginfo_copy(sc.uid, sizeof(sc.uid), ts, te);
        }

        // <subsection title="IC type"><block><content>, else the scan title
        const char *ic = taginfo_txt_find(s, (size_t)(se - s), "title=\"IC type\"");
        if (ic && xml_text(ic, se, "content", &ts, &te)) {
            taginfo_copy(sc.ic, sizeof(sc.ic), ts, te);
        } else if (xml_text(s, se, "title", &ts, &te)) {
            taginfo_copy(sc.ic, sizeof(sc.ic), ts, te);
        }

        taginfo_mem_t mem = {0};
        xml_taginfo_scan(s, se, &mem);
        int res = taginfo_push(scans, count, &sc, &mem);
        free(mem.blk);
        if (res != PM3_SUCCESS) {
            return res;
        }

        if (se == docend) {
            break;
        }
        s = se + 1;
    }
    return PM3_SUCCESS;
}

// text of the 1.x <Value> carrying `attr`, ie name="uid"
static void xml_value(const char *doc, const char *docend, const char *attr, char *dst, size_t dstlen) {
    const char *p = taginfo_txt_find(doc, (size_t)(docend - doc), attr);
    if (p == NULL) {
        return;
    }

    const char *gt = memchr(p, '>', (size_t)(docend - p));
    if (gt == NULL || gt[-1] == '/') {
        return;
    }

    const char *lt = memchr(gt, '<', (size_t)(docend - gt));
    taginfo_copy(dst, dstlen, gt + 1, (lt) ? lt : docend);
}

static int xml_taginfo1_parse(const char *doc, const char *docend, taginfo_scan_t **scans, size_t *count) {

    taginfo_mem_t mem = {0};

    for (const char *p = doc; (p = xml_find(p, docend, "Page", false)) != NULL; p++) {

        const char *gt = memchr(p, '>', (size_t)(docend - p));
        if (gt == NULL) {
            break;
        }

        // index="n"
        long idx = -1;
        for (const char *q = p; q + 7 < gt; q++) {
            if (xml_ieq(q, "index=\"", 7)) {
                char *ep = NULL;
                idx = strtol(q + 7, &ep, 10);
                if (ep == q + 7) {
                    idx = -1;
                }
                break;
            }
        }

        uint8_t d[64];
        size_t dlen = 0;
        if (idx >= 0 && xml_hex(p, docend, "Page", d, sizeof(d), &dlen)) {
            taginfo_add(&mem, (uint32_t)idx, d, dlen);
        }
    }

    taginfo_scan_t sc = {0};
    xml_value(doc, docend, "name=\"uid\"", sc.uid, sizeof(sc.uid));
    xml_value(doc, docend, "name=\"tagType\"", sc.ic, sizeof(sc.ic));

    int res = taginfo_push(scans, count, &sc, &mem);
    free(mem.blk);
    return res;
}

// Text report, the app's share format.  Memory lines under "# Memory content:"
//   [00] *  04:FE:CA B8 (UID0-UID2, BCC0)
//   [04] +r A5 00 00 00 |....|
//   [03] wxx  FF:FF:FF:FF:FF:FF FF:07:80 69 FF:FF:FF:FF:FF:FF
//   [85] +P XX XX XX XX (PWD0-PWD3)
// [nn] block index in hex, access flags, bytes, then ASCII or annotation.
// XX (password protected) and -- (write only) are unreadable, stored as 00
#define TAGINFO_TXT_BANNER "** TagInfo scan"

static bool taginfo_txt_detect(const uint8_t *d, size_t len) {
    return (taginfo_txt_find((const char *)d, len, TAGINFO_TXT_BANNER) != NULL);
}

static bool txt_is_separator(char c) {
    return (c == ' ' || c == ':' || c == '\t' || c == '\r');
}

// bytes of one memory line into slots[], 0 when it is not a memory line
static size_t taginfo_txt_line(const char *line, const char *eol, uint32_t *idx, uint8_t *slots, size_t maxslots, size_t *unreadable) {

    if ((eol - line) < 4 || line[0] != '[') {
        return 0;
    }

    // [nn], up to four hex digits
    const char *p = line + 1;
    uint32_t v = 0;
    while (p < eol && (p - line) <= 4 && hexchar_to_dec(*p) >= 0) {
        v = (v << 4) | (uint32_t)hexchar_to_dec(*p);
        p++;
    }

    if ((p - line) < 3 || p >= eol || *p != ']') {
        return 0;
    }
    *idx = v;
    p++;

    size_t n = 0;
    while (p < eol && n < maxslots) {

        // ASCII column or annotation ends the bytes
        if (*p == '|' || *p == '(') {
            break;
        }

        if (txt_is_separator(*p)) {
            p++;
            continue;
        }

        const char *t = p;
        while (p < eol && txt_is_separator(*p) == false && *p != '|' && *p != '(') {
            p++;
        }
        size_t tlen = (size_t)(p - t);

        if (tlen == 2 && ((tolower((unsigned char)t[0]) == 'x' && tolower((unsigned char)t[1]) == 'x') || (t[0] == '-' && t[1] == '-'))) {
            slots[n++] = 0x00;
            (*unreadable)++;
            continue;
        }

        // even run of hex digits.  access flags (*, +r, rwi, wxx) never are
        if (tlen >= 2 && (tlen % 2) == 0) {
            size_t k = 0;
            while (k < tlen && hexchar_to_dec(t[k]) >= 0) {
                k++;
            }

            if (k == tlen) {
                for (size_t i = 0; (i + 1) < tlen && n < maxslots; i += 2) {
                    slots[n++] = (uint8_t)((hexchar_to_dec(t[i]) << 4) | hexchar_to_dec(t[i + 1]));
                }
            }
        }
    }
    return n;
}

// memory lines of one scan
static void taginfo_txt_scan(const char *s, const char *se, taginfo_mem_t *m) {

    bool in_mem = false;
    bool files = false;
    for (const char *line = s; line < se;) {

        const char *eol = memchr(line, '\n', (size_t)(se - line));
        if (eol == NULL) {
            eol = se;
        }

        // "# Memory content:", "# MIFARE memory content:"
        if (*line == '#') {
            in_mem = (taginfo_txt_find(line, (size_t)(eol - line), "memory content") != NULL);
        } else if (in_mem && taginfo_txt_find(line, (size_t)(eol - line), "File size")) {
            files = true;
        } else if (in_mem) {
            uint32_t idx = 0;
            uint8_t slots[64];
            size_t n = taginfo_txt_line(line, eol, &idx, slots, ARRAYLEN(slots), &m->unreadable);
            if (n) {
                taginfo_add(m, idx, slots, n);
            }
        }
        line = eol + 1;
    }

    if (files) {
        m->cnt = 0;
        m->unreadable = 0;
    }
    taginfo_drop_files(m);
}

// banner "** TagInfo scan (version 4.24.7) 2021-02-27 13:16:46 **", IC type and ID lines
static void taginfo_txt_meta(const char *s, const char *se, taginfo_scan_t *sc) {

    const char *eol = memchr(s, '\n', (size_t)(se - s));
    if (eol == NULL) {
        eol = se;
    }

    const char *p = memchr(s, ')', (size_t)(eol - s));
    if (p) {
        const char *e = eol;
        while (e > p && (isspace((unsigned char)e[-1]) || e[-1] == '*')) {
            e--;
        }
        taginfo_copy(sc->date, sizeof(sc->date), p + 1, e);
    }

    const char *ic = taginfo_txt_find(s, (size_t)(se - s), "\n# IC type:");
    if (ic) {
        ic = memchr(ic + 1, '\n', (size_t)(se - ic - 1));
        if (ic) {
            taginfo_copy(sc->ic, sizeof(sc->ic), ic + 1, se);
        }
    }

    const char *id = taginfo_txt_find(s, (size_t)(se - s), "\nID: ");
    if (id) {
        taginfo_copy(sc->uid, sizeof(sc->uid), id + 5, se);
    }
}

static int taginfo_txt_parse(const char *doc, size_t doclen, taginfo_scan_t **scans, size_t *count) {

    const char *docend = doc + doclen;
    const char *s = taginfo_txt_find(doc, doclen, TAGINFO_TXT_BANNER);
    while (s) {

        const char *next = taginfo_txt_find(s + 1, (size_t)(docend - s - 1), TAGINFO_TXT_BANNER);
        const char *se = (next) ? next : docend;

        taginfo_scan_t sc = {0};
        taginfo_txt_meta(s, se, &sc);

        taginfo_mem_t mem = {0};
        taginfo_txt_scan(s, se, &mem);
        int res = taginfo_push(scans, count, &sc, &mem);
        free(mem.blk);
        if (res != PM3_SUCCESS) {
            return res;
        }
        s = next;
    }
    return PM3_SUCCESS;
}

// every scan of a NUL terminated export or report
static int taginfo_parse_doc(const char *doc, size_t doclen, taginfo_fmt_t *fmt, taginfo_scan_t **scans, size_t *count) {

    *scans = NULL;
    *count = 0;

    const char *docend = doc + doclen;
    const char *p = doc;

    // UTF-8 BOM
    if (doclen >= 3 && memcmp(p, "\xEF\xBB\xBF", 3) == 0) {
        p += 3;
    }

    while (p < docend && isspace((unsigned char)*p)) {
        p++;
    }

    bool xml = (p < docend && *p == '<');
    int res;
    if (xml && xml_find(p, docend, "scan", false)) {
        PrintAndLogEx(INFO, _YELLOW_("NXP TagInfo") " XML file detected");
        *fmt = TAGINFO_XML;
        res = xml_taginfo4_parse(p, docend, scans, count);
    } else if (xml && xml_find(p, docend, "InfoDump", false)) {
        PrintAndLogEx(INFO, _YELLOW_("NXP TagInfo") " v1 XML file detected");
        *fmt = TAGINFO_XML_V1;
        res = xml_taginfo1_parse(p, docend, scans, count);
    } else if (taginfo_txt_detect((const uint8_t *)doc, doclen)) {
        PrintAndLogEx(INFO, _YELLOW_("NXP TagInfo") " text report detected");
        *fmt = TAGINFO_TXT;
        res = taginfo_txt_parse(doc, doclen, scans, count);
    } else {
        PrintAndLogEx(FAILED, "unrecognised format, only NXP TagInfo XML exports and text reports are supported");
        return PM3_ESOFT;
    }

    if (res != PM3_SUCCESS) {
        taginfo_free_scans(*scans, *count);
        *scans = NULL;
        *count = 0;
    }
    return res;
}

// loaded file, raw[rawlen] gets a NUL, raw is freed
static int taginfo_parse_raw(void *raw, size_t rawlen, taginfo_fmt_t *fmt, taginfo_scan_t **scans, size_t *count) {

    char *doc = realloc(raw, rawlen + 1);
    if (doc == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(raw);
        return PM3_EMALLOC;
    }
    doc[rawlen] = '\0';

    int res = taginfo_parse_doc(doc, rawlen, fmt, scans, count);
    free(doc);
    return res;
}

int taginfo_load_scans(const char *fn, taginfo_scan_t **scans, size_t *count) {

    if (scans == NULL || count == NULL) {
        return PM3_EINVARG;
    }

    *scans = NULL;
    *count = 0;

    void *raw = NULL;
    size_t rawlen = 0;
    int res = loadFile_safeEx(fn, "", &raw, &rawlen, false);
    if (res != PM3_SUCCESS) {
        return res;
    }

    taginfo_fmt_t fmt = TAGINFO_TXT;
    return taginfo_parse_raw(raw, rawlen, &fmt, scans, count);
}

// replaces a loaded TagInfo file with the memory of its first scan that has any
static int taginfo_convert(const char *fn, void **pdump, size_t *dumplen) {

    taginfo_fmt_t fmt = TAGINFO_TXT;
    taginfo_scan_t *scans = NULL;
    size_t count = 0;
    int res = taginfo_parse_raw(*pdump, *dumplen, &fmt, &scans, &count);
    *pdump = NULL;
    *dumplen = 0;
    if (res != PM3_SUCCESS) {
        return res;
    }

    size_t used = 0;
    while (used < count && scans[used].data == NULL) {
        used++;
    }

    if (used == count) {
        taginfo_free_scans(scans, count);
        PrintAndLogEx(FAILED, "%s carries no tag memory", (fmt == TAGINFO_TXT) ? "report" : "export");
        if (fmt == TAGINFO_XML) {
            PrintAndLogEx(HINT, "Hint: TagInfo leaves out memory it could not read, ie MIFARE Classic without keys");
        } else if (fmt == TAGINFO_TXT) {
            PrintAndLogEx(HINT, "Hint: TagInfo only prints memory of tags it could read, DESFire files are not memory");
        }
        return PM3_ESOFT;
    }

    if (count > 1) {
        PrintAndLogEx(INFO, "%zu scans in file, using scan " _YELLOW_("%zu") " UID " _YELLOW_("%s"), count, used + 1, scans[used].uid);
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("analyse taginfo -f %s") "` to list or extract them all", fn);
    }
    taginfo_print_gaps(&scans[used]);

    *pdump = scans[used].data;
    *dumplen = scans[used].datalen;
    scans[used].data = NULL;
    taginfo_free_scans(scans, count);

    PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%zu") " bytes from %s `" _YELLOW_("%s") "`", *dumplen, (fmt == TAGINFO_TXT) ? "text report" : "XML file", fn);
    return PM3_SUCCESS;
}

int loadFileXML_safe(const char *preferredName, const char *suffix, void **pdata, size_t *datalen) {

    if (pdata == NULL || datalen == NULL) {
        return PM3_EINVARG;
    }

    *pdata = NULL;
    *datalen = 0;

    void *raw = NULL;
    size_t rawlen = 0;
    int res = loadFile_safeEx(preferredName, suffix, &raw, &rawlen, false);
    if (res != PM3_SUCCESS) {
        return res;
    }

    res = taginfo_convert(preferredName, &raw, &rawlen);
    if (res == PM3_SUCCESS) {
        *pdata = raw;
        *datalen = rawlen;
    }
    return res;
}

static int load_dump_check_len(const char *fn, void **pdump, size_t *dumplen, size_t maxdumplen) {
    if (*dumplen <= maxdumplen) {
        return PM3_SUCCESS;
    }

    PrintAndLogEx(FAILED, "`" _YELLOW_("%s") "` is %zu bytes, expected at most %zu"
                  , fn
                  , *dumplen
                  , maxdumplen
                 );
    PrintAndLogEx(HINT, "Hint: File may come from a different client version, or not be a dump of this tag type");

    free(*pdump);
    *pdump = NULL;
    *dumplen = 0;
    return PM3_EFILE;
}

int pm3_load_dump(const char *fn, void **pdump, size_t *dumplen, size_t maxdumplen) {

    int res = PM3_SUCCESS;
    DumpFileType_t dt = get_filetype(fn);
    switch (dt) {
        case BIN: {
            res = loadFile_safeEx(fn, ".bin", pdump, dumplen, false);
            if (res != PM3_SUCCESS) {
                break;
            }

            // TagInfo text report, whatever its extension
            if (taginfo_txt_detect(*pdump, *dumplen)) {
                res = taginfo_convert(fn, pdump, dumplen);
                if (res != PM3_SUCCESS) {
                    break;
                }
            } else {
                PrintAndLogEx(SUCCESS, "Loaded " _YELLOW_("%zu") " bytes from binary file `" _YELLOW_("%s") "`", *dumplen, fn);
            }
            res = load_dump_check_len(fn, pdump, dumplen, maxdumplen);
            break;
        }
        case EML: {
            res = loadFileEML_safe(fn, pdump, dumplen);
            if (res == PM3_SUCCESS) {
                res = load_dump_check_len(fn, pdump, dumplen, maxdumplen);
            }
            break;
        }
        case JSON: {
            *pdump = calloc(maxdumplen, sizeof(uint8_t));
            if (*pdump == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                return PM3_EMALLOC;
            }

            res = loadFileJSON(fn, *pdump, maxdumplen, dumplen, NULL);
            if (res == PM3_SUCCESS) {
                return res;
            }

            free(*pdump);

            if (res == PM3_ESOFT) {
                PrintAndLogEx(WARNING, "JSON objects failed to load");
            } else if (res == PM3_EMALLOC) {
                PrintAndLogEx(WARNING, "Wrong size of allocated memory. Check your parameters");
            }
            break;
        }
        case DICTIONARY: {
            PrintAndLogEx(ERR, "Only <BIN|EML|JSON|MCT|NFC formats allowed");
            return PM3_EINVARG;
        }
        case MCT: {
            res = loadFileMCT_safe(fn, pdump, dumplen);
            if (res == PM3_SUCCESS) {
                res = load_dump_check_len(fn, pdump, dumplen, maxdumplen);
            }
            break;
        }
        case BRUCE:
        case FLIPPER: {
            nfc_df_e dumptype = NFC_DF_UNKNOWN;
            res = detect_nfc_dump_format(fn, &dumptype, true);
            if (res != PM3_SUCCESS) {
                break;
            }

            if (dumptype == NFC_DF_MFC || dumptype == NFC_DF_MFU || dumptype == NFC_DF_PICOPASS || dumptype == NFC_DF_15) {

                *pdump = calloc(maxdumplen, sizeof(uint8_t));
                if (*pdump == NULL) {
                    PrintAndLogEx(WARNING, "Failed to allocate memory");
                    return PM3_EMALLOC;
                }
                res = loadFileNFC_safe(fn, *pdump, maxdumplen, dumplen, dumptype);
                if (res == PM3_SUCCESS) {
                    return res;
                }

                free(*pdump);

                if (res == PM3_ESOFT) {
                    PrintAndLogEx(WARNING, "NFC objects failed to load");
                } else if (res == PM3_EMALLOC) {
                    PrintAndLogEx(WARNING, "wrong size of allocated memory. Check your parameters");
                }
            } else {
                // unknown dump file type
                res = PM3_ESOFT;
            }
            break;
        }
        case TAGINFO: {
            res = loadFileXML_safe(fn, ".xml", pdump, dumplen);
            if (res == PM3_SUCCESS) {
                res = load_dump_check_len(fn, pdump, dumplen, maxdumplen);
            }
            break;
        }
    }
    return res;
}

// Saves a dump as JSON only, no .bin alongside.
//
// For ISO15693 the .bin is the raw iso15_tag_t, and its only identity on disk is
// its length. Nothing in the file says which struct revision wrote it or what
// the block size is -- you have to already know the layout to find the field
// that tells you. Every past change to the struct therefore turned older .bin
// files into silently misparsed ones. The JSON names every field, so it survives
// the next change. Reading .bin stays supported, writing it does not.
int pm3_save_dump_json(const char *fn, uint8_t *d, size_t n, JSONFileType jsft) {
    if (fn == NULL || strlen(fn) == 0) {
        return PM3_EINVARG;
    }
    if (d == NULL || n == 0) {
        PrintAndLogEx(INFO, "No data to save, skipping...");
        return PM3_EINVARG;
    }

    return saveFileJSON(fn, jsft, d, n, NULL);
}

int pm3_save_dump(const char *fn, uint8_t *d, size_t n, JSONFileType jsft) {
    if (fn == NULL || strlen(fn) == 0) {
        return PM3_EINVARG;
    }
    if (d == NULL || n == 0) {
        PrintAndLogEx(INFO, "No data to save, skipping...");
        return PM3_EINVARG;
    }

    int res = saveFileEx(fn, ".bin", d, n, spDump);
    int res_json = saveFileJSON(fn, jsft, d, n, NULL);
    return (res != PM3_SUCCESS) ? res : res_json;
}

int pm3_save_dump_cb(const char *fn, uint8_t *d, size_t n, JSONFileType jsft, void (*callback)(json_t *)) {
    if (fn == NULL || strlen(fn) == 0) {
        return PM3_EINVARG;
    }
    if (d == NULL || n == 0) {
        PrintAndLogEx(INFO, "No data to save, skipping...");
        return PM3_EINVARG;
    }

    int res = saveFileEx(fn, ".bin", d, n, spDump);
    int res_json = saveFileJSON(fn, jsft, d, n, callback);
    return (res != PM3_SUCCESS) ? res : res_json;
}

int pm3_save_mf_dump(const char *fn, uint8_t *d, size_t n, JSONFileType jsft) {

    if (fn == NULL || d == NULL || n == 0) {
        PrintAndLogEx(INFO, "No data to save, skipping...");
        return PM3_EINVARG;
    }
    int res = saveFileEx(fn, ".bin", d, n, spDump);

    iso14a_mf_extdump_t jd = {0};
    jd.card_info.ats_len = 0;

    // Check for 4 bytes uid: bcc corrected and single size uid bits in ATQA
    if ((d[0] ^ d[1] ^ d[2] ^ d[3]) == d[4] && (d[6] & 0xC0) == 0) {
        jd.card_info.uidlen = 4;
        memcpy(jd.card_info.uid, d, jd.card_info.uidlen);
        jd.card_info.sak = d[5];
        memcpy(jd.card_info.atqa, &d[6], sizeof(jd.card_info.atqa));
    }
    // Check for 7 bytes UID: double size uid bits in ATQA
    else if ((d[8] & 0xC0) == 0x40) {
        jd.card_info.uidlen = 7;
        memcpy(jd.card_info.uid, d, jd.card_info.uidlen);
        jd.card_info.sak = d[7];
        memcpy(jd.card_info.atqa, &d[8], sizeof(jd.card_info.atqa));
    } else {
        PrintAndLogEx(WARNING, "Invalid dump. UID/SAK/ATQA not found");
    }
    jd.dump = d;
    jd.dumplen = n;
    int res_json = saveFileJSON(fn, jsfMfc_v2, (uint8_t *)&jd, sizeof(jd), NULL);
    return (res != PM3_SUCCESS) ? res : res_json;
}

int pm3_save_fm11rf08s_nonces(const char *fn, iso14a_fm11rf08s_nonces_with_data_t *d, bool with_data) {

    if (fn == NULL || d == NULL) {
        PrintAndLogEx(INFO, "No data to save, skipping...");
        return PM3_EINVARG;
    }

    if (with_data) {
        return saveFileJSON(fn, jsfFM11RF08SNoncesWithData, (uint8_t *)d, sizeof(*d), NULL);
    }
    return saveFileJSON(fn, jsfFM11RF08SNonces, (uint8_t *)d, sizeof(*d), NULL);
}
