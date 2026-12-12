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
// UI utilities
//-----------------------------------------------------------------------------

/* Ensure strtok_r is available even with -std=c99; must be included before
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200112L
#endif
#include "ui.h"
#include "commonutil.h"  // ARRAYLEN
#include <stdio.h> // for Mingw readline
#include <stdarg.h>
#include <stdlib.h>

#if defined(HAVE_READLINE)
//Load readline after stdio.h
#include <readline/readline.h>
#endif

#include <complex.h>
#include "util.h"
#include "proxmark3.h"  // PROXLOG
#include "fileutils.h"
#include "pm3_cmd.h"

#ifdef _WIN32
# include <direct.h>    // _mkdir
#endif

#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include "emojis.h"
#include "emojis_alt.h"
session_arg_t g_session;

double g_CursorScaleFactor = 1;
char g_CursorScaleFactorUnit[11] = {0};
double g_PlotGridX = 0, g_PlotGridY = 0;
double g_DefaultGridX = 64, g_DefaultGridY = 64;
uint32_t g_GraphStart = 0; // Starting point/offset for the left side of the graph
uint32_t g_GraphStop = 0;
uint32_t g_GraphStart_old = 0;
double g_GraphPixelsPerPoint = 1.f; // How many visual pixels are between each sample point (x axis)
static bool flushAfterWrite = false;
static print_hook_t s_print_hook = NULL;
static output_cb_t s_output_cb = NULL;
static void *s_output_ctx = NULL;
double g_GridOffset = 0;
bool g_GridLocked = false;

pthread_mutex_t g_print_lock = PTHREAD_MUTEX_INITIALIZER;

static void fPrintAndLog(FILE *stream, const char *fmt, ...);

// caller holds g_print_lock
static void output_cb_emit(const char *text, bool linefeed, bool inplace) {
    if ((s_output_cb == NULL) || (g_printAndLog & PRINTANDLOG_GRAB)) {
        return;
    }

    char emo[MAX_PRINT_BUFFER] = {0};
    // room for the leading \r and the trailing \n
    char out[MAX_PRINT_BUFFER + 2] = {0};
    memcpy_filter_emoji(emo, sizeof(emo), text, strlen(text) + 1, EMO_ALTTEXT);

    size_t n = 0;
    if (inplace) {
        out[n++] = '\r';
    }
    memcpy_filter_ansi(out + n, emo, strlen(emo) + 1, true);

    if (linefeed) {
        n = strlen(out);
        out[n] = '\n';
        out[n + 1] = 0;
    }
    s_output_cb(out, s_output_ctx);
}

#ifdef _WIN32
#define MKDIR_CHK _mkdir(path)
#else
#define MKDIR_CHK mkdir(path, 0700)
#endif


// mkdir -p, directories created with mode 0700
static int mkdir_p(const char *dir) {
    char *tmp = str_dup(dir);
    if (tmp == NULL) {
        return -1;
    }
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if ((*p == '/') || (*p == '\\')) {
            char c = *p;
            *p = '\0';
#ifdef _WIN32
            _mkdir(tmp);
#else
            mkdir(tmp, 0700);
#endif
            *p = c;
        }
    }
#ifdef _WIN32
    int res = _mkdir(tmp);
#else
    int res = mkdir(tmp, 0700);
#endif
    free(tmp);
    return ((res == 0) || (errno == EEXIST)) ? 0 : -1;
}

// needed by flasher, so let's put it here instead of fileutils.c
int searchHomeFilePath(char **foundpath, user_dir_kind_t kind, const char *subdir, const char *filename, bool create_home) {
    if (foundpath == NULL) {
        return PM3_EINVARG;
    }

    const char *user_path = (kind == PM3_DIR_CONFIG) ? get_my_config_directory() : get_my_state_directory();
    if (user_path == NULL) {
        fprintf(stderr, "Could not retrieve $HOME from the environment\n");
        return PM3_EFILE;
    }

    size_t pathlen = strlen(user_path) + 1;
    char *path = calloc(pathlen, sizeof(char));
    if (path == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    strcpy(path, user_path);
    int result;

#ifdef _WIN32
    struct _stat st;
    // Mingw _stat fails if path ends with /, so let's use a stripped path
    if (str_endswith(path, PATHSEP)) {
        memset(path + (strlen(path) - strlen(PATHSEP)), 0x00, strlen(PATHSEP));
        result = _stat(path, &st);
        strcat(path, PATHSEP);
    } else {
        result = _stat(path, &st);
    }
#else
    struct stat st;
    result = stat(path, &st);
#endif

    if ((result != 0) && create_home) {

        if (mkdir_p(path) != 0) {
            fprintf(stderr, "Could not create user directory %s\n", path);
            free(path);
            return PM3_EFILE;
        }
    }

    if (subdir != NULL) {
        pathlen += strlen(subdir);
        char *tmp = realloc(path, pathlen * sizeof(char));
        if (tmp == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            free(path);
            return PM3_EMALLOC;
        }
        path = tmp;
        strcat(path, subdir);

#ifdef _WIN32
        // Mingw _stat fails if path ends with /, so let's use a stripped path
        if (str_endswith(path, PATHSEP)) {
            memset(path + (strlen(path) - strlen(PATHSEP)), 0x00, strlen(PATHSEP));
            result = _stat(path, &st);
            strcat(path, PATHSEP);
        } else {
            result = _stat(path, &st);
        }
#else
        result = stat(path, &st);
#endif

        if ((result != 0) && create_home) {

            if (MKDIR_CHK) {
                fprintf(stderr, "Could not create user directory %s\n", path);
                free(path);
                return PM3_EFILE;
            }
        }
    }

    if (filename == NULL) {
        *foundpath = path;
        return PM3_SUCCESS;
    }

    pathlen += strlen(filename);
    char *tmp = realloc(path, pathlen * sizeof(char));
    if (tmp == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(path);
        return PM3_EMALLOC;
    }

    path = tmp;
    strcat(path, filename);
    *foundpath = path;

    return PM3_SUCCESS;
}

void migrateHomeFile(user_dir_kind_t kind, const char *filename) {
    const char *legacy_dir = get_my_legacy_directory();
    if ((legacy_dir == NULL) || (filename == NULL)) {
        return;
    }

    char *dst = NULL;
    if (searchHomeFilePath(&dst, kind, NULL, filename, false) != PM3_SUCCESS) {
        return;
    }

    size_t n = strlen(legacy_dir) + strlen(filename) + 1;
    char *src = calloc(n, sizeof(char));
    if (src == NULL) {
        free(dst);
        return;
    }
    snprintf(src, n, "%s%s", legacy_dir, filename);

    FILE *in = NULL;
    FILE *out = NULL;
    char *dst_dir = NULL;
    char buf[4096];
    size_t r;
    bool ok = true;
    if (fileExists(dst) || (fileExists(src) == false)) {
        goto out;
    }

    // create the directory, then copy
    if ((searchHomeFilePath(&dst_dir, kind, NULL, NULL, true) != PM3_SUCCESS) ||
            ((in = fopen(src, "rb")) == NULL) ||
            ((out = fopen(dst, "wb")) == NULL)) {
        goto out;
    }

#ifndef _WIN32
    // history and preferences can hold secrets
    chmod(dst, 0600);
#endif

    while ((r = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, r, out) != r) {
            ok = false;
            break;
        }
    }

    if (ok && (ferror(in) == 0)) {
        PrintAndLogEx(INFO, "Copied " _YELLOW_("%s") " to " _YELLOW_("%s") ", the old file stays", src, dst);
    } else {
        PrintAndLogEx(WARNING, "Could not copy " _YELLOW_("%s") " to " _YELLOW_("%s"), src, dst);
    }

out:
    if (in != NULL) {
        fclose(in);
    }
    if (out != NULL) {
        fclose(out);
    }
    free(dst_dir);
    free(src);
    free(dst);
}

void free_grabber(void) {
    free(g_grabbed_output.ptr);
    g_grabbed_output.ptr = NULL;
    g_grabbed_output.size = 0;
    g_grabbed_output.idx = 0;
}

static void fill_grabber(const char *string) {
    if (g_grabbed_output.ptr == NULL || g_grabbed_output.size - g_grabbed_output.idx < MAX_PRINT_BUFFER) {
        char *tmp = realloc(g_grabbed_output.ptr, g_grabbed_output.size + MAX_PRINT_BUFFER);
        if (tmp == NULL) {
            // We leave current g_grabbed_output untouched
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            return;
        }
        g_grabbed_output.ptr = tmp;
        g_grabbed_output.size += MAX_PRINT_BUFFER;
    }

    int len = snprintf(g_grabbed_output.ptr + g_grabbed_output.idx, MAX_PRINT_BUFFER, "%s", string);
    if (len < 0 || len > MAX_PRINT_BUFFER) {
        // We leave current g_grabbed_output_len untouched
        PrintAndLogEx(ERR, "snprintf error in fill_grabber()");
        return;
    }
    g_grabbed_output.idx += len;
}

void PrintAndLogOptions(const char *str[][2], size_t size, size_t space) {

    char buff[2000] = "Options:\n";
    char format[2000] = "";
    size_t counts[2] = {0, 0};

    for (size_t i = 0; i < size; i++) {
        for (size_t j = 0 ; j < 2 ; j++) {
            if (counts[j] < strlen(str[i][j])) {
                counts[j] = strlen(str[i][j]);
            }
        }
    }

    for (size_t i = 0; i < size; i++) {

        for (size_t j = 0; j < 2; j++) {
            if (j == 0) {
                snprintf(format, sizeof(format), "%%%zus%%%zus", space, counts[j]);
            } else {
                snprintf(format, sizeof(format), "%%%zus%%-%zus", space, counts[j]);
            }

            snprintf(buff + strlen(buff), sizeof(buff) - strlen(buff), format, " ", str[i][j]);
        }

        if (i < size - 1) {
            strncat(buff, "\n", sizeof(buff) - strlen(buff) - 1);
        }
    }
    PrintAndLogEx(NORMAL, "%s", buff);
}

void PrintAndLogInfoHeaderWithWidth(const char *title, size_t width) {
    if (title == NULL) {
        return;
    }

    const size_t title_len = strlen(title);
    if (width > (MAX_PRINT_BUFFER - 1)) {
        width = MAX_PRINT_BUFFER - 1;
    }

    char dashes[MAX_PRINT_BUFFER] = {0};
    memset(dashes, '-', sizeof(dashes) - 1);

    if (title_len + 2 >= width) {
        PrintAndLogEx(INFO, _CYAN_("%s"), title);
        return;
    }

    size_t dash_count = width - (title_len + 2);
    size_t left = dash_count / 2;
    size_t right = dash_count - left;
    if (left > (sizeof(dashes) - 1)) {
        left = sizeof(dashes) - 1;
    }
    if (right > (sizeof(dashes) - 1)) {
        right = sizeof(dashes) - 1;
    }

    PrintAndLogEx(INFO, "%.*s " _CYAN_("%s") " %.*s",
                  (int)left, dashes, title, (int)right, dashes);
}

void PrintAndLogInfoHeader(const char *title) {
    PrintAndLogInfoHeaderWithWidth(title, 82);
}

static uint8_t PrintAndLogEx_spinidx = 0;

void PrintAndLogEx(logLevel_t level, const char *fmt, ...) {

    // skip debug messages if client debugging is turned off i.e. 'DATA SETDEBUG -0'
    if (g_debugMode == 0 && level == DEBUG) {
        return;
    }

    // skip HINT messages if client has hints turned off i.e. 'HINT 0'
    if (g_session.show_hints == false && level == HINT) {
        return;
    }

    char prefix[40] = {0};
    char buffer[MAX_PRINT_BUFFER] = {0};
    char buffer2[MAX_PRINT_BUFFER + sizeof(prefix)] = {0};
    char *token = NULL;
    char *tmp_ptr = NULL;
    FILE *stream = stdout;
    const char *spinner[] = {_YELLOW_("[\\]") " ", _YELLOW_("[|]") " ", _YELLOW_("[/]") " ", _YELLOW_("[-]") " "};
    const char *spinner_emoji[] = {" :clock1: ", " :clock2: ", " :clock3: ", " :clock4: ", " :clock5: ", " :clock6: ",
                                   " :clock7: ", " :clock8: ", " :clock9: ", " :clock10: ", " :clock11: ", " :clock12: "
                                  };
    switch (level) {
        case ERR:
            if (g_session.emoji_mode == EMO_EMOJI) {
                strncpy(prefix,  "[" _RED_("!!") "] :rotating_light: ", sizeof(prefix) - 1);
            } else {
                strncpy(prefix, "[" _RED_("!!") "] ", sizeof(prefix) - 1);
            }
            stream = stderr;
            break;
        case FAILED:
            if (g_session.emoji_mode == EMO_EMOJI) {
                strncpy(prefix, "[" _RED_("-") "] :no_entry: ", sizeof(prefix) - 1);
            } else {
                strncpy(prefix, "[" _RED_("-") "] ", sizeof(prefix) - 1);
            }
            break;
        case DEBUG:
            strncpy(prefix, "[" _BLUE_("#") "] ", sizeof(prefix) - 1);
            break;
        case HINT:
            strncpy(prefix, "[" _YELLOW_("?") "] ", sizeof(prefix) - 1);
            break;
        case SUCCESS:
            strncpy(prefix, "[" _GREEN_("+") "] ", sizeof(prefix) - 1);
            break;
        case WARNING:
            if (g_session.emoji_mode == EMO_EMOJI) {
                strncpy(prefix, "[" _CYAN_("!") "] :warning:  ", sizeof(prefix) - 1);
            } else {
                strncpy(prefix, "[" _CYAN_("!") "] ", sizeof(prefix) - 1);
            }
            break;
        case INFO:
            strncpy(prefix, "[" _YELLOW_("=") "] ", sizeof(prefix) - 1);
            break;
        case INPLACE:
            if (g_session.emoji_mode == EMO_EMOJI) {
                strncpy(prefix, spinner_emoji[PrintAndLogEx_spinidx], sizeof(prefix) - 1);
                PrintAndLogEx_spinidx++;
                if (PrintAndLogEx_spinidx >= ARRAYLEN(spinner_emoji)) {
                    PrintAndLogEx_spinidx = 0;
                }
            } else {
                // index is shared with the longer emoji spinner
                if (PrintAndLogEx_spinidx >= ARRAYLEN(spinner)) {
                    PrintAndLogEx_spinidx = 0;
                }
                strncpy(prefix, spinner[PrintAndLogEx_spinidx], sizeof(prefix) - 1);
                PrintAndLogEx_spinidx++;
                if (PrintAndLogEx_spinidx >= ARRAYLEN(spinner)) {
                    PrintAndLogEx_spinidx = 0;
                }
            }
            break;
        case NORMAL:
            // no prefixes for normal
            break;
    }

    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    // no prefixes for normal & inplace
    if (level == NORMAL) {
        fPrintAndLog(stream, "%s", buffer);
        return;
    }

    if (strchr(buffer, '\n')) {

        const char delim[2] = "\n";

        // line starts with newline
        if (buffer[0] == '\n') {
            fPrintAndLog(stream, "");
        }

        token = strtok_r(buffer, delim, &tmp_ptr);

        while (token != NULL) {

            size_t size = strlen(buffer2);

            if (strlen(token)) {
                snprintf(buffer2 + size, sizeof(buffer2) - size, "%s%s\n", prefix, token);
            } else {
                snprintf(buffer2 + size, sizeof(buffer2) - size, "\n");
            }

            token = strtok_r(NULL, delim, &tmp_ptr);
        }

        fPrintAndLog(stream, "%s", buffer2);

    } else {

        snprintf(buffer2, sizeof(buffer2), "%s%s", prefix, buffer);

        if (level == INPLACE) {
            if (s_print_hook != NULL) {
                pthread_mutex_lock(&g_print_lock);
                s_print_hook(buffer2, false, true);
                pthread_mutex_unlock(&g_print_lock);
            }

            if (s_output_cb != NULL) {
                pthread_mutex_lock(&g_print_lock);
                output_cb_emit(buffer2, false, true);
                pthread_mutex_unlock(&g_print_lock);
            }

            // ignore INPLACE if rest of output is grabbed or not printed
            if (!(g_printAndLog & PRINTANDLOG_GRAB) && (g_printAndLog & PRINTANDLOG_PRINT)) {
                char buffer3[sizeof(buffer2)] = {0};
                char buffer4[sizeof(buffer2)] = {0};
                memcpy_filter_ansi(buffer3, buffer2, strlen(buffer2) + 1, !g_session.supports_colors);
                memcpy_filter_emoji(buffer4, sizeof(buffer4), buffer3, strlen(buffer3) + 1, g_session.emoji_mode);
                fprintf(stream, "\r%s", buffer4);
                fflush(stream);
            }
        } else {
            fPrintAndLog(stream, "%s", buffer2);
        }
    }
}

static void fPrintAndLog(FILE *stream, const char *fmt, ...) {
    va_list argptr;
    static FILE *logfile = NULL;
    static int logging = 1;
    char buffer[MAX_PRINT_BUFFER] = {0};
    char buffer2[MAX_PRINT_BUFFER] = {0};
    char buffer3[MAX_PRINT_BUFFER] = {0};

    bool linefeed = true;

    if (logging && g_session.incognito) {
        logging = 0;
    }

    if ((g_printAndLog & PRINTANDLOG_LOG) && logging && !logfile) {
        char *my_logfile_path = NULL;
        char filename[40];
        struct tm *timenow;
        time_t now = time(NULL);
        timenow = gmtime(&now);
        strftime(filename, sizeof(filename), PROXLOG, timenow);

        if (searchHomeFilePath(&my_logfile_path, PM3_DIR_STATE, LOGS_SUBDIR, filename, true) != PM3_SUCCESS) {

            printf(_YELLOW_("[-]") " Logging disabled!\n");
            my_logfile_path = NULL;
            logging = 0;

        } else {

            logfile = fopen(my_logfile_path, "a");
            if (logfile == NULL) {
                printf(_YELLOW_("[-]") " Can't open logfile %s, logging disabled!\n", my_logfile_path);
                logging = 0;
            } else {

                if (g_session.supports_colors) {
                    printf("["_YELLOW_("=")"] Session log " _YELLOW_("%s") "\n", my_logfile_path);
                } else {
                    printf("[=] Session log %s\n", my_logfile_path);
                }

            }
            free(my_logfile_path);
        }
    }

    // lock this section to avoid interlacing prints from different threads
    pthread_mutex_lock(&g_print_lock);

// If there is an incoming message from the hardware (eg: lf hid read) in
// the background (while the prompt is displayed and accepting user input),
// stash the prompt and bring it back later.
#ifdef RL_STATE_READCMD
    // We are using GNU readline. libedit (OSX) doesn't support this flag.
    int need_hack = (rl_readline_state & RL_STATE_READCMD) > 0;
    char *saved_line = NULL;

    if (need_hack) {
        saved_line = rl_copy_text(0, rl_end);
        rl_clear_visible_line();
    }
#endif
    va_start(argptr, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, argptr);
    va_end(argptr);
    if (strlen(buffer) > 0 && buffer[strlen(buffer) - 1] == NOLF[0]) {
        linefeed = false;
        buffer[strlen(buffer) - 1] = 0;
    }

    if (s_print_hook != NULL) {
        s_print_hook(buffer, linefeed, false);
    }

    output_cb_emit(buffer, linefeed, false);

    bool filter_ansi = !g_session.supports_colors;
    memcpy_filter_ansi(buffer2, buffer, strlen(buffer) + 1, filter_ansi);

    if ((g_printAndLog & PRINTANDLOG_PRINT) == PRINTANDLOG_PRINT) {
        memcpy_filter_emoji(buffer3, sizeof(buffer3), buffer2, strlen(buffer2) + 1, g_session.emoji_mode);
        fprintf(stream, "%s", buffer3);
        if (linefeed) {
            fprintf(stream, "\n");
        }
        fflush(stream);
    }

#ifdef RL_STATE_READCMD
    if (need_hack) {
        rl_on_new_line();
        rl_replace_line(saved_line, 0);
        rl_redisplay();
        free(saved_line);
    }
#endif

    if (((g_printAndLog & PRINTANDLOG_LOG) && logging && logfile) ||
            (g_printAndLog & PRINTANDLOG_GRAB)) {

        memcpy_filter_emoji(buffer3, sizeof(buffer3), buffer2, strlen(buffer2) + 1, EMO_ALTTEXT);

        if (filter_ansi == false) {
            memcpy_filter_ansi(buffer, buffer3, strlen(buffer3) + 1, true);
        }
    }

    if ((g_printAndLog & PRINTANDLOG_LOG) && logging && logfile) {

        if (filter_ansi) {
            fprintf(logfile, "%s", buffer3);
        } else {
            fprintf(logfile, "%s", buffer);
        }

        if (linefeed) {
            fprintf(logfile, "\n");
        }
        fflush(logfile);
    }

    if (g_printAndLog & PRINTANDLOG_GRAB) {

        if (filter_ansi) {
            fill_grabber(buffer3);
        } else {
            fill_grabber(buffer);
        }

        if (linefeed) {
            fill_grabber("\n");
        }
    }

    if (flushAfterWrite) {
        fflush(stdout);
    }

    //release lock
    pthread_mutex_unlock(&g_print_lock);
}

void SetPrintHook(print_hook_t hook) {
    pthread_mutex_lock(&g_print_lock);
    s_print_hook = hook;
    pthread_mutex_unlock(&g_print_lock);
}

void SetOutputCallback(output_cb_t cb, void *ctx, output_cb_t *prev_cb, void **prev_ctx) {
    pthread_mutex_lock(&g_print_lock);
    if (prev_cb != NULL) {
        *prev_cb = s_output_cb;
    }

    if (prev_ctx != NULL) {
        *prev_ctx = s_output_ctx;
    }
    s_output_cb = cb;
    s_output_ctx = ctx;
    pthread_mutex_unlock(&g_print_lock);
}

void SetFlushAfterWrite(bool value) {
    flushAfterWrite = value;
}

bool GetFlushAfterWrite(void) {
    return flushAfterWrite;
}

void memcpy_filter_rlmarkers(void *dest, const void *src, size_t n) {
    uint8_t *rdest = (uint8_t *)dest;
    uint8_t *rsrc = (uint8_t *)src;
    uint16_t si = 0;
    for (size_t i = 0; i < n; i++) {
        if ((rsrc[i] == '\001') || (rsrc[i] == '\002')) {
            // skip readline special markers
            continue;
        }
        rdest[si++] = rsrc[i];
    }
}

void memcpy_filter_ansi(void *dest, const void *src, size_t n, bool filter) {
    if (!filter) {
        memcpy(dest, src, n);
        return;
    }
    uint8_t *rdest = (uint8_t *)dest;
    const uint8_t *rsrc = (const uint8_t *)src;
    size_t si = 0;
    for (size_t i = 0; i < n; i++) {
        if (rsrc[i] == '\x1b' && i < n - 1) {
            /* ----- CSI sequence ----- */
            if (rsrc[i + 1] == '[') {
                i += 2;
                while (i < n && rsrc[i] >= 0x30 && rsrc[i] <= 0x3F) i++;
                while (i < n && rsrc[i] >= 0x20 && rsrc[i] <= 0x2F) i++;
                if (i < n && rsrc[i] >= 0x40 && rsrc[i] <= 0x7F) {
                    continue;
                }
            }

            /* ----- OSC sequence (used for hyperlinks) ----- */
            else if (rsrc[i + 1] == ']') {
                i += 2;
                /* OSC terminates with BEL or ESC \ */
                while (i < n) {
                    if (rsrc[i] == '\x07')  // BEL
                        break;
                    if (rsrc[i] == '\x1b' && i + 1 < n && rsrc[i + 1] == '\\') {
                        i++;                // consume '\'
                        break;
                    }
                    i++;
                }
                continue;
            }
        }
        rdest[si++] = rsrc[i];
    }
}

typedef struct {
    const char *token;
    uint8_t length;
} emoji_key_t;

// token is not NUL terminated, alias is
static int emoji_cmp(const void *key, const void *elem) {
    const emoji_key_t *k = (const emoji_key_t *)key;
    const char *alias = ((const emoji_t *)elem)->alias;
    int res = strncmp(k->token, alias, k->length);
    if ((res == 0) && (alias[k->length] != '\0')) {
        return -1;
    }
    return res;
}

static bool emojify_token(const char *token, uint8_t token_length, const char **emojified_token, uint8_t *emojified_token_length, emojiMode_t mode) {
    // EmojiTable is sorted by alias, minus the NULL terminator
    emoji_key_t key = { token, token_length };
    const emoji_t *e = bsearch(&key, EmojiTable, ARRAYLEN(EmojiTable) - 1, sizeof(emoji_t), emoji_cmp);
    if (e == NULL) {
        return false;
    }

    switch (mode) {
        case EMO_EMOJI: {
            *emojified_token = e->emoji;
            *emojified_token_length = strlen(e->emoji);
            break;
        }
        case EMO_ALTTEXT: {
            int j = 0;
            *emojified_token_length = 0;
            while (EmojiAltTable[j].alias && EmojiAltTable[j].alttext) {
                if ((strlen(EmojiAltTable[j].alias) == token_length) && (0 == memcmp(EmojiAltTable[j].alias, token, token_length))) {
                    *emojified_token = EmojiAltTable[j].alttext;
                    *emojified_token_length = strlen(EmojiAltTable[j].alttext);
                    break;
                }
                ++j;
            }
            break;
        }
        case EMO_NONE: {
            *emojified_token_length = 0;
            break;
        }
        case EMO_ALIAS: { // should never happen
            return false;
        }
    }
    return true;
}

static bool token_charset(uint8_t c) {
    if ((c >= '0') && (c <= '9')) return true;
    if ((c >= 'a') && (c <= 'z')) return true;
    if ((c >= 'A') && (c <= 'Z')) return true;
    if ((c == '_') || (c == '+') || (c == '-')) return true;
    return false;
}

// copies only whole chunks, keeps room for the NUL
static bool emoji_put(char *dest, size_t dest_size, size_t *si, const char *src, size_t len) {
    if (*si + len >= dest_size) {
        return false;
    }
    // EMO_NONE gives a NULL src with len 0
    if (len > 0) {
        memcpy(dest + *si, src, len);
        *si += len;
    }
    return true;
}

// dest is always NUL terminated, output is cut when an emoji does not fit
void memcpy_filter_emoji(void *dest, size_t dest_size, const void *src, size_t n, emojiMode_t mode) {
    if (dest_size == 0) {
        return;
    }

    char *rdest = (char *)dest;
    const char *rsrc = (const char *)src;
    size_t si = 0;

    if (mode == EMO_ALIAS) {
        si = MIN(n, dest_size - 1);
        memcpy(rdest, rsrc, si);
    } else {
        // tokenize emoji
        const char *emojified_token = NULL;
        uint8_t emojified_token_length = 0;
        const char *current_token = NULL;
        size_t current_token_length = 0;
        bool full = false;
        for (size_t i = 0; (i < n) && (full == false); i++) {
            char current_char = rsrc[i];

            if (current_token_length == 0) {
                // starting a new token.
                if (current_char == ':') {
                    current_token = rsrc + i;
                    current_token_length = 1;
                } else { // not starting a new token.
                    full = !emoji_put(rdest, dest_size, &si, &current_char, 1);
                }
            } else {
                // finishing the current token.
                if (current_char == ':') {
                    // nothing changed? we still need the ending ':' as it might serve for an upcoming emoji
                    // longer than any alias, or than emojify_token can take
                    if ((current_token_length >= UINT8_MAX) || (! emojify_token(current_token, current_token_length + 1, &emojified_token, &emojified_token_length, mode))) {
                        full = !emoji_put(rdest, dest_size, &si, current_token, current_token_length);
                        current_token = rsrc + i;
                        current_token_length = 1;
                    } else {
                        full = !emoji_put(rdest, dest_size, &si, emojified_token, emojified_token_length);
                        current_token_length = 0;
                    }
                } else if (token_charset(current_char)) { // continuing the current token.
                    current_token_length++;
                } else { // dropping the current token.
                    current_token_length++;
                    full = !emoji_put(rdest, dest_size, &si, current_token, current_token_length);
                    current_token_length = 0;
                }
            }
        }
        if ((full == false) && (current_token_length > 0)) {
            emoji_put(rdest, dest_size, &si, current_token, current_token_length);
        }
    }
    rdest[si] = '\0';
}

void print_progress(uint64_t count, uint64_t max, barMode_t style) {
    int cols = 100 + 35;
    max = (count > max) ? count : max;
#if defined(HAVE_READLINE)
    static int prev_cols = 0;
    int tmp_cols;
    rl_get_screen_size(NULL, &tmp_cols);
    // if cols==0: impossible to get screen size, e.g. when scripted
    if (tmp_cols != 0) {
        // don't call it if cols==0, it would segfault
        rl_reset_screen_size(); // refresh Readline idea of the actual screen width
        rl_get_screen_size(NULL, &cols);

        if (cols < 36)
            return;
    }

    if (prev_cols > cols) {
        PrintAndLogEx(NORMAL, _CLEAR_ _TOP_ "");
    }
    prev_cols = cols;
#endif
    int width = cols - 35;

#define PERCENTAGE(V, T)   ((V * width) / T)
    // x/8 fractional part of the percentage
#define PERCENTAGEFRAC(V, T)   ((uint8_t)(((((float)V * width) / T) - ((V * width) / T)) * 8))

    const char *smoothtable[] = {
        "\xe2\x80\x80",
        "\xe2\x96\x8F",
        "\xe2\x96\x8E",
        "\xe2\x96\x8D",
        "\xe2\x96\x8C",
        "\xe2\x96\x8B",
        "\xe2\x96\x8A",
        "\xe2\x96\x89",
        "\xe2\x96\x88",
    };

    int mode = (g_session.emoji_mode == EMO_EMOJI);

    const char *block[] = {"#", "\xe2\x96\x88"};
    // use a 3-byte space in emoji mode to ease computations
    const char *space[] = {" ", "\xe2\x80\x80"};

    size_t unit = strlen(block[mode]);
    // +1 for \0
    char *bar = (char *)calloc(unit * width + 1, sizeof(uint8_t));
    if (bar == NULL) {
        fprintf(stderr, "Failed to allocate memory\n");
        return;
    }

    uint8_t value = PERCENTAGE(count, max);

    int i = 0;
    // prefix is added already.
    for (; i < unit * value; i += unit) {
        memcpy(bar + i, block[mode], unit);
    }
    if (i < unit * width) {
        // add last block
        if (mode == 1) {
            memcpy(bar + i, smoothtable[PERCENTAGEFRAC(count, max)], unit);
        } else {
            memcpy(bar + i, space[mode], unit);
        }
        i += unit;
    }
    // add spaces
    for (; i < unit * width; i += unit) {
        memcpy(bar + i, space[mode], unit);
    }
    // color buffer
    size_t collen = strlen(bar) + 40;
    char *cbar = (char *)calloc(collen, sizeof(uint8_t));
    if (cbar == NULL) {
        fprintf(stderr, "Failed to allocate memory\n");
        free(bar);
        return;
    }

    // Add colors
    if (g_session.supports_colors) {
        int p60 = unit * (width * 60 / 100);
        int p20 = unit * (width * 20 / 100);
        snprintf(cbar,  collen,  _GREEN_("%.*s"), p60, bar);
        snprintf(cbar + strlen(cbar), collen - strlen(cbar), _CYAN_("%.*s"), p20,  bar + p60);
        snprintf(cbar + strlen(cbar), collen - strlen(cbar), _YELLOW_("%.*s"), (int)(unit * width - p60 - p20), bar + p60 + p20);
    } else {
        snprintf(cbar,  collen,  "%s", bar);
    }

    switch (style) {
        case STYLE_BAR: {
            printf("\b%c[2K\r[" _YELLOW_("=")"] %s", 27, cbar);
            break;
        }
        case STYLE_MIXED: {
            printf("\b%c[2K\r[" _YELLOW_("=")"] %s [ %"PRIu64" mV / %2u V / %2u Vmax ]", 27, cbar, count, (uint32_t)(count / 1000), (uint32_t)(max / 1000));
            break;
        }
        case STYLE_VALUE: {
            printf("[" _YELLOW_("=")"] %"PRIu64" mV / %2u V / %2u Vmax   \r", count, (uint32_t)(count / 1000), (uint32_t)(max / 1000));
            break;
        }
    }
    fflush(stdout);
    free(bar);
    free(cbar);
}
