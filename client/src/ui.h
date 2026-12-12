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

#ifndef UI_H__
#define UI_H__

#include <pthread.h>
#include "common.h"
#include "comms.h"
#include "ansi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define _USE_MATH_DEFINES

// mingw gcc maps plain printf to ms_printf; client relies on C99 formats (UCRT / ANSI stdio)
#ifdef __MINGW32__
#define PM3_PRINTF_FORMAT gnu_printf
#else
#define PM3_PRINTF_FORMAT printf
#endif

typedef enum {STYLE_BAR, STYLE_MIXED, STYLE_VALUE} barMode_t;
typedef enum logLevel {NORMAL, SUCCESS, INFO, FAILED, WARNING, ERR, DEBUG, INPLACE, HINT} logLevel_t;
typedef enum emojiMode {EMO_ALIAS, EMO_EMOJI, EMO_ALTTEXT, EMO_NONE} emojiMode_t;
typedef enum clientdebugLevel {cdbOFF, cdbSIMPLE, cdbFULL} clientdebugLevel_t;
// typedef enum devicedebugLevel {ddbOFF, ddbERROR, ddbINFO, ddbDEBUG, ddbEXTENDED} devicedebugLevel_t;

// last item spItemCount used to auto map to number of files
typedef enum savePaths {spDefault, spDump, spTrace, spItemCount} savePaths_t;
typedef struct {int x; int y; int h; int w;} qtWindow_t;

typedef struct {
    bool preferences_loaded;
    bool stdinOnTTY;
    bool stdoutOnTTY;
    bool supports_colors;
    emojiMode_t emoji_mode;
    bool pm3_present;
    bool help_dump_mode;
    bool show_hints;
    bool dense_output;
    bool window_changed; // track if plot/overlay pos/size changed to save on exit
    qtWindow_t plot;
    qtWindow_t overlay;
    bool overlay_sliders;
    bool incognito;
    char *defaultPaths[spItemCount]; // Array should allow loop searching for files
    clientdebugLevel_t client_debug_level;
    barMode_t bar_mode;
//    uint8_t device_debug_level;
    uint16_t client_exe_delay;
    char *history_path;
    pm3_device_t *current_device;
    uint32_t timeout;
    uint32_t hf_field_timeout_sec;
    char *mqtt_server;
    char *mqtt_port;
    char *mqtt_topic;
} session_arg_t;

extern session_arg_t g_session;

#ifndef M_PI
#define M_PI 3.14159265358979323846264338327
#endif
#define MAX_PRINT_BUFFER 2048

#define PROMPT_CLEARLINE PrintAndLogEx(INPLACE, "                                          \r")
void PrintAndLogOptions(const char *str[][2], size_t size, size_t space);
void PrintAndLogEx(logLevel_t level, const char *fmt, ...) __attribute__((format(PM3_PRINTF_FORMAT, 2, 3)));
void PrintAndLogInfoHeaderWithWidth(const char *title, size_t width);
void PrintAndLogInfoHeader(const char *title);
void SetFlushAfterWrite(bool value);
bool GetFlushAfterWrite(void);
// Also hand every printed line to hook (NULL: none). Called under the print lock,
// text with ANSI codes and emoji aliases; the hook must not print.
typedef void (*print_hook_t)(const char *text, bool linefeed, bool inplace);
void SetPrintHook(print_hook_t hook);
// Also hand every printed chunk to cb (NULL: none), unless grabbed. Called under the print lock,
// text as grabbed: no ANSI codes, emoji alt text. Previous cb/ctx in prev_cb/prev_ctx if not NULL.
typedef void (*output_cb_t)(const char *text, void *ctx);
void SetOutputCallback(output_cb_t cb, void *ctx, output_cb_t *prev_cb, void **prev_ctx);
void memcpy_filter_ansi(void *dest, const void *src, size_t n, bool filter);
void memcpy_filter_rlmarkers(void *dest, const void *src, size_t n);
void memcpy_filter_emoji(void *dest, size_t dest_size, const void *src, size_t n, emojiMode_t mode);
void free_grabber(void);

// XDG place of a user file: config ($XDG_CONFIG_HOME/proxmark3/) or state ($XDG_STATE_HOME/proxmark3/)
typedef enum {
    PM3_DIR_CONFIG,
    PM3_DIR_STATE,
} user_dir_kind_t;
int searchHomeFilePath(char **foundpath, user_dir_kind_t kind, const char *subdir, const char *filename, bool create_home);
// Copy filename from the old ~/.proxmark3/ to its XDG place unless it is there already; the old file stays.
void migrateHomeFile(user_dir_kind_t kind, const char *filename);

extern pthread_mutex_t g_print_lock;

void print_progress(uint64_t count, uint64_t max, barMode_t style);

#ifdef __cplusplus
}
#endif
#endif
