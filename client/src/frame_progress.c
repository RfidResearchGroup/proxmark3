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
// Flasher progress
//-----------------------------------------------------------------------------

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <math.h>
#include <pthread.h>
#include "frame_progress.h"
#include "frame_data.h"
#include "util_posix.h"
#include "ansi.h"

// --- platform: terminal-width detection ----------------------------------/
#ifdef _WIN32
#  include <windows.h>
static int terminal_width(void) {
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
        return csbi.srWindow.Right - csbi.srWindow.Left + 1;
    }
    const char *c = getenv("COLUMNS");
    if (c) {
        int w = atoi(c);
        if (w > 0) {
            return w;
        }
    }
    return 80;
}
#else
#  include <sys/ioctl.h>
#  include <unistd.h>
static int terminal_width(void) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        return (int)ws.ws_col;
    }
    const char *c = getenv("COLUMNS");
    if (c) {
        int w = atoi(c);
        if (w > 0) {
            return w;
        }
    }
    return 80;
}
#endif

#define PALM_X 65
#define PALM_Y 9
#define IMPACT_X (FW - 2)
#define HOLD_PCT 51
#define RELEASE_PCT 80
#define IMPACT_PCT 92

// BAR_OVERHEAD = visible fixed chars in the bar line: " Flashing [" (11) + "] 100%" (6)
#define BAR_OVERHEAD 17
#define BAR_MIN       10     // minimum inner fill width
#define BAR_MAX      512     // guard against absurdly wide terminals
#define BAR_ROW   (FH + 2)   // terminal row for the progress bar (1-based)
#define AFTER_ROW (FH + 3)   // first free row after the animation+bar

// --- progress-bar role colours --------------------------------------------
// All escape sequences come from ansi.h, this only names the roles.
#define ANSI_BAR_LABEL    ANSI_CYAN            // label " Flashing "
#define ANSI_BAR_BRACKET  ANSI_WHITE           // brackets [ ]
#define ANSI_BAR_FILLED   ANSI_BRIGHT_CYAN     // filled  '='
#define ANSI_BAR_EMPTY    ANSI_DIM ANSI_WHITE  // empty   '-'
#define ANSI_BAR_PCT      ANSI_BRIGHT_YELLOW   // percentage number

static const char *GLYPHS = " .:;+xX#";

// --- shared state --------------------------------------------------------
static volatile sig_atomic_t g_resize = 0;   // set by SIGWINCH
static volatile int g_running  = 0;
static volatile int g_progress = 0;   // 0..100
static pthread_t g_thread;

// animation config – written once before hadouken_start()
static double g_fps        = 30.0;
static int    g_glyph_mode = 0;
static int    g_wave_mode  = 0;   // 0 = radial, 1 = beam

void hadouken_on_sigint(int s)  {
    (void)s;
    g_running = 0;
}

#ifndef _WIN32
void hadouken_on_sigwinch(int s) {
    (void)s;
    g_resize = 1;
}
#endif

/*
 * Compute the inner fill width for the progress bar from the current terminal
 * width, clamped to [BAR_MIN, BAR_MAX].
 */
static int bar_inner_width(int width) {
    int w = width - BAR_OVERHEAD;
    if (w < BAR_MIN) {
        w = BAR_MIN;
    }
    if (w > BAR_MAX) {
        w = BAR_MAX;
    }
    return w;
}

// --- colour helpers ------------------------------------------------------
static inline int clamp8(double v) {
    if (v < 0)   {
        return 0;
    }
    if (v > 255) {
        return 255;
    }
    return (int)(v + 0.5);
}

static const Cell ice = {0, 1, 112, 219, 255, 0};
static const Cell white = {0, 1, 235, 252, 255, 0};

static void stamp(Cell scene[FH][FW], int x, int y, const char *text, Cell ink) {
    if (y < 0 || y >= FH) {
        return;
    }
    for (; *text && x < FW; text++, x++) {
        if (x >= 0 && *text != ' ') {
            ink.ch = *text;
            scene[y][x] = ink;
        }
    }
}

static void draw_energy_ball(Cell scene[FH][FW], int pct, uint64_t now_ms) {
    if (pct < HOLD_PCT / 6) {
        stamp(scene, PALM_X, PALM_Y, ".", ice);
        return;
    }
    if (pct < HOLD_PCT / 3) {
        stamp(scene, PALM_X - 1, PALM_Y, "(+)", ice);
        return;
    }

    int x = PALM_X;
    int spread = 0;
    if (pct >= HOLD_PCT) {
        static const int shake[4] = {0, -1, 0, 1};
        x += shake[(now_ms / 65) % 4];
        spread = (pct < HOLD_PCT + 12) ? (HOLD_PCT + 12 - pct) / 3 : 0;
    } else if (pct >= HOLD_PCT / 2) {
        spread = 4 * (pct - HOLD_PCT / 2) / (HOLD_PCT - 1 - HOLD_PCT / 2);
    }
    stamp(scene, x - 1, PALM_Y - 1, ".+.", white);
    stamp(scene, x - 2, PALM_Y, "<#@#>", white);
    stamp(scene, x - 1, PALM_Y + 1, "'+'", white);
    if (pct >= HOLD_PCT / 2) {
        stamp(scene, x - 2, PALM_Y - 2, ".:::.", ice);
        stamp(scene, x - 4 - spread, PALM_Y - 1, ".+", ice);
        stamp(scene, x + 3 + spread, PALM_Y - 1, "+.", ice);
        stamp(scene, x - 5 - spread, PALM_Y, ":(", ice);
        stamp(scene, x + 4 + spread, PALM_Y, "):", ice);
        stamp(scene, x - 4 - spread, PALM_Y + 1, "'+", ice);
        stamp(scene, x + 3 + spread, PALM_Y + 1, "+'", ice);
        stamp(scene, x - 2, PALM_Y + 2, "':::'", ice);
    }
}

static void draw_release(Cell scene[FH][FW], int pct, int tip) {
    int tail = PALM_X;
    if (pct > RELEASE_PCT + 5) {
        double progress = (pct - RELEASE_PCT - 5) / 15.0;
        tail += (int)((IMPACT_X - PALM_X) * progress * progress);
    }
    for (int x = tail; x < tip; x++) {
        stamp(scene, x, PALM_Y, "=", ice);
        if (x - tail > 2 && tip - x > 2) {
            stamp(scene, x, PALM_Y - 1, "-", ice);
            stamp(scene, x, PALM_Y + 1, "-", ice);
        }
    }
    if (pct < IMPACT_PCT) {
        stamp(scene, tip - 2, PALM_Y - 1, ".>>", white);
        stamp(scene, tip - 3, PALM_Y, "==#>", white);
        stamp(scene, tip - 2, PALM_Y + 1, "'>>", white);
    } else {
        int spread = 1 + (pct - IMPACT_PCT) / 2;
        stamp(scene, tip - 1, PALM_Y, "-*<", white);
        for (int dy = 1; dy <= 3; dy++) {
            stamp(scene, tip - spread * (4 - dy) / 2, PALM_Y - dy - spread, "\\", ice);
            stamp(scene, tip - spread * (4 - dy) / 2, PALM_Y + dy + spread, "/", ice);
        }
    }
}

static void compose_frame(Cell scene[FH][FW], int pct, int glyph_mode, int mode, uint64_t now_ms) {
    double flight = (pct - RELEASE_PCT) / (double)(IMPACT_PCT - RELEASE_PCT);
    double travel = pow(fmin(1.0, fmax(0.0, flight)), 1.35);
    int tip = PALM_X + (int)lround((IMPACT_X - PALM_X) * travel);
    double front = (pct < HOLD_PCT) ? 32.0 - 30.0 * fmod(3.0 * pct / HOLD_PCT, 1.0) : tip - PALM_X + 4.0;
    int recoil = (pct > RELEASE_PCT && pct < RELEASE_PCT + 8);
    const Cell blank = {.ch = ' '};
    for (int y = 0; y < FH; y++) {
        for (int x = 0; x < FW; x++) {
            Cell cell = FRAME[y][x];
            if (pct == 100 && x >= PALM_X) {
                cell = blank;
            } else if (cell.fire && x >= PALM_X) {
                double dx = x - PALM_X + 4.0;
                double radius = mode ? dx : hypot(dx, 1.5 * (y - PALM_Y));
                double delta = (radius - front) / 2.5;
                double crest = (pct >= HOLD_PCT && pct < RELEASE_PCT) ? 0.0 : exp(-0.5 * delta * delta);
                double light = .07 + crest * ((pct < HOLD_PCT) ? .7 : .93);
                cell.r = clamp8((25 + 189 * crest) * light);
                cell.g = clamp8((145 + 97 * crest) * light);
                cell.b = clamp8(255 * light);
                if (glyph_mode && cell.ch != ' ') {
                    cell.ch = GLYPHS[1 + (int)(6 * light)];
                }
            } else if (recoil) {
                cell = (x + 1 < FW && !FRAME[y][x + 1].fire) ? FRAME[y][x + 1] : blank;
            }
            scene[y][x] = cell;
        }
    }
    if (pct < RELEASE_PCT) {
        draw_energy_ball(scene, pct, now_ms);
    } else if (pct < 100) {
        draw_release(scene, pct, tip);
    }
}

// --- line renderers ------------------------------------------------------

// Keep the projectile visible in narrower terminals.
static int render_anim_line(char *dst, const Cell row[FW], int first_col) {
    int len = 0;
    int last_r = -1, last_g = -1, last_b = -1, last_has = -2;
    int pending_blanks = 0;

    for (int x = first_col; x < FW; x++) {

        const Cell *c = &row[x];
        int ch = c->ch;
        int has = c->has;
        int r = 0;
        int g = 0;
        int b = 0;

        if (ch == ' ' && !has) {
            pending_blanks++;
            continue;
        }

        if (has) {
            r = c->r;
            g = c->g;
            b = c->b;
        }

        if (pending_blanks) {
            memset(dst + len, ' ', pending_blanks);
            len += pending_blanks;
            pending_blanks = 0;
        }

        if (has != last_has || r != last_r || g != last_g || b != last_b) {
            if (has) {
                len += sprintf(dst + len, ANSI_FG_RGB, r, g, b);
            } else {
                len += sprintf(dst + len, AEND);
            }
            last_has = has;
            last_r = r;
            last_g = g;
            last_b = b;
        }
        dst[len++] = (char)ch;
    }

    dst[len] = '\0';
    return len;
}

/*
 * Render the progress bar into dst.  bar_width is the inner fill width,
 * computed dynamically from the current terminal width each frame.
 *
 *  Flashing [========================================----] 100%
 *           ^<---------  bar_width chars  ----------->^
 */
static int render_progress_bar(char *dst, int pct, int bar_width) {
    int len = 0;
    int filled = (bar_width * pct) / 100;

    if (filled > bar_width) {
        filled = bar_width;
    }

    // label
    len += sprintf(dst + len, ANSI_BAR_LABEL " Flashing " AEND ANSI_BAR_BRACKET "[" AEND);

    // filled portion
    if (filled > 0) {
        len += sprintf(dst + len, ANSI_BAR_FILLED);
        for (int i = 0; i < filled; i++) {
            dst[len++] = '=';
        }
    }

    // empty portion
    if (filled < bar_width) {
        len += sprintf(dst + len, ANSI_BAR_EMPTY);
        for (int i = filled; i < bar_width; i++) {
            dst[len++] = '-';
        }
    }

    // closing bracket + percentage
    len += sprintf(dst + len, AEND ANSI_BAR_BRACKET "] " AEND ANSI_BAR_PCT "%3d" AEND "%%", pct);
    dst[len] = '\0';
    return len;
}

// --- animation thread ----------------------------------------------------
static void *anim_thread(void *arg) {
    (void)arg;

    // static keeps these off the thread stack (BSS)
    static char cur [FH][FW * 24 + 16];
    static char prev[FH][FW * 24 + 16];
    static Cell scene[FH][FW];
    static char out [FH * (FW * 24 + 32) + 512];

    // bar buf: BAR_MAX fill chars + ANSI escapes per char + fixed overhead
    static char bar [BAR_MAX + 256];

    int have_prev = 0;
    double frame_dt = 1.0 / g_fps;

    while (g_running) {
        uint64_t t0 = msclock();
        int pct = g_progress;   // single-read snapshot

        // On terminal resize: flush the diff cache so all rows redraw cleanly
        if (g_resize) {
            g_resize   = 0;
            have_prev  = 0;
        }

        // dynamic: re-queried every frame
        int width = terminal_width();
        int first_col = (width < FW) ? FW - width : 0;
        int bw = bar_inner_width(width);
        compose_frame(scene, pct, g_glyph_mode, g_wave_mode, t0);

        int n = 0;

        // sync on, home
        n += sprintf(out + n, _SYNC_ON_ _CURSOR_HOME_);

        // animation rows (with per-line diffing)
        for (int y = 0; y < FH; y++) {

            int len = render_anim_line(cur[y], scene[y], first_col);

            if (have_prev && strcmp(cur[y], prev[y]) == 0) {
                continue;
            }

            n += sprintf(out + n, _CURSOR_ROW_ _CLR_LINE_, y + 1);
            memcpy(out + n, cur[y], len);

            n += len;
            memcpy(prev[y], cur[y], len + 1);
        }

        // progress bar (always redrawn, width adapts to terminal)
        int blen = render_progress_bar(bar, pct, bw);
        n += sprintf(out + n, _CURSOR_ROW_ _CLR_LINE_, BAR_ROW);
        memcpy(out + n, bar, blen);
        n += blen;

        // reset, sync off
        n += sprintf(out + n, AEND _SYNC_OFF_);
        have_prev = 1;

        fwrite(out, 1, n, stdout);
        fflush(stdout);

        // fixed-timestep with render-time compensation
        double remain = frame_dt - (msclock() - t0) / 1000.0;
        if (remain > 0) {
            msleep((uint32_t)(remain * 1000));
        }
    }

    return NULL;
}

/*
 * Start the animation thread.
 *   fps        – frames per second (e.g. 30.0)
 *   glyph_mode – 1 = ASCII glyphs instead of colour blocks
 *   wave_mode  – 0 = radial rings, 1 = forward beam
 */
void hadouken_start(double fps, int glyph_mode, int wave_mode) {
    g_fps        = (fps > 0) ? fps : 30.0;
    g_glyph_mode = glyph_mode;
    g_wave_mode  = wave_mode;
    g_progress   = 0;
    g_running    = 1;

    // hide cursor, clear screen
    fputs(_CURSOR_HIDE_ _CLEAR_, stdout);
    fflush(stdout);
    pthread_create(&g_thread, NULL, anim_thread, NULL);
}

/*
 * Update the progress bar.
 * Safe to call from any thread.
 * pct is clamped to [0, 100].
 */
void hadouken_set_progress(int pct) {
    if (pct < 0) {
        pct = 0;
    }

    if (pct > 100) {
        pct = 100;
    }
    g_progress = pct;
}

/*
 * Stop the animation thread, then position the cursor on the line below the
 * progress bar and restore it so subsequent printf/puts output is visible.
 */
void hadouken_stop(void) {
    /* Wait 2 frame durations so the thread renders at least one more frame
     * with the final g_progress value (e.g. 100%) before we signal exit.
     * Without this, the thread may be mid-sleep and exit before painting 100%. */
    msleep((uint32_t)(2000.0 / g_fps));

    g_running = 0;
    pthread_join(g_thread, NULL);

    // Move below the progress bar, restore cursor visibility
    fprintf(stdout, _CURSOR_ROW_ AEND _CURSOR_SHOW_ "\n", AFTER_ROW);
    fflush(stdout);
}
