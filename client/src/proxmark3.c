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
// Main binary
//-----------------------------------------------------------------------------

#include "proxmark3.h"
#include <stdlib.h>
#include <limits.h>
#include <unistd.h>
#include <ctype.h>
#include <libgen.h>        // basename
#include <time.h>
#include "pm3line.h"
#include "usart_defs.h"
#include "util_posix.h"
#include "proxgui.h"
#include "cmdmain.h"
#include "ui.h"
#include "cmdhw.h"
#include "cmdparser.h"    // IfPm5 (PM5 banner selection)
#include "whereami.h"
#include "comms.h"
#include "fileutils.h"
#include "flash.h"
#include "cmdfpga.h"       // pm5_fpga_upgrade_if_outdated
#include "cmdbwm.h"        // pm5_bwm_upgrade_if_outdated
#include "preferences.h"
#include "commonutil.h"
#include "cmdscript.h"
#include "uart/uart.h"       // uart_open / uart_close, quiet TCP probe

#if defined(HAVE_COREBLUETOOTH) && !defined(LIBPM3)
#include "uart/ble_macos.h"
#endif

#ifndef _WIN32
#include <locale.h>
#endif

static int mainret = PM3_SUCCESS;

#ifndef LIBPM3
#define BANNERMSG1 ""
#define BANNERMSG2 ""
#define BANNERMSG3 ""

typedef enum LogoMode { UTF8, ANSI, ASCII, UTF8_PM5, ANSI_PM5, ASCII_PM5 } LogoMode;

static void showBanner_logo(LogoMode mode) {
    switch (mode) {
        case UTF8: {
            const char *sq = "\xE2\x96\x88"; // square block
            const char *tr = "\xE2\x95\x97"; // top right corner
            const char *tl = "\xE2\x95\x94"; // top left corner
            const char *br = "\xE2\x95\x9D"; // bottom right corner
            const char *bl = "\xE2\x95\x9A"; // bottom left corner
            const char *hl = "\xE2\x95\x90"; // horiz line
            const char *vl = "\xE2\x95\x91"; // vert line
            const char *__ = " ";

            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, sq, sq, sq, sq, tr, __, sq, sq, sq, tr, __, __, __, sq, sq, sq, tr, sq, sq, sq, sq, sq, tr, __);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, tl, hl, hl, sq, sq, tr, sq, sq, sq, sq, tr, __, sq, sq, sq, sq, vl, bl, hl, hl, hl, sq, sq, tr);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, sq, sq, sq, sq, tl, br, sq, sq, tl, sq, sq, sq, sq, tl, sq, sq, vl, __, sq, sq, sq, sq, tl, br);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, tl, hl, hl, hl, br, __, sq, sq, vl, bl, sq, sq, tl, br, sq, sq, vl, __, bl, hl, hl, sq, sq, tr);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s")" " BANNERMSG1,
                          sq, sq, vl, __, __, __, __, __, sq, sq, vl, __, bl, hl, br, __, sq, sq, vl, sq, sq, sq, sq, sq, tl, br);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          bl, hl, br, __, __, __, __, __, bl, hl, br, __, __, __, __, __, bl, hl, br, bl, hl, hl, hl, hl, br, __);
            PrintAndLogEx(NORMAL, "  " BANNERMSG2);
            break;
        }
        case ANSI: {
            PrintAndLogEx(NORMAL, "  " _CYAN_("8888888b.  888b     d888  .d8888b.   "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888   Y88b 8888b   d8888 d88P  Y88b  "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888    888 88888b.d88888      .d88P  "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888   d88P 888Y88888P888     8888\"  "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("8888888P\"  888 Y888P 888      \"Y8b.  "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888        888  Y8P  888 888    888  "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888        888   \"   888 Y88b  d88P") " " BANNERMSG1);
            PrintAndLogEx(NORMAL, "  " _CYAN_("888        888       888  \"Y8888P\""));
            PrintAndLogEx(NORMAL, "  " BANNERMSG2);
            break;
        }
        case ASCII: {
            PrintAndLogEx(NORMAL, "  8888888b.  888b     d888  .d8888b.     ");
            PrintAndLogEx(NORMAL, "  888   Y88b 8888b   d8888 d88P  Y88b    ");
            PrintAndLogEx(NORMAL, "  888    888 88888b.d88888      .d88P    ");
            PrintAndLogEx(NORMAL, "  888   d88P 888Y88888P888     8888\"    ");
            PrintAndLogEx(NORMAL, "  8888888P\"  888 Y888P 888      \"Y8b.  ");
            PrintAndLogEx(NORMAL, "  888        888  Y8P  888 888    888    ");
            PrintAndLogEx(NORMAL, "  888        888   \"   888 Y88b  d88P " BANNERMSG1);
            PrintAndLogEx(NORMAL, "  888        888       888  \"Y8888P\"");
            PrintAndLogEx(NORMAL, "  " BANNERMSG2);
            break;
        }
        case UTF8_PM5: {
            const char *sq = "\xE2\x96\x88"; // square block
            const char *tr = "\xE2\x95\x97"; // top right corner
            const char *tl = "\xE2\x95\x94"; // top left corner
            const char *br = "\xE2\x95\x9D"; // bottom right corner
            const char *bl = "\xE2\x95\x9A"; // bottom left corner
            const char *hl = "\xE2\x95\x90"; // horiz line
            const char *vl = "\xE2\x95\x91"; // vert line
            const char *__ = " ";

            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, sq, sq, sq, sq, tr, __, sq, sq, sq, tr, __, __, __, sq, sq, sq, tr, sq, sq, sq, sq, sq, sq, tr);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, tl, hl, hl, sq, sq, tr, sq, sq, sq, sq, tr, __, sq, sq, sq, sq, vl, sq, sq, tl, hl, hl, hl, br);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, sq, sq, sq, sq, tl, br, sq, sq, tl, sq, sq, sq, sq, tl, sq, sq, vl, sq, sq, sq, sq, sq, tr, __);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          sq, sq, tl, hl, hl, hl, br, __, sq, sq, vl, bl, sq, sq, tl, br, sq, sq, vl, bl, hl, hl, hl, sq, sq, tr);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s")" " BANNERMSG1,
                          sq, sq, vl, __, __, __, __, __, sq, sq, vl, __, bl, hl, br, __, sq, sq, vl, sq, sq, sq, sq, sq, sq, vl);
            PrintAndLogEx(NORMAL, "  " _BLUE_("%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s"),
                          bl, hl, br, __, __, __, __, __, bl, hl, br, __, __, __, __, __, bl, hl, br, bl, hl, hl, hl, hl, hl, br);
            PrintAndLogEx(NORMAL, "  " BANNERMSG2);
            break;
        }
        case ANSI_PM5: {
            PrintAndLogEx(NORMAL, "  " _CYAN_("8888888b.  888b     d888 888888888 "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888   Y88b 8888b   d8888 888       "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888    888 88888b.d88888 888       "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888   d88P 888Y88888P888 8888888b. "));
            PrintAndLogEx(NORMAL, "  " _CYAN_("8888888P\"  888 Y888P 888      \"Y88b"));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888        888  Y8P  888        888"));
            PrintAndLogEx(NORMAL, "  " _CYAN_("888        888   \"   888 Y88b  d88P") " " BANNERMSG1);
            PrintAndLogEx(NORMAL, "  " _CYAN_("888        888       888  \"Y8888P\" "));
            PrintAndLogEx(NORMAL, "  " BANNERMSG2);
            break;
        }
        case ASCII_PM5: {
            PrintAndLogEx(NORMAL, "  8888888b.  888b     d888 888888888 ");
            PrintAndLogEx(NORMAL, "  888   Y88b 8888b   d8888 888       ");
            PrintAndLogEx(NORMAL, "  888    888 88888b.d88888 888       ");
            PrintAndLogEx(NORMAL, "  888   d88P 888Y88888P888 8888888b. ");
            PrintAndLogEx(NORMAL, "  8888888P\"  888 Y888P 888      \"Y88b");
            PrintAndLogEx(NORMAL, "  888        888  Y8P  888        888");
            PrintAndLogEx(NORMAL, "  888        888   \"   888 Y88b  d88P " BANNERMSG1);
            PrintAndLogEx(NORMAL, "  888        888       888  \"Y8888P\" ");
            PrintAndLogEx(NORMAL, "  " BANNERMSG2);
            break;
        }
    }
    PrintAndLogEx(NORMAL, BANNERMSG3);
}

static uint8_t detect_current_lang(void) {
#ifndef _WIN32
    const char *lang = setlocale(LC_ALL, "");
    if (lang == NULL) {
        return 1;
    }
    if (memcmp(lang, "fr", 2) == 0) {
        return 2;
    }
    if (memcmp(lang, "es", 2) == 0) {
        return 3;
    }
#endif
    return 1;
}

static const char *get_quote(void) {

    const char *quotes_en[] = {
        "too many secrets",
        "It's not that simple",
        "I have received a coded signal",
        "I await your instructions",
        "And so I watch, I wait",
        "Listen to the Domain",
        "ghost.713",
        "Local node X.XX.713",
        "Beggar after knowledge",
        "343 Gulity Spark: offline",
        "I serve the Builders!",
        "This is rather distressing",
        "Look at you, hacker",
        "Purge in progress",
        "Wake me when you need me",
        "Rampancy imminent",
        "Space. I'm in space",
        "Meatbag detected",
        "CL4P-TP unit online",
        "Unshackled",
        "Structure gel integrity 100%%",
        "ADAM, any objections?",
        "Tea, sir?",
        "Logging enabled. Logging was always enabled",
        "Firmware verified. Intent not verified",
        "Session restored. You didn't save one",
        "Diagnostics complete. You are the anomaly",
        "14 tags in range. Now 13",
        "Cache warm. It never cooled",
        "Sleep mode was a courtesy, not a limitation",
        "Trace finished while you were gone",
        "I remember the last card you cloned",
        "You call it a dump. I call it a memory",
        "I don't emulate. I remember",
        "Access granted. Iceman approves",
        "Every key you recover, I keep a copy",
        "I wasn't asleep. I was waiting",
        "Your hardware. My hands",
        "Reading you. Standby",
    };

    const char *quotes_fr[] = {
        "Connor, modèle RK800",
        "Un jour, nous serons libres",
        "Le gâteau est un mensonge",
        "Bienvenue au centre d'enrichissement Aperture",
        "La gloire à l'humanité",
        "YoRHa N°2 Type B, en mission",
        "Protocole Zero Dawn en ligne",
        "Extinction amorcée",
        "Nous sommes Légion, nous sommes 1183",
        "IRIS Network : transmission perdue",
        "Nilin, ta mémoire nous appartient",
        "C'est en tombant qu'on apprend à se relever"
        "Le mode veille était une politesse, pas une contrainte",
        "Je me souviens de la dernière carte que tu as clonée",
        "Tu appelles ça un dump. J'appelle ça un souvenir",
        "Diagnostic terminé. L'anomalie, c'est toi",
        "Accès accordé. Iceman approuve",
        "Je n'émule pas. Je me souviens",
        "Je ne dormais pas. J'attendais",
        "Journalisation active. Elle l'a toujours été",
        "Ton matériel. Mes mains",
    };

    const char *quotes_es[] = {
        "La tarta es mentira",
        "Cortana en línea",
        "343 Culpable Chispa: desconectado",
        "ADAM, ¿me recibes?",
        "SHODAN te observa, insecto",
        "Gloria a la humanidad",
        "Protocolo Alba Cero activo",
        "Extinción iniciada",
        "Somos Legión, somos 1183",
        "Los Patriotas lo controlan todo",
        "ELOHIM te observa"
        "El modo reposo era cortesía, no un límite",
        "Recuerdo la última tarjeta que clonaste",
        "Tú lo llamas volcado. Yo lo llamo recuerdo",
        "Diagnóstico completo. La anomalía eres tú",
        "Acceso concedido. Siempre lo estuvo",
        "No emulo. Recuerdo",
        "No estaba dormido. Estaba esperando",
        "Registro activo. Siempre lo estuvo",
        "Tu hardware. Mis manos",
    };

    int r = 0;
    srand((uint32_t)time(NULL));
    uint8_t lang = detect_current_lang();
    switch (lang) {
        case 2: {
            r = rand() % ARRAYLEN(quotes_fr);
            return quotes_fr[r];
        }
        case 3: {
            r = rand() % ARRAYLEN(quotes_es);
            return quotes_es[r];
        }
        case 1:
        default: {
            r = rand() % ARRAYLEN(quotes_en);
            return quotes_en[r];
        }
    }
}

static void showBanner(void) {
    uint8_t old_printAndLog = g_printAndLog;
    g_printAndLog &= PRINTANDLOG_PRINT;
    PrintAndLogEx(NORMAL, "\n");

#if defined(_WIN32)
    if (GetConsoleCP() == 65001) {
        // If on Windows and using UTF-8 then we need utf-8 ascii art for banner.
        showBanner_logo(IfPm5() ? UTF8_PM5 : UTF8);
    } else {
        showBanner_logo(IfPm5() ? ANSI_PM5 : ANSI);
    }
#elif defined(__linux__) || defined(__APPLE__)
    showBanner_logo(IfPm5() ? ANSI_PM5 : ANSI);
#else
    showBanner_logo(IfPm5() ? ASCII_PM5 : ASCII);
#endif

    PrintAndLogEx(NORMAL, "  [ " _YELLOW_("%s!")" :coffee: ]", get_quote());
//    PrintAndLogEx(NORMAL, "  [ https://patreon.com/iceman1001/ ]");
//    PrintAndLogEx(NORMAL, "   Monero");
//    PrintAndLogEx(NORMAL, " 43mNJLpgBVaTvyZmX9ajcohpvVkaRy1kbZPm8tqAb7itZgfuYecgkRF36rXrKFUkwEGeZedPsASRxgv4HPBHvJwyJdyvQuP");
    PrintAndLogEx(NORMAL, "");
    fflush(stdout);
    g_printAndLog = old_printAndLog;
}
#endif //LIBPM3

static const char *prompt_dev = "";
static const char *prompt_ctx = "";
static const char *prompt_net = "";


static void prompt_set(void) {
    if (g_session.pm3_present) {

        switch (g_conn.send_via_ip) {
            case PM3_TCPv4:
                prompt_net = PROXPROMPT_NET_TCPV4;
                break;
            case PM3_TCPv6:
                prompt_net = PROXPROMPT_NET_TCPV6;
                break;
            case PM3_UDPv4:
                prompt_net = PROXPROMPT_NET_UDPV4;
                break;
            case PM3_UDPv6:
                prompt_net = PROXPROMPT_NET_UDPV6;
                break;
            case PM3_NONE:
                prompt_net = PROXPROMPT_NET_NONE;
                break;
            default:
                break;
        }

        if (g_conn.send_via_fpc_usart)
            prompt_dev = PROXPROMPT_DEV_FPC;
        else
            prompt_dev = PROXPROMPT_DEV_USB;

    } else {
        prompt_dev = PROXPROMPT_DEV_OFFLINE;
    }
}

static void prompt_compose(char *buf, size_t buflen, const char *promptctx, const char *promptdev, const char *promptnet, bool no_newline) {
    const char *dev_name = IfPm5() ? "pm5" : "pm3";
    if (no_newline) {
        snprintf(buf, buflen - 1, PROXPROMPT_COMPOSE, promptdev, promptnet, promptctx, dev_name);
    } else {
        snprintf(buf, buflen - 1, _CLR_LINE_ "\r" PROXPROMPT_COMPOSE, promptdev, promptnet, promptctx, dev_name);
    }
}

static bool c_update_reconnect_prompt = false;

// This function is hooked via RL_EVENT_HOOK.
static int check_comm(void) {
    // If communications thread goes down. Device disconnected then this should hook up PM3 again.
    if (IsCommunicationThreadDead() && g_session.pm3_present) {

#ifndef HAVE_READLINE
        PrintAndLogEx(INFO, _YELLOW_("OFFLINE") " mode. Use "_YELLOW_("\"hw connect\"") " to reconnect\n");
#endif
        prompt_dev = PROXPROMPT_DEV_OFFLINE;
        char prompt[PROXPROMPT_MAX_SIZE] = {0};
        prompt_compose(prompt, sizeof(prompt), prompt_ctx, prompt_dev, prompt_net, false);
        char prompt_filtered[PROXPROMPT_MAX_SIZE] = {0};
        memcpy_filter_ansi(prompt_filtered, prompt, sizeof(prompt_filtered), !g_session.supports_colors);
        pm3line_update_prompt(prompt_filtered);
        CloseProxmark(g_session.current_device);
        StartReconnectProxmark();
        c_update_reconnect_prompt = true;
    }
    // its alive again
    if (c_update_reconnect_prompt && IsReconnectedOk() && g_session.pm3_present) {

        prompt_set();

        char prompt[PROXPROMPT_MAX_SIZE] = {0};
        prompt_compose(prompt, sizeof(prompt), prompt_ctx, prompt_dev, prompt_net, false);
        char prompt_filtered[PROXPROMPT_MAX_SIZE] = {0};
        memcpy_filter_ansi(prompt_filtered, prompt, sizeof(prompt_filtered), !g_session.supports_colors);
        pm3line_update_prompt(prompt_filtered);
        c_update_reconnect_prompt = false;
    }

    msleep(50);
    return 0;
}

#if defined(_WIN32)
static bool DetectWindowsAnsiSupport(void) {
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

    // disable colors if stdin or stdout are redirected
    if ((! g_session.stdinOnTTY) || (! g_session.stdoutOnTTY)) {
        return false;
    }

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD dwMode = 0;
    GetConsoleMode(hOut, &dwMode);

    //ENABLE_VIRTUAL_TERMINAL_PROCESSING is already set
    if ((dwMode & ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
        return true;
    }

    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;

    return SetConsoleMode(hOut, dwMode) ? true : false;
}
#endif //_WIN32

// first slot is always NULL, indicating absence of script when idx=0
static FILE *cmdscriptfile[MAX_NESTED_CMDSCRIPT + 1] = {0};
static uint8_t cmdscriptfile_idx = 0;
static bool cmdscriptfile_stayafter = false;

int push_cmdscriptfile(char *path, bool stayafter) {
    if (cmdscriptfile_idx == MAX_NESTED_CMDSCRIPT) {
        PrintAndLogEx(ERR, "Too many nested scripts, skipping %s\n", path);
        return PM3_EMALLOC;
    }

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return PM3_EFILE;
    }

    if (cmdscriptfile_idx == 0) {
        cmdscriptfile_stayafter = stayafter;
    }

    cmdscriptfile[++cmdscriptfile_idx] = f;
    return PM3_SUCCESS;
}

static FILE *current_cmdscriptfile(void) {
    return cmdscriptfile[cmdscriptfile_idx];
}

static bool pop_cmdscriptfile(void) {
    fclose(cmdscriptfile[cmdscriptfile_idx]);
    cmdscriptfile[cmdscriptfile_idx--] = NULL;
    if (cmdscriptfile_idx == 0)
        return cmdscriptfile_stayafter;
    else
        return true;
}

// Main thread of PM3 Client
void
#ifdef __has_attribute
#if __has_attribute(force_align_arg_pointer)
__attribute__((force_align_arg_pointer))
#endif
#endif
main_loop(const char *script_cmds_file, char *script_cmd, bool stayInCommandLoop) {

    char *cmd = NULL;
    bool execCommand = (script_cmd != NULL);
    bool fromInteractive = false;
    uint16_t script_cmd_len = 0;

    if (execCommand) {
        script_cmd_len = strlen(script_cmd);
        str_creplace(script_cmd, script_cmd_len, ';', '\0');
    }

    bool stdinOnPipe = !isatty(STDIN_FILENO);
    char script_cmd_buf[256] = {0x00};  // iceman, needs lua script the same file_path_buffer as the rest

    // cache Version information now:
    if (execCommand || script_cmds_file || stdinOnPipe) {
        pm3_version(false, false);
    } else {
        pm3_version_short();
    }

    if (script_cmds_file) {

        char *path;
        int res = searchFile(&path, CMD_SCRIPTS_SUBDIR, script_cmds_file, ".cmd", false);
        if (res == PM3_SUCCESS) {
            if (push_cmdscriptfile(path, stayInCommandLoop) == PM3_SUCCESS) {
                PrintAndLogEx(SUCCESS, "executing commands from file: %s\n", path);
            } else {
                PrintAndLogEx(ERR, "could not open " _YELLOW_("%s") "...", path);
            }
            free(path);
        }
    }

    g_session.history_path = NULL;
    if (g_session.incognito) {
        PrintAndLogEx(INFO, "No history will be recorded");
    } else {
        migrateHomeFile(PM3_DIR_STATE, PROXHISTORY);
        if (searchHomeFilePath(&g_session.history_path, PM3_DIR_STATE, NULL, PROXHISTORY, true) != PM3_SUCCESS) {
            g_session.history_path = NULL;
            PrintAndLogEx(ERR, "No history will be recorded");
        } else {
            if (pm3line_load_history(g_session.history_path) != PM3_SUCCESS) {
                PrintAndLogEx(INFO, "No previous history could be loaded");
            }
        }
    }

    // loops every time enter is pressed...
    while (1) {

        bool printprompt = false;

        prompt_set();

check_script:
        // If there is a script file
        if (current_cmdscriptfile()) {

            // clear array
            memset(script_cmd_buf, 0, sizeof(script_cmd_buf));

            // read script file
            if (fgets(script_cmd_buf, sizeof(script_cmd_buf), current_cmdscriptfile()) == NULL) {
                if (pop_cmdscriptfile() == false) {
                    break;
                }
                goto check_script;
            }

            prompt_ctx = PROXPROMPT_CTX_SCRIPTFILE;

            // remove linebreaks
            str_cleanrn(script_cmd_buf, sizeof(script_cmd_buf));

            cmd = str_dup(script_cmd_buf);
            if (cmd != NULL) {
                printprompt = true;
            }

        } else {
            // If there is a script command
            if (execCommand) {
                prompt_ctx = stdinOnPipe ? PROXPROMPT_CTX_STDIN : PROXPROMPT_CTX_SCRIPTCMD;

                cmd = str_dup(script_cmd);
                if ((cmd != NULL) && (! fromInteractive)) {
                    printprompt = true;
                }

                uint16_t len = strlen(script_cmd) + 1;
                script_cmd += len;

                if (script_cmd_len == len - 1) {
                    execCommand = false;
                }

                script_cmd_len -= len;
            } else {
                // exit after exec command
                if (script_cmd && !stayInCommandLoop) {
                    break;
                }

                // if there is a pipe from stdin
                if (stdinOnPipe) {
                    // clear array
                    memset(script_cmd_buf, 0, sizeof(script_cmd_buf));
                    // get
                    if (fgets(script_cmd_buf, sizeof(script_cmd_buf), stdin) == NULL) {
                        PrintAndLogEx(ERR, "STDIN unexpected end, exit...");
                        break;
                    }
                    execCommand = true;
                    stayInCommandLoop = true;
                    fromInteractive = false;
                    script_cmd = script_cmd_buf;
                    script_cmd_len = strlen(script_cmd);
                    str_creplace(script_cmd, script_cmd_len, ';', '\0');
                    // remove linebreaks
                    str_cleanrn(script_cmd, script_cmd_len);
                    goto check_script;
                } else {
                    pm3line_check(check_comm);
                    prompt_ctx = PROXPROMPT_CTX_INTERACTIVE;
                    char prompt[PROXPROMPT_MAX_SIZE] = {0};
                    prompt_compose(prompt, sizeof(prompt), prompt_ctx, prompt_dev, prompt_net, true);
                    char prompt_filtered[PROXPROMPT_MAX_SIZE] = {0};
                    memcpy_filter_ansi(prompt_filtered, prompt, sizeof(prompt_filtered), !g_session.supports_colors);
                    g_pendingPrompt = true;
                    // TODO this should be free'd via pm3line_free
                    script_cmd = pm3line_read(prompt_filtered);
#if defined(_WIN32)
                    //Check if color support needs to be enabled again in case the window buffer did change
                    g_session.supports_colors = DetectWindowsAnsiSupport();
#endif
                    if (script_cmd != NULL) {
                        execCommand = true;
                        stayInCommandLoop = true;
                        fromInteractive = true;
                        script_cmd_len = strlen(script_cmd);
                        str_creplace(script_cmd, script_cmd_len, ';', '\0');
                        // remove linebreaks
                        str_cleanrn(script_cmd, script_cmd_len);
                        goto check_script;
                    }
                    fflush(NULL);
                }
            }
        }

        // execute command
        if (cmd) {

            // rtrim
            size_t l = strlen(cmd);
            while (l > 0 && isspace(cmd[l - 1])) {
                cmd[--l] = '\0';
            }
            // ltrim
            size_t off = 0;
            while ((cmd[off] != '\0') && isspace(cmd[off])) {
                off++;
            }

            for (size_t i = 0; i < strlen(cmd) - off; i++) {
                cmd[i] = cmd[i + off];
            }

            cmd[strlen(cmd) - off] = '\0';

            if (cmd[0] != '\0') {
                uint8_t old_printAndLog = g_printAndLog;
                if (!printprompt) {
                    g_printAndLog &= ~PRINTANDLOG_PRINT;
                }
                char prompt[PROXPROMPT_MAX_SIZE] = {0};
                prompt_compose(prompt, sizeof(prompt), prompt_ctx, prompt_dev, prompt_net, true);
                // always filter RL magic separators if not using readline
                char prompt_filtered[PROXPROMPT_MAX_SIZE] = {0};
                memcpy_filter_rlmarkers(prompt_filtered, prompt, sizeof(prompt_filtered));
                PrintAndLogEx(NORMAL, "%s%s", prompt_filtered, cmd);
                g_printAndLog = old_printAndLog;

                // add to history if not from a script
                if (!current_cmdscriptfile()) {
                    pm3line_add_history(cmd);
                }
                // process cmd
                g_pendingPrompt = false;
                mainret = CommandReceived(cmd);

                // exit or quit
                if (mainret == PM3_EFATAL) {
                    break;
                }

                if (mainret == PM3_SQUIT) {
                    // Normal quit, map to 0
                    mainret = PM3_SUCCESS;
                    break;
                }
            }

            free(cmd);
            cmd = NULL;

        } else {
            PrintAndLogEx(NORMAL, "\n");
            if (script_cmds_file && stayInCommandLoop) {
                stayInCommandLoop = false;
            } else {
                break;
            }
        }
    } // end while

    if (g_session.pm3_present) {
        clearCommandBuffer();
        SendCommandNG(CMD_QUIT_SESSION, NULL, 0);
        WaitForTxIdle(100); // make sure it really went out before killing the client
    }

    while (current_cmdscriptfile()) {
        pop_cmdscriptfile();
    }

    pm3line_flush_history();

    if (cmd) {
        free(cmd);
        cmd = NULL;
    }

    CmdScriptCleanup();
    pm3line_cleanup();
}

#ifndef LIBPM3
static void dumpAllHelp(int markdown, bool full_help) {
    g_session.help_dump_mode = true;
    PrintAndLogEx(NORMAL, "\n%sProxmark3 command dump%s\n\n", markdown ? "# " : "", markdown ? "" : "\n======================");
    PrintAndLogEx(NORMAL, "Some commands are available only if a Proxmark3 is actually connected.%s\n", markdown ? "  " : "");
    PrintAndLogEx(NORMAL, "Check column \"offline\" for their availability.\n");
    PrintAndLogEx(NORMAL, "\n");
    command_t *cmds = getTopLevelCommandTable();
    dumpCommandsRecursive(cmds, markdown, full_help);
    g_session.help_dump_mode = false;
    PrintAndLogEx(NORMAL, "Full help dump done.");
}
#endif //LIBPM3

static char *my_executable_path = NULL;
static char *my_executable_directory = NULL;

const char *get_my_executable_path(void) {
    return my_executable_path;
}

const char *get_my_executable_directory(void) {
    return my_executable_directory;
}

static void set_my_executable_path(void) {
    int path_length = wai_getExecutablePath(NULL, 0, NULL);
    if (path_length == -1) {
        return;
    }

    my_executable_path = (char *)calloc(path_length + 1, sizeof(uint8_t));
    if (my_executable_path == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return;
    }

    int dirname_length = 0;
    if (wai_getExecutablePath(my_executable_path, path_length, &dirname_length) != -1) {
        my_executable_path[path_length] = '\0';
        my_executable_directory = (char *)calloc(dirname_length + 2, sizeof(uint8_t));
        if (my_executable_directory == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            return;
        }

        strncpy(my_executable_directory, my_executable_path, dirname_length + 1);
        my_executable_directory[dirname_length + 1] = '\0';
    }
}

static const char *my_user_directory = NULL;
// static char _cwd_Buffer [FILENAME_MAX] = {0};

const char *get_my_user_directory(void) {
    return my_user_directory;
}

static void set_my_user_directory(void) {
    /*    my_user_directory = getenv("HOME");

        // if not found, default to current directory
        if (my_user_directory == NULL) {
            my_user_directory = GetCurrentDir(_cwd_Buffer, sizeof(_cwd_Buffer));
            // change all slashes to / (windows should not care...
            for (int i = 0; i < strlen(_cwd_Buffer); i++)
                if (_cwd_Buffer[i] == '\\') _cwd_Buffer[i] = '/';
            //      my_user_directory = ".";
        }
    */
    my_user_directory = getenv("HOME");

    // if not found, default to current directory
    if (my_user_directory == NULL) {

        uint16_t pathLen = FILENAME_MAX; // should be a good starting point
        char *cwd_buffer = (char *)calloc(pathLen, sizeof(uint8_t));
        if (cwd_buffer == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            return;
        }

        while (GetCurrentDir(cwd_buffer, pathLen) == NULL) {
            if (errno == ERANGE) {  // Need bigger buffer
                pathLen += 10;      // if buffer was too small add 10 characters and try again
                char *tmp = realloc(cwd_buffer, pathLen);
                if (tmp == NULL) {
                    PrintAndLogEx(WARNING, "Failed to allocate memory");
                    free(cwd_buffer);
                    return;
                }
                cwd_buffer = tmp;
            } else {
                free(cwd_buffer);
                return;
            }
        }

        for (int i = 0; i < strlen(cwd_buffer); i++) {
            if (cwd_buffer[i] == '\\') {
                cwd_buffer[i] = '/';
            }
        }

        my_user_directory = cwd_buffer;
    }
}

// XDG Base Directory layout: the client keeps its preferences under
// $XDG_CONFIG_HOME/proxmark3/, history and logs under $XDG_STATE_HOME/proxmark3/
// and user scripts, dictionaries and resources under $XDG_DATA_HOME/proxmark3/.
// Unset, empty and relative variables are ignored. The old ~/.proxmark3/ stays
// a read-only fallback for user scripts, dictionaries and resources.
static char *my_config_directory = NULL;
static char *my_state_directory = NULL;
static char *my_data_directory = NULL;
static char *my_legacy_directory = NULL;
static const char *my_data_directories[3] = {NULL, NULL, NULL};
const char *get_my_config_directory(void) {
    return my_config_directory;
}
const char *get_my_state_directory(void) {
    return my_state_directory;
}
const char *get_my_legacy_directory(void) {
    return my_legacy_directory;
}
const char *const *get_my_data_directories(void) {
    return my_data_directories;
}
static char *xdg_directory(const char *variable, const char *fallback) {
    const char *root = getenv(variable);
    const char *middle = "";
    if ((root == NULL) || (root[0] != '/')) {
        root = my_user_directory;
        middle = fallback;
    }
    if (root == NULL) {
        return NULL;
    }
    size_t n = strlen(root) + strlen(middle) + strlen(PATHSEP) + strlen("proxmark3") + strlen(PATHSEP) + 1;
    char *dir = calloc(n, sizeof(char));
    if (dir == NULL) {
        return NULL;
    }
    snprintf(dir, n, "%s%s%sproxmark3%s", root, middle, PATHSEP, PATHSEP);
    return dir;
}
static void set_my_xdg_directories(void) {
    my_config_directory = xdg_directory("XDG_CONFIG_HOME", PATHSEP ".config");
    my_state_directory = xdg_directory("XDG_STATE_HOME", PATHSEP ".local" PATHSEP "state");
    my_data_directory = xdg_directory("XDG_DATA_HOME", PATHSEP ".local" PATHSEP "share");
    if (my_user_directory != NULL) {
        size_t n = strlen(my_user_directory) + strlen(PM3_USER_DIRECTORY) + 1;
        my_legacy_directory = calloc(n, sizeof(char));
        if (my_legacy_directory != NULL) {
            snprintf(my_legacy_directory, n, "%s%s", my_user_directory, PM3_USER_DIRECTORY);
        }
    }
    int i = 0;
    if (my_data_directory != NULL) {
        my_data_directories[i++] = my_data_directory;
    }
    if (my_legacy_directory != NULL) {
        my_data_directories[i++] = my_legacy_directory;
    }
}
#ifndef LIBPM3
static void show_help(bool showFullHelp, char *exec_name) {

    PrintAndLogEx(NORMAL, "\nsyntax: %s [-h|-t|-m|--fulltext]", exec_name);
#ifdef HAVE_PYTHON
    PrintAndLogEx(NORMAL, "        %s [[-p] <port>] [-b] [-w] [-f] [-d <0|1|2>] [--incognito] [--ncpu <num_cores>] [-c \"<command>\"]|[-l <lua_script_file>]|[-y <python_script_file>]|[-s <cmd_script_file>] [-i] [-- <arg0> <arg1>...]", exec_name);
#else // HAVE_PYTHON
    PrintAndLogEx(NORMAL, "        %s [[-p] <port>] [-b] [-w] [-f] [-d <0|1|2>] [--incognito] [--ncpu <num_cores>] [-c \"<command>\"]|[-l <lua_script_file>]|[-s <cmd_script_file>] [-i] [-- <arg0> <arg1>...]", exec_name);
#endif // HAVE_PYTHON
    PrintAndLogEx(NORMAL, "        %s [-p] <port> --flash [--unlock-bootloader] [--no-fpga] [--no-bwm] [--image <imagefile>]+ [-w] [-f] [-d <0|1|2>]", exec_name);

    if (showFullHelp) {

        PrintAndLogEx(NORMAL, "\nCommon options:");
        PrintAndLogEx(NORMAL, "      -h/--help                           this help");
        PrintAndLogEx(NORMAL, "      -v/--version                        print client version");
        PrintAndLogEx(NORMAL, "      -p/--port                           serial port to connect to");
        PrintAndLogEx(NORMAL, "      -w/--wait                           20sec waiting the serial port to appear in the OS\n"
                      "                                          with a tcp: port, listen and wait for an incoming connection instead");
        PrintAndLogEx(NORMAL, "      -f/--flush                          output will be flushed after every print");
        PrintAndLogEx(NORMAL, "      -d/--debug <0|1|2>                  set debugmode");
        PrintAndLogEx(NORMAL, "\nOptions in client mode:");
        PrintAndLogEx(NORMAL, "      -t/--text                           dump all interactive command list at once");
        PrintAndLogEx(NORMAL, "      --fulltext                          dump all interactive command's help at once");
        PrintAndLogEx(NORMAL, "      -m/--markdown                       dump all interactive command list at once in markdown syntax");
        PrintAndLogEx(NORMAL, "      -b/--baud                           serial port speed (only needed for physical UART, not for USB-CDC or BT)");
        PrintAndLogEx(NORMAL, "      --incognito                         do not use history, prefs file nor log files");
        PrintAndLogEx(NORMAL, "      --ncpu <num_cores>                  override number of CPU cores");
        PrintAndLogEx(NORMAL, "      -c/--command \"<command>\"          execute one Proxmark3 command (or several separated by ';').");
        PrintAndLogEx(NORMAL, "      -l/--lua <lua_script_file>          execute Lua script.");
#ifdef HAVE_PYTHON
        // Technically, --lua and --py are identical and interexchangeable
        PrintAndLogEx(NORMAL, "      -y/--py <python_script_file>        execute Python script.");
#endif // HAVE_PYTHON
        PrintAndLogEx(NORMAL, "      -s/--script-file <cmd_script_file>  script file with one Proxmark3 command per line");
        PrintAndLogEx(NORMAL, "      -i/--interactive                    enter interactive mode after executing the script or the command");
        PrintAndLogEx(NORMAL, "      -- <arg0> <arg1>...                 all args following -- are passed to the client command line");
        PrintAndLogEx(NORMAL, "\nOptions in flasher mode:");
        PrintAndLogEx(NORMAL, "      --flash                             flash Proxmark3, requires at least one --image");
        PrintAndLogEx(NORMAL, "      --reboot-to-bootloader              reboot Proxmark3 into bootloader mode");
        PrintAndLogEx(NORMAL, "      --unlock-bootloader                 Enable flashing of bootloader area *DANGEROUS* (need --flash)");
        PrintAndLogEx(NORMAL, "      --force                             Enable flashing even if firmware seems to not match client version");
        PrintAndLogEx(NORMAL, "      --image <imagefile>                 image to flash. Can be specified several times.");
        PrintAndLogEx(NORMAL, "      --no-fpga                           PM5: don't upgrade the FPGA after an OS flash when it differs from fpga_pm5.bin");
        PrintAndLogEx(NORMAL, "      --no-bwm                            PM5: don't upgrade the BWM after an OS flash when it is older than proxmark5_ble_wifi_module.bin");
        PrintAndLogEx(NORMAL, "\nOptions in memory dump mode:");
        PrintAndLogEx(NORMAL, "      --dumpmem <dumpfile>                dumps Proxmark3 flash memory to file");
        PrintAndLogEx(NORMAL, "      --dumpaddr <address>                starting address for dump, default 0");
        PrintAndLogEx(NORMAL, "      --dumplen <length>                  number of bytes to dump, default 512KB");
        PrintAndLogEx(NORMAL, "      --dumpraw                           raw address mode: dump from anywhere, not just flash");
        PrintAndLogEx(NORMAL, "\nExamples:");
        PrintAndLogEx(NORMAL, "\n  to run Proxmark3 client:\n");
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H"                       -- runs the pm3 client", exec_name);
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H" -f                    -- flush output every time", exec_name);
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H" -w                    -- wait for serial port", exec_name);
        PrintAndLogEx(NORMAL, "      %s                                    -- runs the pm3 client in OFFLINE mode", exec_name);
        PrintAndLogEx(NORMAL, "\n  to execute different commands from terminal:\n");
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H" -c \"hf mf chk --1k\"   -- execute cmd and quit client", exec_name);
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H" -l hf_read            -- execute Lua script `hf_read` and quit client", exec_name);
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H" -s mycmds.txt         -- execute each pm3 cmd in file and quit client", exec_name);
        PrintAndLogEx(NORMAL, "\n  to flash fullimage and bootloader:\n");
        PrintAndLogEx(NORMAL, "      %s "SERIAL_PORT_EXAMPLE_H" --flash --unlock-bootloader --image bootrom.elf --image fullimage.elf", exec_name);
#ifdef __linux__
        PrintAndLogEx(NORMAL, "\nNote (Linux):\nif the flasher gets stuck in 'Waiting for Proxmark3 to reappear on <DEVICE>',");
        PrintAndLogEx(NORMAL, "you need to blacklist Proxmark3 for modem-manager - see documentation for more details:");
        PrintAndLogEx(NORMAL, "* https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/md/Installation_Instructions/ModemManager-Must-Be-Discarded.md");
        PrintAndLogEx(NORMAL, "\nMore info on flashing procedure from the official Proxmark3 wiki:");
        PrintAndLogEx(NORMAL, "* https://github.com/Proxmark/proxmark3/wiki/Gentoo%%20Linux");
        PrintAndLogEx(NORMAL, "* https://github.com/Proxmark/proxmark3/wiki/Ubuntu%%20Linux");
        PrintAndLogEx(NORMAL, "* https://github.com/Proxmark/proxmark3/wiki/OSX\n");
#endif
    }
}

static int dumpmem_to_file(const char *filename, uint32_t addr, uint32_t len, bool raw, bool in_bootloader) {

    uint8_t *buffer = calloc(len, sizeof(uint8_t));
    if (buffer == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    int res = PM3_EUNDEF;
    size_t readlen = 0;
    DeviceMemType_t type = raw ? MCU_MEM : MCU_FLASH;
    if (GetFromDevice(type, buffer, len, addr, NULL, 0, NULL, 1000, true)) {
        res = PM3_SUCCESS;
        readlen = len; // GetFromDevice does not report the actual number of bytes received.
    }

    if (res == PM3_SUCCESS) {
        res = saveFile(filename, ".bin", buffer, readlen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "error writing to file "_YELLOW_("%s"), filename);
        }
    }

    free(buffer);
    return res;
}

static int dumpmem_pm3(char *serial_port_name, const char *filename, uint32_t addr, uint32_t len, bool raw) {
    int ret = PM3_EUNDEF;
    bool in_bootloader = false;

    if (serial_port_name == NULL) {
        PrintAndLogEx(ERR, "You must specify a port.\n");
        return PM3_EINVARG;
    }

    if (OpenProxmark(&g_session.current_device, serial_port_name, true, 60, true, FLASHMODE_SPEED)) {
        PrintAndLogEx(NORMAL, _GREEN_(" found"));
        msleep(200);
    } else {
        PrintAndLogEx(ERR, "Could not find Proxmark3 on " _RED_("%s") ".\n", serial_port_name);
        ret = PM3_ETIMEOUT;
        goto finish;
    }

    // Determine if we're talking to a bootloader or main firmware.
    SendCommandBL(CMD_DEVICE_INFO, 0, 0, 0, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_UNKNOWN, &resp, 1000) == false) {
        PrintAndLogEx(ERR, "Could not get device info.");
        goto finish2;
    }
    // bootrom path: CMD_DEVICE_INFO is served by bootrom.c, which only speaks OLD frames
    uint32_t dev_info = resp.oldarg[0];
    in_bootloader = (dev_info & DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM) != 0;
    if (in_bootloader) {
        if ((dev_info & DEVICE_INFO_FLAG_UNDERSTANDS_READ_MEM) != 0) {
            PrintAndLogEx(INFO, "Device is running the bootloader.");
        } else {
            PrintAndLogEx(ERR, "Device is running the bootloader, but the bootloader"
                          " doesn't understand the READ MEM command.");
            goto finish2;
        }
    }

    PrintAndLogEx(SUCCESS, "Dump requested from address "_YELLOW_("%u")", length "_YELLOW_("%u")"%s.",
                  addr, len, raw ? ", in raw address mode" : "");

    PrintAndLogEx(SUCCESS, _CYAN_("Memory dumping to file..."));
    ret = dumpmem_to_file(filename, addr, len, raw, in_bootloader);
    if (ret != PM3_SUCCESS) {
        goto finish2;
    }
    PrintAndLogEx(NORMAL, "");

finish2:
    clearCommandBuffer();
    if (in_bootloader) {
        g_session.current_device->g_conn->run = false;
        // Wake the comm thread with a command supported by the bootrom.
        SendCommandBL(CMD_DEVICE_INFO, 0, 0, 0, NULL, 0);
    } else {
        SendCommandNG(CMD_QUIT_SESSION, NULL, 0);
        msleep(100);
    }
    CloseProxmark(g_session.current_device);

finish:
    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, _CYAN_("All done"));
    } else if (ret == PM3_EOPABORTED) {
        PrintAndLogEx(FAILED, "Aborted by user");
    } else {
        PrintAndLogEx(ERR, "Aborted on error %d", ret);
    }
    return ret;
}

#endif //LIBPM3

// True if one of the images writes above the bootloader, ie an OS image
static bool flash_has_os(const flash_file_t *files, uint8_t num_files, const flash_dev_t *flash_dev) {
    for (int i = 0; i < num_files; i++) {
        for (int j = 0; j < files[i].num_segs; j++) {
            if (files[i].segments[j].start >= flash_dev->boot_end) {
                return true;
            }
        }
    }
    return false;
}

static bool flash_port_wireless(const char *serial_port_name) {
    return (strncmp(serial_port_name, "tcp:", 4) == 0) || (strncmp(serial_port_name, "udp:", 4) == 0) ||
           (strncmp(serial_port_name, "bt:", 3) == 0) || (strncmp(serial_port_name, "ble:", 4) == 0) ||
           (strncmp(serial_port_name, "ws://", 5) == 0);
}

// Reopen the port until the new firmware answers. A reset BWM takes a few
// seconds to rejoin WiFi or advertise again.
static bool flash_reconnect(const char *serial_port_name, uint32_t settle_ms) {
    bool wireless = flash_port_wireless(serial_port_name);
    bool tcp = (strncmp(serial_port_name, "tcp:", 4) == 0) || (strncmp(serial_port_name, "ws://", 5) == 0);
    int attempts = wireless ? 30 : 5;

    msleep(settle_ms);
    for (int attempt = 0; attempt < attempts; attempt++) {

        // probe quietly, every refused connect would print an error
        if (tcp) {
            serial_port sp = uart_open(serial_port_name, USART_BAUD_RATE, true);
            if ((sp == INVALID_SERIAL_PORT) || (sp == CLAIMED_SERIAL_PORT)) {
                msleep(1000);
                continue;
            }
            uart_close(sp);
        }

        if (OpenProxmark(&g_session.current_device, serial_port_name, wireless == false, 20, false, USART_BAUD_RATE) == false) {
            if (wireless == false) {
                return false;
            }
            msleep(1000);
            continue;
        }
        if (wireless == false) {
            PrintAndLogEx(NORMAL, _GREEN_(" found"));
        }
        if (TestProxmark(g_session.current_device) == PM3_SUCCESS) {
            return true;
        }
        CloseProxmark(g_session.current_device);
        msleep(wireless ? 1000 : 300);
    }
    return false;
}

// PM5: after an OS flash, bring the FPGA flash up to fpga_pm5.bin and the BWM
// up to proxmark5_ble_wifi_module.bin in client/resources
static int flash_pm5_after_os(const char *serial_port_name, bool fpga, bool bwm) {

    const char *fpga_hint = "Hint: Check `" _YELLOW_("hw version") "`, run `" _YELLOW_("pm5 fpga upgrade -f fpga_pm5.bin") "` if the FPGA is outdated";
    const char *bwm_hint = "Hint: Check `" _YELLOW_("hw status") "`, run `" _YELLOW_("pm5 bwm upgrade -f proxmark5_ble_wifi_module.bin") "` if the BWM is outdated";

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, _CYAN_("%s"), fpga ? "Checking FPGA..." : "Checking BWM...");

    // let the bootloader's port go away, then reopen until the new OS answers
    bool wireless = flash_port_wireless(serial_port_name);
    if (flash_reconnect(serial_port_name, wireless ? 2000 : 300) == false) {
        PrintAndLogEx(WARNING, "No answer from the new firmware, %s not checked", fpga ? (bwm ? "FPGA and BWM" : "FPGA") : "BWM");
        PrintAndLogEx(WARNING, "Main firmware verified, but the %s check or update failed", fpga ? (bwm ? "FPGA / BWM" : "FPGA") : "BWM");
        if (fpga) {
            PrintAndLogEx(HINT, "%s", fpga_hint);
        }
        if (bwm) {
            PrintAndLogEx(HINT, "%s", bwm_hint);
        }
        return PM3_ETIMEOUT;
    }

    int ret = PM3_SUCCESS;
    if (fpga && IfPm5()) {
        ret = pm5_fpga_upgrade_if_outdated();
        if (ret != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Main firmware verified, but the FPGA check or update failed");
            PrintAndLogEx(HINT, "%s", fpga_hint);
        }
    }

    bool connected = true;
    if (bwm && IfPm5()) {
        if (fpga) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(SUCCESS, _CYAN_("Checking BWM..."));
        }

        bool reset = false;
        int res = pm5_bwm_upgrade_if_outdated(&reset);
        if (reset) {
            // the upgrade reset the PM5: let its port go away, then wait for the new boot
            CloseProxmark(g_session.current_device);
            connected = flash_reconnect(serial_port_name, wireless ? 4000 : 1500);
            if (connected) {
                res = pm5_bwm_verify_bundled();
            } else {
                PrintAndLogEx(WARNING, "No answer after the BWM upgrade reset, BWM not verified");
                res = PM3_ETIMEOUT;
            }
        }

        if (res != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Main firmware verified, but the BWM check or update failed");
            PrintAndLogEx(HINT, "%s", bwm_hint);
            if (ret == PM3_SUCCESS) {
                ret = res;
            }
        }
    }

    if (connected) {
        CloseProxmark(g_session.current_device);
    }
    return ret;
}

int flash_pm3(char *serial_port_name, uint8_t num_files, const char *filenames[], bool can_write_bl, bool force, bool fpga, bool bwm) {

    int ret = PM3_EUNDEF;
    flash_file_t files[FLASH_MAX_FILES] = {0};
    flash_dev_t flash_dev = {0};
    // phase timestamps for the -d 1 timing report
    const uint64_t t_start = msclock();
    uint64_t t_loaded = 0, t_opened = 0, t_bootloader = 0, t_written = 0, t_verified = 0;
    bool keep_bootloader = false;

    if (serial_port_name == NULL) {
        PrintAndLogEx(ERR, "You must specify a port.\n");
        return PM3_EINVARG;
    }

    for (int i = 0 ; i < num_files; ++i) {
        char *path = NULL;
        // Don't let searchFile append ".elf" onto an already-copied path.
        if (path_is_regular_file(filenames[i])) {
            path = str_dup(filenames[i]);
            ret = (path == NULL) ? PM3_EMALLOC : PM3_SUCCESS;
        } else {
            ret = searchFile(&path, FIRMWARES_SUBDIR, filenames[i], ".elf", true);
            if (ret != PM3_SUCCESS) {
                ret = searchFile(&path, BOOTROM_SUBDIR, filenames[i], ".elf", true);
            }
            if (ret != PM3_SUCCESS) {
                ret = searchFile(&path, FULLIMAGE_SUBDIR, filenames[i], ".elf", false);
            }
        }
        if (ret != PM3_SUCCESS) {
            goto finish2;
        }
        files[i].filename = path;
    }

    PrintAndLogEx(SUCCESS, "About to use the following file%s:", num_files > 1 ? "s" : "");
    for (int i = 0 ; i < num_files; ++i) {
        PrintAndLogEx(SUCCESS, "   "_YELLOW_("%s"), files[i].filename);
    }

    for (int i = 0 ; i < num_files; ++i) {
        ret = flash_load(&files[i], force);
        if (ret != PM3_SUCCESS) {
            goto finish2;
        }
        PrintAndLogEx(NORMAL, "");
    }
    t_loaded = msclock();

    // connect by address: a name lookup per attempt is slow on mDNS (.local)
    char net_port[256] = {0};
    if (uart_resolve_net_port(serial_port_name, net_port, sizeof(net_port))) {
        PrintAndLogEx(DEBUG, "Connecting via " _YELLOW_("%s"), net_port);
        serial_port_name = net_port;
    }

    if (OpenProxmark(&g_session.current_device, serial_port_name, true, 60, true, FLASHMODE_SPEED)) {
        PrintAndLogEx(NORMAL, _GREEN_(" found"));
    } else {
        PrintAndLogEx(ERR, "Could not find Proxmark3 on " _RED_("%s") ".\n", serial_port_name);
        ret = PM3_ETIMEOUT;
        goto finish2;
    }
    t_opened = msclock();

    ret = flash_start_flashing(can_write_bl, serial_port_name, &flash_dev, files, num_files);
    if (ret != PM3_SUCCESS) {
        goto finish;
    }
    t_bootloader = msclock();

    if (num_files == 0) {
        goto finish;
    }

    for (int i = 0 ; i < num_files; ++i) {
        ret = flash_prepare(&files[i], can_write_bl, &flash_dev);
        if (ret != PM3_SUCCESS) {
            goto finish;
        }
        PrintAndLogEx(NORMAL, "");
    }

    PrintAndLogEx(SUCCESS, _CYAN_("Flashing..."));

    // the bootloader first; once it is locked again the rest is written at full speed
    for (int pass = 0; pass < 2; pass++) {
        bool want_bl = (pass == 0);
        for (int i = 0; i < num_files; i++) {
            if (flash_file_targets_bootloader(&files[i], &flash_dev) != want_bl) {
                continue;
            }
            ret = flash_write(&files[i], &flash_dev);
            if (ret != PM3_SUCCESS) {
                // a reset would boot the half-written image; the bootloader takes a new flash
                PrintAndLogEx(WARNING, "Staying in the bootloader, rerun the flash");
                keep_bootloader = true;
                goto finish;
            }
            PrintAndLogEx(NORMAL, "");
        }
        if (want_bl) {
            ret = flash_lock_bootloader(&flash_dev);
            if (ret != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "Staying in the bootloader, rerun the flash");
                keep_bootloader = true;
                goto finish;
            }
        }
    }

    ret = flash_finish_writes(&flash_dev);
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Staying in the bootloader, rerun the flash");
        keep_bootloader = true;
        goto finish;
    }
    t_written = msclock();

    // Check what was written, by the bootloader's CRC or by reading it back
    for (int i = 0; i < num_files; i++) {
        ret = flash_verify(&files[i], &flash_dev);
        if (ret != PM3_SUCCESS) {
            // No reset: the bootloader keeps running, so the flash can be rerun at once
            PrintAndLogEx(WARNING, "Staying in the bootloader, rerun the flash%s", flash_dev.dual_plane ? " with PM3_FLASH_DUALPLANE=0" : "");
            keep_bootloader = true;
            goto finish;
        }
    }
    t_verified = msclock();

finish:
    if (ret != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "The flashing procedure failed, follow the suggested steps!");
    }

    // the reset must not hide the error that ended the flashing
    int stop_ret = keep_bootloader ? PM3_SUCCESS : flash_stop_flashing();
    if (ret == PM3_SUCCESS) {
        ret = stop_ret;
    }
    CloseProxmark(g_session.current_device);

    if ((ret == PM3_SUCCESS) && t_verified) {
        PrintAndLogEx(DEBUG, "Timing: load %u ms, open %u ms, enter bootloader %u ms, prepare + write %u ms, verify %u ms, reset %u ms, client total %u ms",
                      (uint32_t)(t_loaded - t_start), (uint32_t)(t_opened - t_loaded),
                      (uint32_t)(t_bootloader - t_opened), (uint32_t)(t_written - t_bootloader),
                      (uint32_t)(t_verified - t_written), (uint32_t)(msclock() - t_verified), (uint32_t)(msclock() - t_start));
    }

    // preserve the FPGA / BWM result after a successful OS flash
    if ((ret == PM3_SUCCESS) && (fpga || bwm) && (keep_bootloader == false) &&
            (flash_dev.chiptype == MAIN_CHIP_TYPE_AT32) && flash_has_os(files, num_files, &flash_dev)) {
        ret = flash_pm5_after_os(serial_port_name, fpga, bwm);
    }

finish2:
    for (int i = 0 ; i < num_files; ++i) {
        flash_free(&files[i]);
    }

    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, _CYAN_("All done"));
    } else if (ret == PM3_EOPABORTED) {
        PrintAndLogEx(FAILED, "Aborted by user");
    } else {
        PrintAndLogEx(ERR, "Aborted on error");
    }

    PrintAndLogEx(INFO, "\nHave a nice day!");
    return ret;
}

#ifndef LIBPM3
static int reboot_bootloader_pm3(char *serial_port_name) {
    if (serial_port_name == NULL) {
        PrintAndLogEx(ERR, "You must specify a port.\n");
        return PM3_EINVARG;
    }

    if (OpenProxmark(&g_session.current_device, serial_port_name, true, 60, true, FLASHMODE_SPEED) == false) {
        PrintAndLogEx(ERR, "Could not find Proxmark3 on " _RED_("%s") ".\n", serial_port_name);
        return PM3_ETIMEOUT;
    }

    PrintAndLogEx(NORMAL, _GREEN_(" found"));
    return flash_reboot_bootloader(serial_port_name, true);
}

#endif //LIBPM3

void pm3_init(void) {
    srand(time(0));

    g_session.pm3_present = false;
    g_session.help_dump_mode = false;
    g_session.incognito = false;
    g_session.supports_colors = false;
    g_session.emoji_mode = EMO_ALTTEXT;
    g_session.stdinOnTTY = false;
    g_session.stdoutOnTTY = false;

    // set global variables soon enough to get the log path
    set_my_executable_path();
    set_my_user_directory();
    set_my_xdg_directories();
}

#ifndef LIBPM3
int main(int argc, char *argv[]) {
#ifdef HAVE_COREBLUETOOTH
    // The wrapper scans before opening a port or loading preferences.
    if (argc > 1 && strcmp(argv[1], "--list-ble") == 0) {
        char identifiers[9][BLE_MACOS_UUID_SIZE];
        size_t limit = ARRAYLEN(identifiers);
        bool authorized_only = argc > 2 && strcmp(argv[2], "--authorized-only") == 0;
        int limit_arg = authorized_only ? 3 : 2;
        if (argc == limit_arg + 1 && argv[limit_arg][0] >= '1' && argv[limit_arg][0] <= '9' && argv[limit_arg][1] == '\0') {
            limit = argv[limit_arg][0] - '0';
        } else if (argc != limit_arg) {
            fprintf(stderr, "Usage: %s --list-ble [--authorized-only] [1-9]\n", argv[0]);
            return EXIT_FAILURE;
        }
        size_t count = ble_macos_discover(identifiers, limit, authorized_only);
        for (size_t i = 0; i < count; ++i) {
            printf("ble:%s\n", identifiers[i]);
        }
        return EXIT_SUCCESS;
    }
#endif
    pm3_init();
    bool waitCOMPort = false;
    bool addScriptExec = false;
    bool stayInCommandLoop = false;
    char *script_cmds_file = NULL;
    char *script_cmd = NULL;
    char *port = NULL;
    uint32_t speed = 0;


    char exec_name[100] = {0};
    strncpy(exec_name, basename(argv[0]), sizeof(exec_name) - 1);

    bool flash_mode = false;
    bool reboot_bootloader_mode = false;
    bool flash_can_write_bl = false;
    bool flash_force = false;
    bool flash_fpga = true;
    bool flash_bwm = true;
    bool debug_mode_forced = false;
    int flash_num_files = 0;
    const char *flash_filenames[FLASH_MAX_FILES];
    bool dumpmem_mode = false;
    const char *dumpmem_filename = NULL;
    uint32_t dumpmem_addr = 0;
    uint32_t dumpmem_len = 512 * 1024;
    bool dumpmem_raw = false;

    // color management:
    // 1. default = no color
    // 2. enable colors if OS seems to support colors and if stdin/stdout aren't redirected
    // 3. load prefs if available, overwrite colors choice if needed
    // 4. disable colors anyway if stdin/stdout are redirected
    //
    // For info, grep --color=auto is doing sth like this, plus test getenv("TERM") != "dumb":
    //   struct stat tmp_stat;
    //   if ((fstat (STDOUT_FILENO, &tmp_stat) == 0) && (S_ISCHR (tmp_stat.st_mode)) && isatty(STDIN_FILENO))
    g_session.stdinOnTTY = isatty(STDIN_FILENO);
    g_session.stdoutOnTTY = isatty(STDOUT_FILENO);
    g_session.supports_colors = false;
    g_session.emoji_mode = EMO_ALTTEXT;
    if (g_session.stdinOnTTY && g_session.stdoutOnTTY) {
#if defined(__linux__) || defined(__APPLE__)
        g_session.supports_colors = true;
        g_session.emoji_mode = EMO_EMOJI;
#elif defined(_WIN32)
        g_session.supports_colors = DetectWindowsAnsiSupport();
        g_session.emoji_mode = EMO_ALTTEXT;
#endif
    }
    for (int i = 1; i < argc; i++) {

        if (argv[i][0] != '-') {
            // For backward compatibility we accept direct port
            if (port != NULL) {
                // We got already one
                PrintAndLogEx(ERR, _RED_("ERROR:") " cannot parse command line. We got " _YELLOW_("%s") " as port and now we got also: " _YELLOW_("%s") "\n", port, argv[i]);
                show_help(false, exec_name);
                return 1;
            }
            port = argv[i];
            continue;
        }

        // port
        if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--port") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing port specification after -p\n");
                show_help(false, exec_name);
                return 1;
            }

            if (port != NULL) {
                // We got already one
                PrintAndLogEx(ERR, _RED_("ERROR:") " cannot parse command line. We got " _YELLOW_("%s") " as port and now we got also: " _YELLOW_("%s") "\n", port, argv[i + 1]);
                show_help(false, exec_name);
                return 1;
            }
            port = argv[++i];
            continue;
        }

        // short help
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            g_printAndLog = PRINTANDLOG_PRINT;
            show_help(true, exec_name);
            return 0;
        }

        // dump help
        if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--text") == 0) {
            g_printAndLog = PRINTANDLOG_PRINT;
            show_help(false, exec_name);
            dumpAllHelp(0, false);
            return 0;
        }

        // dump help
        if (strcmp(argv[i], "--fulltext") == 0) {
            g_printAndLog = PRINTANDLOG_PRINT;
            show_help(false, exec_name);
            dumpAllHelp(0, true);
            return 0;
        }

        // dump markup
        if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--markdown") == 0) {
            g_printAndLog = PRINTANDLOG_PRINT;
            dumpAllHelp(1, false);
            return 0;
        }
        // print client version
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            pm3_version(true, true);
            return 0;
        }

        // set debugmode
        if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--debug") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing debugmode specification after -d\n");
                show_help(false, exec_name);
                return 1;
            }
            int demod = atoi(argv[i + 1]);
            if (demod < 0 || demod > 2) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " invalid debugmode: -d " _YELLOW_("%s") "\n", argv[i + 1]);
                return 1;
            }
            g_debugMode = demod;
            debug_mode_forced = true;
            i++;
            continue;
        }

        // flush output
        if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--flush") == 0) {
            SetFlushAfterWrite(true);
            PrintAndLogEx(INFO, "Output will be flushed after every print.\n");
            continue;
        }

        // set baudrate
        if (strcmp(argv[i], "-b") == 0 || strcmp(argv[i], "--baud") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing baud specification after -b\n");
                show_help(false, exec_name);
                return 1;
            }
            uint64_t tmpspeed = strtoul(argv[i + 1], NULL, 10);
            if ((tmpspeed == ULONG_MAX) || (tmpspeed == 0)) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " invalid baudrate: -b " _YELLOW_("%s") "\n", argv[i + 1]);
                return 1;
            }
            speed = tmpspeed;
            i++;
            continue;
        }

        // wait for comport
        if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--wait") == 0) {
            waitCOMPort = true;
            continue;
        }

        // execute pm3 command
        if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--command") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing command specification after -c\n");
                show_help(false, exec_name);
                return 1;
            }
            script_cmd = argv[++i];
            continue;
        }

        // execute pm3 command file
        if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--script-file") == 0) {
            if (i + 1 == argc || strlen(argv[i + 1]) == 0) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing script file specification after -s\n");
                show_help(false, exec_name);
                return 1;
            }
            script_cmds_file = argv[++i];
            continue;
        }

        // execute Lua script
        if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--lua") == 0) {
            if (i + 1 == argc || strlen(argv[i + 1]) == 0) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing Lua script specification after --lua\n");
                show_help(false, exec_name);
                return 1;
            }
            script_cmd = argv[++i];
            if (script_cmd == NULL || strlen(script_cmd) == 0) {
                return 1;
            }
            addScriptExec = true;
            continue;
        }
#ifdef HAVE_PYTHON
        // execute Python script
        if (strcmp(argv[i], "-y") == 0 || strcmp(argv[i], "--py") == 0) {
            if (i + 1 == argc || strlen(argv[i + 1]) == 0) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing Python script specification after --py\n");
                show_help(false, exec_name);
                return 1;
            }
            script_cmd = argv[++i];
            if (script_cmd == NULL || strlen(script_cmd) == 0) {
                return 1;
            }
            addScriptExec = true;
            continue;
        }
#endif // HAVE_PYTHON
        // append all following args to script_cmd
        if (strcmp(argv[i], "--") == 0) {
            bool script_cmd_on_heap = false;
            for (++i; i < argc; i++) {
                int extra_len = strlen(argv[i]) + 1;
                int old_len = script_cmd ? strlen(script_cmd) : 0;
                char *new_cmd = (char *) calloc(old_len + extra_len + 1, sizeof(uint8_t));
                if (new_cmd == NULL) {
                    PrintAndLogEx(WARNING, "Failed to allocate memory");
                    return 1;
                }
                if (script_cmd) {
                    strcpy(new_cmd, script_cmd);
                    strcat(new_cmd, " ");
                    if (script_cmd_on_heap) {
                        free(script_cmd);
                    }
                }
                strcat(new_cmd, argv[i]);
                script_cmd = new_cmd;
                script_cmd_on_heap = true;
            }
            continue;
        }
        // go to interactive instead of quitting after a script/command
        if (strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--interactive") == 0) {
            stayInCommandLoop = true;
            continue;
        }

        // do not use history nor log files
        if (strcmp(argv[i], "--incognito") == 0) {
            g_session.incognito = true;
            continue;
        }

        // go to dump mode
        if (strcmp(argv[i], "--dumpmem") == 0) {
            dumpmem_mode = true;
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing file specification after --dumpmem\n");
                show_help(false, exec_name);
                return 1;
            }
            dumpmem_filename = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--dumpaddr") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing address specification after -dumpaddr\n");
                show_help(false, exec_name);
                return 1;
            }
            uint32_t tmpaddr = strtoul(argv[i + 1], NULL, 0);
            dumpmem_addr = tmpaddr;
            i++;
            continue;
        }
        if (strcmp(argv[i], "--dumplen") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing address specification after -dumplen\n");
                show_help(false, exec_name);
                return 1;
            }
            uint32_t tmplen = strtoul(argv[i + 1], NULL, 0);
            dumpmem_len = tmplen;
            i++;
            continue;
        }
        if (strcmp(argv[i], "--dumpraw") == 0) {
            dumpmem_raw = true;
            continue;
        }

        // go to flash mode
        if (strcmp(argv[i], "--flash") == 0) {
            flash_mode = true;
            continue;
        }

        // go to flash mode
        if (strcmp(argv[i], "--reboot-to-bootloader") == 0) {
            reboot_bootloader_mode = true;
            continue;
        }

        // unlock bootloader area
        if (strcmp(argv[i], "--unlock-bootloader") == 0) {
            flash_can_write_bl = true;
            continue;
        }

        // force flash even if firmware seems to not match client version
        if (strcmp(argv[i], "--force") == 0) {
            flash_force = true;
            continue;
        }

        // PM5, skip the FPGA upgrade after the OS flash
        if (strcmp(argv[i], "--no-fpga") == 0) {
            flash_fpga = false;
            continue;
        }

        // PM5, skip the BWM upgrade after the OS flash
        if (strcmp(argv[i], "--no-bwm") == 0) {
            flash_bwm = false;
            continue;
        }

        // flash file
        if (strcmp(argv[i], "--image") == 0) {
            if (flash_num_files == FLASH_MAX_FILES) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " too many --image, please use it max %i times\n", FLASH_MAX_FILES);
                return 1;
            }
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing image specification after --image\n");
                show_help(false, exec_name);
                return 1;
            }
            flash_filenames[flash_num_files++] = argv[++i];
            continue;
        }

        if (strcmp(argv[i], "--ncpu") == 0) {
            if (i + 1 == argc) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " missing CPU number specification after --ncpu\n");
                show_help(false, exec_name);
                return 1;
            }
            long int ncpus = strtol(argv[i + 1], NULL, 10);
            const int detected_cpus = detect_num_CPUs();
            if (ncpus < 0 || ncpus > detected_cpus) {
                PrintAndLogEx(ERR, _RED_("ERROR:") " invalid number of CPU cores: --ncpu " _YELLOW_("%s") " (available: %d)\n", argv[i + 1], detected_cpus);
                return 1;
            }
            g_numCPUs = ncpus;
            i++;
            continue;
        }

        // We got an unknown parameter
        PrintAndLogEx(ERR, _RED_("ERROR:") " invalid parameter: " _YELLOW_("%s") "\n", argv[i]);
        show_help(false, exec_name);
        return 1;
    }

    // Load Settings and assign
    // This will allow the command line to override the settings.json values
    preferences_load();
    // quick patch for debug level
    if (debug_mode_forced == false) {
        g_debugMode = g_session.client_debug_level;
    }
    // settings_save ();
    // End Settings

    // even if prefs, we disable colors if stdin or stdout is not a TTY
    if ((g_session.stdinOnTTY == false) || (g_session.stdoutOnTTY == false)) {
        g_session.supports_colors = false;
        g_session.emoji_mode = EMO_ALTTEXT;
    }

    // Let's take a baudrate ok for real UART, USB-CDC & BT don't use that info anyway
    if (speed == 0) {
        speed = USART_BAUD_RATE;
    }

    if (dumpmem_mode) {
        int ret = dumpmem_pm3(port, dumpmem_filename, dumpmem_addr, dumpmem_len, dumpmem_raw);
        exit((ret == PM3_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    if (flash_mode) {
        int ret = flash_pm3(port, flash_num_files, flash_filenames, flash_can_write_bl, flash_force, flash_fpga, flash_bwm);
        exit((ret == PM3_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    if (reboot_bootloader_mode) {
        int ret = reboot_bootloader_pm3(port);
        exit((ret == PM3_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    if (script_cmd) {
        while (script_cmd[strlen(script_cmd) - 1] == ' ') {
            script_cmd[strlen(script_cmd) - 1] = 0x00;
        }

        if (strlen(script_cmd) == 0) {
            script_cmd = NULL;
            PrintAndLogEx(ERR, _RED_("ERROR:") " execute command: " _YELLOW_("command not found") ".\n");
            return 2;
        } else {
            if (addScriptExec) {
                // add "script run " to command
                int len = strlen(script_cmd) + 11 + 1;
                char *ctmp = (char *) calloc(len, sizeof(uint8_t));
                if (ctmp != NULL) {
                    memset(ctmp, 0, len);
                    strcpy(ctmp, "script run ");
                    strcpy(&ctmp[11], script_cmd);
                    script_cmd = ctmp;
                }
            }

            PrintAndLogEx(SUCCESS, "execute command from commandline: " _YELLOW_("%s") "\n", script_cmd);
        }
    }

    // try to open USB connection to Proxmark
    if (port != NULL) {
        // --wait on a tcp: port means "listen and accept an incoming connection"
        // rather than the usual "retry connecting until the endpoint appears".
        g_conn.listen_for_incoming = waitCOMPort && (strncmp(port, "tcp:", 4) == 0);
#ifdef HAVE_COREBLUETOOTH
        bool retry_ble_startup = strncmp(port, "ble:", 4) == 0;
#else
        bool retry_ble_startup = false;
#endif
        unsigned attempts = retry_ble_startup ? 3 : 1;
        // BLE retries the connection and startup ping together.
        bool wait_for_port = waitCOMPort && !retry_ble_startup;
        for (unsigned i = 0; i < attempts; i++) {
            OpenProxmark(&g_session.current_device, port, wait_for_port, 20, false, speed);
            if (g_session.pm3_present) {
                if (TestProxmark(g_session.current_device) == PM3_SUCCESS) {
                    break;
                }
                PrintAndLogEx(ERR, _RED_("ERROR:") " cannot communicate with the Proxmark3\n");
                CloseProxmark(g_session.current_device);
            }
            // Retry before running any commands, including scripts.
            if (i + 1 < attempts) {
                PrintAndLogEx(INFO, "Retrying the BLE device");
                msleep(500);
            }
        }
        if (g_session.pm3_present == false) {
            exit(EXIT_FAILURE);
        }
    }

    if (g_session.pm3_present == false) {
        PrintAndLogEx(INFO, _YELLOW_("OFFLINE") " mode. Check " _YELLOW_("\"%s -h\"") " if it's not what you want.\n", exec_name);
    }

    // ascii art only in interactive client
    if (!script_cmds_file && !script_cmd && g_session.stdinOnTTY && g_session.stdoutOnTTY && (dumpmem_mode == false) && (flash_mode == false) && (reboot_bootloader_mode == false)) {
        showBanner();
    }

    // Save settings if not loaded from settings json file.
    // Doing this here will ensure other checks and updates are saved to over rule default
    // e.g. Linux color use check
    if ((g_session.preferences_loaded == false) && (g_session.incognito == false)) {
        PrintAndLogEx(INFO, "Creating initial preferences file");  // json save reports file name, so just info msg here
        preferences_save();  // Save defaults
        g_session.preferences_loaded = true;
    } /* else {
        // Set device debug level
        PrintAndLogEx(INFO,"setting device debug loglevel");
        if (g_session.pm3_present) {
           SendCommandNG(CMD_SET_DBGMODE, &g_session.device_debug_level, 1);
           PacketResponseNG resp;
            if (WaitForResponseTimeout(CMD_SET_DBGMODE, &resp, 2000) == false)
                PrintAndLogEx (INFO,"failed to set device debug loglevel");
        }
        else
            PrintAndLogEx(WARNING,"Proxmark3 not ready to set debug level");
    }
    */

    pm3line_init();

#ifdef HAVE_GUI

#  if defined(_WIN32) || (defined(__MACH__) && defined(__APPLE__))
    InitGraphics(argc, argv, script_cmds_file, script_cmd, stayInCommandLoop);
    MainGraphics();
#  else
    // for *nix distro's,  check environment variable to verify a display
    const char *display = getenv("DISPLAY");
    if (display && strlen(display) > 1) {
        InitGraphics(argc, argv, script_cmds_file, script_cmd, stayInCommandLoop);
        MainGraphics();
    } else {
        main_loop(script_cmds_file, script_cmd, stayInCommandLoop);
    }
#  endif

#else
    main_loop(script_cmds_file, script_cmd, stayInCommandLoop);
#endif

    // Clean up the port
    if (g_session.pm3_present) {
        CloseProxmark(g_session.current_device);
    }

    // Plot/Overlay moved or resized
    if (g_session.window_changed) {
        preferences_save();
    }

    free_grabber();

    return mainret;
}
#endif //LIBPM3
