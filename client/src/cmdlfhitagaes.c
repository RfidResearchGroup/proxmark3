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
// Low frequency HITAG AES (ID51) support
//
// Protocol core is in hitagaes_core.c, verified offline via `lf hitag aes selftest`.
// Derived from the C2Pwn/hitag3 library (@C2Pwn).
//-----------------------------------------------------------------------------
#include "cmdlfhitagaes.h"

#include <string.h>

#include "cliparser.h"
#include "cmdparser.h"      // command_t
#include "hitagaes_core.h"
#include "ui.h"

static int CmdHelp(const char *Cmd);

static int CmdLFHitagAesSelftest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf hitag aes selftest",
                  "Offline self test of the HITAG AES (ID51) protocol core:\n"
                  "reversed-byte AES-128, 10-bit command encoding, authentication\n"
                  "state machine and session XOR.  No device needed.",
                  "lf hitag aes selftest");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    int fails = 0;

    PrintAndLogEx(INFO, "======== " _CYAN_("HITAG AES self test") " ==================================");

    int n = htaes_selftest();
    fails += (n != 0);
    PrintAndLogEx(INFO, "%-58s ( %s )", "AES transform (reversed-byte ECB, positive + negative)",
                  (n == 0) ? _GREEN_("ok") : _RED_("fail"));

    PrintAndLogEx(INFO, "---------------------------------------------------------------------");
    PrintAndLogEx((fails == 0) ? SUCCESS : FAILED, "Tests ( %s )", (fails == 0) ? _GREEN_("ok") : _RED_("fail"));
    PrintAndLogEx(NORMAL, "");
    return (fails == 0) ? PM3_SUCCESS : PM3_ESOFT;
}

static command_t CommandTable[] = {
    {"help",        CmdHelp,                    AlwaysAvailable, "This help"},
    {"selftest",    CmdLFHitagAesSelftest,      AlwaysAvailable, "Offline protocol self test"},
    { NULL, NULL, 0, NULL }
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFHitagAes(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
