#!/usr/bin/env python3
# Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Test production flash-result propagation with mocked USB and FPGA operations."""

import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

PREAMBLE = r'''
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pm3_cmd.h"
#include "flash.h"

#define _YELLOW_(s) s
#define _RED_(s) s
#define _GREEN_(s) s
#define _CYAN_(s) s
#define FLASHMODE_SPEED 115200
#define USART_BAUD_RATE 115200
enum { NORMAL, INFO, SUCCESS, HINT, WARNING, ERR, FAILED, DEBUG };
static struct { void *current_device; } g_session;
static char messages[16384];
static int upgrade_result, write_result, verify_result, reset_result;
static int opens, closes, upgrades, freed, resets, failed_tests;
static bool reconnect_fails, boot_only, no_pm5, connected;
static uint64_t ticks;

static void PrintAndLogEx(int level, const char *format, ...) {
    (void)level;
    size_t used = strlen(messages);
    va_list args;
    va_start(args, format);
    vsnprintf(messages + used, sizeof(messages) - used, format, args);
    va_end(args);
}
static void msleep(unsigned delay) { (void)delay; }
static uint64_t msclock(void) { return ++ticks; }
static bool path_is_regular_file(const char *path) { (void)path; return true; }
static char *str_dup(const char *text) {
    char *copy = malloc(strlen(text) + 1);
    if (copy) strcpy(copy, text);
    return copy;
}
static int searchFile(char **path, const char *dir, const char *name, const char *ext, bool silent) {
    (void)path; (void)dir; (void)name; (void)ext; (void)silent;
    return PM3_EFILE;
}
static bool OpenProxmark(void **device, const char *port, bool wait, int timeout, bool flash, int speed) {
    (void)device; (void)port; (void)wait; (void)timeout; (void)flash; (void)speed;
    opens++;
    if (opens > 1 && reconnect_fails) return false;
    assert(!connected);
    connected = true;
    return true;
}
static void CloseProxmark(void *device) {
    (void)device;
    assert(connected);
    connected = false;
    closes++;
}
static int TestProxmark(void *device) {
    (void)device;
    if (failed_tests > 0) { failed_tests--; return PM3_ETIMEOUT; }
    return PM3_SUCCESS;
}
static bool IfPm5(void) { return !no_pm5; }
static int pm5_fpga_upgrade_if_outdated(void) { upgrades++; return upgrade_result; }
int flash_load(flash_file_t *file, bool force) {
    (void)force;
    static flash_seg_t segment;
    segment.start = boot_only ? 0 : 0x4000;
    file->num_segs = 1;
    file->segments = &segment;
    return PM3_SUCCESS;
}
int flash_start_flashing(int allow_boot, char *port, flash_dev_t *dev, flash_file_t *files, uint8_t count) {
    (void)allow_boot; (void)port; (void)files; (void)count;
    dev->chiptype = no_pm5 ? MAIN_CHIP_TYPE_AT91 : MAIN_CHIP_TYPE_AT32;
    dev->boot_end = 0x4000;
    return PM3_SUCCESS;
}
int flash_prepare(flash_file_t *file, int allow_boot, flash_dev_t *dev) {
    (void)file; (void)allow_boot; (void)dev;
    return PM3_SUCCESS;
}
int flash_write(flash_file_t *file, flash_dev_t *dev) { (void)file; (void)dev; return write_result; }
int flash_finish_writes(flash_dev_t *dev) { (void)dev; return PM3_SUCCESS; }
int flash_verify(flash_file_t *file, flash_dev_t *dev) { (void)file; (void)dev; return verify_result; }
int flash_stop_flashing(void) { resets++; return reset_result; }
void flash_free(flash_file_t *file) { free(file->filename); freed++; }
'''

TEST = r'''
static int failures, cases;
static void check(const char *name, const char *port, bool fpga, int expected, int expected_upgrades,
                  int expected_opens, int expected_closes, int expected_resets, bool partial) {
    const char *images[] = {"image.elf"};
    char serial_port[64];
    snprintf(serial_port, sizeof(serial_port), "%s", port);
    messages[0] = '\0';
    opens = closes = upgrades = freed = resets = 0;
    connected = false;
    int result = flash_pm3(serial_port, 1, images, false, false, fpga);
    bool all_done = strstr(messages, "All done") != NULL;
    bool reported_partial = strstr(messages, "Main firmware verified, but the FPGA check or update failed") != NULL;
    cases++;
    if (result != expected || upgrades != expected_upgrades || opens != expected_opens ||
            closes != expected_closes || resets != expected_resets || freed != 1 || connected ||
            all_done != (expected == PM3_SUCCESS) || reported_partial != partial) {
        printf("FAIL %s: result=%d, upgrades=%d, opens=%d, closes=%d, resets=%d, freed=%d\n%s\n",
               name, result, upgrades, opens, closes, resets, freed, messages);
        failures++;
    }
}
int main(void) {
    check("current or upgraded FPGA", "usb", true, PM3_SUCCESS, 1, 2, 2, 1, false);
    const int errors[] = {PM3_EFAILED, PM3_EFILE, PM3_ETIMEOUT, PM3_EOPABORTED};
    for (unsigned i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        upgrade_result = errors[i];
        check("FPGA failure", "usb", true, errors[i], 1, 2, 2, 1, true);
    }
    upgrade_result = PM3_SUCCESS;
    reconnect_fails = true;
    check("OS port unavailable", "usb", true, PM3_ETIMEOUT, 0, 2, 1, 1, true);
    reconnect_fails = false;
    failed_tests = 5;
    check("OS never answers", "usb", true, PM3_ETIMEOUT, 0, 6, 6, 1, true);
    failed_tests = 2;
    check("OS answers after retry", "usb", true, PM3_SUCCESS, 1, 4, 4, 1, false);
    const char *wireless[] = {"tcp:host:18888", "udp:host:18888", "bt:device", "ble:device"};
    for (unsigned i = 0; i < sizeof(wireless) / sizeof(wireless[0]); i++) {
        check("wireless skip", wireless[i], true, PM3_SUCCESS, 0, 1, 1, 1, false);
    }
    check("--no-fpga", "usb", false, PM3_SUCCESS, 0, 1, 1, 1, false);
    boot_only = true;
    check("bootrom only", "usb", true, PM3_SUCCESS, 0, 1, 1, 1, false);
    boot_only = false;
    no_pm5 = true;
    check("RDV4", "usb", true, PM3_SUCCESS, 0, 1, 1, 1, false);
    no_pm5 = false;
    write_result = PM3_EFAILED;
    check("main write failed", "usb", true, PM3_EFAILED, 0, 1, 1, 0, false);
    write_result = PM3_SUCCESS;
    verify_result = PM3_EFAILED;
    check("main verification failed", "usb", true, PM3_EFAILED, 0, 1, 1, 0, false);
    verify_result = PM3_SUCCESS;
    reset_result = PM3_ETIMEOUT;
    check("reset failed", "usb", true, PM3_ETIMEOUT, 0, 1, 1, 1, false);
    printf("PM5 flash status test: %s; %d cases\n", failures ? "FAIL" : "OK", cases);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
'''


def function(text, marker):
    start = text.index(marker)
    brace = text.index("{", start)
    depth = 1
    end = brace + 1
    while depth:
        if text[end] == "{":
            depth += 1
        elif text[end] == "}":
            depth -= 1
        end += 1
    return text[start:end] + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="alternate source for a negative control")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    source = (args.source or root / "client/src/proxmark3.c").read_text()
    has_os = function(source, "static bool flash_has_os(")
    start = source.index(" flash_pm5_fpga(")
    helper_start = source.rfind("\n", 0, start) + 1
    fpga = function(source, source[helper_start:start] + " flash_pm5_fpga(")
    flasher = function(source, "int flash_pm3(")
    with tempfile.TemporaryDirectory(prefix="pm5-flash-status-") as directory:
        executable = Path(directory) / ("flash_status.exe" if os.name == "nt" else "flash_status")
        command = shlex.split(os.environ.get("CC", "cc")) + [
            "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", str(root / "include"), "-I", str(root / "client/src"),
            "-x", "c", "-", "-o", str(executable)]
        subprocess.run(command, input=PREAMBLE + has_os + fpga + flasher + TEST, text=True, check=True)
        raise SystemExit(subprocess.run([str(executable)]).returncode)


if __name__ == "__main__":
    main()
