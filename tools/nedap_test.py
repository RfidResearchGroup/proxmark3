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

"""Exercise the actual Nedap identity encoders and decoder without hardware."""

import argparse
import binascii
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def function(source, name):
    match = re.search(r'^(?:static )?[^;{\n]*\b' + name + r'\([^;{]*\)\s*\{', source, re.M)
    if not match:
        raise ValueError('Function not found: ' + name)
    start, end, depth = match.start(), match.end(), 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end] + '\n'


def reference(cc, badge, subtype=5):
    # Equivalent symbol table: rolling index starts at customer & 7.
    table = (10, 13, 0, 9, 8, 2, 1, 12, 4, 5)
    previous, symbols = cc & 7, []
    digits = str(badge).zfill(6 if 8 <= subtype <= 11 else 5)
    for digit in digits:
        previous = (previous + int(digit) + 1) % 10
        symbols.append(table[previous])
    raw_cc = cc
    if 8 <= subtype <= 11:
        raw_cc = ((cc & 0xf0) << 4) | (symbols.pop(0) << 4) | (cc & 15)
    payload = bytes([0xc0 | subtype, raw_cc >> 4, (raw_cc & 15) << 4 | symbols[0],
                     symbols[1] << 4 | symbols[2], symbols[3] << 4 | symbols[4]])
    crc = binascii.crc_hqx(payload, 0)
    value = (0x3fe << 17) | (subtype << 12) | raw_cc
    for i, symbol in enumerate(symbols):
        value = (value << 4) | symbol
        if i < 4:
            value = (value << 4) | ((crc >> (12 - 4 * i)) & 15)
    first = ((value << 1) | (value.bit_count() & 1)).to_bytes(8, 'big')
    bcd = bytes.fromhex(digits.zfill(6))[::-1] + bytes.fromhex('71400000')
    tail = 0
    for byte in bcd:
        tail = (tail << 9) | byte
    return first + ((tail << 1) | (tail.bit_count() & 1)).to_bytes(8, 'big')


TEST = r'''
static void identity_parity_tests(void) {
    uint8_t raw[8];
    for (unsigned byte = 0; byte < 8; byte++) {
        for (unsigned value = 0; value < 256; value++) {
            memset(raw, 0, sizeof(raw));
            raw[byte] = value;
            unsigned expected = 0;
            for (unsigned bit = 0; bit < 63; bit++) expected ^= (raw[bit / 8] >> (7 - bit % 8)) & 1;
            assert(nedap_identity_parity(raw) == expected);
            raw[7] ^= 1;
            assert(nedap_identity_parity(raw) == expected);
        }
    }
}

static void identity_error_tests(void) {
    uint8_t raw[16], damaged[16];
    NedapGen(5, 0xa0b, 39527, true, raw);
    assert(NedapDecode(raw, 63) == PM3_EINVARG);
    memcpy(damaged, raw, sizeof(raw));
    // These two header bits affect neither CRC nor parity.
    damaged[0] ^= 0x06;
    assert(NedapDecode(damaged, 64) == PM3_ESOFT);
    memcpy(damaged, raw, sizeof(raw));
    damaged[7] ^= 1;
    assert(NedapDecode(damaged, 64) == PM3_ESOFT);
    memcpy(damaged, raw, sizeof(raw));
    // Corrupt two CRC bits while retaining parity and decimal symbols.
    damaged[4] ^= 0x60;
    assert(NedapDecode(damaged, 64) == PM3_ESOFT);
    for (unsigned i = 0; i < 7; i++) {
        memcpy(damaged, raw, sizeof(raw));
        damaged[8 + i] ^= 0x80 >> i;
        damaged[15] ^= 1;
        assert(NedapDecode(damaged, 64) == PM3_SUCCESS);
        assert(NedapDecode(damaged, 128) == PM3_ESOFT);
    }
    memcpy(damaged, raw, sizeof(raw));
    damaged[15] ^= 1;
    assert(NedapDecode(damaged, 128) == PM3_ESOFT);
    memcpy(damaged, raw, sizeof(raw));
    damaged[8] |= 0x78; // Invalid decimal digit, with valid block parity.
    damaged[15] = (damaged[15] & 0xfe) | nedap_identity_parity(damaged + 8);
    assert(NedapDecode(damaged, 128) == PM3_ESOFT);
}

int main(void) {
    for (unsigned i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        const struct vector *v = vectors + i;
        uint8_t a[16], b[16];
        for (unsigned len = 8; len <= 16; len += 8) {
            memset(a, 0xaa, 16);
            memset(b, 0xaa, 16);
            NedapGen(v->subtype, v->cc, v->badge, len == 16, a);
            StandaloneGen(v->subtype, v->cc, v->badge, len == 16, b);
            assert(memcmp(a, v->expected, len) == 0);
            assert(NedapDecode(a, len * 8) == PM3_SUCCESS);
            assert(memcmp(b, v->expected, len) == 0);
            for (unsigned j = len; j < sizeof(a); j++) assert(a[j] == 0xaa && b[j] == 0xaa);
        }
    }
    identity_parity_tests();
    identity_error_tests();
    puts("Nedap codec tests: OK");
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--sanitize', action='store_true')
    parser.add_argument('--client', help='also exercise actual client decoding and identity command help')
    args = parser.parse_args()
    client = (ROOT / 'client/src/cmdlfnedap.c').read_text()
    standalone = (ROOT / 'armsrc/Standalone/lf_nedap_sim.c').read_text()
    source = '''#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pm3_cmd.h"
#include "lfnedap.h"
#include "crc16.h"
#define FIXED_71 0x71
#define FIXED_40 0x40
#define UNKNOWN_A 0
#define UNKNOWN_B 0
'''
    source += re.search(r'static const uint8_t translateTable\[10\][^;]+;', client)[0] + '\n'
    source += function(client, 'NedapGen')
    source += re.search(r'static const uint8_t translateTable\[10\][^;]+;', standalone)[0].replace('translateTable', 'standaloneTable') + '\n'
    source += function(standalone, 'NedapGen').replace('NedapGen', 'StandaloneGen').replace('translateTable', 'standaloneTable')
    util = (ROOT / 'common/commonutil.c').read_text()
    source += function(util, 'reflect8') + function(util, 'reflect16')
    source += re.search(r'static const uint8_t invTranslateTable\[16\][^;]+;', client)[0] + '\n'
    source += '''#define ERR 0
#define SUCCESS 0
#define DEBUG 0
#define _YELLOW_(s) s
#define _RED_(s) s
#define _GREEN_(s) s
static const char *sprint_hex_inrow(const uint8_t *data, size_t len) { (void)data; (void)len; return ""; }
static void test_log(int level, const char *format, ...) { (void)level; (void)format; }
#define PrintAndLogEx test_log
'''
    source += function(client, 'NedapDecode')
    source += '#undef PrintAndLogEx\n'
    # Cover the legacy customer-dependent offset and every six-digit subtype.
    # Six-digit customer values exercise every high nibble and low-three-bit seed.
    five_customers = sorted(set(range(0x120, 0x128)) | set(range(8))
                            | set(range(0xff0, 0xff8)) | {0xa0b, 0xb59, 0xfff})
    six_customers = sorted({high << 4 | low for high in range(16) for low in range(8)}
                           | {8, 15, 255})
    five_numbers = (0, 1, 9, 10, 1630, 9999, 10000, 39527, 54321, 99999)
    six_numbers = sorted({0, 1, 9, 10, 9999, 10000, 99999, 100000, 199999,
                          215518, 899999, 900000, 999999}
                         | {digit * 111111 for digit in range(1, 9)})
    cases = []
    for subtype in range(16):
        six_digits = 8 <= subtype <= 11
        cases.extend((subtype, cc, badge)
                     for cc in (six_customers if six_digits else five_customers)
                     for badge in (six_numbers if six_digits else five_numbers))
    assert reference(0xa0b, 39527)[:8].hex() == 'ff8b417899d3e251'
    assert reference(0xb59, 1630)[:8].hex() == 'ff8b6b20f19b84a3'
    assert reference(0, 0, 8).hex() == 'ff901a0153b024430000000712000001'
    assert reference(255, 999999, 11).hex() == 'ff97f9f9b859f8594ca6532712000001'
    # This vector has 06A9 in the unknown tail; generation retains 0000.
    assert reference(0xf1, 215518, 9).hex() == 'ff93f023a189344b0c15442712000001'
    source += 'static const struct vector { unsigned subtype, cc, badge; uint8_t expected[16]; } vectors[] = {\n'
    for subtype, cc, badge in cases:
        source += '{%d, %d, %d, {%s}},\n' % (subtype, cc, badge, ','.join(hex(b) for b in reference(cc, badge, subtype)))
    source += '};\n'
    source += TEST
    with tempfile.TemporaryDirectory(prefix='nedap-test-') as td:
        src, exe = Path(td) / 'test.c', Path(td) / 'test'
        src.write_text(source)
        command = shlex.split(args.cc) + ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                       '-ffunction-sections', '-fdata-sections',
                                       '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections',
                                       '-I' + str(ROOT / 'include'), '-I' + str(ROOT / 'common'),
                                       str(src), str(ROOT / 'common/crc16.c'),
                                       '-o', str(exe)]
        if args.sanitize:
            command += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
        subprocess.run(command, check=True)
        subprocess.run([str(exe)], check=True)
        if args.client:
            client_tests(shlex.split(args.client), Path(td))


def client_tests(command, directory):
    def run(cmd, expected, status=0):
        result = subprocess.run(command + ['--incognito', '-c', cmd], check=False,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = re.sub(r'[ \t]+:', ':', result.stdout)
        if expected not in output or result.returncode & 255 != status & 255:
            raise AssertionError(cmd + '\n' + result.stdout)
        return output

    def trace(path, raw, clock=64, repeats=3):
        samples, level = [], False
        for _ in range(repeats):
            for byte in raw:
                for shift in range(7, -1, -1):
                    level = not level
                    samples.extend([72 if level else -73] * (clock // 2))
                    if not ((byte >> shift) & 1):
                        level = not level
                    samples.extend([72 if level else -73] * (clock // 2))
        path.write_text(''.join(str(s) + '\n' for s in samples))

    path = directory / 'identity.pm3'
    for cc in range(0x120, 0x128):
        raw = reference(cc, 39527)
        trace(path, raw)
        run(f'data load -f "{path}"; lf nedap demod', f'ID: 39527 subtype: 5 customer code: {cc}')
    for subtype in range(8, 12):
        for cc in range(0xf0, 0xf8):
            for badge in (0, 99999, 215518, 999999):
                raw = reference(cc, badge, subtype)
                trace(path, raw)
                run(f'data load -f "{path}"; lf nedap demod',
                    f'ID: {badge:06d} subtype: {subtype} customer code: {cc}')
    # Six-digit identity: both wire blocks contain 215518, customer 0xF1.
    combi = bytes.fromhex('FF93F023A189344B0C15442712001953')
    assert reference(0xf1, 215518, 9)[:8] == combi[:8]
    trace(path, combi)
    run(f'data load -f "{path}"; lf nedap demod', 'Second Card: 215518')
    for name in ('clone', 'sim'):
        help_text = run('lf nedap ' + name + ' -h', '0-999999 for subtypes 8-11', -10)
        assert '0-255 for subtypes 8-11' in help_text
        assert '--st 1 --cc 101 --id 1337 --long' in help_text
    print('Nedap client identity tests: OK')


if __name__ == '__main__':
    main()
