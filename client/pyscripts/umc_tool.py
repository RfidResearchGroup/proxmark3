
import argparse
import re
import sys

import pm3

p = pm3.pm3()


def hex_string(value):
    """Validate and normalize hexadecimal input."""
    if not re.fullmatch(r"[0-9a-fA-F]+", value):
        raise argparse.ArgumentTypeError(
            "Must be a hexadecimal string"
        )

    if len(value) % 2:
        raise argparse.ArgumentTypeError(
            "Hex string must contain complete bytes"
        )

    return value.upper()


def hex_arg(*sizes):
    """argparse type: hex string of one of the given byte lengths."""
    def parse(value):
        value = hex_string(value)
        if len(value) // 2 not in sizes:
            raise argparse.ArgumentTypeError(
                f"Must be {' or '.join(map(str, sizes))} hex bytes"
            )
        return value
    return parse


# Types marked with * in the help: UL does not fully work, UL Plus has no commands yet,
# and DESFire / MIFARE Plus (26-32) only look right during activation
PARTIAL_TYPES = {10, 14, 26, 27, 28, 29, 30, 31, 32}


def build_parser():
    # Same options as hf_mf_ultimatecard.lua
    parser = argparse.ArgumentParser(
        description="Script for configuring the UMC By Mike Faith @ Dangerous Things with thanks to Nathan Glaser.\n2026 v1.0.0 2026-12",
        formatter_class=argparse.RawTextHelpFormatter,  # keep \n and \t in help and description as written
        epilog="* not fully supported",
    )

    parser.add_argument("-c", "--config", action="store_true",
                        help="Read magic configuration")
    parser.add_argument("-k", "--key", type=hex_arg(4), default="00000000",
                        help="Ultimate Magic Card key (default: 00000000)")
    parser.add_argument("-u", "--uid", type=hex_arg(4, 7, 10),
                        help="Set UID on tag (4, 7 or 10 bytes)")
    parser.add_argument("-t", "--type", type=int, choices=TYPES, metavar="TYPE",
                        help="Tag type to impersonate:\n"
                        + "\n".join(f"\t{'*' if n in PARTIAL_TYPES else ' '}{n:>2} = {t['name'].strip()}"
                                    for n, t in TYPES.items()))
    parser.add_argument("-p", "--pwd", type=hex_arg(4),
                        help="Set NTAG password on tag (4 bytes)")
    parser.add_argument("-a", "--pack", type=hex_arg(2),
                        help="Set NTAG PACK on tag (2 bytes)")
    parser.add_argument("-s", "--signature", type=hex_arg(32),
                        help="Set signature data on tag (32 bytes)")
    parser.add_argument("-o", "--otp", type=hex_arg(4),
                        help="Set One-Time Programmable data on tag (4 bytes)")
    parser.add_argument("-v", "--version", type=hex_arg(8),
                        help="Set version data on tag (8 bytes)")
    parser.add_argument("-q", "--atqasak", type=hex_arg(3),
                        help="Set ATQA/SAK on tag (<2b ATQA><1b SAK>)")
    parser.add_argument("-g", "--gtu", type=hex_arg(1),
                        help="Set GTU shadow mode (1 byte)")
    parser.add_argument("-z", "--ats", type=hex_arg(*range(1, 18)),
                        help="Configure ATS (<1b length><0-16b ATS>). "
                        "Length 00 disables ATS")
    parser.add_argument("-w", "--wipe", type=int, choices=[0, 1],
                        help="Wipe and configure as MIFARE (0) or UL (1)")
    parser.add_argument("-m", "--ulmode", choices=["00", "01", "02", "03"],
                        help="Ultralight mode: 00 UL EV1, 01 NTAG, 02 UL-C, 03 UL")
    parser.add_argument("-n", "--ulprotocol", choices=["00", "01"],
                        help="Ultralight protocol: 00 MFC, 01 UL")
    parser.add_argument("-b", "--maxblk", type=hex_arg(1),
                        help="Set maximum read/write blocks (1 byte)")


    return parser

# Shared by every NTAG type: UL protocol, NTAG mode, ATQA 0044 / SAK 00, ATS off,
# GTU off, 7-byte UID, then UID pages 0-2 (04E10CDA993C80 + BCCs)
# Every page is written with the backdoor command CF CD <page> <16 bytes>; only the first
# 4 bytes map to the UL page. A normal WRITE (A2) to pages 0-2 would need direct write enabled.
NTAG_COMMON = [
    "CF6901",
    "CF6A01",
    "CF35440000",
    "CF3400",
    "CF3203",
    "CF6801",
    "CFCD0004E10C61000000000000000000000000",
    "CFCD01DA993C80000000000000000000000000",
    "CFCD02FF480000000000000000000000000000",
]

# MIFARE Classic types: MFC protocol, ATS off, GTU mode 02 (as the lua script sets them).
# Each type then sets ATQA/SAK, UID length, block 0 (UID + BCC) and the last block.
MFC_COMMON = [
    "CF6900",
    "CF3400",
    "CF3202",
]

TYPES = {
    1: {"name": "Mifare Mini S20 4-byte",
            "commands": MFC_COMMON + [
                "CF35040009",
                "CF6800",
                "CFCD000411223304",
                "CF6B13"
            ]
        },
    2: {"name": "Mifare Mini S20 7-byte",
            "commands": MFC_COMMON + [
                "CF35440009",
                "CF6801",
                "CFCD000411223344556673",
                "CF6B13"
            ]
        },
    3: {"name": "Mifare Mini S20 10-byte",
            "commands": MFC_COMMON + [
                "CF35840009",
                "CF6802",
                "CFCD000411223344556677889915",
                "CF6B13"
            ]
        },
    4: {"name": "Mifare 1k S50 4-byte",
            "commands": MFC_COMMON + [
                "CF35040008",
                "CF6800",
                "CFCD000411223304",
                "CF6B3F"
            ]
        },
    5: {"name": "Mifare 1k S50 7-byte",
            "commands": MFC_COMMON + [
                "CF35440008",
                "CF6801",
                "CFCD000411223344556673",
                "CF6B3F"
            ]
        },
    6: {"name": "Mifare 1k S50 10-byte",
            "commands": MFC_COMMON + [
                "CF35840008",
                "CF6802",
                "CFCD000411223344556677889915",
                "CF6B3F"
            ]
        },
    7: {"name": "Mifare 4k S70 4-byte",
            "commands": MFC_COMMON + [
                "CF35020018",
                "CF6800",
                "CFCD000411223304",
                "CF6BFF"
            ]
        },
    8: {"name": "Mifare 4k S70 7-byte",
            "commands": MFC_COMMON + [
                "CF35420018",
                "CF6801",
                "CFCD000411223344556673",
                "CF6BFF"
            ]
        },
    9: {"name": "Mifare 4k S70 10-byte",
            "commands": MFC_COMMON + [
                "CF35820018",
                "CF6802",
                "CFCD000411223344556677889915",
                "CF6BFF"
            ]
        },
    # not working fully in the lua script
    10: {"name": "UL",
            "commands": [
                "CF6901",
                "CF6A03",
                "CF35440000",
                "CF3400",
                "CF3203",
                "CF6801",
                "CFCD00041122BF000000000000000000000000",
                "CFCD0133445566000000000000000000000000",
                "CFCD0244480000000000000000000000000000",
                "CFCD0300000000000000000000000000000000",
                "CFCDFA00000000000000000000000000000000",
                "CFCDFB00000000000000000000000000000000",
                "CF6B0F"
            ]
        },
    # not working fully in the lua script. Pages 2A-2B: AUTH0/AUTH1, 2C-2F: default 3DES key
    11: {"name": "UL-C",
            "commands": [
                "CF6901",
                "CF6A02",
                "CF35440000",
                "CF3400",
                "CF3203",
                "CF6801",
                "CFCD00041122BF000000000000000000000000",
                "CFCD0133445566000000000000000000000000",
                "CFCD0244480000000000000000000000000000",
                "CFCD0300000000000000000000000000000000",
                "CFCD2A30000000000000000000000000000000",
                "CFCD2B80000000000000000000000000000000",
                "CFCD2C42524541000000000000000000000000",
                "CFCD2D4B4D4549000000000000000000000000",
                "CFCD2E46594F55000000000000000000000000",
                "CFCD2F43414E21000000000000000000000000",
                "CFCDFA00000000000000000000000000000000",
                "CFCDFB00000000000000000000000000000000",
                "CF6B2F"
            ]
        },
    12: {"name": "UL EV1 48b",
            "commands": [
                "CF6901",
                "CF6A00",
                "CF35440000",
                "CF3400",
                "CF3203",
                "CF6801",
                "CFCD00041122BF000000000000000000000000",
                "CFCD0133445566000000000000000000000000",
                "CFCD0244480000000000000000000000000000",
                "CFCD0300000000000000000000000000000000",
                "CFCD10000000FF000000000000000000000000",
                "CFCD1100050000000000000000000000000000",
                "CFCDFA00040301000000000000000000000000",
                "CFCDFB01000B03000000000000000000000000",
                "CF6B13"
            ]
        },
    13: {"name": "UL EV1 128b",
            "commands": [
                "CF6901",
                "CF6A00",
                "CF35440000",
                "CF3400",
                "CF3203",
                "CF6801",
                "CFCD00041122BF000000000000000000000000",
                "CFCD0133445566000000000000000000000000",
                "CFCD0244480000000000000000000000000000",
                "CFCD0300000000000000000000000000000000",
                "CFCD25000000FF000000000000000000000000",
                "CFCD2600050000000000000000000000000000",
                "CFCDFA00040301000000000000000000000000",
                "CFCDFB01000E03000000000000000000000000",
                "CF6B28"
            ]
        },
    14: {"name": "UL Plus", "commands": []},  # not in the lua script
    15: {"name": "NTAG 210",
            "commands": NTAG_COMMON + [
                "CFCD03E1100600000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCD10000000FF000000000000000000000000",
                "CFCD1100050000000000000000000000000000",
                "CFCDFA00040401000000000000000000000000",
                "CFCDFB01000B03000000000000000000000000",
                "CF6B13"
            ]
        },
    16: {"name": "NTAG 212",
            "commands": NTAG_COMMON + [
                "CFCD03E1101000000000000000000000000000",
                "CFCD040103900A000000000000000000000000",
                "CFCD05340300FE000000000000000000000000",
                "CFCD25000000FF000000000000000000000000",
                "CFCD2600050000000000000000000000000000",
                "CFCDFA00040401000000000000000000000000",
                "CFCDFB01000E03000000000000000000000000",
                "CF6B28"
            ]
        },
    17: {"name": "NTAG 213",
            "commands": NTAG_COMMON + [
                "CFCD03E1101200000000000000000000000000",
                "CFCD040103A00C000000000000000000000000",
                "CFCD05340300FE000000000000000000000000",
                "CFCD29000000FF000000000000000000000000",
                "CFCD2A00050000000000000000000000000000",
                "CFCDFA00040402000000000000000000000000",
                "CFCDFB01000F03000000000000000000000000",
                "CF6B2C"
            ]
        },
    18: {"name": "NTAG 215",
            "commands": NTAG_COMMON + [
                "CFCD03E1103E00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCD83000000FF000000000000000000000000",
                "CFCD8400050000000000000000000000000000",
                "CFCDFA00040402000000000000000000000000",
                "CFCDFB01001103000000000000000000000000",
                "CF6B86"
            ]
        },
    19: {"name": "NTAG 216",
            "commands": NTAG_COMMON + [
                "CFCD03E1106D00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCDE3000000FF000000000000000000000000",
                "CFCDE400050000000000000000000000000000",
                "CFCDFA00040402000000000000000000000000",
                "CFCDFB01001303000000000000000000000000",
                "CF6BE6"
            ]
        },
    # I2C types: CF6B page and config pages are datasheet guesses, not verified on a card
    20: {"name": "NTAG I2C 1K",
            "commands": NTAG_COMMON + [
                "CFCD03E1106D00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCDFA00040405000000000000000000000000",
                "CFCDFB02011303000000000000000000000000",
                "CF6BE9"
            ]
        },
    21: {"name": "NTAG I2C 2K",
            "commands": NTAG_COMMON + [
                "CFCD03E110EA00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCDFA00040405000000000000000000000000",
                "CFCDFB02011503000000000000000000000000",
                "CF6BE9"
            ]
        },
    22: {"name": "NTAG I2C 1K PLUS",
            "commands": NTAG_COMMON + [
                "CFCD03E1106D00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCDE3000000FF000000000000000000000000",
                "CFCDE400000000000000000000000000000000",
                "CFCDFA00040405000000000000000000000000",
                "CFCDFB02021303000000000000000000000000",
                "CF6BE6"
            ]
        },
    23: {"name": "NTAG I2C 2K PLUS",
            "commands": NTAG_COMMON + [
                "CFCD03E1106D00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCDE3000000FF000000000000000000000000",
                "CFCDE400000000000000000000000000000000",
                "CFCDFA00040405000000000000000000000000",
                "CFCDFB02021503000000000000000000000000",
                "CF6BE6"
            ]
        },
    24: {"name": "NTAG 213F",
            "commands": NTAG_COMMON + [
                "CFCD03E1101200000000000000000000000000",
                "CFCD040103A00C000000000000000000000000",
                "CFCD05340300FE000000000000000000000000",
                "CFCD29000000FF000000000000000000000000",
                "CFCD2A00050000000000000000000000000000",
                "CFCDFA00040404000000000000000000000000",
                "CFCDFB01000F03000000000000000000000000",
                "CF6B2C"
            ]
        },
    25: {"name": "NTAG 216F",
            "commands": NTAG_COMMON + [
                "CFCD03E1106D00000000000000000000000000",
                "CFCD040300FE00000000000000000000000000",
                "CFCD0500000000000000000000000000000000",
                "CFCDE3000000FF000000000000000000000000",
                "CFCDE400050000000000000000000000000000",
                "CFCDFA00040404000000000000000000000000",
                "CFCDFB01001303000000000000000000000000",
                "CF6BE6"
            ]
        },
    # --- ISO 14443-4 look-alikes. The UMC only sets what a reader sees during activation
    # (UID, ATQA, SAK, ATS). It does not answer DESFire or MIFARE Plus commands such as
    # GetVersion, so EV1/EV2/EV3 and memory sizes cannot be told apart and are one type.
    # The MIFARE Classic side of the emulation types is real. All use a 7-byte UID.
    26: {"name": "DESFire (activation only)",
            "commands": [
                "CF6900",
                "CF3406067577810280",
                "CF3202",
                "CF35440320",
                "CF6801",
                "CFCD000411223344556673"
            ]
        },
    # SAK 28/38: ISO 14443-4 card with MIFARE Classic 1k/4k (AN10833)
    27: {"name": "DESFire + MFC 1k emulation",
            "commands": [
                "CF6900",
                "CF3406067577810280",
                "CF3202",
                "CF35440328",
                "CF6801",
                "CFCD000411223344556673",
                "CF6B3F"
            ]
        },
    28: {"name": "DESFire + MFC 4k emulation",
            "commands": [
                "CF6900",
                "CF3406067577810280",
                "CF3202",
                "CF35440338",
                "CF6801",
                "CFCD000411223344556673",
                "CF6BFF"
            ]
        },
    # MIFARE Plus in SL1 behaves as MIFARE Classic. ATQA/SAK and historical bytes from AN10833
    29: {"name": "Mifare Plus S 2k SL1",
            "commands": [
                "CF6900",
                "CF340C0C75778002C1052F2F0035C7",
                "CF3202",
                "CF35440008",
                "CF6801",
                "CFCD000411223344556673",
                "CF6B7F"
            ]
        },
    30: {"name": "Mifare Plus S 4k SL1",
            "commands": [
                "CF6900",
                "CF340C0C75778002C1052F2F0035C7",
                "CF3202",
                "CF35420018",
                "CF6801",
                "CFCD000411223344556673",
                "CF6BFF"
            ]
        },
    31: {"name": "Mifare Plus X 2k SL1",
            "commands": [
                "CF6900",
                "CF340C0C75778002C1052F2F01BCD6",
                "CF3202",
                "CF35440008",
                "CF6801",
                "CFCD000411223344556673",
                "CF6B7F"
            ]
        },
    32: {"name": "Mifare Plus X 4k SL1",
            "commands": [
                "CF6900",
                "CF340C0C75778002C1052F2F01BCD6",
                "CF3202",
                "CF35420018",
                "CF6801",
                "CFCD000411223344556673",
                "CF6BFF"
            ]
        },
}

def handleCFCommands(command: str, password: str) -> str:
    command = re.sub(r"^CF", f"CF{password}", command)
    return command

# Magic commands: CF <key> <opcode> <params>. Used to label commands in the output.
CF_OPCODES = {
    "32": "GTU shadow mode",
    "34": "ATS",
    "35": "ATQA/SAK",
    "68": "UID length",
    "69": "UL protocol on/off",
    "6A": "UL mode",
    "6B": "max read/write page",
    "C6": "dump configuration",
    "CC": "version info",
    "CD": "backdoor write",
    "CE": "backdoor read",
    "CF": "direct write to block 0",
    "F0": "write full configuration",
    "F1": "write full configuration and fuse",
    "FE": "change key",
}

ACK = "0A"
CF_OK = "9000"
MAX_RETRIES = 3  # resends per command when the card does not answer


def stop(message: str):
    """Print the reason in red and end the script (pm3 hides sys.exit messages)."""
    print(f"{RED}{message}{RESET}")
    sys.exit(1)


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def describe(command: str) -> str:
    """Plain-English label for a command from a TYPES list."""
    if command.startswith("CF"):
        opcode = command[2:4]
        label = CF_OPCODES.get(opcode, f"magic command {opcode}")
        if opcode in ("CD", "CE"):
            label += f" block {command[4:6]}"
        return label
    if command.startswith("A2"):
        return f"write page {command[2:4]}"
    return "raw command"


def parse_response(output: str) -> str:
    """Pull the response bytes out of `hf 14a raw` output. Empty string = no response."""
    output = strip_ansi(output)
    replies = [line for line in output.splitlines() if line.startswith("[+]")]
    if not replies:
        return ""
    data = replies[-1][3:].split("[")[0]  # drop the trailing "[ crc ]"
    return data.replace(" ", "").upper()


def send(command: str, key: str, is_first = False, is_last = False) -> str:
    """Send one raw 14a command and return the response as hex.

    is_first: select the card before sending. is_last: let the field drop afterwards.
    """
    command = handleCFCommands(command, key)
    flags = "-" + ("s" if is_first else "") + "c" + ("" if is_last else "k")
    p.console(f"hf 14a raw {flags} -t 1000 {command}")
    return parse_response(p.grabbed_output)


YELLOW, GREEN, RED, RESET = "\x1b[33m", "\x1b[32m", "\x1b[31m", "\x1b[0m"


def highlight(sent: str) -> str:
    """Colour the opcode of a magic command yellow: CF <key> [opcode] <params>."""
    if not sent.startswith("CF"):
        return sent
    return f"{sent[:10]}{YELLOW}{sent[10:12]}{RESET}{sent[12:]}"


def send_checked(command: str, key: str, is_first = False, is_last = False, show = True) -> str:
    """Send a command. No response: resend, up to MAX_RETRIES times. NAK or unexpected reply: stop."""
    label = describe(command)  # label from the key-free form, so the opcode is at [2:4]
    sent = handleCFCommands(command, key)  # what actually goes to the card, key included
    expected = CF_OK if command.startswith("CF") else ACK

    for retry in range(MAX_RETRIES + 1):
        if retry:
            print(f"\tresending ({retry}/{MAX_RETRIES})")
        # a resend selects again: the card may have gone quiet because it lost its selection
        response = send(command, key, is_first=is_first or retry > 0, is_last=is_last)
        if show or response != expected:  # show=False: only print when something goes wrong
            colour = GREEN if response == expected else RED  # red: no response, NAK or unexpected
            print(f"  {label:<24} {highlight(sent)} -> {colour}{response or 'no response'}{RESET}")
        if response == expected:
            return response
        if response:
            kind = "NAK" if len(response) == 2 else "unexpected reply"
            stop(f"Stopped at {sent} ({label}): {kind} {response}")

    stop(f"Stopped at {sent} ({label}): no response after {MAX_RETRIES} retries")


# Factory sector trailer: key A FFFFFFFFFFFF, access bits FF0780, user byte 69, key B FFFFFFFFFFFF
MFC_DEFAULT_TRAILER = "FFFFFFFFFFFF" + "FF078069" + "FFFFFFFFFFFF"


def mfc_trailer_commands(last_block: int) -> list:
    """Backdoor writes that put the factory trailer on every sector up to last_block.

    Sectors 0-31 have 4 blocks (trailers 03, 07, ... 7F), sectors 32-39 have 16 (8F, 9F, ... FF).
    """
    trailers = list(range(3, 128, 4)) + list(range(143, 256, 16))
    return [f"CFCD{block:02X}{MFC_DEFAULT_TRAILER}" for block in trailers if block <= last_block]


def set_type(type_id: int, key: str):
    """Configure the UMC as one of TYPES by sending its command list in order."""
    tag = TYPES[type_id]
    if not tag["commands"]:
        stop(f"Type {type_id} ({tag['name']}) has no commands defined yet")

    commands = list(tag["commands"])
    if "CF6900" in commands and last_page_of(type_id) is not None:
        # MIFARE Classic: the card keeps whatever was in its memory before, so reset the
        # sector keys and access bits to factory defaults. Data blocks are left alone.
        commands += mfc_trailer_commands(last_page_of(type_id))

    print(f"Setting UMC to {tag['name']}")
    for i, command in enumerate(commands):
        send_checked(command, key, is_first=(i == 0), is_last=(i == len(commands) - 1))
    print("Done")


# Known UMC versions. A card is identified by the last two bytes of its CF <key> CC reply
# and, where that is not enough, by the length of its configuration (CF <key> C6).
# "behaves_like" groups versions that need the same handling:
#   v1: PWD/PACK live at fixed pages; some features are broken (e.g. UL-C auth)
#   v2: PWD/PACK are the last two pages of the range set with 6B; do not use F0/F1
UMC_VERSIONS = [
    {"cc": "06A0", "config_bytes": 31, "name": "06A0 v2", "behaves_like": "v2"},
    {"cc": "06A0", "config_bytes": 32, "name": "06A0 v1", "behaves_like": "v1"},
    {"cc": "6666", "config_bytes": None, "name": "6666", "behaves_like": "v1"},
    {"cc": "03A0", "config_bytes": None, "name": "03A0", "behaves_like": "unknown"},
    {"cc": "02AA", "config_bytes": None, "name": "02AA", "behaves_like": "unknown"},
]


def query(command: str, key: str) -> str:
    """Send a command that returns data. No response: resend, up to MAX_RETRIES times."""
    for _ in range(MAX_RETRIES + 1):
        response = send(command, key, is_first=True, is_last=True)
        if response:
            return response
    return ""


def detect_version(key: str) -> dict:
    """Identify the card and return its entry from UMC_VERSIONS."""
    cc = query("CFCC", key)[-4:]  # some versions zero-pad the reply, the version is the last 2 bytes
    if not cc:
        stop("No answer to the version command (CF <key> CC). Is this a UMC, and is the key right?")
    config = query("CFC6", key)
    config_bytes = len(config) // 2

    for version in UMC_VERSIONS:
        if version["cc"] == cc and version["config_bytes"] in (None, config_bytes):
            print(f"UMC version: {version['name']}")
            return {**version, "config": config}

    print(f"UMC version: unknown (CC {cc}, {config_bytes}-byte config), continuing anyway")
    return {"cc": cc, "config_bytes": config_bytes, "name": f"unknown {cc}", "behaves_like": "unknown",
            "config": config}


def last_page_of(type_id: int):
    """Last readable page a type sets with 6B, or None if it sets none."""
    for command in TYPES[type_id]["commands"]:
        if command.startswith("CF6B"):
            return int(command[4:6], 16)
    return None


def pwd_pack_pages(version: dict, last_page):
    """Pages holding PWD and PACK. This is where the UMC versions differ most.

    v2 (06A0 v2):       the last two pages of the range set with 6B, like a real tag.
    v1 (06A0 v1, 6666): fixed pages E5 (PWD) and 13 (PACK), whatever the tag type.
    """
    if version["behaves_like"] == "v2":
        if last_page is None:
            stop("On the 06A0 v2 PWD/PACK are the last two pages of the read/write range. "
                 "Give -t or -b as well so the range is known.")
        return last_page - 1, last_page
    if version["behaves_like"] != "v1":
        print(f"PWD/PACK pages are not known for UMC {version['name']}, using the v1 pages E5/13")
    return 0xE5, 0x13


def write_pwd_pack(pwd, pack, key: str, version: dict, last_page):
    """Write the NTAG/EV1 password and/or PACK with backdoor writes."""
    pwd_page, pack_page = pwd_pack_pages(version, last_page)
    padding = "00" * 12  # backdoor writes take 16 bytes, only the first 4 map to the page
    writes = []
    if pwd:
        writes.append(("PWD", f"CFCD{pwd_page:02X}{pwd}{padding}"))
    if pack:
        writes.append(("PACK", f"CFCD{pack_page:02X}{pack}0000{padding}"))
    for i, (name, command) in enumerate(writes):
        print(f"Writing {name} to page {command[4:6]}")
        send_checked(command, key, is_first=(i == 0), is_last=(i == len(writes) - 1))


# Sample signature the lua script puts on a wiped Ultralight/NTAG card
DEFAULT_SIGNATURE = "8B76052EE42F5567BEB53238B3E3F9950707C0DCC956B5C5EFCFDB709B2D82B3"


def write_signature(signature: str, key: str):
    """Write the 32-byte signature. It lives in pages F2-F9, 4 bytes per page."""
    padding = "00" * 12
    print("Writing signature to pages F2-F9")
    for i in range(8):
        command = f"CFCD{0xF2 + i:02X}{signature[i * 8:i * 8 + 8]}{padding}"
        send_checked(command, key, is_first=(i == 0), is_last=(i == 7))


def wipe(mode: int, key: str, version: dict):
    """Erase the card memory and set it up as a blank card.

    mode 0: MIFARE Classic. Every block zeroed, factory trailers, then type 4 (1k, 4-byte UID).
    mode 1: Ultralight/NTAG. Pages 03-FB zeroed, then type 17 (NTAG 213) with default
            PWD FFFFFFFF, PACK 0000 and the sample signature.
    Returns the last page of the resulting type.
    """
    zeros = "00" * 16
    if mode == 0:
        print("Wiping as MIFARE Classic (blocks 01-FF)")
        trailers = {int(c[4:6], 16) for c in mfc_trailer_commands(0xFF)}
        blocks = [(b, MFC_DEFAULT_TRAILER if b in trailers else zeros) for b in range(0x01, 0x100)]
        new_type = 4
    else:
        print("Wiping as Ultralight/NTAG (pages 03-FB)")
        blocks = [(b, zeros) for b in range(0x03, 0xFC)]
        new_type = 17

    for i, (block, data) in enumerate(blocks):
        send_checked(f"CFCD{block:02X}{data}", key, is_first=(i == 0), is_last=(i == len(blocks) - 1), show=False)
    print(f"  {len(blocks)} blocks written")

    set_type(new_type, key)
    if mode == 1:
        write_pwd_pack("FFFFFFFF", "0000", key, version, last_page_of(new_type))
        write_signature(DEFAULT_SIGNATURE, key)
    return last_page_of(new_type)


GTU_MODES = {
    "00": "Pre-write/Shadow Mode",
    "01": "Restore Mode",
    "02": "Disabled",
    "03": "Disabled, high speed R/W mode for Ultralight",
    "04": "Restore Mode",
}
UL_MODES = {"00": "Ultralight EV1", "01": "NTAG21x", "02": "Ultralight-C", "03": "Ultralight"}


def parse_config(config: str) -> dict:
    """Split the CF C6 reply into its fields (layout from the notes, "Dump configuration")."""
    ats_length = int(config[14:16], 16)
    return {
        "protocol": config[0:2],  # 00 MFC, 01 UL
        "uid_length": config[2:4],  # 00 4-byte, 01 7-byte, 02 10-byte
        "key": config[4:12],
        "gtu": config[12:14],
        "ats": config[16:16 + 2 * ats_length],  # empty when ATS is off
        "atqa": config[50:52] + config[48:50],  # stored byte-swapped
        "sak": config[52:54],
        "ul_mode": config[54:56],
        "max_block": config[56:58],
    }


def read_block(block: int, key: str) -> str:
    """Backdoor read of one 16-byte block. In UL mode the page is the first 4 bytes."""
    return query(f"CFCE{block:02X}", key)


def identify_type(cfg: dict, version_bytes: str) -> str:
    """Name the entry in TYPES that matches the card's settings, or 'unknown'."""
    for tag in TYPES.values():
        commands = tag["commands"]
        def setting(opcode):
            return next((c[4:] for c in commands if c.startswith("CF" + opcode)), None)
        if setting("69") != cfg["protocol"] or setting("68") != cfg["uid_length"]:
            continue
        if cfg["protocol"] == "00":
            ats = setting("34")[2:]  # drop the length byte
            if setting("35") == cfg["atqa"][2:] + cfg["atqa"][:2] + cfg["sak"] and ats == cfg["ats"]:
                return tag["name"]
        elif setting("6A") == cfg["ul_mode"]:
            tag_version = "".join(c[6:14] for c in commands if c.startswith(("CFCDFA", "CFCDFB")))
            if tag_version == version_bytes:
                return tag["name"]
    return "unknown"


def show_config(key: str, version: dict):
    """Print the card configuration, laid out like hf_mf_ultimatecard.lua -c."""
    config = version["config"]
    if len(config) < 58:
        stop(f"Partial read of configuration: {config or 'no response'}")
    cfg = parse_config(config)
    is_ul = cfg["protocol"] == "01"
    uid_bytes = {"00": 4, "01": 7, "02": 10}.get(cfg["uid_length"], 4)

    if is_ul:
        uid = read_block(0, key)[:6] + read_block(1, key)[:8]  # page 0 without BCC0, then page 1
        version_bytes = read_block(0xFA, key)[:8] + read_block(0xFB, key)[:8]
    else:
        uid = read_block(0, key)[:2 * uid_bytes]
        version_bytes = ""

    line = "=" * 88
    print(line)
    print(f"\t\t\tUltimate Magic Card Configuration ({version['name']})")
    print(line)
    print(f" - Raw Config        {config}")
    print(f" - Card Protocol     {'MIFARE Ultralight/NTAG' if is_ul else 'MIFARE Classic Protocol'}")
    print(f" - Ultralight Mode   {UL_MODES.get(cfg['ul_mode'], 'unknown') if is_ul else 'Disabled'}")
    print(f" - ULM Backdoor Key  {cfg['key']}")
    print(f" - GTU Mode          {GTU_MODES.get(cfg['gtu'], 'unknown')}")
    print(f" - Card Type         {identify_type(cfg, version_bytes)}")
    print(f" - UID               {uid}")
    print(f" - ATQA              {cfg['atqa'][:2]} {cfg['atqa'][2:]}")
    print(f" - SAK               {cfg['sak']}")
    print(f" - ATS               {cfg['ats'] or 'Disabled'}")
    if is_ul:
        pwd_page, pack_page = pwd_pack_pages(version, int(cfg["max_block"], 16))
        signature = "".join(read_block(page, key)[:8] for page in range(0xF2, 0xFA))
        print("")
        print(line)
        print("\t\t\tMagic UL/NTAG 21* Configuration")
        print(line)
        print(f" - Password          [0x{pwd_page:02X}] {read_block(pwd_page, key)[:8]}")
        print(f" - Pack              [0x{pack_page:02X}] {read_block(pack_page, key)[:4]}")
        print(f" - Version           {version_bytes}")
        print(f" - Signature         {signature}")
    print(f" - Max R/W Block     {cfg['max_block']}")


def main():
    parser = build_parser()
    args = parser.parse_args()

    if len(sys.argv) == 1:  # no args given; -k has a default, so can't test for None
        parser.print_help()
        return

    version = detect_version(args.key)  # handlers use version["behaves_like"] where versions differ

    last_page = None  # last readable page, needed to place PWD/PACK on the v2
    if args.wipe is not None:
        last_page = wipe(args.wipe, args.key, version)
    if args.type is not None:
        set_type(args.type, args.key)
        last_page = last_page_of(args.type)
    if args.maxblk:
        print(f"Setting max read/write page to {args.maxblk}")
        send_checked(f"CF6B{args.maxblk}", args.key, is_first=True, is_last=True)
        last_page = int(args.maxblk, 16)
    if args.pwd or args.pack:
        if args.type is not None and "CF6900" in TYPES[args.type]["commands"]:
            stop("PWD/PACK only apply to Ultralight/NTAG types")
        write_pwd_pack(args.pwd, args.pack, args.key, version, last_page)
    if args.uid:
        print(f"UID specified: {args.uid}")
    if args.signature:
        write_signature(args.signature, args.key)
    if args.otp:
        print(f"OTP specified: {args.otp}")
    if args.version:
        print(f"Version specified: {args.version}")
    if args.atqasak:
        print(f"ATQA specified: {args.atqasak[:4]}")
        print(f"SAK specified: {args.atqasak[4:]}")
    if args.gtu:
        print(f"GTU specified: {args.gtu}")
    if args.ats:
        print(f"ATS specified: {args.ats}")
    if args.config:
        if len(sys.argv) > 2:  # something else ran first: read the configuration again
            version = detect_version(args.key)
        show_config(args.key, version)


if __name__ == "__main__":
    main()
