# LF_NEDAP_SIM — Nedap RFID Simple Simulator

> **Frequency:** LF (125 kHz)
> **Hardware:** Generic Proxmark3

[Back to Standalone Modes Index](../../armsrc/Standalone/readme.md#individual-mode-documentation) | [Source Code](../../armsrc/Standalone/lf_nedap_sim.c) | [Development Guide](../../armsrc/Standalone/readme.md#developing-standalone-modes)

---

## What

Simulates a Nedap RFID tag with a hardcoded ID. Supports both 64-bit and 128-bit Nedap formats, including proper CRC and framing.

## Why

Nedap is a less common but still-deployed access control system, particularly in Europe. This mode lets you test Nedap readers by simulating a known tag. Since Nedap cards are less commonly available than HID, having a simulator is valuable for testing.

## How

1. The device encodes a hardcoded Nedap tag structure (subType, customerCode, id)
2. It generates the proper bit sequence with CRC calculation
3. Continuously transmits the encoded tag via LF modulation
4. Supports 128-bit "long" format when `bIsLong=1`

Default hardcoded values: `subType=5`, `customerCode=0x123`, `id=42424`, `bIsLong=1`

## LED Indicators

| LED | Meaning |
|-----|---------|
| Minimal LED usage | Simple continuous simulation mode |

## Button Controls

| Action | Effect |
|--------|--------|
| **Hold 1000ms** | Exit standalone mode |
| **USB command** | Exit standalone mode |

## State Machine

```mermaid
stateDiagram-v2
    [*] --> Simulate : Startup

    Simulate --> Simulate : Continuous transmission
    Simulate --> [*] : Button hold 1s / USB data
```

## Customization

To change the simulated tag, edit the hardcoded values in the source:

```c
static const NEDAP_TAG Tag = {
    .subType = 0x5,
    .customerCode = 0x123,
    .id = 42424,
    .bIsLong = 1,
};
```

Subtypes 8 through 11 encode a six-digit ID (`0` to `999999`) and an 8-bit customer code (`0` to `255`). Other subtypes encode a five-digit ID (`0` to `99999`) and a 12-bit customer code (`0` to `4095`).

The standalone defaults above (`subType=5`, `customerCode=0x123`, `id=42424`) generate the fictional identity `FF8A24681A434BD11209008712000000`. Its extension payload is `24 24 04 71 40 00 00`, with the BCD ID pairs in reverse order. The last two payload bytes retain the generator's zero defaults; their meaning is unknown.

The standalone and client share the identity generator in `common/lfnedap.h`; modulation uses the ARM biphase helper in `lfops.c`. An example is `lf nedap sim --st 1 --cc 101 --id 1337`; add `--long` for the 128-bit format, or use `lf nedap clone --st 1 --cc 101 --id 1337 --long`. These commands generate the public identity; they do not emulate XS authentication.

## Compilation

```
make clean
make STANDALONE=LF_NEDAP_SIM -j
./pm3-flash-fullimage
```

## Related

- [EM4100 Emulator](lf_em4100emul.md) — Simple EM4100 simulator
- [Skeleton Template](lf_skeleton.md) — Template for building new LF modes
