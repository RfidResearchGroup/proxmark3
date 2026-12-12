# LF_NEDAP_SIM - Nedap RFID Simulator

> **Frequency:** LF (125 kHz)
> **Hardware:** Generic Proxmark3

[Back to Standalone Modes Index](../../armsrc/Standalone/readme.md#individual-mode-documentation) | [Source Code](../../armsrc/Standalone/lf_nedap_sim.c) | [Development Guide](../../armsrc/Standalone/readme.md#developing-standalone-modes)

---

## What

Simulates up to four configured Nedap identities in 64-bit or 128-bit format. Each profile can repeat only its identity or also answer XS authentication challenges using Kchall/Kresp.

## Why

Switch between configured identities without keeping a client connected. Profiles are compiled into devices without SPIFFS or stored in SPIFFS when available.

## How

Start the installed module with the existing standalone command:

```text
hw standalone
```

1. Load and validate the available profiles, then select the first active slot;
2. Without keys, the shared biphase encoder and LF simulator repeat the identity;
3. With card keys, `NedapSimulate()` repeats the identity and answers XS authentication challenges;
4. A short button press selects the next active slot, wrapping from D to A.

When supplied to `lf nedap create` or direct `lf nedap sim`, Km is used on the client to derive Kchall/Kresp for the selected identity. Only these card keys are stored in the profile or sent to the device for simulation. Supplying Kchall/Kresp uses those keys directly. An explicit all-zero Km still derives card keys and enables authentication.

## LED Indicators

| LED | Selected slot | SPIFFS filename |
| --- | ------------- | --------------- |
| A   | A             | `nedap/card_a`  |
| B   | B             | `nedap/card_b`  |
| C   | C             | `nedap/card_c`  |
| D   | D             | `nedap/card_d`  |

Only the selected slot's LED is lit. Empty or invalid slots are skipped.

## Button Controls

| Action          | Effect                  |
| --------------- | ----------------------- |
| **Short press** | Select next active slot |
| **Hold 1000ms** | Exit standalone mode    |
| **USB command** | Exit standalone mode    |

## State Machine

```mermaid
stateDiagram-v2
    [*] --> Simulate : Load profiles and select slot

    Simulate --> Simulate : Continuous transmission
    Simulate --> Simulate : Short press selects next slot
    Simulate --> [*] : Button hold 1s / USB data
```

## Profile sources

| Hardware        | Profile source                           | Persistence                   |
| --------------- | ---------------------------------------- | ----------------------------- |
| Without SPIFFS  | Four profiles compiled into the firmware | Until the firmware is changed |
| With SPIFFS     | `nedap/card_a` through `nedap/card_d`      | Survives power-off            |

On devices with SPIFFS, absent or invalid files disable their slots. They do not fall back to compiled profiles. If no valid profile is available, the module exits.

Slots are managed inside the standalone mode. The module loads the configured profiles each time it starts.

### Compiled profiles

On devices without SPIFFS, including a standard RDV2, the four profiles are preencoded `lf_nedap_profile_t` entries in a `static const` array under `#ifndef WITH_FLASH` in `armsrc/Standalone/lf_nedap_sim.c`. Their defaults are:

| Slot | Subtype | Customer | Card number | Identity length | Authentication |
| ---- | ------- | -------- | ----------- | --------------- | -------------- |
| A    | 5       | `0x123`  | 42424       | 128 bits        | None           |
| B    | 5       | `0x123`  | 42425       | 128 bits        | Kchall/Kresp   |
| C    | 5       | `0x123`  | 42426       | 128 bits        | None           |
| D    | 5       | `0x123`  | 42427       | 128 bits        | Kchall/Kresp   |

The compiled B and D key pairs were derived from the public example Km `0123456789ABCDEF23456789ABCDEF01` for their respective identities. Only the card keys are compiled into the firmware:

| Slot | Kchall             | Kresp              |
| ---- | ------------------ | ------------------ |
| B    | `75CF99A5D20CD109` | `79F44B1DC9AA2036` |
| D    | `5CD225FB2428C5E5` | `23BE93ADD7457ACA` |

To replace an entry, generate a C initializer offline with `lf nedap create --no-flash`, then paste the output into that array and recompile the fullimage firmware:

```text
lf nedap create --st 5 --cc 0x123 --id 42425 --long --km 0123456789ABCDEF23456789ABCDEF01 --no-flash
lf nedap create --st 5 --cc 0x123 --id 42427 --long --kchall 5CD225FB2428C5E5 --kresp 23BE93ADD7457ACA --no-flash
```

The initializer includes the encoded identity, CRC and framing, plus optional Kchall/Kresp. Its `keys` pointer is `NULL` for identity-only simulation or points to a constant 16-byte array for authentication. Identity encoding and Km derivation happen on the client; the compiled profile contains no Km. Paste it into the standalone source above; no bootrom source changes are needed.

### Create profile files

Use `lf nedap create` without a connected Proxmark or RF simulation. Select exactly one output: `-f`/`--file` writes a binary profile, while `--no-flash` prints a C initializer and needs no filename. These options cannot be combined. `--no-flash` is available only on `create`; `sim` rejects it.

```text
lf nedap create --st 5 --cc 0x123 --id 42424 --long -f card_a.bin
lf nedap create --st 5 --cc 0x123 --id 42425 --long --km 0123456789ABCDEF23456789ABCDEF01 -f card_b.bin
lf nedap create --st 5 --cc 0x123 --id 42426 --long -f card_c.bin
lf nedap create --st 5 --cc 0x123 --id 42427 --long --kchall 5CD225FB2428C5E5 --kresp 23BE93ADD7457ACA -f card_d.bin
```

These examples reproduce the four compiled defaults: A and C are identity-only; B and D include card keys. B derives Kchall/Kresp from Km on the client, while D supplies its card keys directly. Km is not saved. All four identities are 128 bits; omit `--long` to create a 64-bit identity.

Replace `-f <filename>` with `--no-flash` in any example to generate its compiled-profile initializer instead.

### Simulate a profile

With a connected Proxmark, `lf nedap sim -f` loads a profile as input and starts simulation:

```text
lf nedap sim -f card_a.bin
```

The file supplies the identity, length and keys. `-f`/`--file` cannot be combined with explicit identity or key arguments. Direct `lf nedap sim` parameters remain available without a file.

The same profile file can be uploaded to SPIFFS for standalone use as shown below; no conversion is needed.

### Store profiles in SPIFFS

On a device with SPIFFS, upload the files using the existing filesystem commands:

```text
mem spiffs upload -s card_a.bin -d nedap/card_a
mem spiffs upload -s card_b.bin -d nedap/card_b
mem spiffs upload -s card_c.bin -d nedap/card_c
mem spiffs upload -s card_d.bin -d nedap/card_d
hw standalone
```

The slash is part of each SPIFFS filename; no directory creation is needed. The profiles are loaded when the module starts.

### Binary file format

Each binary profile contains the raw identity followed, when supplied, by the 8-byte Kchall and 8-byte Kresp. The file length determines the identity size and whether keys are present:

| File size | Identity | Kchall offset | Kresp offset | Authentication |
| --------- | -------- | ------------- | ------------ | -------------- |
| 8 bytes   | 64 bits  | Absent        | Absent       | None           |
| 16 bytes  | 128 bits | Absent        | Absent       | None           |
| 24 bytes  | 64 bits  | 8             | 16           | Kchall/Kresp    |
| 32 bytes  | 128 bits | 16            | 24           | Kchall/Kresp    |

Both the client and the module validate the file length and identity CRC. There are no flags, authentication byte or pointers in the file. The in-memory `lf_nedap_profile_t` refers to these bytes: `keys == NULL` means identity-only simulation. Explicit keys consisting entirely of zero bytes still enable authentication.

The reader's control value comes from each RF challenge and is not stored in the profile.

## Compilation

```
make clean
make STANDALONE=LF_NEDAP_SIM -j
./pm3-flash-fullimage
```

## Related

- [EM4100 Emulator](lf_em4100emul.md): simple EM4100 simulator;
- [Skeleton Template](lf_skeleton.md): template for building new LF modes.
