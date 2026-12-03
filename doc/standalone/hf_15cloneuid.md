# HF_15CLONEUID — ISO 15693 UID Cloner

> **Author:** BoomCoder
> **Frequency:** HF (13.56 MHz)
> **Hardware:** Generic Proxmark3

[Back to Standalone Modes Index](../../armsrc/Standalone/readme.md#individual-mode-documentation) | [Source Code](../../armsrc/Standalone/hf_15cloneuid.c) | [Development Guide](../../armsrc/Standalone/readme.md#developing-standalone-modes)

---

## What

Reads the UID of an ISO 15693 tag (e.g. NXP ICODE SLIX) and writes it onto an ISO 15693 magic tag, without a host computer. Supports magic tags that accept the v1, v2 or v3 `hf 15 csetuid` methods, and verifies each write by reading the UID back.

## Why

Cloning a 15693 UID normally needs a laptop running the client (`hf 15 reader` then `hf 15 csetuid`). This mode does the same in the field using only the Proxmark3 button, LEDs and, on PM5, the buzzer.

## How

1. **Start**: Hold the button until the LED show starts (about 3 seconds). PM5 plays one start tone.
2. **Read source**: Place the source tag. LED A blinks on each read attempt. The source UID must be 8 bytes and start with `E0`; any other tag is ignored with 3 LED C flashes and a warning.
3. **Ready**: Once read, the UID is printed and LED A stays on. PM5 plays 3 beeps. Remove the source tag and place the magic tag.
4. **Write**: Click the button. LED B is on and LED D blinks while the target tag is found and written. Write order:
   - **v3** first. It only writes to a tag carrying the magic v3 signature, and leaves the tag un-finalized, so its UID can be changed again. Lock it later from the client with `hf 15 cfinalize -y` if desired.
   - **v1**, then **v2**, if the UID still did not change.
5. **Result**: PM5 plays a success or failure tone, then the LEDs show the result (see below). The mode then exits; start again at step 1 to clone another tag.

Progress messages (`Failed to select card` on each empty read, UIDs, write results) are printed if the Proxmark3 is connected to the client.

## LED Indicators

| LED | Meaning |
|-----|---------|
| **A** (blinking) | Searching for the source tag |
| **C** (3 flashes, then on) | Unsupported source tag ignored |
| **A** (solid) | Source UID read, waiting for button click |
| **B** (solid) + **D** (blinking) | Searching for / writing the target tag |
| **A** (1, 2 or 3 flashes) | Success using v1, v2 or v3 |
| **A-B-C-D** (8 flashes) | Failure, UID not written |

> On a PM3 Easy, LED A is green, B red, C orange and D blue. If `LED_ORDER=PM3EASY` is not set correctly in `Makefile.platform`, the colours and order may differ.

## Sound (PM5 only)

| Tone | Meaning |
|------|---------|
| One beep | Mode started, ready to read the source tag |
| Three beeps | Source UID read, ready for the target tag |
| Rising two notes | Success |
| Low repeated notes | Failure |

## Button Controls

| Action | Effect |
|--------|--------|
| **Click** | Write the captured UID to the target tag |
| **Hold (≥1 s)** | Exit standalone mode (while searching for the source or target tag) |

## State Machine

```mermaid
stateDiagram-v2
    [*] --> READ : Startup

    READ --> READ : No tag / unsupported tag
    READ --> READY : 8-byte E0 UID captured
    READY --> WRITE : Button click
    WRITE --> WRITE : Waiting for target tag

    WRITE --> [*] : Success (v3 / v1 / v2) or failure
    READ --> [*] : Button hold / USB
    WRITE --> [*] : Button hold / USB
```

## Compilation

```
make clean
make STANDALONE=HF_15CLONEUID -j
./pm3-flash-fullimage
```

## Related

- [ISO 15693 UID Emulator](hf_tmudford.md) — Read and emulate a 15693 UID
- [ISO 15693 Dump & Simulate](hf_15sim.md) — Full 15693 memory dump and emulation
