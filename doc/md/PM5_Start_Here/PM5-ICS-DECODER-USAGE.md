# Proxmark5 CEP — iCS Decoder

The **CEP (Type-C Extended Port)** is the side USB-C port on the PM5 — the one
**not** used for flashing/DFU. A USB device plugged into it is powered by the
PM5, and the PM5 talks to it as a USB host.

An iCS Decoder is one such device: a small reader for iCLASS SE and Seos cards,
made as an accessory for the iCopy-X. Present a card to it and it sends the
Wiegand data of the card over USB. With the steps below the PM5 reads that data
in place of the iCopy-X. Everything below is **PM5-only**.

## Contents

- [What you need](#what-you-need)
- [Build](#build)
- [Power adapter for the Nikola T. Lab iCS Decoder](#power-adapter-for-the-nikola-t-lab-ics-decoder)
- [Reading a card](#reading-a-card)
- [Commands](#commands)
- [Two kinds of decoder](#two-kinds-of-decoder)
- [If something goes wrong](#if-something-goes-wrong)
- [Known limits](#known-limits)

---

## What you need

- A PM5 with a firmware built with the `ICSD` extra, see [Build](#build).
- An iCS Decoder. Two are known, see [Two kinds of decoder](#two-kinds-of-decoder).
- For a Nikola T. Lab iCS Decoder, the
  [power adapter](#power-adapter-for-the-nikola-t-lab-ics-decoder) between the
  PM5 and the decoder. Plugged straight into the PM5, the decoder that was
  tested gave wrong data for every card.

---

## Build

The default PM5 firmware talks to the USB device on the side port, but it has
no iCS Decoder support. Add it with the `ICSD` extra, alone or next to `BWM`:

```
make clean
make PLATFORM=PM5 PLATFORM_EXTRAS="ICSD BWM"
```

Or set it persistently in `Makefile.platform`:

```
PLATFORM=PM5
PLATFORM_EXTRAS=ICSD BWM
```

Then flash the PM5 as usual.

> [!NOTE]
> `ICSD` cannot be used with `SKIP_USB_HOST=1`, which builds a firmware with no
> USB host on the side port. `SKIP_CEP=1` only leaves out the
> [Flipper Zero link](./PM5-FLIPPER-USAGE.md), not the USB host.

---

## Power adapter for the Nikola T. Lab iCS Decoder

Plugged straight into the side port (5.08 V), the decoder that was tested
repeated bits in every record: a 26-bit credential came out as 32 to 38 bits.
It did the same on a computer USB port. It read right through a home-made
adapter between the PM5 and the decoder that lowers its supply voltage:

```
PM5 side port                              decoder

VBUS ────[ 3 Ω ]────┬───────────────────── VBUS
                    │ +
                  47 µF
                    │
GND  ───────────────┴───────────────────── GND
D+   ───────────────────────────────────── D+
D-   ───────────────────────────────────── D-
CC1  ───────────────────────────────────── CC1
CC2  ───────────────────────────────────── CC2
```

- **Resistor:** 3 Ω in series on VBUS (tested with three 1 Ω, 1/4 W, 5 %
  resistors in series, 3.1 Ω measured). Do not go higher: a read pulls the
  supply down by about half a volt for a moment, and with a 3.3 Ω resistor
  (3.4 Ω measured) the decoder switched off when a card was presented right
  after it was powered.
- **Capacitor:** 47 µF electrolytic between VBUS and GND, on the decoder side
  of the resistor, positive lead on VBUS (tested with two 22 µF electrolytic
  capacitors in parallel).
- **Other lines:** GND, D+, D- and the two CC lines go straight through. The
  PM5 needs the CC lines to see the decoder and power it.

With this adapter the decoder got 4.54 V at rest, and 17 of 17 reads of a
26-bit credential were right.

---

## Reading a card

1. Plug the decoder into the side port of the PM5, a Nikola T. Lab one through
   its power adapter, and **wait 30 seconds**. A card presented earlier than
   that may not be read.
2. Check that the PM5 sees the decoder. The `USB device` line of `hw status`
   shows its USB ID, `1a86:5523` for a Nikola T. Lab iCS Decoder:

   ```
   [usb] pm5 --> hw status
   ...
   [#]   USB device.......... 1a86:5523
   ```

3. Check that the decoder answers:

   ```
   [usb] pm5 --> hw pm5 icsd who
   [+] ISE
   ```

4. Start reading, then present the card to the decoder. Every card prints one
   record. Press `<Enter>` to stop.

   ```
   [usb] pm5 --> hw pm5 icsd rd -@
   [=] Press <Enter> to exit
   [+] $A_CARD_START$
   [+] wiedata#:<the Wiegand bits of the card>
   [+] Bit#:<how many bits>
   [+] FC#:<facility code>
   [+] ID#:<card number>
   [+] Hex#:<hex>
   [+] Blk7#:<hex>
   [+] Bits#:<bits>
   [+] $A_CARD_STOP$
   ```

`FC#` and `ID#` are 0 when the decoder does not know the format of the card.
`Hex#`, `Blk7#` and `Bits#` hold the same credential in other forms.

---

## Commands

| Command | What it does |
|---|---|
| `hw status` | Its `USB device` line shows the device on the side port. |
| `hw pm5 icsd who` | Asks the decoder to identify itself. A decoder answers `ISE`. |
| `hw pm5 icsd rd` | Reads one card. With a Nikola T. Lab iCS Decoder it listens for one second, as the iCopy-X does, and prints `(no response)` when no card was read in that time. |
| `hw pm5 icsd rd -@` | Keeps reading until `<Enter>`. |
| `hw pm5 icsd status` | State of the USB host of the PM5 and USB ID of the device. Nothing is sent to the decoder. |
| `hw pm5 icsd init` | Starts the USB host again after an error stopped it. It is not needed to start reading. |
| `hw pm5 icsd dump`, `clear`, `mode`, `timeout`, `bits`, `brute` | Commands of the Dysonian-Lab iCS D4 sketch. With a Nikola T. Lab iCS Decoder the PM5 refuses them and sends nothing to the decoder. |
| `hw pm5 icsd raw` | Sends a command line as it is. A Nikola T. Lab iCS Decoder gets only `Who`. |

While a command waits for the decoder, the PM5 does not run other commands.

---

## Two kinds of decoder

| Decoder | USB | What it has |
|---|---|---|
| Nikola T. Lab iCS Decoder | CH341 serial chip, USB ID `1A86:5523` | `who` and `rd`. It needs the power adapter. |
| [Dysonian-Lab iCS Decoder](https://github.com/Dysonian-Lab/icopy-x-ics-decoder) | CDC-ACM serial, with the USB ID of the board it is built on | `who` and `rd`. Its iCS D4 sketch also has `dump`, `clear`, `mode`, `timeout`, `bits` and `brute`. |

The PM5 knows the first one by the USB ID of its chip, and treats any other
CDC-ACM serial device as the second. `hw pm5 icsd status` shows which one it
found.

---

## If something goes wrong

| What you see | What it means |
|---|---|
| `hw pm5` is missing from the `hw` menu, or a `hw pm5 icsd` command prints `This command is not available in this mode` | The firmware on the PM5 was built without `ICSD`: build it again and flash it. |
| `USB device.......... none` in `hw status` | The PM5 sees nothing on the side port: check the cable or the adapter. |
| `USB device.......... ... not usable ( no driver for this device )` | The device is powered, but this firmware cannot talk to it. A decoder shows up like this on a firmware built without `ICSD`. |
| `ICSD device did not respond` | The decoder is not connected, or it has just started: wait a few seconds and send the command again. |
| `(no response)` after `hw pm5 icsd rd` | No card was read in that second: use `hw pm5 icsd rd -@`. |
| `Bit#` is longer than the credential, `FC#` and `ID#` are 0 | The record has extra bits. Present the card again. If it happens at every read, see the [power adapter](#power-adapter-for-the-nikola-t-lab-ics-decoder). |
| `the Nikola T. Lab iCS Decoder does not have this command` | That command is for the other kind of decoder. |

---

## Known limits

- Tested with one Nikola T. Lab iCS Decoder marked V1.2 and one power adapter.
  Another unit may need another resistor.
- Not tested with a Dysonian-Lab iCS Decoder.
