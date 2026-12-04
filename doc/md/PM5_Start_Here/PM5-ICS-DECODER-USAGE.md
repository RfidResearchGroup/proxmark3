# Proxmark5 CEP — iCS Decoder

The **CEP (Type-C Extended Port)** is the side USB-C port on the PM5 — the one
**not** used for flashing/DFU. A USB device plugged into it is powered by the
PM5, and the PM5 talks to it as a USB host.

An iCS Decoder is one such device: a small reader for iCLASS SE and Seos cards,
made as an accessory for the iCopy-X. Present a card to it and it sends the
Wiegand data of the card over USB. With the steps below the PM5 takes the
place of the iCopy-X: it reads that data and writes it to an iCS card, the
blank card sold with the decoder. Everything below is **PM5-only**.

## Contents

- [What you need](#what-you-need)
- [Build](#build)
- [Power adapter for the Nikola T. Lab iCS Decoder](#power-adapter-for-the-nikola-t-lab-ics-decoder)
- [Reading a card](#reading-a-card)
- [Cloning to an iCS card](#cloning-to-an-ics-card)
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
  PM5 and the decoder.

---

## Build

The default PM5 firmware talks to the USB device on the side port, but it has
no iCS Decoder support. Add it with the `ICSD` extra, alone or next to `BWM`
([Battery / Wireless Module](./PM5-BWM-USAGE.md)):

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

Plugged straight into the side port, the decoder that was tested gave extra
bits in every record. It reads right through this adapter, which lowers its
supply voltage: a USB-C plug into the PM5, 10 cm of cable and a USB-C
receptacle, where the decoder's own USB-C cable goes in.

```
USB-C plug                                  USB-C receptacle
into the PM5           10 cm cable          for the decoder's cable

VBUS ──────────────────[ 3.3 Ω ]──────────────┬────────┬──── VBUS
                                              │ +      │ +
                                            22 µF    22 µF
                                              │        │
GND  ─────────────────────────────────────────┴────────┴──── GND
D+   ─────────────────────────────────────────────────────── D+
D-   ─────────────────────────────────────────────────────── D-
CC1  ─────────────────────────────────────────────────────── CC1
CC2  ─────────────────────────────────────────────────────── CC2
```

- **Resistor:** 3.3 Ω in series on VBUS, in the 10 cm cable. It lowers the
  voltage the decoder gets.
- **Capacitors:** two 22 µF electrolytic capacitors between VBUS and GND, in
  the USB-C receptacle, positive lead on VBUS. They keep the voltage up while
  a read draws more current.
- **Other lines:** GND, D+, D- and the two CC lines go straight through. The
  PM5 needs the CC lines to see the decoder and power it. In the receptacle, D+
  goes to both its D+ contacts and D- to both its D- contacts, so that the
  decoder's cable works either way round.

---

## Reading a card

1. Plug the decoder into the side port of the PM5, a Nikola T. Lab one through
   its power adapter.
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
   [=] ======== READ #1 ========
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

With `-v`, as in `hw pm5 icsd rd -@ -v`, each record is followed by:

- the Wiegand formats of the card, with FC, CN and parity, and the commands to
  clone it, as `hf seos sam -v` prints them;
- for 26 to 36 bits, the `hw pm5 icsd clone --blk7` command.

The bits are taken from `Blk7#`, the credential as block 7 of an iCLASS card
holds it: the `Bit#` bits with a 1, the sentinel, above them. They are used only
when `Blk7#` is made that way and `Hex#`, `Bits#` and the first 32 bits of
`wiedata#` hold the same bits. Otherwise it prints why, and nothing else.

---

## Cloning to an iCS card

`hw pm5 icsd clone` does what the iCopy-X does:

1. Present the card to the decoder. A record is taken as with `-v`, with 26 to
   36 bits.
2. The bits that go in block 7 are printed with their Wiegand formats. Answer
   `y` if FC and CN are those of your card, anything else to present the card
   again.
3. Unplug the decoder when the command asks for it.
4. Put the iCS card, the blank card sold with the decoder, on the PM5 antenna
   and press `<Enter>`.

The iCS card is saved first, as `hf iclass dump` does
(`hf-iclass-<CSN>-dump.bin` and `.json`). Then it gets the credential in
blocks 6 to 9 and the standard iCLASS key, and every block is read back. When
a step fails, the card is brought back to the dump.

With `--blk7 <hex>`, the value `-v` prints in its `hw pm5 icsd clone --blk7`
line, the decoder is not read: the bits are confirmed in the same way, and any
answer other than `y` ends the command without writing. A decoder that is
plugged in still has to be unplugged.

---

## Commands

| Command | What it does |
|---|---|
| `hw status` | Its `USB device` line shows the device on the side port. |
| `hw pm5 icsd who` | Asks the decoder to identify itself: it answers `ISE`. |
| `hw pm5 icsd rd` | Reads one card. With a Nikola T. Lab iCS Decoder it waits one second, then prints `(no response)` if no card was read. |
| `hw pm5 icsd rd -@` | Keeps reading until `<Enter>`, one `READ #n` per card. |
| `hw pm5 icsd rd -v` | After each record, its Wiegand formats and the commands to clone it, see [Reading a card](#reading-a-card). |
| `hw pm5 icsd clone` | Writes the card read by the decoder to an iCS card, see [Cloning to an iCS card](#cloning-to-an-ics-card). |
| `hw pm5 icsd status` | State of the USB host and USB ID of the device. Nothing is sent to the decoder. |
| `hw pm5 icsd init` | Starts the USB host again after an error stopped it. |
| `hw pm5 icsd dump`, `clear`, `mode`, `timeout`, `bits`, `brute` | Only for the Dysonian-Lab iCS D4 sketch. Refused with a Nikola T. Lab iCS Decoder. |
| `hw pm5 icsd raw` | Sends a command line as it is. The Nikola T. Lab iCS Decoder answers `??` to what it does not have, and takes one `RD` per power-up: after a `raw RD`, `rd` only listens. |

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
| `ICSD device did not respond` | The decoder is not connected, or it has just started: wait a few seconds. A Nikola T. Lab iCS Decoder with too low a supply also drops off USB for a moment while it reads: check the [power adapter](#power-adapter-for-the-nikola-t-lab-ics-decoder). |
| `(no response)` after `hw pm5 icsd rd` | No card was read in that second: use `hw pm5 icsd rd -@`. |
| `Bit#` is longer than the credential, `FC#` and `ID#` are 0 | The record has extra bits. Present the card again. If it happens at every read, see the [power adapter](#power-adapter-for-the-nikola-t-lab-ics-decoder). |
| `the Nikola T. Lab iCS Decoder does not have this command` | That command is for the other kind of decoder. |

---

## Known limits

- Tested with one Nikola T. Lab iCS Decoder marked V1.2 and one power adapter.
  Another unit may need another resistor.
- With the power adapter, 2 of 30 reads still had one extra bit. Such bits can
  match another Wiegand format: check the FC and CN that `hw pm5 icsd clone`
  prints before answering `y`.
- The tested Nikola T. Lab iCS Decoder sent `wiedata#` wrong after its 32nd
  bit, and `Blk7#` without its sentinel for 37-bit credentials, all zero above
  37 bits. So `hw pm5 icsd clone` takes 26 to 36 bits, the iCopy-X 26 to 37.
- Not tested with a Dysonian-Lab iCS Decoder.
- `hw pm5 icsd clone` was tried on a PM3 simulating an iCS card
  (`hf iclass sim -t 3`), not on a real iCS card.
