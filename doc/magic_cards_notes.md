<a id="top"></a>

# Notes on Magic Cards, aka UID changeable

This document is based mostly on information posted on http://www.proxmark.org/forum/viewtopic.php?pid=35372#p35372

Useful docs:

* [AN10833 MIFARE Type Identification Procedure](https://www.nxp.com/docs/en/application-note/AN10833.pdf)

# Table of Contents

* [Low frequency](#low-frequency)
  * [T55xx](#t55xx)
  * [EM4x05](#em4x05)
  * [ID82xx series](#id82xx-series)
    * [ID8265](#id8265)
    * [ID8211](#id8211)
    * [ID-F8268](#id-f8268)
  * [H series](#h-series)
    * [H1](#h1)
    * [H7](#h7)
    * [i57 / i57v2](#i57--i57v2)
* [ISO14443A](#iso14443a)
  * [Identifying broken ISO14443A magic](#identifying-broken-iso14443a-magic)
* [MIFARE Classic](#mifare-classic)
  * [MIFARE Classic block0](#mifare-classic-block0)
  * [MIFARE Classic Gen1A aka UID](#mifare-classic-gen1a-aka-uid)
  * [MIFARE Classic Gen1B](#mifare-classic-gen1b)
  * [MIFARE Classic OTP 2.0](#mifare-classic-otp-20)
  * [MIFARE Classic MF4](#mifare-classic-mf4)
  * [MIFARE Classic DirectWrite aka Gen2 aka CUID](#mifare-classic-directwrite-aka-gen2-aka-cuid)
  * [MIFARE Classic Gen3 aka APDU](#mifare-classic-gen3-aka-apdu)
  * [MIFARE Classic USCUID](#mifare-classic-uscuid)
    * [FUID](#fuid)
    * [UFUID](#ufuid)
    * [ZUID](#zuid)
    * [GDM](#gdm)
    * [GDCUID](#gdcuid)
  * [MIFARE Classic, other versions](#mifare-classic-other-versions)
  * [MIFARE Classic Super](#mifare-classic-super)
* [MIFARE Ultralight](#mifare-ultralight)
  * [MIFARE Ultralight blocks 0..2](#mifare-ultralight-blocks-02)
  * [MIFARE Ultralight Gen1A](#mifare-ultralight-gen1a)
  * [MIFARE Ultralight DirectWrite](#mifare-ultralight-directwrite)
  * [MIFARE Ultralight EV1 DirectWrite](#mifare-ultralight-ev1-directwrite)
  * [MIFARE Ultralight C Gen1A](#mifare-ultralight-c-gen1a)
  * [MIFARE Ultralight C DirectWrite](#mifare-ultralight-c-directwrite)
  * [MIFARE Ultralight USCUID-UL](#mifare-ultralight-uscuid-ul)
    * [UL-2](#ul-2)
      * [UL-2 (20 blocks)](#ul-2-20-blocks)
      * [UL-2 (41 blocks)](#ul-2-41-blocks)
      * [UL-2 (44 blocks)](#ul-2-44-blocks)
    * [UL-Y](#ul-y)
    * [Ultra](#ultra-ru)
    * [UL-5](#ul-5)
    * [UL, other chips](#ul-other-chips)
* [NTAG](#ntag)
  * [NTAG213 DirectWrite](#ntag213-directwrite)
  * [NTAG21x](#ntag21x)
* [DESFire](#desfire)
  * ["DESFire" APDU, 7b UID](#desfire-apdu-7b-uid)
  * ["DESFire" APDU, 4b UID](#desfire-apdu-4b-uid)
* [ISO14443B](#iso14443b)
  * [Tiananxin TCOS CPU card](#tiananxin-tcos-cpu-card)
* [ISO15693](#iso15693)
  * [ISO15693 magic](#iso15693-magic)
* [Multi](#multi)
  * [UMC (gen4)](#umc-gen4)
* [Other](#other)
  * [SID](#sid)
  * [NSCK-II](#nsck-ii)

# Low frequency

## T55xx

^[Top](#top)

The temic T55xx/Atmel ATA5577 is the most commonly used chip for cloning LF RFIDs.

A useful document can be found [here](https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/T5577_Guide.md).

### Characteristics

* 28/24 bytes of user memory (without/with password)
* Universal output settings (data rate, modulation, etc)
* Password protection (4 bytes), usually "19920427"
* Lock bits per page
* Analog frontend setup
* Other names:
  * 5577
  * 5200 (CN)
    * Cut down version of T55xx chip (no analog frontend setup, no test mode support).
  * H2 (RU)
    * Seems to be renamed 5200 chip.
  * RW125T5 (RU)
* Old variant "T5555" is hard to come across

### Detect

```
[usb] pm3 --> lf search
...
[+] Chipset detection: T55xx
```

This will **not** work if you have a downlink mode other than fixed bit length!

### Commands

*See ATMEL ATA5577C datasheet for sending commands to chip*

* *Do not mix* "password read" and "regular write" commands! You risk potentially writing incorrect data.
* When replying, the chip will use the modulation and data rate specified in block 0.

## EM4x05

^[Top](#top)

The EM4305 and EM4205 (and 4469/4569) chips are the 2nd most common used chips for cloning LF RFIDs.
It is also used by HID Global (but with a custom chip) for HIDProx credentials.

### Characteristics

* 36 bytes of user memory
* Output settings are limited (ASK only, FSK added on HID variant)
* Password protection (4 bytes), usually "84AC15E2"
* Lock page used
* Other names:
  * H3 (RU)
  * RW125EM (RU)

### Detect

```
[usb] pm3 --> lf search
...
[+] Chipset detection: EM4x05 / EM4x69
```

### Commands

*See EM microelectronic EM4305 datasheet for sending commands to chip*

## ID82xx series

^[Top](#top)

These are custom Chinese chips mainly used to clone EM IDs. Often times, these are redesigned clones of Hitag chips.

### ID8265

^[Top](#top)

This is the cheapest and most common ID82xx chip available. It is usually sold as T55xx on AliExpress, with excuses to use cloners.

#### Characteristics

* Chip is likely a cut down version of Hitag µ (micro) clone
* UID `00 00 00 00 00 00`
* Data pages available: 0-14
* Password block: 0xFE
* Config block: 0xFF
  * Byte0
    * bit 0-1 : Data Rate. ’00’ -> 2kbit/s, ’01’ -> 4kbit/s, ’10’ -> 8kbit/s, ’11’ -> 2kbit/s
    * bit 2   : 1 -> fixed to 2kbit/s
    * bit 3   : 0 -> Manchester, 1 -> Bi-phase
    * bit 4   : TTF blocks. 0 -> "Block 0, Block 1, Block 2, Block 3", 1 -> "Block 0, Block 1"
    * bit 5-6 : reversed? all blocks always read without password and write with password
    * bit 7   : 1 -> enable TTF
  * Byte1 only bit 0 changable
  * Byte2 fixed 0x00
  * Byte3 only higher nibble changable
* Proxmark has support for those tags: `lf hitag htu ... --82xx`

#### Variations

*China naming can have ID before chip number (ID8265, ID8210)*

* 8265 (CN), H5 (RU). Password: `00000000`
* 8210 (CN) (advices for FURUI Chinese cloner). Password: `9AC4999C`
* H5.5 (RU). Password: `496B0E59`

#### Detect

Can be detected by `lf search command`:
```
[usb] pm3 --> lf search
...
[=] Searching for auth LF and special cases...
[+] UID....... 000000000000
[+] Chipset... Hitag � / 8265
[?] Hint: Try `lf hitag htu` commands
```
⚠️ *That kind of detection is very sensitive to tag position on Proxmark. Few milimiters or tag rotation to other side and tag can be detected no more* ⚠️


Or in a manual way:

```
[usb] pm3 --> lf cmdread -d 50 -z 116 -o 166 -e W3000 -c W00011 -s 3000
[usb] pm3 --> data plot
```

Check the green line of the plot. It must be a straight line at the end with no big waves.

### Commands

*Try NXP Hitag µ datasheet for sending commands to chip*

Cloning EM410x to 8265 chip: `lf em 410x clone --id ... --htu`. Works only with 8265 chips, which have default password (`00000000`)
Specific chip commands:
```
[usb] pm3 --> lf hitag htu

help             This help
list             List Hitag � trace history
-----------      ----------- General -----------
reader           Act like a Hitag � reader
rdbl             Read Hitag � block
dump             Dump Hitag � blocks to a file
wrbl             Write Hitag � block
-----------      ----------- Simulation -----------
sim              Simulate Hitag � transponder
```

Or in a manual way:

```
# login with pass 00000000
lf cmdread -d 48 -z 112 -o 176 -e W3000 -e S240 -e E336 -s 1024 -c W0S0010100010100000000000000000000000000000000000000000000000000000000000000000000000000000000 -k

# write EM4100 Data (EMID 0000000000) to block0 and block1
lf cmdread -d 48 -z 112 -o 176 -e W3000 -e S240 -e E336 -s 1024 -c W0S001000010100000000011111111100000000000000000000000 -k
lf cmdread -d 48 -z 112 -o 176 -e W3000 -e S240 -e E336 -s 1024 -c W0S001000010101000000000000000000000000000000000000000 -k

# write config block 05800000(A0010000 in LSB first)
lf cmdread -d 48 -z 112 -o 176 -e W3000 -e S240 -e E336 -s 1024 -c W0S001000010101111111100000101100000000000000000000000
```

### ID8211

^[Top](#top)

This is an "improved" variant of ID82xx chips, bypassing some magic detection in China.

#### Characteristics

* Chip is likely a cut down version of Hitag S2048 clone, Characteristics looks exacly same with [8268](#id-f8268) when set CON1 AUT bit
* No password protection
* tearoff time
  * The OTP bits appear to be erased to '1'. Write done time is less than 735µs
  * nochange 735µs-
  * bit flip 735-740µs
  * wiped 740-3250µs
  * bit flip 3250-3350µs
  * write done 3350µs+
* page 1 fully changeable. default: `CA 24 00 00`
  * CON0 RES0 enable some extended TTFM
    * TTFM 01: page 4, page 5, page 6
    * TTFM 10: page 4, page 5, page 6, page 7, page 8
    * TTFM 11: page 4, page 5, page 6, page 7, page 8, page 9, page 10, page 11
  * CON0 RES3 enable FSK TTF mode  0=RF/10 1=RF/8
* page 41 - 43 unknown data, readonly
  * page 41 fixed `00 00 20 00`
  * page 42 examples:
    * `D4 04 22 CA`
    * `E3 23 22 CA`
    * `C7 91 22 CA`
  * page 43 fixed `68 06 39 E0`
* page 44 - 63 readonly to  `00 00 00 00`

#### Detect

```
[usb] pm3 --> lf hitag hts rdbl --count 0
```

### Commands

*Try NXP Hitag S datasheet for sending commands to chip*

### ID-F8268

^[Top](#top)

This is an "improved" variant of ID82xx chips, bypassing some magic detection in China.

#### Characteristics

* Chip is likely a cut down version of Hitag S2048 clone, Characteristics looks exacly same with [8211](#id8211) when clear CON1 AUT bit
* Password protection (4b), usually "BBDD3399"(default) or "AAAAAAAA"
* page 1 fully changeable. default: `DA A4 00 00`
  * CON0 RES0 enable some extended TTFM
    * TTFM 01: page 4, page 5, page 6
    * TTFM 10: page 4, page 5, page 6, page 7, page 8
    * TTFM 11: page 4, page 5, page 6, page 7, page 8, page 9, page 10, page 11
  * CON0 RES3 enable FSK TTF mode  0=RF/10 1=RF/8
* page 2 password
* page 41 - 43 unknown data, readonly
  * page 41 fixed `00 00 20 00`
  * page 42 examples:
    * `9A EF 9A CB`
    * `45 04 9B CB`
    * `0E 31 37 CC`
    * `DF 02 99 CA`
    * `0E CE D8 CB`
    * `90 3C CB CB`
  * page 43 fixed `68 04 39 E0`
* page 44 - 63 readonly to  `00 00 00 00`
* auth by write password to page 64 after SELECT
* Other names:
  * F8278 (CN)
  * F8310 (CN)
  * K8678 manufactured by Hyctec.

#### Detect

```
[usb] pm3 --> lf hitag hts rdbl --82xx --count 0
```

### Commands

*Try NXP Hitag S datasheet for sending commands to chip*

## H series

^[Top](#top)

These are chips sold in Russia, manufactured by iKey LLC. Often times these are custom.

### H1

^[Top](#top)

Simplest EM ID cloning chip available. Officially discontinued.

#### Characteristics

* Currently almost all structure is unknown
* No locking or password protection
  * "OTP" chip is same chip, but with EM ID of zeroes. Locked after first write
* Other names:
  * RW64bit
  * RW125FL

### H7

^[Top](#top)

First "advanced" custom chip with H naming. Probably variation of Hitag S chip with KDF.

#### Characteristics

* Currently all structure is unknown
* No password protection
* Only supported by Russian "TMD"/"RFD" cloners
* H7 is advertised to work with "Stroymaster" access control
* Setting ID to "3F0096F87E" will make the chip show up like T55xx

### i57 / i57v2

\[ Chip is discontinued, no info \]

# ISO14443A

## Identifying broken ISO14443A magic

^[Top](#top)

When a magic card configuration is really messed up and the card is not labeled, it may be hard to find out which type of card it is.

Here are some tips if the card doesn't react or gives error on a simple `hf 14a reader`:

Let's force a 4b UID anticollision and see what happens:

```
hf 14a config --atqa force --bcc ignore --cl2 skip --rats skip
hf 14a reader
```

It it responds, we know it's a TypeA card. But maybe it's a 7b UID, so let's force a 7b UID anticollision:

```
hf 14a config --atqa force --bcc ignore --cl2 force --cl3 skip --rats skip
hf 14a reader
```

At this stage, you know if it's a TypeA 4b or 7b card and you can check further on this page how to reconfigure different types of cards.

To restore anticollision config of the Proxmark3:

```
hf 14a config --std
```

# MIFARE Classic

^[Top](#top)

Referred as M1, S50 (1k), S70 (4k)

## MIFARE Classic block0

^[Top](#top)

UID 4b: (actually NUID as there are no more "unique" IDs on 4b)

```
11223344440804006263646566676869
^^^^^^^^                         UID
        ^^                       BCC
          ^^                     SAK(*)
            ^^^^                 ATQA
                ^^^^^^^^^^^^^^^^ Manufacturer data
(*) some cards have a different SAK in their anticollision and in block0: +0x80 in the block0 (e.g. 08->88, 18->98)
```


Computing BCC on UID 11223344: `analyse lrc -d 11223344` = `44`

UID 7b:

```
04112233445566884400c82000000000
^^                               Manufacturer byte
^^^^^^^^^^^^^^                   UID
              ^^                 SAK(*)
                ^^^^             ATQA
                    ^^^^^^^^^^^^ Manufacturer data
(*) all? cards have a different SAK in their anticollision and in block0: +0x80 in the block0 (e.g. 08->88, 18->98)
```

## MIFARE Classic Gen1A aka UID

^[Top](#top)

* Other names:
  * ZERO (RU)

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 1a
```

### Magic commands

^[Top](#top)

* Wipe: `40(7)`, `41` (use 2000ms timeout)
* Read: `40(7)`, `43`, `30xx`+crc
* Write: `40(7)`, `43`, `A0xx`+crc, `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`+crc

### Characteristics

^[Top](#top)

* UID: Only 4b versions
* ATQA:
  * all cards play blindly the block0 ATQA bytes, beware!
* SAK:
  * some cards play blindly the block0 SAK byte, beware!
  * some cards use a fix "08" in anticollision, no matter the block0
  * some cards use a fix "08" in anticollision, unless SAK in block0 has most significant bit "80" set, in which case SAK="88"
* BCC:
  * all cards play blindly the block0 BCC byte, beware!
* ATS:
  * no card with ATS

#### MIFARE Classic Gen1A flavour 1

^[Top](#top)

* SAK: play blindly the block0 SAK byte, beware!
* PRNG: static 01200145
* Wipe: filled with 0xFF

#### MIFARE Classic Gen1A flavour 2

^[Top](#top)

* SAK: play blindly the block0 SAK byte, beware!
* PRNG: static 01200145
* Wipe: filled with 0x00

#### MIFARE Classic Gen1A flavour 3

^[Top](#top)

* SAK: 08
* PRNG: static 01200145
* Wipe: filled with 0xFF

#### MIFARE Classic Gen1A flavour 4

^[Top](#top)

* SAK: 08
* PRNG: weak
* Wipe: timeout, no wipe

#### MIFARE Classic Gen1A flavour 5

^[Top](#top)

* SAK: 08
* PRNG: weak
* Wipe: reply ok but no wipe performed

#### MIFARE Classic Gen1A flavour 6

^[Top](#top)

* SAK: 08 or 88 if block0_SAK most significant bit is set
* PRNG: weak
* Wipe: timeout, no wipe

#### MIFARE Classic Gen1A flavour 7

^[Top](#top)

* SAK: 08 or 88 if block0_SAK most significant bit is set
* PRNG: weak
* Wipe: filled with 0x00

### Proxmark3 commands

^[Top](#top)

```
hf mf csetuid
hf mf cwipe
hf mf csetblk
hf mf cgetblk
hf mf cgetsc
hf mf cload
hf mf csave
hf mf cview
```

When "soft-bricked" (by writing invalid data in block0), these ones may help:

```
# MFC Gen1A 1k:
hf mf cwipe -u 11223344 -a 0004 -s 08
# MFC Gen1A 4k:
hf mf cwipe -u 11223344 -a 0044 -s 18
```

or just fixing block0:

```
# MFC Gen1A 1k:
hf mf csetuid -u 11223344 -a 0004 -s 08
# MFC Gen1A 4k:
hf mf csetuid -u 11223344 -a 0044 -s 18
```

```
script run hf_mf_magicrevive
```

To execute commands manually:

```
hf 14a raw -a -k -b 7       40
hf 14a raw    -k            43
hf 14a raw    -k -c         A000
hf 14a raw       -c -t 1000 11223344440804006263646566676869
```

wipe:

```
hf 14a raw -a -k -b 7       40
hf 14a raw -t 1000          41
```

### libnfc commands

^[Top](#top)

```
nfc-mfsetuid
nfc-mfclassic R a u mydump
nfc-mfclassic W a u mydump
```

## MIFARE Classic Gen1B

^[Top](#top)

Similar to Gen1A, but supports directly read/write after command 40

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 1b
```

### Magic commands

^[Top](#top)

* Read: `40(7)`, `30xx`
* Write: `40(7)`, `A0xx`+crc, `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`+crc

## Mifare Classic Direct Write OTP

^[Top](#top)

Chip manufactured by iKey LLC as a bypass for Gen1 filters.
Support Direct Write as CUID, but block0 can be written only once.

The chip had an issue in the protocol implementation.

The reader could interrupt radiofield for 2-3 microseconds (standard pause in the bit period of ISO14443-2).
After the response to first `26 (7)` command, but before the following `93 70` command. In that case original M1 card will stop the flow, but OTP will continue it.

That issue led to the development of the filters against that card and discontinuation of the production.

As a successor, [OTP 2.0](#mifare-classic-otp-20) was created.

### Characteristics

^[Top](#top)

* Initial UID is AA55C396
* Android compatible

### Identify

^[Top](#top)

Only possible before personalization.

```
hf mf info
...
[+] Magic capabilities... Write Once / FUID
```

## MIFARE Classic OTP 2.0

^[Top](#top)

Similar to Gen1A, but after first block 0 edit, tag no longer replies to 0x40 command.
Were manufactured by iKey LLC as a replacement for [OTP](#fuid)

Iron Logic readers got the `OTP 2` filter against this tag. The reader times the tag nonce (`nT`) after its first `AUTH`.
OTP 2.0 answers in the earliest slot ISO14443-3 allows (`+0`, a slot is 128/fc, ~9.4 us).

What the reader does with a tag which answers at `+0`:

* `OTP 2` alone: spoils its answer (`{aR}`) in the first `AUTH` on purpose, so the tag never authenticates, then tries block 1 the same way.
* `OTP 2` with `OTP 2+`: reads the tag, then authenticates to sector 2, **writes a new value to block 8** and rejects the tag.

### Characteristics

* Initial UID is 00000000
* BCC: unknown
* SAK/ATQA: fixed
* All bytes are 00 from factory wherever possible.
* PRNG: hard
* `nT` slot: `+0`

### Identify

^[Top](#top)

Before personalization:

```
hf mf info
...
[=] --- Magic Tag Information
[+] Magic capabilities... Gen 1a

[=] --- PRNG Information
[+] Prng................. hard
```

After personalization the Gen1 wakeup is gone, but the nonce timing and the hard PRNG stay:

```
hf mf info
...
[=] --- Magic Tag Information
[+] Magic capabilities... OTP 2.0

[=] --- PRNG Information
[+] Prng................. hard
```

No key is needed for this check and nothing is written to the tag. An emulator which answers that early looks the same.

### Magic commands

^[Top](#top)

* Write: `40(7)`, `43`, `A0xx`+crc, `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`+crc

## MIFARE Classic MF4

^[Top](#top)

Similar to OTP 2.0, but now additional configuration is possible.
Were manufactured by iKey LLC as a replacement for MF3.

### Characteristics

* Initial UID is 00000000
* BCC: unknown
* SAK/ATQA: configurable
* ATS: configurable
* PPS: configurable (fake response)
* All bytes are 00 from factory wherever possible.

### Identify

^[Top](#top)

Only possible before personalization.

```
hf mf info
...
[=] --- Magic Tag Information
[+] Magic capabilities... Gen 1a

[=] --- PRNG Information
[+] Prng................. hard

hf mf cgetblk --blk 3
hf mf rdbl --blk 3
[ If the ACLs do not match, this is an MF4 ]
```

### Magic commands

^[Top](#top)

Warning: changing the UID from 00000000 will disable all of these commands permanently.

* Read backdoor: `40(7)`, `43`, `30xx`+crc
* Write: `40(7)`, `43`, `A0xx`+crc, `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`+crc

### Magic configuration

^[Top](#top)

By accessing trailers of sectors 11-15 using gen1 mode, it is possible to re-configure the tag.

The layout for a sector is below:
* block 0: data
* block 1: data
* block 2: data
* block 3[0-5] - key A
* block 3[6] - configuration byte
* block 3[7] - ACL byte [bits 7-4], configuration[3-0]/RFU
* block 3[8] - ACL byte
* block 3[9] - ACL user byte
* block 3[10-15] - key B

Any data set in one mode will be mirrored to the other, as such be careful when configuring from gen1 mode to avoid unintentionally changing access conditions, keys or configurations.

Here is how the IC can be configured:
* ATS
  * Maximum length is 16 bytes inclduing TL
  * Stored in trailers of sectors 0-10 (bytes 0-10: byte 6 of the matching sector; bytes 11-15: byte 7 lower half of sectors `(byte num.-11) (is lower half? +1 if yes)`)
  * To avoid issues, please set unused bytes to 00
  * **Example** - to make the 15th byte `AF` you should set block 31 to `FFFFFFFFFFFF 00 0 A 8000 FFFFFFFFFFFF` and block 35 to `FFFFFFFFFFFF 00 0 F 8000 FFFFFFFFFFFF`
* ATQA/SAK
  * If the values are changed from defaults, the custom values will be used during anticollision.
  * SAK (CL2/final select, default 0x08): sector 11 trailer, byte 6
  * SAK (7b intermediate, default 0x04): sector 12 trailer, byte 6
  * ATQA (higher half (transmission), default 0x44): sector 13 trailer, byte 6
  * ATQA (lower half (transmission), default 0x00): sector 14 trailer, byte 6
  * **Example** - to make the SAK `28`, you should set block 47 to `FFFFFFFFFFFF 28 0 0 8000 FFFFFFFFFFFF`
* Anticollision behavior
  * PPS support: sector 14 trailer, byte 7, bit 2 (from least significant); 0: off, 1: on
  * RATS support: sector 14 trailer, byte 7, bit 0 (from least significant); 0: off; 1: on
  * CL2 (7 byte UID) support: sector 15 trailer, byte 7, bit 3 (from least significant); 0: 4 bytes, 1: 7 bytes
  * **Example** - to enable 7 byte UIDs, you should set block 63 to `FFFFFFFFFFFF 00 0 8 8000 FFFFFFFFFFFF`
* Locking the IC, i.e. removing magic wakeup
  * In block 63, set byte 7 bits 2 and 0 to `0b1`, resulting in byte 7 containing at least `05`.
  * Write your UID.

## MIFARE Classic DirectWrite aka Gen2 aka CUID

^[Top](#top)

(also referred as MCT compatible by some sellers)

* Other names:
  * MF-8 (RU)
  * MF-3 (RU) - not susceptible to "field reset bug", a way to detect [OTP](#fuid) chips. Caught by the `MF3` filter, see below.
  * MF-3.2 (RU) - static nonce `01200145`, potentially fixed chip which can bypass Iron Logic's filters.
  * M+ (CopyKEY) - chips presented as a universal alternative to more advanced Chinese ICs; only real difference is presence of rewritable sectors 16+17 and block 255 (readable after any auth)
`

Iron Logic readers got the `MF3` filter against MF-3. It was only seen on tags with SAK `08`: the reader sends `RATS` (`E080`) right after the first SAK, selects the tag again and times its answers. The tag is rejected when all of these match:

* `RATS` is answered with a NAK (`4` on the measured tags)
* `nT` comes in slot `+6` (`+0` is the earliest slot ISO14443-3 allows, a slot is 128/fc, ~9.4 us)
* `READ` data comes in slot `+1`

MF-3, common CUID, GDCUID and older FUID tags share this timing, so MF-3 can't be told apart from them. Tags which differ in at least one sign pass:

* MF-8: `READ` in slot `+0`
* MF-3.2 (static nonce): `READ` in slot `+0`, NAK `5` to `RATS`
* [MF4](#mifare-classic-mf4): silent on `RATS`
* CUID made to bypass the filter: silent on `RATS`, `nT` in slot `+3`, `READ` in slot `+0`

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 2 / CUID
```

### Magic commands

^[Top](#top)

Android compatible

* issue regular write to block0

### Characteristics

^[Top](#top)

* UID: 4b and 7b versions
* ATQA:
  * some cards play blindly the block0 ATQA bytes, beware!
  * some cards use a fix ATQA in anticollision, no matter the block0. Including all 7b.
* SAK:
  * some cards play blindly the block0 SAK byte, beware!
  * some cards use a fix "08" or "18" in anticollision, no matter the block0. Including all 7b.
* BCC:
  * some cards play blindly the block0 BCC byte, beware!
  * some cards compute a proper BCC in anticollision. Including all 7b computing their BCC0 and BCC1.
* ATS:
  * some cards don't reply to RATS
  * some reply with an ATS

#### MIFARE Classic DirectWrite flavour 1

^[Top](#top)

* UID 4b
* ATQA: play blindly the block0 ATQA bytes, beware!
* SAK: play blindly the block0 SAK byte, beware!
* BCC: play blindly the block0 BCC byte, beware!
* ATS: no
* PRNG: weak

#### MIFARE Classic DirectWrite flavour 2

^[Top](#top)

* UID 4b
* ATQA: fixed
* SAK: fixed
* BCC: computed
* ATS: 0978009102DABC1910F005
* PRNG: weak

#### MIFARE Classic DirectWrite flavour 3

^[Top](#top)

* UID 4b
* ATQA: play blindly the block0 ATQA bytes, beware!
* SAK: fixed
* BCC: play blindly the block0 BCC byte, beware!
* ATS: no
* PRNG: weak

#### MIFARE Classic DirectWrite flavour 4

^[Top](#top)

* UID 7b
* ATQA: fixed
* SAK: fixed
* BCC: computed
* ATS: 0978009102DABC1910F005
* PRNG: static 00000000

#### MIFARE Classic DirectWrite flavour 5

^[Top](#top)

* UID 4b
* ATQA: fixed
* SAK: play blindly the block0 SAK byte, beware!
* BCC: computed
* ATS: no
* PRNG: weak

#### MIFARE Classic DirectWrite flavour 6

^[Top](#top)

**TODO** need more info

* UID 7b
* ATS: 0D780071028849A13020150608563D

### Proxmark3 commands

^[Top](#top)

```
hf mf wrbl --blk 0 -k FFFFFFFFFFFF -d 11223344440804006263646566676869 --force

hf mf wipe --gen2
```

When "soft-bricked" (by writing invalid data in block0), these ones may help:

```
hf 14a config -h
```

e.g. for 4b UID:

```
hf 14a config --atqa force --bcc ignore --cl2 skip --rats skip

# for 1k
hf mf wrbl --blk 0 -k FFFFFFFFFFFF -d 11223344440804006263646566676869 --force

# for 4k
hf mf wrbl --blk 0 -k FFFFFFFFFFFF -d 11223344441802006263646566676869 --force

hf 14a config --std
hf 14a reader
```

e.g. for 7b UID:

```
hf 14a config --atqa force --bcc ignore --cl2 force --cl3 skip --rats skip

# for 1k
hf mf wrbl --blk 0 -k FFFFFFFFFFFF -d 04112233445566084400626364656667 --force

# for 4k
hf mf wrbl --blk 0 -k FFFFFFFFFFFF -d 04112233445566184200626364656667 --force

hf 14a config --std
hf 14a reader
```

## MIFARE Classic Gen3 aka APDU

^[Top](#top)

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 3 / APDU ( possibly )
```

### Magic commands

^[Top](#top)

Android compatible

* issue special APDUs

```
cla  ins p1  p2  len
 90  F0  CC  CC  10 <block0>  - write block 0
 90  FB  CC  CC  07 <uid>     - change uid (independently of block0 data)
 90  FD  11  11  00           - lock permanently
```

It seems the length byte gets ignored anyway.

Note: it seems some cards only accept the "change UID" command.

It accepts direct read of block0 (and only block0) without prior auth.

Writing to block 0 has some side-effects:

* It changes also the UID. Changing the UID *does not* change block 0.
* ATQA and SAK bytes are automatically replaced by fixed values.
* On 4-byte UID cards, BCC byte is automatically corrected.

### Characteristics

^[Top](#top)

* UID: 4b and 7b versions
* ATQA/SAK: fixed
* BCC: auto
* ATS: none

### Proxmark3 commands

^[Top](#top)

```
# change just UID:
hf mf gen3uid
# write block0:
hf mf gen3blk
# lock (uid/block0?) forever:
hf mf gen3freeze
```

See also

```
script run hf_mf_gen3_writer -h
```

Equivalent:

```
# change just UID:
hf 14a raw -s -c  -t 2000  90FBCCCC07 11223344556677
# read block0:
hf 14a raw -s -c 3000
# write block0:
hf 14a raw -s -c  -t 2000  90F0CCCC10 041219c3219316984200e32000000000
# lock (uid/block0?) forever:
hf 14a raw -s -c 90FD111100
```

## MIFARE Classic USCUID

^[Top](#top)

TLDR: These magic cards have a 16 byte long configuration page, which usually starts with 0x85 or 0x7A.
All of the known tags are using this, except for Ultralight tags, are listed here.

You cannot turn a Classic tag into an Ultralight and vice-versa!

### Characteristics

^[Top](#top)

* UID: 4/7 bytes
* ATQA: always read from block 0
* SAK: read from hidden block or configuration
* BCC: read from memory, beware!
* ATS: no/unknown

### Identify

^[Top](#top)

```
hf mf info
...

[+] Magic capabilities... Gen 1a
[+] Magic capabilities... Gen 4 GDM / USCUID ( Magic Auth )
[+] Magic capabilities... Gen 4 GDM / USCUID ( Gen1 Magic Wakeup / Gen4 Magic Wakeup)

```

Possible tag wakeup mechanisms are:

* Gen1 Magic Wakeup (--gen1a)
* Gen4 Magic Wakeup (--gdm)
* Magic Auth (--wupa)

### Magic commands

^[Top](#top)

* Magic wakeup (Gen1a): `40(7)`, `43`
* Magic wakeup (GDM): `20(7)`, `23`
  * Backdoor read main block: `30xx+crc`
  * Backdoor write main block: `A0xx+crc`, `[16 bytes data]+crc`
  * Read hidden block: `38xx+crc`
  * Write hidden block: `A8xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`
* Magic authentication: select, `8000+crc`, `[Crypto1 Auth: 000000000000]`
  * Read hidden block: `38xx+crc`
  * Write hidden block: `A8xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`; `[16 bytes data]+crc`
  * **Note:** Magic Auth capabilities vary between USCUID implementations. Some variants accept `E0/E1` configuration access via Magic Auth but require Gen1a or GDM magic wakeup for `38/A8` hidden-block access.

* **DANGER**
  * Set main memory and config to 00 `F000+crc`
  * Set main memory and config to FF `F100+crc`
  * Set main memory and config to 55 (no 0A response) `F600+crc`
  * Set hidden memory to 00 `F800+crc`
  * Set hidden memory to FF `F900+crc`
  * Set hidden memory to 55 (no 0A response) `FE00+crc`

### USCUID configuration guide

^[Top](#top)

1. Configuration

```
85000000000000000000000000000008
      ^^^^^^    ^^          ^^   >> ??? Mystery ???
^^^^                             >> backdoor enable: 7AFF on, 8500 off
    ^^                           >> backdoor style (00 for 40(7)/43; 85 for 20(7)/23)
            ^^                   >> Block use of Key B if readable by ACL
              ^^                 >> CUID mode
                  ^^             >> MFC EV1 CL2 Perso config*
                    ^^           >> Shadow mode**
                      ^^         >> Magic Auth command
                        ^^       >> Static encrypted nonce mode
                          ^^     >> Signature sector
                              ^^ >> SAK***

To enable an option, set it to 5A.

*   MFC EV1 CL2 Perso config - one value per personalization state:
      5A  Unfused (not personalized yet)
      C3  UIDF0 - double size (7 byte) UID, CL2
      A5  UIDF1 - double size (7 byte) UID, CL2, with anticollision shortcut
      87  UIDF2 - single size (4 byte) random UID, CL1
      69  UIDF3 - single size (4 byte) NUID, CL1
    Any other value is ignored, and the tag uses a 4 byte UID read from block 0.
**  Shadow mode - do not change the real ACL! Backdoor commands only acknowledge FF0780.
    To recover, disable this byte and issue a regular write to the sector trailer.
*** SAK - if the perso byte is enabled, this SAK is ignored, and the SAK in the hidden block is used instead.
```

* backdoor enable:                       The master on/off switch for the magic wakeup backdoor. Bytes 0-1 = `7AFF` enable it (with access to the config block), `8500` disable it. When disabled the tag has no wakeup backdoor. Magic Auth may still provide configuration or other backdoor access when enabled, but the supported commands depend on the USCUID implementation. This is byte 0-1 in the parsed `gdmgetcfg` output ("Magic wakeup enabled/disabled"). Note the guide's default example above (`8500...`) has it disabled. Works with bitflip (`hint: 8500 XOR FFFF = 7AFF`).
* backdoor style:                        Selects *which* wakeup command sequence enters the backdoor. A tag uses exactly one style, chosen by byte 2:

  | Byte 2 | Style            | Wakeup sequence               | Client flag |
  | ------ | ---------------- | ----------------------------- | ----------- |
  | `00`   | Gen1a            | `40` (7 bit frame), then `43` | `--gen1a`   |
  | `85`   | GDM / alt / Gen4 | `20` (7 bit frame), then `23` | `--gdm`     |

  Using the wrong style for a tag returns a `wupC1` / `wupGDM1` error - that means style mismatch, not a broken command. The `hf mf c*` commands only use the Gen1a style.

* Block use of Key B if readable by ACL: Per the MF1ICS50 datasheet, if Key B is readable by the ACL, using it shall give a Cmd Error 04. This option controls whether it happens or not.
* CUID mode:                             Allow direct write to block 0, instead of giving Cmd Error 04.
* MFC EV1 CL2 Perso config:              When configured, the tag behaves like a real Mifare Classic EV1 7B UID tag, and reads UID from hidden blocks. Otherwise, the tag acts like a 4 byte tag.
* Shadow mode:                           Writes to memory persisting in tag RAM. As soon as no power is left, the contents are restored to saved data.
* Magic Auth Command:                    Acknowledge command `8000` after selection, and call for Crypto1 auth with key `000000000000`.
* Static encrypted nonce mode:           Use static encrypted nonces for authentication, making key recovery impossible.
* Signature sector:                      Acknowledge auth commands to sector 17, which is stored in hidden sector 1.
* SAK:                                   If perso byte is not set, after UID select, send this value.

2. Hidden blocks

```

Sector 0
88 04 BD E5 D4 04 6A BB 5B 80 0A 08 44 00 00 00 - Block 0: Perso F0, F1 data
^^ ^^ ^^ ^^                                     - UID0
            ^^                                  - BCC0
               ^^                               - SAK0 (0x04 to call for CL2)
                  ^^ ^^ ^^ ^^                   - UID1
                              ^^                - BCC1
                                 ^^             - SAK1
                                    ^^ ^^ ^^ ^^ - Unused
04 BD E5 6A 36 08 00 00 00 00 00 00 00 00 00 00 - Block 1: Perso F3 data
^^ ^^ ^^ ^^                                     - UID0
            ^^                                  - BCC0
               ^^                               - SAK0
                  ^^ ^^ ^^ ^^ ^^ ^^ ^^ ^^ ^^ ^^ - Unused
Block 2: unused
Block 3: ignored (custom keys, acl; broken acl ignored - anticollision will still work)
Sector 1
[Signature sector (#17) - needs config byte 13 (from 0) enabled to allow auth]
Sectors 2-15
[Unused]
```

### Proxmark3 commands

^[Top](#top)

| Command | Purpose |
|---|---|
| `gdmgetcfg` | Read + parse the config block |
| `gdmsetcfg` | Write raw 16 bytes (`-d`) or individual flags (`--wakestyle/--cuid/--cl2/--shadow/--magicauth/--statenc/--sigsec`) for the config block |
| `gdmparsecfg` | Offline decode of a config block |
| `gdmgetblk` | Read public block |
| `gdmsetblk` | Write a public block |
| `gdmgethidblk` | Read hidden block |
| `gdmsethidblk` | Write a hidden block |
| `gdmload` | Load a 1K, 1K+, 2K or 4K dump from file or emulator memory, needs a gen1a/gdm wakeup |
| `gdmsetuid` | Set 4-byte / 7-byte UID, or F3 perso (`--f3d`) |
| `gdmwipe` | Wipe to a known clean 4-byte template (`-a` for 4K) |
| `gdmsetsig` | Write EV1 signature (hidden blocks 5/6), enable sigsec, write default signature key sector |
| `gdmgetsc` | Read one sector (0-15, 17), with `--2k` / `--4k` 0-31 / 0-39 |
| `gdmview` | View card memory, 1K, 1K+, 2K or 4K |
| `gdmsave` | Save card memory to a dump file (bin/json) or emulator memory, 1K, 1K+, 2K or 4K |

`gdmview` and `gdmsave` read 1K+ (72 blocks) when `sigsec` is enabled in the config and the tag has hidden blocks, otherwise 1K. With `--2k` / `--4k` they read 128 / 256 blocks and no signature sector. Tested GDM tags have no sector 16, so blocks 64-67 are filled with MFC EV1 defaults. Sector 17 (blocks 68-71) is read from hidden blocks 4-7. `gdmsave` stores the UID the card selects with in block 0, which can differ from the block 0 on the card in 7-byte and F3 mode. The config block is not part of the dump. Magic Auth returns key A as 0 and can't read hidden blocks on tested tags, so `gdmsave` needs a magic wakeup there.

`gdmload` reads back every block it writes, then switches the UID mode (4 or 7 byte, from block 0 of the dump) and enables or disables `sigsec`. It also turns shadow mode off and sets the config SAK to `08`, `18` for 4K, `19` for a MIFARE Classic 2K dump. Other config bytes are kept. GDM tags have no sector 16, so blocks 64-67 of a 1K+ dump are not written. Before a 2K or 4K load it checks that the card has that many blocks.

### libnfc commands

^[Top](#top)
No implemented commands today

### Variations

^[Top](#top)
These are observed factory configurations, not safe configuration presets. In particular, do not copy the `"7 byte hard"` configuration onto another card without first preparing valid 7-byte UID personalization data. Several factory values also disable the magic wakeup backdoor (`8500`); use `gdmsetcfg --wakestyle` instead of copying a row when changing the wakeup method.

| Observed factory configuration   | Name          |
| -------------------------------- | ------------- |
| 850000000000000000005A5A00000008 | GDM           |
| 850000000000005A00FF005A00000008 | GDCUID        |
| 850000000000005A0000005A5A5A0008 | UCUID         |
| 8500000000005A00005A005A005A0008 | "7 byte hard" |
| 7AFF850102015A00005A005A005A0008 | M1-7B         |
| 7AFF85000000000000FF000000000008 | FUID          |
| 7AFF000000000000BAFA358500000008 | PFUID         |
| 7AFF000000000000BAFA000000000008 | UFUID         |
| 7AFF0000000000000000000000000008 | ZUID          |

*Not all tags are the same!* UFUID, ZUID and PFUID are not full implementations of USCUID - they only acknowledge the first 8 (except wakeup command) and last config byte(s). Read and write config commands in PFUID are flipped.

Well-known variations are described below.

## FUID

^[Top](#top)

* Other names:
  * OTP (RU)

Known as "write only once", which is only partially true, because old revisions had backdoor commands enabled, so you could manipulate the tag, using them.
Newer FUIDs are based on new implementation of chip and have backdoor commands disabled by default.

Allows direct write to block 0 only when UID is default `AA55C396`. If your tag responds to a `20(7)`, `23` magic wakeup, the UID could always be rewritten multiple times with backdoors commands, but that makes that tag detecteable.

### Market Usage

In ex-USSR countries were widely used as a replacement for UID tags. Especially for protected Iron Logic readers.Later filter `OTP` was created in those readers.
The idea of the filter is that old version's chip had an issue in the protocol implementation.

The reader could interrupt radiofield for 2-3 microseconds (standard pause in the bit period of ISO14443-2).
After the response to first `26 (7)` command, but before the following `93 70` command. In that case original M1 card will stop the flow, but OTP will continue it.

This check is the `OTP` filter of Iron Logic readers (`OTP 1` since `OTP 2` was added). How it works:

* The reader selects the tag, then sends `26 (7)` until it gets an ATQA.
* It makes one short pause in the field, without any frame around it.
* It sends `93 70` with the known UID, skipping the anticollision (`93 20`).
* Original tag goes back to idle because of the pause and stays silent. The reader selects it again and continues as usual.
* Tag with the issue misses the pause and answers with SAK. The reader then sends a wrong answer (`{aR}`) in `AUTH`, so the tag never authenticates and is rejected.

Not all FUIDs are caught by the Iron Logic `OTP 1` filter, it depends on the chip revision: only the ones which miss the pause are. The filter checks this issue, not the FUID itself, so other tags with it are caught too, i.e. MF-8 (CUID).
FUIDs which pass it can still be caught by another Iron Logic filter, `MF3`, if they share the timing described in [CUID](#mifare-classic-directwrite-aka-gen2-aka-cuid) section.

That issue led to the development of the filters against that card and discontinuation of the production.
As a successor, [OTP 2.0](#mifare-classic-otp-20) was created for that market.

Newer FUID tags (with backdoor command disabled) has protocol fixed and works fine on Iron Logic readers with firmware older than 7.28, but are filtered by latest filters on mentioned firmware.

### Characteristics

^[Top](#top)

* Configuration block value: `7AFF85000000000000FF000000000008`
* Initial UID: `AA55C396`
* Allows direct write to the block 0 (before the personalisation), so is Android compatible
* Responds to magic wakeup `20(7)`, `23` commands

### Identify

^[Top](#top)

Unlocked tag type:

```
hf mf info
...
[+] Magic capabilities... Gen 4 GDM / USCUID ( Gen4 Magic Wakeup )
[+] Magic capabilities... Write Once / FUID

```

Or locked down tag type:

```
hf mf info
...
[+] Magic capabilities... Write Once / FUID

```

### Parsed configuration

^[Top](#top)

```
[usb] pm3 --> hf mf gdmgetcfg --gdm
[+] Config... 7A FF 85 00 00 00 00 00 00 FF 00 00 00 00 00 08
[+]           7A FF .........................................  Magic wakeup enabled with GDM config block access
[+]                 85 ......................................  Magic wakeup style GDM 20(7)/23
[+]                    00 00 00 .............................  Unknown
[+]                             00 ..........................  Key B use allowed when readable by ACL
[+]                                00 .......................  Block 0 Direct Write Disabled (CUID)
[+]                                   00 ....................  Unknown
[+]                                      FF .................  MFC EV1 personalization: 4B UID from Block 0
[+]                                         00 ..............  Shadow mode disabled
[+]                                            00 ...........  Magic auth disabled
[+]                                               00 ........  Static encrypted nonce disabled
[+]                                                  00 .....  MFC EV1 signature disabled
[+]                                                     00 ..  Unknown
[+]                                                        08  SAK
```
**Note: this is only possile on the FUID style that has not been locked down.

### Commands

^[Top](#top)

* Magic wakeup: `20(7)`, `23`
  * Backdoor read main block: `30xx+crc`
  * Backdoor write main block: `A0xx+crc`, `[16 bytes data]+crc`
  * Read hidden block: `38xx+crc`
  * Write hidden block: `A8xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`
* Example of changing block 0 after the personalization (only possible on tags that have not been locked down):

```
[usb] pm3 --> hf 14a raw -k -a -b 7 20
[+] 0A
[usb] pm3 --> hf 14a raw -k -a 23
[+] 0A
[usb] pm3 --> hf 14a raw -c -k -a A000
[+] 0A
[usb] pm3 --> hf 14a raw -c -k -a B502454EBC0804000168AA8947CE4D1D <- Writing 0 block with the backdoor command
[+] 0A
[usb] pm3 --> hf 14a raw -c -a 5000
[usb] pm3 --> hf mf rdbl --blk 0

[=]   # | sector 00 / 0x00                                | ascii
[=] ----+-------------------------------------------------+-----------------
[=]   0 | B5 02 45 4E BC 08 04 00 01 68 AA 89 47 CE 4D 1D | ..EN.....h..G.M.
```

### Proxmark3 commands

^[Top](#top)

* `hf mf gdmgetcfg --gdm`
* `hf mf gdmsetcfg --gdm`
* `hf mf gdmsetblk --gdm`

## UFUID

^[Top](#top)

The tag is positioned as "sealable UID", so that means you could use the same commands, as you could use for UID chip in a default state. But after the sealing (changing the configuration) tag will not answer to the backdoor commands and will behave as a normal Mifare Classic tag.

*But at the same time there is some unidentified behavior, which doesn't fully corresponds the protocol and original Mifare Classic tags. So the tag could be filtered out with a protocol-based filters.*

### Characteristics

^[Top](#top)

* Configuration block value: `7AFF000000000000BAFA000000000008`
* No direct write to block 0
* Responds to magic wakeup `40(7)`, `43` commands before the sealing
* Acknowledge only the first (except wakeup command) and last config byte(s), so doesn't have the hidden block

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 1a
[+] Magic capabilities... Gen 4 GDM / USCUID ( Gen1 Magic Wakeup )

```

Currently Proxmark3 doesn't identify it as a separate tag.
Before the sealing could be detected from the config block value.

### Parsed configuration

^[Top](#top)

```
[usb] pm3 --> hf mf gdmgetcfg --gen1a
[+] Config... 7A FF 00 00 00 00 00 00 BA FA 00 00 00 00 00 08
[+]           7A FF .........................................  Magic wakeup enabled with GDM config block access
[+]                 00 ......................................  Magic wakeup style Gen1a 40(7)/43
[+]                    00 00 00 .............................  Unknown
[+]                             00 ..........................  Key B use allowed when readable by ACL
[+]                                00 .......................  Block 0 Direct Write Disabled (CUID)
[+]                                   BA ....................  Unknown
[+]                                      FA .................  MFC EV1 personalization: 4B UID from Block 0
[+]                                         00 ..............  Shadow mode disabled
[+]                                            00 ...........  Magic auth disabled
[+]                                               00 ........  Static encrypted nonce disabled
[+]                                                  00 .....  MFC EV1 signature disabled
[+]                                                     00 ..  Unknown
[+]                                                        08  SAK
```

### Commands

^[Top](#top)

All commands are available before sealing. After the sealing acts as a Mifare Classic 1K tag.

* Magic wakeup: `40(7)`, `43`
  * Backdoor read main block: `30xx+crc`
  * Backdoor write main block: `A0xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`
* Example of the sealing, performed by Chinese copiers in raw commands:

```
hf 14a raw -a -k -b 7 40
hf 14a raw    -k      43
hf 14a raw    -k -c   e100
hf 14a raw       -c   85000000000000000000000000000008
```

### Proxmark3 commands

^[Top](#top)

All commands are available before sealing.

* `hf mf gdmgetcfg --gen1a`
* `hf mf gdmsetcfg --gen1a`
* `hf mf gdmsetblk --gen1a`
* `hf mf csetuid`
* `hf mf cwipe`
* `hf mf csetblk`
* `hf mf cgetblk`
* `hf mf cgetsc`
* `hf mf cload`
* `hf mf csave`
* `hf mf cview`

## ZUID

^[Top](#top)

That tag is a UID tag, built on USCUID chip. It is not sold separately, but could be found on marketplaces under the guise of a UID tag.

### Characteristics

^[Top](#top)

* Default configuration block value: `7AFF0000000000000000000000000008`
* Responds to magic wakeup `40(7)`, `43` commands
* Does not have hidden blocks, and only acknowledges the following bytes marked with carats. As such, Gen 1a mode cannot be disabled. All acknowledged bytes follow the standard USCUID format.

```
7AFF0000000000000000000000000008
            ^^                   >> Block use of Key B if readable by ACL
              ^^                 >> CUID mode
                              ^^ >> SAK***
```

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 1a
[+] Magic capabilities... Gen 4 GDM / USCUID ( ZUID Gen1 Magic Wakeup )

```

### Parsed configuration

^[Top](#top)

```
[usb] pm3 --> hf mf gdmgetcfg --gen1a
[+] Config... 7A FF 00 00 00 00 00 00 00 00 00 00 00 00 00 08
[+]           7A FF .........................................  Magic wakeup enabled with GDM config block access
[+]                 00 ......................................  Magic wakeup style Gen1a 40(7)/43
[+]                    00 00 00 .............................  Unknown
[+]                             00 ..........................  Key B use allowed when readable by ACL
[+]                                00 .......................  Block 0 Direct Write Disabled (CUID)
[+]                                   00 ....................  Unknown
[+]                                      00 .................  MFC EV1 personalization: 4B UID from Block 0
[+]                                         00 ..............  Shadow mode disabled
[+]                                            00 ...........  Magic auth disabled
[+]                                               00 ........  Static encrypted nonce disabled
[+]                                                  00 .....  MFC EV1 signature disabled
[+]                                                     00 ..  Unknown
[+]                                                        08  SAK
```

### Commands

^[Top](#top)

* Magic wakeup: `40(7)`, `43`
  * Backdoor read main block: `30xx+crc`
  * Backdoor write main block: `A0xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`

### Proxmark3 commands

^[Top](#top)

* `hf mf gdmgetcfg --gen1a`
* `hf mf gdmsetcfg --gen1a`
* `hf mf gdmsetblk --gen1a`
* `hf mf csetuid`
* `hf mf cwipe`
* `hf mf csetblk`
* `hf mf cgetblk`
* `hf mf cgetsc`
* `hf mf cload`
* `hf mf csave`
* `hf mf cview`

## GDM

^[Top](#top)

The tag has a shadow mode, which means that every change to normal MFC memory would be restored back from the persistent memory after being off RFID field.

* Other names:
  * GDMIC

### Characteristics

^[Top](#top)

* Configuration block value: `850000000000000000005A5A00000008`
* No direct write to block 0
* Responds to magic authentication: select, `8000+crc`, `[Crypto1 Auth: 000000000000]`

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 4 GDM / USCUID ( Magic Auth )

```

Could be manually validated with the configuration block value.

### Parsed configuration

^[Top](#top)

```
[usb] pm3 --> hf mf gdmgetcfg
[+] Config... 85 00 00 00 00 00 00 00 00 00 5A 5A 00 00 00 08
[+]           85 00 .........................................  Magic wakeup disabled
[+]                 00 ......................................  Magic wakeup style Gen1a 40(7)/43
[+]                    00 00 00 .............................  Unknown
[+]                             00 ..........................  Key B use allowed when readable by ACL
[+]                                00 .......................  Block 0 Direct Write Disabled (CUID)
[+]                                   00 ....................  Unknown
[+]                                      00 .................  MFC EV1 personalization: 4B UID from Block 0
[+]                                         5A ..............  Shadow mode enabled
[+]                                            5A ...........  Magic auth enabled
[+]                                               00 ........  Static encrypted nonce disabled
[+]                                                  00 .....  MFC EV1 signature disabled
[+]                                                     00 ..  Unknown
[+]                                                        08  SAK
```

### Commands

^[Top](#top)

* Magic authentication: select, `8000+crc`, `[Crypto1 Auth: 000000000000]`
  * Read hidden block: `38xx+crc`
  * Write hidden block: `A8xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`; `[16 bytes data]+crc`

### Proxmark3 commands

^[Top](#top)

* Backdoor write: `gdmsetcfg`
* Read configuration: `gdmgetcfg`
* Write configuration: `gdmsetcfg`

## GDCUID

^[Top](#top)

That tag is a CUID tag, built on USCUID chip. It doesn't sold separately, but could be found on marketplaces under the guise of a CUID tag.

### Characteristics

^[Top](#top)

* Configuration block value: `850000000000005A00FF005A00000008`
* Allows direct write to the block 0, so is Android compatible
* Responds to magic authentication: select, `8000+crc`, `[Crypto1 Auth: 000000000000]`

### Identify

^[Top](#top)

```
hf mf info
...
[+] Magic capabilities... Gen 2 / CUID
[+] Magic capabilities... Gen 4 GDM / USCUID ( Magic Auth )

```

Currently Proxmark3 doesn't identify it as a separate tag.
Could be manually validated with the configuration block value.

### Parsed configuration

^[Top](#top)

```
[usb] pm3 --> hf mf gdmgetcfg
[+] Config... 85 00 00 00 00 00 00 5A 00 FF 00 5A 00 00 00 08
[+]           85 00 .........................................  Magic wakeup disabled
[+]                 00 ......................................  Magic wakeup style Gen1a 40(7)/43
[+]                    00 00 00 .............................  Unknown
[+]                             00 ..........................  Key B use allowed when readable by ACL
[+]                                5A .......................  Block 0 Direct Write Enabled (CUID)
[+]                                   00 ....................  Unknown
[+]                                      FF .................  MFC EV1 personalization: 4B UID from Block 0
[+]                                         00 ..............  Shadow mode disabled
[+]                                            5A ...........  Magic auth enabled
[+]                                               00 ........  Static encrypted nonce disabled
[+]                                                  00 .....  MFC EV1 signature disabled
[+]                                                     00 ..  Unknown
[+]                                                        08  SAK
```

### Commands

^[Top](#top)

* Magic authentication: select, `8000+crc`, `[Crypto1 Auth: 000000000000]`
  * Read hidden block: `38xx+crc`
  * Write hidden block: `A8xx+crc`, `[16 bytes data]+crc`
  * Read configuration: `E000+crc`
  * Write configuration: `E100+crc`; `[16 bytes data]+crc`

### Proxmark3 commands

^[Top](#top)

* Backdoor write: `gdmsetcfg`
* Read configuration: `gdmgetcfg`
* Write configuration: `gdmsetcfg`

## MIFARE Classic, other versions

^[Top](#top)

**TODO**

* ZXUID, EUID, ICUID, KUID?

## MIFARE Classic Super

^[Top](#top)

It behaves like regular Mifare Classic but records reader auth attempts.

### MIFARE Classic Super Gen1

^[Top](#top)

Old type of cards, hard to obtain. They are DirectWrite, UID can be changed via 0 block or backdoor commands.

* UID: 4b version
* ATQA/SAK: fixed
* BCC: auto
* ATS: fixed, 0978009102DABC1910F005

ATQA/SAK matches 1k card, but works as 4k card.

Backdoor commands provided over APDU. Format:

```
00 A6 A0 00 05 FF FF FF FF 00
^^ ^^                         Backdoor command header
      ^^                      Backdoor command (A0 - set UID/B0 - get trace/C0 - reset card)
         ^^                   Type of answer (used in key recovery to select trace number)
            ^^                Length of user provided data
               ^^ ^^ ^^ ^^ ^^ User data
```

👉 You can't change UID with backdoor command if incorrect data is written to the 0 sector trailer!

### MIFARE Classic Super Gen1B

DirectWrite card, ATS unknown. Probably same as Gen1, except backdoor commands.
Implementation: https://github.com/netscylla/super-card/blob/master/libnfc-1.7.1/utils/nfc-super.c

### MIFARE Classic Super Gen2

^[Top](#top)

New generation of cards, based on limited Gen4 chip. Emulates Gen1 backdoor protocol, but can store up to 7 different traces.

Card always answers `ff  ff  ff  ff` as `at`, so reading/writing it via Mifare protocol is impossible.

UID is changeable via UMC backdoor write to 0 block.

* UID: 4b and 7b versions
* ATQA/SAK: fixed
* BCC: auto
* ATS: changeable, default as Gen1

Gen4 commands available:

```
CF <passwd> 34 <1b length><0-16b ATS>            // Configure ATS
CF <passwd> CC                                   // Version information, returns 00 00 00 02 AA
CF <passwd> CD <1b block number><16b block data> // Backdoor write 16b block
CF <passwd> CE <1b block number>                 // Backdoor read 16b block
CF <passwd> FE <4b new_password>                 // Change password
```

UID write without the Gen4 backdoor, all frames raw ISO14443-A with CRC, in one field session
after a normal anticollision + select:

```
30 F3          // knock, 5 commands
30 2A
30 BD
30 EF
30 01
30 <uid[0]>    // new UID, one byte per command
30 <uid[1]>    // always 7 commands, zero padded for a 4b UID
...
50 00          // HLTA, commits the write
```

Every command is answered with 16 bytes plus CRC: status byte, the echoed argument, the CRC of
the command frame the reader sent, then 12 bytes constant for the session. Status is `11` while
accepting commands and `22` on the halt.

```
Rdr |30 5D 62 21|
Tag |11 5D 62 21 6000720F 8CB1A65B E3553815|+crc
Rdr |50 00 57 CD|
Tag |22 00 57 CD 6000720F 8CB1A65B E3553815|+crc
```

The halt is the commit. A compliant tag stays silent on HLTA, this one answers, and without it
the card discards everything above when the field drops. Afterwards the card is busy writing:
the next WUPA gets no answer and the one after that returns the new UID, so allow ~150ms and
more than one activation attempt.

The UID length can't be changed, the parts are physically 4b or 7b.

### MIFARE Classic Super Furui

^[Top](#top)

#### Characteristics

^[Top](#top)

* SAK/ATQA: play blindly the block0 bytes, beware!
* BCC: play blindly the block0 BCC bytes, beware!
* PRNG: hard

**!!!WARNING!!!** This tag can die for no reason (no reply to WUPA/REQA). We don't know why this happens.

#### Identify

^[Top](#top)

```
[usb] pm3 --> hf 14a raw -sct 250 AAA500000000000000000000000000000000
[+] 90 00
```

#### Magic commands

^[Top](#top)

* Configure: `AAA5[16 byte config]`+crc
* Write block 0: `AAA4[4b UID][1b BCC][1b SAK][2b ATQA reversed]0000000000000000`+crc
* Recover trace: `AAA8[00/01][00-08]`+crc

Caution: tag does not append CRC to magic responses!

Please use config as 00 bytes.

Parsing traces:

```
44 33 22 11 03 61 08 68 7A C7 4B 62 43 A6 11 6F 64 F3
^^ ^^ ^^ ^^                                           -- UID
            ^^ ^^                                     -- auth command, reversed
                  ^^ ^^ ^^ ^^                         -- Auth (nt)
                              ^^ ^^ ^^ ^^             -- Auth (nr)
                                          ^^ ^^ ^^ ^^ -- Auth (ar)
```

### Identify

^[Top](#top)

Only Gen1/Gen2 at this moment (Gen1B is unsupported):

```
hf mf info
...
[+] Magic capabilities... Super card ( Gen ? )
```

### Proxmark3 commands

```
[usb] pm3 --> hf mf supercard
...

[usb] pm3 --> hf mf supercard --furui
...

[usb] pm3 --> hf mf supercard -u 11223344
...
```

# MIFARE Ultralight

^[Top](#top)

## MIFARE Ultralight blocks 0..2

^[Top](#top)

```
SN0  SN1  SN2  BCC0
SN3  SN4  SN5  SN6
BCC1 Int  LCK0 LCK1
```

UID is made of SN0..SN6 bytes

Computing BCC0 on UID 04112233445566: `analyse lrc -d 88041122` = `bf`

Computing BCC1 on UID 04112233445566: `analyse lrc -d 33445566` = `44`

Int is internal, typically 0x48

Anticol shortcut (CL1/3000) is supported for UL, ULC, NTAG except NTAG I2C

Some cards have a password: `B6AA558D`. Usually "copykey" chips.

## MIFARE Ultralight Gen1A

^[Top](#top)

### Identify

**TODO**

### Characteristics

#### Magic commands

**TODO**

#### UID

Only 7b versions

#### SAK, ATQA, BCC, ATS

**TODO** need more tests

### Proxmark3 commands

^[Top](#top)

```
script run hf_mfu_setuid -h
```

When "soft-bricked" (by writing invalid data in block0), these ones may help:

```
hf 14a config -h
script run hf_mf_magicrevive -u
```

## MIFARE Ultralight DirectWrite

^[Top](#top)

### Identify

^[Top](#top)

```
hf 14a info
...
[+] Magic capabilities : Gen 2 / CUID
```

It seems so far that all MFUL DW have an ATS response in factory configuration.

### Magic commands

^[Top](#top)

Issue three regular MFU write commands in a row to write first three blocks.

### Characteristics

^[Top](#top)

* UID: Only 7b versions
* ATQA:
  * all cards play fix ATQA
* SAK:
  * all cards play fix SAK
* BCC:
  * some cards play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
  * some cards compute proper BCC0 and BCC1 in anticollision
* ATS:
  * all cards reply with an ATS

#### MIFARE Ultralight DirectWrite flavour 1

^[Top](#top)

* BCC: computed
* ATS: 0A78008102DBA0C119402AB5
* Anticol shortcut (CL1/3000): fails

### Proxmark3 commands

^[Top](#top)

```
hf mfu setuid -h
```

Equivalent: don't use `hf mfu wrbl` as you need to write three blocks in a row, but do, with proper BCCx:

```
hf 14a raw -s -c -k a2 00 041122bf
hf 14a raw    -c -k a2 01 33445566
hf 14a raw    -c    a2 02 44480000
```

When "soft-bricked" (by writing invalid data in block0), these ones may help:

```
hf 14a config -h
```

E.g.:

```
hf 14a config --atqa force --bcc ignore --cl2 force --cl3 skip --rats skip
hf mfu setuid --uid 04112233445566
hf 14a config --std
hf 14a reader
```

### libnfc commands

^[Top](#top)

```
nfc-mfultralight -h
```

See `--uid` and `--full`

### Android

^[Top](#top)

* MIFARE++ Ultralight

## MIFARE Ultralight EV1 DirectWrite

^[Top](#top)

Similar to MFUL DirectWrite

### Identify

^[Top](#top)

```
hf 14a info
...
[+] Magic capabilities : Gen 2 / CUID
```

### Characteristics

^[Top](#top)

* UID: Only 7b versions
* ATQA:
  * all cards play fix ATQA
* SAK:
  * all cards play fix SAK
* BCC:
  * cards play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
* ATS:
  * all cards reply with an ATS

#### MIFARE Ultralight EV1 DirectWrite flavour 1

^[Top](#top)

* BCC: play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
* ATS: 850000A000000AC30004030101000B0341DF

#### MIFARE Ultralight EV1 DirectWrite flavour 2

^[Top](#top)

* BCC: play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
* ATS: 850000A00A000AC30004030101000B0316D7

#### MIFARE Ultralight EV1 DirectWrite flavour 3

^[Top](#top)

* BCC: play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
* ATS: 850000A000000A3C0004030101000E03

## MIFARE Ultralight C Gen1A

^[Top](#top)

Similar to MFUL Gen1A

## MIFARE Ultralight C DirectWrite

^[Top](#top)

Similar to MFUL DirectWrite

### Identify

^[Top](#top)

```
hf 14a info
...
[+] Magic capabilities : Gen 2 / CUID
```

### Characteristics

^[Top](#top)

* UID: Only 7b versions
* ATQA:
  * all cards play fix ATQA
* SAK:
  * all cards play fix SAK
* BCC:
  * cards compute proper BCC0 and BCC1 in anticollision
* ATS:
  * all cards reply with an ATS

#### MIFARE Ultralight C DirectWrite flavour 1

^[Top](#top)

* BCC: computed
* ATS: 0A78008102DBA0C119402AB5
* Anticol shortcut (CL1/3000): fails

# NTAG

^[Top](#top)

## NTAG213 DirectWrite

^[Top](#top)

Similar to MFUL DirectWrite

### Identify

^[Top](#top)

```
hf 14a info
...
[+] Magic capabilities : Gen 2 / CUID
```

### Characteristics

^[Top](#top)

* UID: Only 7b versions
* ATQA:
  * all cards play fix ATQA
* SAK:
  * all cards play fix SAK
* BCC:
  * cards play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
* ATS:
  * all cards reply with an ATS

#### NTAG213 DirectWrite flavour 1

^[Top](#top)

* BCC: play blindly the block0 BCC0 and block2 BCC1 bytes, beware!
* ATS: 0A78008102DBA0C119402AB5
* Anticol shortcut (CL1/3000): succeeds

## NTAG21x

^[Top](#top)

### Identify

^[Top](#top)

```
hf 14a info
...
[+] Magic capabilities : NTAG21x
```

### Characteristics

^[Top](#top)

Emulates fully NTAG213, 213F, 215, 216, 216F

Emulates partially  UL EV1 48k/128k, NTAG210, NTAG212, NTAGI2C 1K/2K, NTAGI2C 1K/2K PLUS

Anticol shortcut (CL1/3000): fails

### Proxmark3 commands

^[Top](#top)

```
script run hf_mfu_magicwrite -h
```

## MIFARE Ultralight USCUID-UL

^[Top](#top)

TLDR: These magic cards, like the MFC USCUIDs have a 16 byte long configuration page, comprised of 4 blocks of 4 bytes each. This usually starts with 0x85. All of the known tags use the same format config page.

The cards will respond to a RATS with the config page in the factory configuration.

As with the MFC USCUIDs, one cannot turn a Classic tag into an Ultralight and vice-versa!

### Characteristics

^[Top](#top)

* UID: 7 bytes
* ATQA: always read from hidden block `F6`
* SAK: always read from hidden block `F6`
* BCC: read from blocks 0-1 per Ultralight specification
* ATS: These respond to an ATS request with the config page in factory mode.

### Identify

^[Top](#top)

In factory config state:

```
hf 14a info
...
[=] -------------------------- ATS --------------------------
[!] ATS may be corrupted. Length of ATS (18 bytes incl. 2 Bytes CRC) doesn't match TL
[+] ATS: 85 00 85 A0 00 00 0A A5 00 04 04 02 01 00 0F 03 [ 07 00 ]
```

If config has been modified to not display config block as ATS response:

```
hf 14a raw -akb 7 40; hf 14a raw -k 43

OR (depending on the magic wakeup method set)

hf 14a raw -akb 7 20; hf 14a raw -k 23

THEN

hf 14a raw -c e100
[+] 85 00 85 A0 00 00 0A A5 00 04 04 02 01 00 0F 03 [ 07 00 ]
```

Possible tag wakeup mechanisms are:

* Gen1 Magic Wakeup
* Gen4 Magic Wakeup

### Magic commands

^[Top](#top)

* Magic wakeup (A: 00): `40(7)`, `43`
* Magic wakeup (B: 85): `20(7)`, `23`
  * Backdoor read main and hidden block: `30xx+crc`
  * Backdoor write main and hidden block: `A2xx[4 bytes data]+crc`
  * Read configuration: `E050+crc`
  * Write configuration: `E2[offset*4, 1b][data, 4b]+crc`

* **DANGER**
  * Set memory and config to 00 `F000+crc`
  * Set memory and config to FF `F100+crc`
  * Set memory and config to 55 (no 0A response) `F600+crc`

### USCUID-UL configuration guide

^[Top](#top)

1. Configuration

```
0        1        2        3
850000A0 00000AC3 00040301 01000B03
           ^^                       >> ??? Mystery ???
^^^^                                >> Gen1a mode (works with bitflip)
    ^^                              >> Magic wakeup command (00 for 40-43; 85 for 20-23)
      ^^                            >> Config available using regular mode (ON: A0)
         ^^                         >> Auth type (00 = PWD mode, 0A = 2TDEA mode for UL-C)
             ^^                     >> CUID mode, allows writing to blocks 0-3 (ON: 0A)
               ^^                   >> Maximum memory configuration, please see below *
                  ^^^^^^^^ ^^^^^^^^ >> Version info

* This isn't a customizable value - it's a preset. So far:
C3 = UL11
3C = UL21
00 = UL-C
A5 = NTAG 213
5A = NTAG 215
AA = NTAG 216
55 = Unknown IC w/ 238 pgs.
```

* Gen1a mode:                            Allow using custom wakeup commands, like real gen1a chip, to run backdoor commands, as well as some extras.
* Magic wakeup command:                  Use different wakeup commands for entering Gen1a mode. A) 00 - 40(7), 43; B) 85 - 20(7), 23.
* Config available using regular mode:   If this option is turned on via A0, the tag will reply to RATS with the config block and the config block can be modified without doing a magic wakeup.

To write config:

You must send config info in E2 packets of 4 bytes each (format: `E2[offset*4, 1b][data, 4b]`), eg for a UL-11 tag:

```
hf 14a raw -sck E200850000A0; hf 14a raw -ck E20100000AC3; hf 14a raw -ck E20200040301; hf 14a raw -c E20301000B03
```

2. Hidden blocks

```
F0: 00000000
    ^^^^^^^^                        >> Unknown, usually always 00

F1: 00000000
    ^^^^^^^^       >> Unknown, usually always 00

F2: 000000BD
    ^^^^^^         >> Counter 0
          ^^       >> Tearing 0

F3: 000000BD
    ^^^^^^         >> Counter 1
          ^^       >> Tearing 1

F4: 000000BD
    ^^^^^^         >> Counter 2
          ^^       >> Tearing 2

F5: 00000000
    ^^^^^^^^       >> Unknown, usually always 00

F6: 44000400
    ^^^^           >> ATQA in byte reverse order. 4400 = ATQA of 0044
        ^^         >> SAK1, usually set to 04 to call for CL2
          ^^       >> SAK2, card uses this as SAK

F7: 88AF0000
    ^^             >> First byte of UID BCC calculation, for Ultralight family is always 88 per the datasheet
      ^^           >> Unknown, usually always AF.
        ^^^^       >> Unknown, usually always 00

F8 - FF: xxxxxxxx  >> signature
```

To read / write hidden blocks:

A config block beginning with `7AFF` must be set to enable a `40:43` / `20:23` magic wakeup. From limited testing, the `20:23` magic wakeup is not guaranteed to work, however the `40:43` wakeup works 100% of the time.

You must send config info in A2 packets of 4 bytes each (format: `A2[offset*4, 1b][data, 4b]`), eg for a UL-11 tag:

```
hf 14a raw -akb 7 40; hf 14a raw -k 43; hf 14a raw -ck A2F2000000BD; hf 14a raw -ck A2F3000000BD; hf 14a raw -ck A2F4000000BD; hf 14a raw -ck A2F644000400; hf 14a raw -c A2F888AF0000
```

### Proxmark3 commands

^[Top](#top)

Two helper scripts drive USCUID-UL cards:

* `script run hf_mfu_uscuid` (Python) - read/parse config, change emulated type, set UID, set signature, and raw backdoor read/write.
* `script run hf_mf_uscuid_prog` (Lua) - equivalent functionality. See `-h` for its options.

Backdoor operations (set UID, set signature, raw hidden-block read/write) require the gen1a backdoor to be enabled - a config block starting with `7AFF`, see the [USCUID-UL configuration guide](#uscuid-ul-configuration-guide) - and a magic wakeup to be selected: for the Python script, `--gen1a` (`40`/`43`) or `--gdm` (`20`/`23`).

Example - write the tag signature (32 bytes / 64 hexsymbols) using the `40:43` wakeup:

```
script run hf_mfu_uscuid -s <signature, 64 hexsymbols> --gen1a
```

Verify with `hf mfu info` and look for `Signature verification: successful`.

The same result can be achieved manually with raw commands (magic wakeup, then write the eight signature pages `F8`-`FF`):

```
hf 14a raw -akb 7 40; hf 14a raw -k 43; hf 14a raw -ck A2F8<4 bytes>; ...; hf 14a raw -c A2FF<4 bytes>
```

### libnfc commands

^[Top](#top)

No implemented commands at time of writing

### Variations

^[Top](#top)

| Factory configuration               | Name    |
| ----------------------------------- | ------- |
| 850000A0 00000AC3 00040301 01000B03 | UL-11   |
| 850000A0 00000A3C 00040301 01000E03 | UL-21   |
| 850000A0 0A000A00 00000000 00000000 | UL-C    |
| 850085A0 00000AA5 00040402 01000F03 | NTAG213 |
| 850000A0 00000A5A 00040402 01001103 | NTAG215 |
| 850000A0 00000AAA 00040402 01001303 | NTAG216 |

Variations of USCUID-UL, that were distributed in ex-USSR countries are known as UL-family.
Different variarions were targeted for copying different original tags + for bypassing of different filters.

## UL-2

^[Top](#top)

Sold on Russian market in variations with 20, 41 and 44 blocks.
All variations support direct write to block 0-2.

### UL-2 (20 blocks)

#### Characteristics

^[Top](#top)

* Configuration block value: `850000A000000AC30034210101000B03`.
* EV1 Version: `0034210101000B03`.

#### Identify

^[Top](#top)

```
[usb] pm3 --> hf 14a info
...
[+] ATS: 85 00 00 A0 00 00 0A C3 00 34 21 01 01 00 0B 03 [ 84 00 ]
```

### UL-2 (41 blocks)

Default configuration for USCUID-UL with 41 blocks. Can be found in China by names UL-21 or Ultra (targeting Russian market).

In China exists in versions with opened and locked configuration.
Could be used for intercoms Grazhda (UA) and Vizit (RU) with non-Micron chips (original chips have EV1 Version `0004030101000E03`).

* Other names:
  * Ultra (China)
  * UL-21 (China)

#### Characteristics

^[Top](#top)

* Configuration block value: `850000A000000A3C0004030101000E03`.
* EV1 Version: `0004030101000E03`.

#### Identify

^[Top](#top)

```
[usb] pm3 --> hf 14a info
...
[+] ATS: 85 00 00 A0 00 00 0A 3C 00 04 03 01 01 00 0E 03 [ C8 1D ]
```

### UL-2 (44 blocks)

#### Characteristics

^[Top](#top)

* Configuration block value: `850000A000000A5A0034210101000E03`.
* EV1 Version: `0034210101000E03`.

#### Identify

^[Top](#top)

```
[usb] pm3 --> hf 14a info
...
[+] ATS: 85 00 00 A0 00 00 0A 5A 00 34 21 01 01 00 0E 03 [ F1 F3 ]
```

## UL-Y

^[Top](#top)

Variation based on NTAG215 config. 
Created for copying 16-blocks Vizit tags.
Now there are well-known 2 variations, which differs only with EV1 Version.
Newer has *Micron Russia* version.

### Characteristics

^[Top](#top)

* Configuration block value: `850000A0AA000A5A0000000000000000` or `850000A0AA000A5A0034210100000000`.
* EV1 Version: `0000000000000000` or `0034210100000000`.
* Has 16 blocks readable.
* Allows write to pages 0-2.
* Has next NTAG215-related configuration:

```
[=] 130/0x82 | 00 00 00 BD | 0 | ...�
[=] 131/0x83 | 04 00 00 10 | 0 | ....
[=] 132/0x84 | C0 05 00 00 | 0 | �...
[=] 133/0x85 | FF FF FF FF | 0 | .... // Password, will not be readable in normal conditions
```

### Identify

^[Top](#top)

```
[usb] pm3 --> hf 14a info
...
[+] ATS: 85 00 00 A0 AA 00 0A 5A 00 00 00 00 00 00 00 00 [ D5 F9 ]
```

## Ultra (RU)

^[Top](#top)

Modification of [UL-2 (41 blocks)](#ul-2-41-blocks) for Vizit (RU) intercoms.
Suitable for tags with EV1 Version `0034210101000E03`.

After communication to iKey LLC (importer of those tags to Russian market), new revisions, imported to Russia have closed config.

### Characteristics

^[Top](#top)

* Configuration block value: `850000A000000A3C0034210101000E03`.
* EV1 Version: `0034210101000E03`.

### Identify

^[Top](#top)

```
[usb] pm3 --> hf 14a info
...
[+] ATS: 85 00 00 A0 00 00 0A 3C 00 04 03 01 01 00 0E 03 [ C8 1D ]
```

### Magic commands

^[Top](#top)

Use the script `hf_mfu_ultra.lua` to restore (write) dump to tag or clear previously written tag.

Usage:
1. Restore dump to tag:
   ```
   script run hf_mfu_ultra -f <dump filename> -k <passwd> -r
   ```
2. Wipe tag (use it to prepare tag for restoring another dump):
   ```
   script run hf_mfu_ultra -k <passwd> -w
   ```
3. Show help:
   ```
   script run hf_mfu_ultra -h
   ```

Examples:
1. Restore dump to tag:
   ```
   script run hf_mfu_ultra -f hf-mfu-3476FF1514D866-dump.bin -k ffffffff -r
   ```
2. Wipe tag:
   ```
   script run hf_mfu_ultra -k 1d237f76 -w
   ```

## UL-5

^[Top](#top)

Variation of [Ultra](#ultra-ru) tag, which allows to change UID only once.

After editing page 0 become locked and tag becomes the original Mifare Ultralight EV1 (except the tag version, which remains specific).

Created as a response to Vizit (RU) filters that try to overwrite page 0 (as a detection for Ultra (RU) tags).

**WARNING!** When using UL-5 to clone, write UID pages in inverse (from 2 to 0) and do NOT make mistakes! This tag does not allow reversing one-way actions (OTP page, lock bits).

It was confirmed from importers to Russian and Ukrainian market (independently) that UL-5 is a variation of USCUID-UL. But so far it's unknown how to achieve that behaviors, because by default UL-5 has it's config locked.

### Identify

^[Top](#top)

```
hf mfu info
...
TAG IC Signature: 0000000000000000000000000000000000000000000000000000000000000000
[=] --- Tag Version
[=]        Raw bytes: 00 34 21 01 01 00 0E 03
[=]        Vendor ID: 34, Mikron JSC Russia
```

After personalization it is not possible to identify UL-5.

The manufacturer confirmed unpersonalized tags could be identified by first 2 bytes of UID:

* `AA 55...`

### Magic commands

^[Top](#top)

Use the script `hf_mfu_ultra.lua` to restore (write) dump to tag.

Usage:
1. Restore dump to tag:
   ```
   script run hf_mfu_ultra -f <dump filename> -k <passwd> -r
   ```
3. Show help:
   ```
   script run hf_mfu_ultra -h
   ```

Examples:
1. Restore dump to tag:
   ```
   script run hf_mfu_ultra -f hf-mfu-3476FF1514D866-dump.bin -k ffffffff -r
   ```

## UL, other chips

** TODO **

* UL
* UL-X
* UL-Z

# DESFire

^[Top](#top)

## "DESFire" APDU, 7b UID

### Identify

**TODO**

### Magic commands

Android compatible

* issue special APDUs

### Characteristics

^[Top](#top)

* ATQA: 0344
* SAK: 20
* ATS: 0675338102005110 or 06757781028002F0

Only mimics DESFire anticollision (but wrong ATS), no further DESFire support

### Proxmark commands

^[Top](#top)

UID 04112233445566

```
hf 14a raw -s -c 0200ab00000704112233445566
```

or equivalently

```
hf 14a apdu -s 00ab00000704112233445566
```

### libnfc commands

^[Top](#top)

```
pn53x-tamashell
4a0100
420200ab00000704112233445566
```

## "DESFire" APDU, 4b UID

^[Top](#top)

### Magic commands

^[Top](#top)

Android compatible

* issue special APDUs

### Characteristics

^[Top](#top)

* ATQA: 0008
  * This is FM1208-9, NOT DESFire!
* SAK: 20
* ATS: 0675338102005110 or 06757781028002F0

Only mimics DESFire anticollision (but wrong ATS), no further DESFire support

### Proxmark commands

^[Top](#top)

UID 04112233445566

```
hf 14a raw -s -c 0200ab00000411223344
```

or equivalently

```
hf 14a apdu -s 00ab00000411223344
```

It accepts longer UID but that doesn't affect BCC/ATQA/SAK

### pn53x-tamashell commands

^[Top](#top)

```
4a0100
420200ab00000411223344
```

### Remarks

^[Top](#top)

The same effect (with better ATQA!) can be obtained with a MFC Gen1A that uses SAK defined in block0:

```
hf mf csetblk --blk 0 -d 1122334444204403A1A2A3A4A5A6A7A8
hf 14a info
[+]  UID: 11 22 33 44
[+] ATQA: 03 44
[+]  SAK: 20 [1]
[+] Possible types:
[+]    MIFARE DESFire MF3ICD40
```

# ISO14443B

^[Top](#top)

## Tiananxin TCOS CPU card

^[Top](#top)

This is a card sold on Taobao for testing readers.
ISO14443-4 compliant.

### Identify

```
hf 14a apdu -s 90B2900000 // Get Card OS version
>>> 90 B2 90 00 00
<<< 54 43 4F 53 20 56 31 2E 34 2E 30 90 00 | TCOS V1.4.0..
```

### Magic commands

All commands in APDU.

```
CL IN P1 P2 Lc Data
90 F4 CC CC 01 [..1 ] // Change protocol used              (1: ISO14443 [AA - type A, BB - type B])
90 F6 CC CC 01 [TA1 ] // Change TA1 value (transfer speed)
90 F8 CC CC 01 [..1 ] // Use random UID/PUPI value         (1: FF: static, AB: random)
90 F8 DD DD 01 [..1 ] // Set UID length                    (1: bytes in UID (04, 07, 0A for 4, 7, 10 bytes accordingly))
90 F8 EE EE 0B [... ] // Set UID/PUPI value                (FF+enter UID value here). To clear, use Lc=01; data=00.
90 FA CC CC 01 [FSCI] // Set FSCI                          (1: value 0-8)
90 FC CC CC 01 [SFGI] // Set SFGI (DO NOT SET TOO HIGH!)   (1: value 0-E)
90 FE CC CC 01 [FWI ] // Set FWI (DO NOT SET BELOW 4!!!)   (value 0-E)
```

More commands to follow. Be careful with some.

# ISO15693

^[Top](#top)

## ISO15693 magic

^[Top](#top)

Three kinds of UID changeable ISO15693 tags are known, called V1 (Gen1), V2 (Gen2) and V3 (Gen3) here.
`hf 15 info` only matches the UID prefix against its vendor list, so it can't tell them apart from genuine tags.

### Identify

^[Top](#top)

| Kind      | Blocks on tags tested | Set UID with                                 |
| --------- | --------------------- | -------------------------------------------- |
| V1 (Gen1) | 28/40/56              | `hf 15 csetuid`                              |
| V2 (Gen2) | 64                    | `hf 15 csetuid --v2`                         |
| V3 (Gen3) | 80                    | `hf 15 csetuid --v3`, then `hf 15 cfinalize` |

The block counts come from the few tags tested, they are only a hint.

The same kind of magic can behave a bit differently between manufacturers, for example the block layout,
or how the V1 backdoor blocks answer to read and write commands. What is described here comes from the tags tested.

V1: no reliable way to identify it, the only sure check is to set a UID and see if it changes.
On the V1 tags tested, reading blocks `0x38`, `0x39`, `0x3E` and `0x3F` fails while writing `0x38` and `0x39` works. That may be a hint but it is not confirmed. 

```
hf 15 raw -ac -d 022038     # command failed on the V1 tags tested
```

V2: no passive identification known. It uses the custom command `0xE0`, which genuine tags do not implement.

V3: blocks `0x14` and `0x15` hold a signature while the tag is not finalized.

```
hf 15 raw -ac -d 022014     # A5 2B 44 2C
hf 15 raw -ac -d 022015     # 21 AE 93 00 (00 00 00 00 after finalize)
```



### V1 (Gen1)

^[Top](#top)

The UID is written to blocks `0x38` and `0x39` with plain `WRITEBLOCK`, each holding four UID bytes in reverse order.
Blocks `0x3E` and `0x3F` are written first as an unlock, this is what `hf 15 csetuid` sends for `E011223344556677`:

```
hf 15 raw -acw -d 02213E00000000
hf 15 raw -acw -d 02213F69960000
hf 15 raw -acw -d 02213877665544
hf 15 raw -acw -d 022139332211E0
```

On the tags tested, writing only `0x38` and `0x39` is enough, the new UID is active immediately.
`0x3E` and `0x3F` accept the unlock values once, later writes fail with `command failed`.

### V2 (Gen2)

^[Top](#top)

Uses the custom command `0xE0`, this is what `hf 15 csetuid --v2` sends for `E011223344556677`:

```
hf 15 raw -acw -d 02E009473F038B00
hf 15 raw -acw -d 02E0095200000000
hf 15 raw -acw -d 02E0094077665544
hf 15 raw -acw -d 02E00941332211E0
```

On the V2 tag tested, block `0x38` reads as normal memory, a `WRITEBLOCK` to it is refused with error code 3 (option not supported) unless the request flags carry the option flag (`42` instead of `02`).

### V3 (Gen3)

^[Top](#top)

The UID sits in blocks `0x10` (last four bytes, reversed) and `0x11` (first four bytes, reversed).
It can be rewritten as often as needed until the tag is finalized:

```
hf 15 raw -acw -d 02211077665544
hf 15 raw -acw -d 022111332211E0
```

Finalize locks the UID for good and can't be undone. It clears the configuration
blocks and changes the block numbering: on the tag tested, data written to block
`0x38` before finalize read back at block `0x20` afterwards, a shift of `0x18`.
User data is moved, not erased. Note down what is where before finalizing:

```
hf 15 raw -acw -d 022114A52B442C
hf 15 raw -acw -d 02211569E25D00
```

> [!WARNING]
> Writing anything other than these two finalize values to blocks `0x14` and `0x15` bricks the tag.
>
> `hf 15 wipe` may brick v3 tag.

### Proxmark3 commands

^[Top](#top)

Always set a UID starting with `E0`.

```
hf 15 csetuid -u E011223344556677           # V1
hf 15 csetuid -u E011223344556677 --v2      # V2
hf 15 csetuid -u E011223344556677 --v3      # V3
hf 15 cfinalize -y                          # V3, irreversible
```

Before writing, `csetuid` checks that the tag looks like the selected kind:

* V1 reads blocks `0x38`, `0x39`, `0x3E`, `0x3F` and stops if one holds data other than `00000000` (or `69960000` in `0x3F`),
  or if a read fails other than with no answer / block not available.
  If the write or the UID check fails and the tag still shows its original UID, it writes those four blocks back to `00000000`.
* V3 stops unless blocks `0x14` and `0x15` still hold the un-finalized signature, `cfinalize` does the same.
* V2 has no check, the `0xE0` command is ignored by genuine tags.

or (ignore errors):

```
script run hf_15_magic -u E004013344556677
```

<a id="g4top"></a>

# Multi

^[Top](#top)

## UMC (gen4)

^[Top](#top)

A.k.a ultimate magic card,  most promenent feature is shadow mode (GTU) and optional password protected backdoor commands.

Can emulate MIFARE Classic, Ultralight/NTAG families, 14b UID & App Data

* [Identify](#identify-16)
* [Magic commands](#magic-commands-9)
* [Characteristics](#characteristics-12)
* [Proxmark3 commands](#proxmark3-commands-9)
* [Change ATQA / SAK](#change-atqa--sak)
* [Change ATS](#change-ats)
* [Set UID length (4, 7, 10)](#set-uid-length-4-7-10)
* [Set 14443A UID](#set-14443a-uid)
* [Set 14443B UID and ATQB](#set-14443b-uid-and-atqb)
* [(De)Activate Ultralight mode](#deactivate-ultralight-mode)
* [Select Ultralight mode](#select-ultralight-mode)
* [NTAG21X/I2C Notes](#ntag-notes)
* [Set shadow mode (GTU)](#set-shadow-mode-gtu)
* [Direct block read and write](#direct-block-read-and-write)
* [(De)Activate direct write to block 0](#deactivate-direct-write-to-block-0)
* [Change backdoor password](#change-backdoor-password)
* [Dump configuration](#dump-configuration)
* [Fast configuration](#fast-configuration)
* [Presets](#presets)
* [Version and Signature](#version-and-signature)


### Identify

^[Top](#top) ^^[Gen4](#g4top)

👉 **TODO** If the password is not default, Tag doesn't get identified correctly by latest Proxmark3 client (it might get mislabeled as MFC Gen2/CUID, Gen3/APDU or NTAG21x Modifiable, depending on configured UID/ATQA/SAK/ATS)

👉 **TODO** Using C6 command can change config due to a bug in some cards. CC should be used instead.

```
hf 14a info
[+] Magic capabilities : Gen 4 GTU
```

The card will be identified only if the password is the default one. One can identify manually such card if the password is still the default one, with the command to get the current configuration:

```
hf 14a raw -s -c -t 1000 CF00000000C6
```

If the card is an Ultimate Magic Card, it returns 30-32 bytes. If CC returns 06A0 as the last two bytes and the config is 31-bytes long, it is a v2. If it returns 32-bytes, it is the original 06A0 which has broken features.

### Magic commands

^[Top](#top) ^^[Gen4](#g4top)

There are two ways to program this card.

   1.  Use the raw commands designated by the `hf 14a` examples.

   ***OR***

   2.  Use the hf_mf_ultimatecard.lua script commands designated but the `script run hf_mf_ultimatecard` examples. This script is nof fully compartible with new version UMC.

   **NOTE**: Using this script with the 06A0 v2 is not ideal due to config mismatches. Avoid existing tools that write the full config (F0/F1 commands). You can reset the v2 to defaults with: hf 14a raw -sc -t 1000 CF00000000F000000000000002090978009102BDAC19131011121314151604001800FF0001

script run hf_mf_ultimatecard.lua -h

```
This script enables easy programming of an Ultimate Mifare Magic card
Usage
script run hf_mf_ultimatecard -h -k <passwd> -c -w <type> -u <uid> -t <type> -p <passwd> -a <pack> -s <signature> -o <otp> -v <version> -q <atqa/sak> -g <gtu> -z <ats> -m <ul-mode> -n <ul-protocol>

Arguments
    -h      this help
    -c      read magic configuration
    -u      UID (8-20 hexsymbols), set UID on tag
    -t      tag type to impersonate
                 1 = Mifare Mini S20 4-byte
                 2 = Mifare Mini S20 7-byte 15 = NTAG 210
                 3 = Mifare Mini S20 10-byte 16 = NTAG 212
                 4 = Mifare 1k S50 4-byte   17 = NTAG 213
                 5 = Mifare 1k S50 7-byte   18 = NTAG 215
                 6 = Mifare 1k S50 10-byte  19 = NTAG 216
                 7 = Mifare 4k S70 4-byte   20 = NTAG I2C 1K
                 8 = Mifare 4k S70 7-byte   21 = NTAG I2C 2K
                 9 = Mifare 4k S70 10-byte  22 = NTAG I2C 1K PLUS
            ***  10 = UL -   NOT WORKING FULLY   23 = NTAG I2C 2K PLUS
            ***  11 = UL-C - NOT WORKING FULLY   24 = NTAG 213F
                 12 = UL EV1 48b                25 = NTAG 216F
                 13 = UL EV1 128b
            ***  14 = UL Plus - NOT WORKING YET

    -p      NTAG password (8 hexsymbols),  set NTAG password on tag.
    -a      NTAG pack ( 4 hexsymbols), set NTAG pack on tag.
    -s      Signature data (64 hexsymbols), set signature data on tag.
    -o      OTP data (8 hexsymbols), set `One-Time Programmable` data on tag.
    -v      Version data (16 hexsymbols), set version data on tag.
    -q      ATQA/SAK (<2b ATQA><1b SAK> hexsymbols), set ATQA/SAK on tag.
    -g      GTU Mode (1 hexsymbol), set GTU shadow mode.
    -z      ATS (<1b length><0-16 ATS> hexsymbols), Configure ATS. Length set to 00 will disable ATS.
    -w      Wipe tag. 0 for Mifare or 1 for UL. Fills tag with zeros and put default values for type selected.
    -m      Ultralight mode (00 UL EV1, 01 NTAG, 02 UL-C, 03 UL) Set type of UL.
    -n      Ultralight protocol (00 MFC, 01 UL), switches between UL and MFC mode
    -k      Ultimate Magic Card Key (IF DIFFERENT THAN DEFAULT 00000000)

Example usage
    -- read magic tag configuration
    script run hf_mf_ultimatecard -c
    -- set uid
    script run hf_mf_ultimatecard -u 04112233445566
    -- set NTAG pwd / pack
    script run hf_mf_ultimatecard -p 11223344 -a 8080
    -- set version to NTAG213
    script run hf_mf_ultimatecard -v 0004040201000f03
    -- set ATQA/SAK to [00 44] [08]
    script run hf_mf_ultimatecard -q 004408
    -- wipe tag with a NTAG213 or Mifare 1k S50 4 byte
    script run hf_mf_ultimatecard -w 1
    -- use a non default UMC key. Only use this if the default key for the MAGIC CARD was changed.
    script run hf_mf_ultimatecard -k ffffffff -w 1
    -- Wipe tag, turn into NTAG215, set sig, version, NTAG pwd/pak, and OTP.
    script run hf_mf_ultimatecard -w 1 -t 18 -u 04112233445566 -s 112233445566778899001122334455667788990011223344556677 -p FFFFFFFF -a 8080 -o 11111111
```

Special raw commands summary:

```
CF <passwd> 32 <00-04>                           // Configure GTU shadow mode
CF <passwd> 34 <1b length><0-16b ATS>            // Configure ATS
CF <passwd> 35 <2b ATQA><1b SAK>                 // Configure ATQA/SAK (swap ATQA bytes)
CF <passwd> 68 <00-02>                           // Configure UID length
CF <passwd> 69 <00-01>                           // (De)Activate Ultralight mode
CF <passwd> 6A <00-03>                           // Select Ultralight mode
CF <passwd> 6B <1b>                              // Set Ultralight and M1 maximum read/write sectors
CF <passwd> C6                                   // Dump configuration
CF <passwd> CC                                   // Version info, returns `00 00 00 [03 A0 (old) / 06 A0 (new) ]`
CF <passwd> CD <1b block number><16b block data> // Backdoor write 16b block
CF <passwd> CE <1b block number>                 // Backdoor read 16b block
CF <passwd> CF <1b param>                        // (De)Activate direct write to block 0
CF <passwd> F0 <30b configuration data>          // Configure all params in one cmd
CF <passwd> F1 <30b configuration data>          // Configure all params in one cmd and fuse the configuration permanently
CF <passwd> FE <4b new_password>                 // change password
```

Default `<passwd>`: `00000000`

### Characteristics

^[Top](#top) ^^[Gen4](#g4top)

* UID: 4b, 7b and 10b versions
* ATQA/SAK: changeable
* BCC: computed
* ATS: changeable, can be disabled
* Card Type: changeable
* Shadow mode: GTU
* Backdoor password mode

## UMC Version/Factory Test

The CF..CC command is commonly considered to be a way of determining UMC versions. The card in circulation in recent years (2024? to present) is 06A0. It has some quirks. The older (previous?) 03A0 is assumed to have a full working featureset. The arm source points to the command being a "factory test." It also lists other possible values:
- 6666 "Card type generic"
- 02AA "Card type limited functionality"

**NOTE**: Some versions (eg, 6666) return just the version + crc (4-bytes) others (eg, 06A0) return a zero padded version + crc (7-bytes).

**NOTE**: As of October 2026 there is a new version of the 06A0 variant. This one has a 31-byte config instead of 32. It has working UL-C auth and more.

### Proxmark3 commands

^[Top](#top) ^^[Gen4](#g4top)

```
# view contents of tag memory:
hf mf gview
# Read a specific block via backdoor command:
hf mf ggetblk
# Write a specific block via backdoor command:
hf mf gsetblk
# Load dump to tag:
hf mf gload
# Save dump from tag:
hf mf gsave
```

👉 **TODO** `hf mf gview` is currently missing Ultralight memory maps

Equivalent:

```
hf 14a raw -s -c -t 1000 CF00000000CE00
hf 14a raw -s -c -t 1000 CF00000000CE01
hf 14a raw -s -c -t 1000 CF00000000CE02
...
```

👉 **TODO** In Mifare Ultralight / NTAG mode, the special writes (`hf mfu restore` option `-s`, `-e`, `-r`) do not apply. Use `script run hf_mf_ultimatecard` for UID and signature, and `hf mfu wrbl` for [PWD](#set-ntag-pwd) and [PACK](#set-ntag-pack).

### Change ATQA / SAK

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>35<2b ATQA><1b SAK>
```

* ⚠ ATQA bytes are swapped in the command
* ⚠ ATQA bytes that result in `iso14443a card select failed` (I.E.  ATQA=0040 in raw form) can be corrected with `hf 14a config --atqa force`
* ⚠ when SAK bit 6 is set (e.g. SAK=20 or 28), ATS must be turned on, otherwise the card may not be recognized by some readers!
* ⚠ never set SAK bit 3 (e.g. SAK=04), it indicates an extra cascade level is required (see `hf 14a config --cl2 skip` or `hf 14a config --cl3 skip` to recover a misconfigured card)

Example: ATQA 0044 SAK 28, default pwd

```
hf 14a raw -s -c -t 1000 CF0000000035440028
```

OR (Note the script will correct the ATQA correctly)

```
script run hf_mf_ultimatecard -q 004428
```

### Change ATS

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>34<1b length><0-16b ATS>
```

* `<length>`: ATS length byte, set to `00` to disable ATS
* ⚠ when SAK bit 6 is set (e.g. SAK=20 or 28), ATS must be turned on, otherwise the card may not be recognized by some readers!
* ATS CRC will be added automatically, don't configure it
* Max ATS length: 16 bytes (+CRC)

Example: ATS to 0606757781028002F0, default pwd

```
hf 14a raw -s -c -t 1000 CF000000003406067577810280
```

Or

```
script run hf_mf_ultimatecard -z 06067577810280`
```

### Set UID length (4, 7, 10)

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>68<1b param>
```

* `<param>`
  * `00`: 4 bytes
  * `01`: 7 bytes
  * `02`: 10 bytes

Example: set UID length to 7 bytes, default pwd

```
hf 14a raw -s -c -t 1000 CF000000006801
```

### Set 14443A UID

^[Top](#top) ^^[Gen4](#g4top)

UID is configured according to block0 with a backdoor write.  (Script commands are below the UID length examples)

Example: preparing first two blocks: (Note the UMC has to be in MFC mode and the correct UID byte length set)

```
hf 14a raw -s -c -t 1000 CF00000000CD00000102030405060708090A0B0C0D0E0F
hf 14a raw -s -c -t 1000 CF00000000CD01101112131415161718191A1B1C1D1E1F
hf 14a reader
```

MFC mode 4b UID

=> UID `00010203`

`script run hf_mf_ultimatecard -t 4 -u 00010203`

MFC mode 7b UID

=> UID `00010203040506`

`script run hf_mf_ultimatecard -t 5 -u 00010203040506`

MFC mode, 10b UID

=> UID `00010203040506070809`

`script run hf_mf_ultimatecard -t 6 -u 00010203040506070809`

Ultralight mode, 4b UID

=> UID `00010203`

Ultralight mode, 7b UID

=> UID `00010210111213`

👉 the UID is composed of first two blocks as in regular Ultralights

* Examples
  * UL-EV1 48b = `script run hf_mf_ultimatecard -t 12 -u 00010203040506`
  * UL EV1 128b = `script run hf_mf_ultimatecard -t 13 -u 00010203040506`
  * NTAG 215 = `script run hf_mf_ultimatecard -t 18 -u 00010203040506`

Ultralight mode, 10b UID
=> UID `00010203040506070809`
👉 the UID is composed only from block0

### Set 14443B UID and ATQB

^[Top](#top) ^^[Gen4](#g4top)

* UID and ATQB are configured according to block0 with a (14a) backdoor write.
* UID size is always 4 bytes.
* 14B will show up only on new cards. (Need more tests on new card. Example not work)

Example:

```
hf 14a raw -s -c -t 1000 CF00000000CD00000102030405060708090A0B0C0D0E0F
hf 14b reader
```

=> UID 00010203
=> ATQB 0405060708090A

### (De)Activate Ultralight mode

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>69<1b param>
```

* `<param>`
  * `00`: MIFARE Classic mode
  * `01`: MIFARE Ultralight/NTAG mode

Example: activate Ultralight protocol, default pwd

```
hf 14a raw -s -c -t 1000 CF000000006901
```

Or

```
script run hf_mf_ultimatecard -n 01
```

In this mode, if SAK=`00` and ATQA=`0044`, it acts as an Ultralight card

⚠ only the first four bytes of each block will be mapped in the Ultralight memory map (so the Ultralight block numbers follow backdoor R/W block numbers).

### Select Ultralight mode

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>6A<1b param>
```

* `<param>`
  * `00`: UL EV1
  * `01`: NTAG
  * `02`: UL-C
  * `03`: UL

⚠ it supposes Ultralight mode was activated (cf command `69`)

Example: set Ultralight mode to Ultralight-C, default pwd

```
hf 14a raw -s -c -t 1000 CF000000006A02
```

Or

```
script run hf_mf_ultimatecard -m 02
```

Now the card supports the 3DES UL-C authentication.

### Set Ultralight and M1 maximum read/write sectors

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>6B<1b blocks>
```

Hexadecimal, maximum sector data, default 0xFF, range 0x00-0xFF

Example: set maximum 63 blocks read/write for Mifare Classic 1K

```
hf 14a raw -s -c -t 1000 CF000000006B3F
```

### NTAG Notes

^[Top](#top) ^^[Gen4](#g4top)

**For UMC 06A0 and 6666**

Despite varying memory structures on their specs, the UMC derives things like the PWD and PACK from fixed pages. The PWD is stored at E5 which matches the NTAG216/I2C transponders while the PACK is stored at 13 like an NTAG210 or an Ultralight EV1.

**NOTE**: the 06A0 v2 sets its PW/PACK at the last two pages of the read range set by a 6B command. IE, for an NTAG216 use CF<pw>6BE6 and it will behave as you would expect a real transponder to re: writes and PW/PACK handling. It does not obfuscate them from a standard (30) read command as a legitimate transponder would.

#### Set NTAG PWD

```
hf mfu wrbl -b e5 -d <new 4-byte PWD>
```
or
```
hf 14a raw -s -c -t 1000 a2e5<new 4-byte PWD>
```
or
```
script run hf_mf_ultimatecard -p <new 4-byte PWD>
```
#### Set NTAG PACK (06A0 v1)
```
hf mfu wrbl -b 13 -d <2-byte PACK>0000
```
or
```
hf 14a -s -c -t 1000 a213<2-byte PACK>0000
```
or
```
script run hf_mf_ultimatecard -a <2-byte PACK>
```

**NOTE**: version 06A0 v2 places the password and PACK on the two pages before the UMC's max read block.

### UL EV1 Counter
INCR_CNT doesn't respond. But READ_CNT does. Counter values are stored in the first three bytes of page 0xE7.

### Set shadow mode (GTU)

^[Top](#top) ^^[Gen4](#g4top)

This description of shadow modes wroted by seller at marketpalces:

>This mode is divided into four states: off (pre-write), on (on restore), don’t care, and high-speed read and write. If you use it, please enter the pre-write mode first. At this time, write the full card data. After writing, set it to on. At this time, after writing the data, the first time you read the data just written, the next time you read It is the pre-written data. All modes support this operation. It should be noted that using any block to read and write in this mode may give wrong results.

And these conclusions were made after a number of tests with UMC (new version, configured as MFC for example):

| Mode | Buffer | Standart command (rdbl, wrbl e.t.c)     | Backdoor command (gsetblk, ggetblk, gload e.t.c.) |
| ---- | ------ | --------------------------------------- | ------------------------------------------------- |
| 2,3  | buf23  | read/write from/to buf23                | read/write from/to buf23                          |
| 0    | buf0   | read from buf0, write to buf0 and buf23 | read/write from/to buf23                          |
| 4    | -      | read from buf0, write to buf23          | read/write from/to buf23                          |

Mode 1: For new card this mode looks like a bug. Reading/writing first two block use *buf23*. Reading other blocks use invalid region of memory and all returned data looks like pseudo-random. All acl looks like invalid. All data is readable by the keys and acl wich was written in *buf0*. Any writing operations in this mode use copy of *buf0* and only it. It`s not affected any other buffers. So if you change keys or/and acl you will must use new keys to read data.

Example (not work with 06A0 v1--works with v2):
`script run hf_mf_ultimatecard -w 1 -g 00 -t 18 -u 04112233445566 -s 112233445566778899001122334455667788990011223344556677 -p FFFFFFFF -a 8080 -o 11111111 -g 01`

* -w 1 = wipe the card in Ultralight Mode
* -g 00 = turn on pre-write mode
* -t 18 = change the type of card to NTAG 215
* -u = set the uid
* -s = set the signature
* -p = set the NTAG password
* -a = set the PACK
* -o = set the OTP
* -g 01 = turn on restore mode

At this point the card is set to a unwritten NTAG 215. Now any data written to the card will only last for 1 read.  Write a popular game toy to it, read it, now it is back to the unwritten NTAG 215.

👉 Remember to disable GTU mode to get the card back to a normal state.

`script run hf_mf_ultimatecard -g 03`

```
hf 14a raw -s -c -t 1000 CF<passwd>32<1b param>
```

* `<param>`
  * `00`: pre-write, shadow data can be written
  * `01`: restore mode
    * WARNING: new UMC (06a0) cards return garbage data when using 01
  * `02`: disabled
    * WARNING: 06a0 v2 cards restore in this mode
  * `03`: disabled, high speed R/W mode for Ultralight?
  * `04`: split mode, work with new UMC. With old UMC is untested.

### Direct block read and write

^[Top](#top) ^^[Gen4](#g4top)

Using the backdoor command, one can read and write any area without MFC password, similarly to MFC Gen1 card. It should be noted that this command must be used to modify UID.

Backdoor read 16b block:

```
hf 14a raw -s -c -t 1000 CF<passwd>CE<1b block number>
```

Backdoor write 16b block:

```
hf 14a raw -s -c -t 1000 CF<passwd>CD<1b block number><16b block data>
```

Read/Write operations work on 16 bytes, no matter the Ultralight mode.

Note that only the first four bytes of each block will be mapped in the Ultralight memory map.

Example: read block0, default pwd

```
hf 14a raw -s -c -t 1000 CF00000000CE00
```

Example: write block0 with factory data, default pwd

```
hf 14a raw -s -c -t 1000 CF00000000CD00112233441C000011778185BA18000000
```

### (De)Activate direct write to block 0

^[Top](#top) ^^[Gen4](#g4top)

This command enables/disables direct writes to block 0.

```
hf 14a raw -s -c -t 1000 CF<passwd>CF<1b param>
```

* `<param>`
  * `00`: Activate direct write to block 0 (Same behaviour of Gen2 cards. Some readers may identify the card as magic)
  * `01`: Deactivate direct write to block 0 (Same behaviour of vanilla cards)
  * `02`: Default value. (Same behaviour as `00` (?))

Example: enable direct writes to block 0, default pwd

```
hf 14a raw -s -c -t 1000 CF00000000CF00
```

Example: disable direct writes to block 0, default pwd

```
hf 14a raw -s -c -t 1000 CF00000000CF01
```

### Change backdoor password

^[Top](#top) ^^[Gen4](#g4top)

All backdoor operations are protected by a password. If password is forgotten, it can't be recovered. Default password is `00000000`.

WARNING: new UMC (06A0) returns 6300 when issuing password change command. Please write the password using F0 and entering the full configuration, but with the new password.

Change password:

```
hf 14a raw -s -c -t 1000 CF <passwd> FE <4b new_password>
```

Example: change password from 00000000 to AABBCCDD

```
hf 14a raw -s -c -t 1000 CF00000000FEAABBCCDD
```

Example: change password from AABBCCDD back to 00000000

```
hf 14a raw -s -c -t 1000 CFAABBCCDDFE00000000
```

### Dump configuration

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>C6
```

Default configuration:

```
00000000000002000978009102DABC191010111213141516040008006B024F6B
                                                            ^^^^ CRC, type unknown
                                                          ^^ cf cmd cf: block0 direct write setting, factory value 0x02
                                                        ^^ cf cmd 6b: maximum read/write sectors, factory value 0x6b
                                                      ^^ cf cmd 6a: UL mode
                                                ^^^^^^ cf cmd 35: ATQA/SAK
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ cf cmd 34: ATS length & content
            ^^ cf cmd 32: GTU mode
    ^^^^^^^^ cf cmd fe: password
  ^^ cf cmd 68: UID length
^^ cf cmd 69: Ultralight protocol
```

### Fast configuration

^[Top](#top) ^^[Gen4](#g4top)

```
hf 14a raw -s -c -t 1000 CF<passwd>F0<30b configuration data>
```

cf **Dump configuration** for configuration data description.

Example: Write factory configuration, using default password

```
hf 14a raw -s -c -t 1000 CF00000000F000000000000002000978009102DABC191010111213141516040008004F6B
```

⚠ Variant with command `F1` instead of `F0` will set and fuse permanently the configuration. Backdoor R/W will still work.

### Presets

^[Top](#top) ^^[Gen4](#g4top)

Here are some presets available in the FuseTool (but with all ATS disabled)

**MIFARE Mini S20 4-byte UID**

```
hf 14a raw -s -c -t 1000 CF00000000F000000000000002000978009102DABC19101011121314151604000900
```

**MIFARE Mini S20 7-byte UID**

```
hf 14a raw -s -c -t 1000 CF00000000F000010000000002000978009102DABC19101011121314151644000900
```

**MIFARE 1k S50 4-byte UID** (this is the factory setting)

```
hf 14a raw -s -c -t 1000 CF00000000F000000000000002000978009102DABC19101011121314151604000800
```

**MIFARE 1k S50 7-byte UID**

```
hf 14a raw -s -c -t 1000 CF00000000F000010000000002000978009102DABC19101011121314151644000800
```

**MIFARE 4k S70 4-byte UID**

```
hf 14a raw -s -c -t 1000 CF00000000F000000000000002000978009102DABC19101011121314151602001800
```

**MIFARE 4k S70 7 byte UID**

```
hf 14a raw -s -c -t 1000 CF00000000F000010000000002000978009102DABC19101011121314151642001800
```

**Ultralight**

```
hf 14a raw -s -c -t 1000 CF00000000F001010000000003000978009102DABC19101011121314151644000003FB
```

**Ultralight-C**

```
hf 14a raw -s -c -t 1000 CF00000000F001010000000003000978009102DABC19101011121314151644000002FB
```

**Ultralight EV1**

```
hf 14a raw -s -c -t 1000 CF00000000F001010000000003000978009102DABC19101011121314151644000000FB
```

**NTAG21x**

```
hf 14a raw -s -c -t 1000 CF00000000F001010000000003000978009102DABC19101011121314151644000001FB
```


### Version and Signature

^[Top](#top) ^^[Gen4](#g4top)

Don't forget configure maximum read/write blocks. It's can be adjusted directly in config (see *Dump configuration*) or by command 6B:

```
hf 14a raw -s -c -t 1000 CF000000006BFB
```

Note: 0xFB = 251

Ultralight EV1 and NTAG Version info and Signature are stored respectively in blocks 250-251 and 242-249.

Example for an Ultralight EV1 128b with the signature sample from tools/recover_pk.py

```
hf 14a raw -s -c -t 1000 CF00000000F001010000000003000978009102DABC19101011121314151644000000FB
hf mfu wrbl -b 0 -d 04C12865
hf mfu wrbl -b 1 -d 5A373080
hf mfu wrbl -b 242 -d CEA2EB0B --force
hf mfu wrbl -b 243 -d 3C95D084 --force
hf mfu wrbl -b 244 -d 4A95B824 --force
hf mfu wrbl -b 245 -d A7553703 --force
hf mfu wrbl -b 246 -d B3702378 --force
hf mfu wrbl -b 247 -d 033BF098 --force
hf mfu wrbl -b 248 -d 7899DB70 --force
hf mfu wrbl -b 249 -d 151A19E7 --force
hf mfu wrbl -b 250 -d 00040301 --force
hf mfu wrbl -b 251 -d 01000E03 --force
hf mfu info
```

Example for an NTAG216 with the signature sample from tools/recover_pk.py

```
hf 14a raw -s -c -t 1000 CF00000000F001010000000003000978009102DABC19101011121314151644000001FB
hf mfu wrbl -b 0 -d 04E10C61
hf mfu wrbl -b 1 -d DA993C80
hf mfu wrbl -b 242 -d 8B76052E --force
hf mfu wrbl -b 243 -d E42F5567 --force
hf mfu wrbl -b 244 -d BEB53238 --force
hf mfu wrbl -b 245 -d B3E3F995 --force
hf mfu wrbl -b 246 -d 0707C0DC --force
hf mfu wrbl -b 247 -d C956B5C5 --force
hf mfu wrbl -b 248 -d EFCFDB70 --force
hf mfu wrbl -b 249 -d 9B2D82B3 --force
hf mfu wrbl -b 250 -d 00040402 --force
hf mfu wrbl -b 251 -d 01001303 --force
hf mfu info
```

# Other

^[Top](#top)

These are chips to clone other ICs. Usually the originals are only sold in China.

## SID

^[Top](#top)

* Magic tag for Fudan FM1208-9 chips

### Characteristics

^[Top](#top)

* ISO14443-A tag
* ATQA-SAK: `0008`-`20`
* ATS: `10 78 80 A0 02 00 9D 46 16 40 00 A3 [UID]`
* Compared to real FM1208 chip:
  * CLA byte is ignored
  * Command parsing is irregular (some replies are wrong)

### Magic commands

^[Top](#top)

**WARNING!!!** Risk of bricking tag - cause is unknown

* Below you can find a list of all INS bytes not present on real FM1208 chip, and what their output is when executed (P1, P2, Lc = 00)
  * Results may vary between chips:

```
INS | RES
0A  | 44454641554C540000002018112840000000000000000000000000000000000000000000000000000000400000000000
3B  | 00000000001C0EF90000000000000000000000000000000000000000000000002000000000C09040009002840000000000000000000000000000000000006C0FC08700EB1A9F1BA01801010019000000000000000000000000000090000000000000094B066600000000007D000000000000000000000000000000003B000000107880A002009D46164000A3CA81E15000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
3C* | 0000
3D  | 6700
7D  | Tag does not reply (if 0<Lc<=15, RES=6700)
CD  | 6A82
D5  | 9000
DD  | 6700
DE  | 6700
DF  | 9000
EE  | 6700
F0  | 6A82
FB  | 6A82

* - DO NOT EXECUTE THIS INSTRUCTION!!! After 2nd execution tag will brick (No reply to REQA/WUPA). Very likely you need to add extra data which we do not know
```

## NSCK-II

^[Top](#top)

* Magic tag for "NSC/BS-CPU"

### Characteristics

^[Top](#top)

* Programming is done via ISO14443-A (but not sure how to modulate). Original tag is working somewhere hidden from proxmark.
* ATQA-SAK: `0044`-`20`
* ATS: `05 72 F7 60 02`
* Communications encrypted(?)
  * When writing with copykey, after RATS, this communication takes place (NSC ID programmed: `5800000000`, tag UID: `1D94CE25840000`):

     ```
     >>> 54 03 8A BC DF C1 [CRC]
     <<< A2 [CRC]
     >>> 54 04 57 AA 84 DD [CRC]
     <<< A2 [CRC]
     ```

### Magic commands

^[Top](#top)

* Write NSC UID: `54 [part 1b] [data 4b enc] [CRC]`
  * Tag replies: `A2 [CRC]`
