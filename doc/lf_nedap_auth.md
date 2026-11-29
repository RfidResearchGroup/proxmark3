# Nedap identifiers and XS reader

`lf nedap reader` decodes public identities. `clone` and `sim` generate them.
On Proxmark3 (AT91), `auth` performs identity acquisition, DES calculation, transmission,
response decoding and verification on ARM. `--count` repeats the exchange
while keeping the field on. XS options depend on the card.

## Public identity

The identity is 64 or 128 bits, transmitted MSB first in inverted biphase RF/64.
The first block contains the subtype, customer code, encoded decimal ID,
CRC16-XMODEM and even parity. The second block repeats the ID in BCD.

| Subtypes | Decimal ID | Customer code |
| --- | --- | --- |
| 8..11 | 0..999999, six digits | 0..255, eight bits |
| Others | 0..99999, five digits | 0..4095, twelve bits |

The symbol table is `{8,2,1,12,4,5,10,13,0,9}`. For the first decimal digit,
the symbol index is `(digit + (customerCode & 7) + 7) % 10`. Each later index
is `(previous_index + 1 + digit) % 10`. In the six-digit format, the first
symbol occupies the middle nibble of the apparent twelve-bit customer field;
the outer nibbles hold the eight-bit customer code.

The extension comprises seven groups of a zero separator and eight data bits,
then one even-parity bit. The first three payload bytes hold BCD digit pairs,
least significant pair first. They are followed by `71 40` and two fields whose
meaning is unknown. The generators set those last two fields to `00 00`.

The example `--st 1 --cc 101 --id 1337 --long` produces
`FF820CA28920E3711B84C00712000001`, with extension payload
`37 13 00 71 40 00 00`. Generating an identity does not generate XS responses.
For `clone` and `sim`, the default subtype is 5 and the default length is 64 bits;
`--cc` and `--id` are required. `--long` selects 128 bits. Clone targets T55x7
by default, with `--q5` and `--em` selecting the corresponding alternatives.

## Reader

```text
lf nedap reader -v
lf nedap reader -@
```

The Proxmark3 path progressively decodes and validates the full identity without
downloading ADC samples. Header, CRC and parity protect the first block;
separators and parity protect the extension. A repeated first header identifies
the short format. PM5 uses the generic LF acquisition path.
`-v` displays acquisition timing; `-@` reads continuously until Enter.
The client updates DemodBuffer and clears the previous graph.

## Authentication inputs

Supply `--km` (`--key` or `-k`), or both `--kchall` and `--kresp`.
These two key modes are mutually exclusive. Km accepts eight or sixteen bytes;
eight bytes mean `Km1=Km2`, while sixteen mean `Km=Km1||Km2`.
Each card key is eight bytes. No key is implicit; an explicit zero key is valid.

```text
lf nedap auth --km FF9004082B55EAD5 -vv
lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 -vv
lf nedap auth --kchall 43819115405FF2CB --kresp 495641045F42C54B --rnd 0123456789ABCDEF -vv
lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --chall 391533ABCE108109 --capture
```

With keys, the client generates RandR using its cryptographic RNG unless
`--rnd` supplies eight bytes. `--chall` supplies the eight-byte challenge
directly instead; RandR is then recovered using Kchall. The two options exclude
each other. All key, RandR and challenge arguments are hexadecimal.

Without keys, `--chall` is required. It transmits those bytes and reports a
framed response without a DES calculation or cryptographic verification:

```text
lf nedap auth --chall 391533ABCE108109 --ctrl 0 -vv
```

`--rnd` requires a key. Without a key or challenge, the command prints an error
and help, without starting the exchange. `--ctrl` accepts 0..15, default 0.
It sets the high response-plaintext nibble and the prefix byte `ctrl << 2`;
it does not change the derived keys or the challenge for a fixed RandR.

## DES calculation

`DES_ENC(key, data)` and `DES_DEC(key, data)` operate on one eight-byte block;
the first argument is the DES key, the second the input block. `^` denotes XOR.
IdCard is the first eight RF identity bytes, including their framing bits.

```text
Km = Km1 || Km2
Kd = IdCard ^ Km1 ^ Km2
Kchall = DES_ENC(Kd, Km1)
Kresp  = DES_ENC(Kd, Km2)

Chall = DES_ENC(Kchall, RandR)
P = RandR ^ IdCard
P[0] = (P[0] & 0x0f) | (ctrl << 4)
ExpectedResp = DES_ENC(Kresp, P)
```

With an explicit challenge, `RandR = DES_DEC(Kchall, Chall)`. Supplied card keys
skip the Kd derivation. The card response is compared directly with ExpectedResp.
These are DES operations, not a standard 3DES EDE sequence. DES ignores the
parity bits of its key argument, so parity-equivalent Kchall/Kresp values give
the same session results. Km1 and Km2 also supply the plaintext blocks used in
derivation: changing their parity bits can change the derived card keys.
A matching response alone does not establish mutual authentication.

Example values for the identity above and `Km = 0123456789ABCDEF23456789ABCDEF01`:

```text
IdCard       = FF820CA28920E371
Kchall       = 43819115405FF2CB
Kresp        = 495641045F42C54B
RandR        = 0123456789ABCDEF
Chall        = 391533ABCE108109
ExpectedResp = 1661D5574B9D1CFD     (ctrl = 0)
```

The second example challenge, `B78DB894979CE7AA`, uses
`RandR = FEDCBA9876543210` with the same identity and key. These are illustrative
values, not universal card keys; the calculation does not imply XS support for
every identity subtype.

## Output and capture

`auth` prints the acquired identity and its decoded number, subtype and customer
code, including the second block when present. It reuses the received bytes.
With keys it prints RandR, Chall, ExpectedResp and Resp, then `Response verified`
or `Response mismatch`. Without keys it prints Chall and Resp, then
`Response received`; keys and expected values are omitted.

`-v` adds supplied and derived keys, intermediate values and timing. With card
keys, Km and Kd are omitted. `-vv` also shows logical bits, MSB first:
identity `<<`, its hex and decoded fields, then completed TX `>>`, RX `<<`,
and response hex. TX/RX strings represent encoded payloads, not ADC samples.
Only complete response frames are printed as RX bits.

```text
lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --capture -vv
data save -f nedap-auth
data plot
```

`--capture` downloads up to 8192 ADC samples from the final attempted exchange
if reception began, including a partial or unsuccessful reception. No capture
is downloaded if that exchange stopped before RX. At 125 kHz, 8192 samples are
65.536 ms. Reception stops earlier on a complete frame.

## RF sequence and timing

`RF/n` means n carrier cycles per bit. The carrier is 125 kHz: one cycle and
one ADC sample are nominally 8 microseconds. The field remains on throughout
the exchange, without an intermediate USB round trip.

| Stage | Encoding / duration |
| --- | --- |
| Identity | Inverted biphase RF/64; 64 or 128 bits |
| 9A | NRZ RF/128; eight bits, 1024 cycles (8.192 ms) |
| Full field | 1424 cycles (11.392 ms) |
| `prefix \|\| Chall` | Manchester RF/32; 72 bits, 2304 cycles (18.432 ms) |
| Response | Inverted biphase RF/32; `32+ zeros \| 1 \| 64 data bits \| 0000` |

The prefix is `00cccc00`, where cccc is ctrl. The gap is fixed; transmission
does not wait for an acknowledgement or a full-field detector.

`--delay` selects 0..32768 carrier cycles after the decoded identity boundary,
default 3784 (30.272 ms). That boundary is bit 128 by default, or bit 64 with
`--id64`. Derivation and TX preparation start after the first block while
acquisition continues. The short option does not acquire or decode IDext:

```text
lf nedap auth --km 00112233445566770011223344556677 --id64 -vv
lf nedap auth --kchall 43819115405FF2CB --kresp 495641045F42C54B --id64 -v
lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --rnd 0123456789ABCDEF --delay 3784 -vv
lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --delay 11976 -v
```

9A is scheduled at `ID boundary + delay`; Manchester data follows another
`1024 + 1424` cycles. The first NRZ bit is full field for 128 cycles.
`id_end_samples` is the decoder midpoint plus half a bit. `tx_samples` uses
the same DMA origin and is read before SSC setup. These are software positions,
not antenna-edge timestamps. Preparation can make a requested delay late;
verbose output reports the elapsed delay and lateness. `--id64` changes the
selected boundary by 4096 cycles (32.768 ms), not the cryptographic operation.
SSC start phase is 45 ticks at 8 MHz (5.625 microseconds), not carrier cycles.
Two final full-field DMA words precede the switch back to RX.

## Multiple exchanges

`auth --count N` performs 1..32 exchanges; the default is 1. Identity acquisition
and key derivation occur once. The first exchange sends 9A, its fixed gap and
`prefix || Chall`. Each later exchange sends only `prefix || Chall`, scheduled
388 carrier cycles (3.104 ms) after the preceding response trailer ends.
The field remains on throughout, without another identity acquisition.

```text
lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --count 20
lf nedap auth --kchall 43819115405FF2CB --kresp 495641045F42C54B --count 3 -vv
lf nedap auth --chall 391533ABCE108109 --count 3 --ctrl 0 --capture -vv
```

With keys and no explicit input, the client generates a separate random RandR
for every exchange before sending the request. An explicit `--rnd` or `--chall`
is repeated unchanged. `--ctrl` applies to every exchange. Each response is
verified independently when keys are supplied; a mismatch is reported while
the remaining exchanges continue. An incomplete RF response, timeout or abort
stops the sequence. The overall command fails if any exchange fails.

ARM stores the results and sends them after the sequence ends. The client prints
the identity once, then the challenge and response for each exchange. With `-vv`,
only the first TX includes 9A and its gap. `--capture` retrieves the final
exchange's RX window if reception began. The limit of 32 keeps the request
and result storage bounded.

The reader request has no payload and returns 25 bytes. AUTH uses a 277-byte
request and one 113-byte result per attempted exchange; incompatible lengths
are rejected. Results include one-based exchange indices and their total count.
A failure before the first exchange returns one result with zero indices.
PM5 does not implement this ARM AUTH path. Authentication sends no card-memory
write command. Command availability and response framing are independent of
whether a supplied key is correct.
