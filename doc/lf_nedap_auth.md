# Nedap identifiers

`lf nedap reader` decodes public identities. `clone` and `sim` generate them.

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
`37 13 00 71 40 00 00`.
For `clone` and `sim`, the default subtype is 5 and the default length is 64 bits;
`--cc` and `--id` are required. `--long` selects 128 bits. Clone targets T55x7
by default, with `--q5` and `--em` selecting the corresponding alternatives.
