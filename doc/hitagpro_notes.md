# lf hitag pro — HITAG PRO reader

<a id="Top"></a>

HITAG PRO transponders (NXP NCF2971/NCF2972, PCF7939P, PCF7945P, PCF7953P/V) are 125 kHz immobiliser tags with AES-128 mutual authentication.

The protocol above the RF layer was recovered from a commercial reader application. It is verified bit-exact against that application's frames. The RF layer is **not** known and is an assumption until it is checked against a real tag.

# Table of Contents
- [Commands](#commands)
- [Key byte order](#key-byte-order)
- [Design](#design)
- [What is verified offline](#what-is-verified-offline)
- [What is assumed: the RF layer](#what-is-assumed-the-rf-layer)
- [Bench-test plan](#bench-test-plan)
- [Open protocol questions](#open-protocol-questions)

## Commands
^[Top](#top)

| Command | What it does |
| --- | --- |
| `lf hitag pro selftest` | Offline, no device: AES, CRC and every reference frame, with negative cases |
| `lf hitag pro config` | Show or set the RF timing and SOF length (client session only) |
| `lf hitag pro uid` | GET_UID, plus the chip type from `UID[3] & 0xF0` |
| `lf hitag pro info` | UID plus configuration pages 0..4, decoded per segment: size, READ and WRITE access, and the bit-7 flags |
| `lf hitag pro auth -k <32 hex>` | Test a key with GET_UID + AES_AUTH; reports rc 0..3 |
| `lf hitag pro rdbl -s <seg> -b <blk> [-k]` | Read one 32-byte block (8 pages), plain or authenticated |
| `lf hitag pro rdpg -s -b -p [-k]` / `--cfg -p` | Read one page, or one configuration page |
| `lf hitag pro wrpg -s -b -p -d <8 hex> [-k]` / `--cfg` | Write one page. Configuration pages and segment 0 block 0 need `--force` |
| `lf hitag pro dump [-k] [-f]` | Read the configuration and every readable block, then save `.bin` and `.json` |
| `lf hitag pro view -f <file>` | Offline, no device: print a dump file, `.bin` or `.json` |

Every live command takes `-v`. It prints each TX frame, the raw half-bit samples, the first-edge delay and the edge periods. Keys come from `-k` or from `--kf <file>`, which holds 16 bytes or 32 hex digits. No key is built into the client; the self test uses a test key only.

The dump file layout is: UID (4 bytes), configuration pages 0..4 (20 bytes), then each segment's blocks in order, 32 bytes per block, as many blocks as the segment's size byte says. Blocks that were not read are zero.

The `.json` holds the same data, laid out like the tag memory: `Card.UID`, `Card.Key` (the key as given with `-k`, `null` for a plain dump), `config.pages.0..4`, then `segments.S.blocks.B.pages.P`. Pages of blocks that were not read are `null`. `lf hitag pro view` prints either file.

There is deliberately no command that sets access bytes or lock bits (CMD22). The core supports CMD22.

## Key byte order
^[Top](#top)

`-k` takes the 32 hex digits **as typed** in the reference tool (Edit0..Edit3). The AES key is their **byte reversal**:

```
-k 00112233445566778899AABBCCDDEEFF   ->   AES K = FF EE DD CC BB AA 99 88 77 66 55 44 33 22 11 00
```

The key is stored on the tag in segment 0, block 0, pages 1..4, written in typed order: page 1 = `00112233`, and so on.

## Design
^[Top](#top)

The code is split the way the reference tool is. That tool's base unit is a raw transceiver; its PC does everything else.

| Part | Where | Does |
| --- | --- | --- |
| Raw exchange | `armsrc/hitagpro.c`, `CMD_LF_HITAGPRO_XCHG` | Field on/off, send N bits (BPLM), sample the Manchester answer into half-bit samples, return the samples plus the raw edge periods |
| Protocol core | `client/src/hitagpro_core.c` | Descriptor table, CRC-8, frame builders, reply decoder, AES_AUTH, AES-OFB session; no device or UI code |
| Commands | `client/src/cmdlfhitagpro.c` | CLI, live transport, SOF auto-detect, timing config, self test |

Why split it this way:
- AES (mbedtls), the session state and all the framing stay on the host, where they are tested offline.
- The device does only the part that cannot be done remotely: timing.
- The field stays on between client calls, so a multi-step authentication survives USB round trips. The reference tool also makes a PC round trip per frame, so the tag tolerates gaps between frames.

The device returns half-bit samples, and sample 0 is the first half of the tag's first SOF bit. The client re-frames them into the reference tool's 20-byte raw format: one idle half-bit, five SOF `1` bits, then the data. It then runs the reference decoder (sync search, 0xAA header, Manchester pairs). So the decoder that runs live is the same one that is checked against the reference RX vectors.

The trace (`lf hitag list`) records the TX frames and the RX bits, SOF included, taken as the first half-bit of each pair.

## What is verified offline
^[Top](#top)

| Check | Where | Result |
| --- | --- | --- |
| AES-128 FIPS-197 C.1, plus a perturbed key | `lf hitag pro selftest` | pass |
| CRC-8 (poly 0x07) check value 0xF4 on "123456789", plus a perturbed input; chained CRC over `0011` + UID = 0xAD | selftest | pass |
| All 13 reference TX frames bit-exact, device text NN field included: GET_UID, SELECT(0xFF), READ, SELECT(4), CMD17, READ, WRITE, CMD22, the three AES_AUTH steps, session CMD17 and session READ | selftest | pass |
| Reference RX raw replies decoded; session READ decrypts to `00112233`; reader nonce, P, C and the first keystream block equal the reference | selftest | pass |
| Negative cases: perturbed UID, one broken half-bit in the READ reply (exactly that check fails), wrong key (rc 3), perturbed keystream, header 0xAB | selftest | pass |

## What is assumed: the RF layer
^[Top](#top)

The reference application never sees modulation or timing. The evidence points to a HITAG2-family physical layer:
- Its descriptor table also holds 5- and 10-bit HITAG2-style frame sizes.
- The 0xAA reply header it checks equals an idle half-bit followed by five Manchester `1` bits, which is the HITAG2 SOF.

All values below are therefore **assumptions**, and all can be changed with `lf hitag pro config`.

| Parameter | `config` flag | Default (T0 = 8 µs) | Source of the default |
| --- | --- | --- | --- |
| Reader field gap | `--tlow` | 8 | HITAG2 4..10 |
| BPLM `0` bit | `--t0` | 20 | HITAG2 18..22 |
| BPLM `1` bit | `--t1` | 28 | HITAG2 26..32 |
| Field on after the EOF gap | `--tstop` | 36 | HITAG2 > 36 |
| Tag half-bit (data rate) | `--hb` | 16 (4 kbit/s Manchester) | HITAG2 / HITAG S MC4K |
| Field off before power-up | `--treset` | 50 ms | `lf hitag` reader |
| Field on to first command | `--tpow` | 371 | HITAG2 power-up 313 + 232/4 |
| Quiet before each command | `--twtx` | 180 | HITAG2 2 × T_wait2 |
| EOF to start of sampling | `--twrx` | 140 | below HITAG2 T_wresp 199, so the SOF is not cut |
| First-edge timeout | `--trxto` | 1000 | generous, leaves time for on-tag AES |
| Tag SOF length | `--sof` | 0 = auto | GET_UID tries 5, 4, 6, 3, 7, 2, 8, 1 and keeps the one with a valid CRC |

Other assumptions:
- Bits go on air MSB first, first byte first.
- Manchester `10` = 1, as in the reference decoder.
- Field-off resets the tag and ends the session.
- The tag tolerates USB-latency gaps between frames.

## Bench-test plan
^[Top](#top)

1. **Offline first.** Run `lf hitag pro selftest`.
2. **Identify the family.** Run `lf search`, `lf hitag info` and `lf hitag hts rdbl -p 0`. These show whether the tag answers HITAG2 or HITAG S commands at all.
3. **First contact.** Run `lf hitag pro uid -v`.
   - No samples at all: the tag did not see the command, or answered outside the window.
     - Sweep `--twrx` from 0 to 300 and raise `--trxto`.
     - Then sweep `--t0` / `--t1` (for example 18/26, 22/30, 24/32) and `--tlow` (4..10).
   - Samples, but no decode: read the edge periods. They cluster around `hb` and `2*hb`. If they sit near 8/16 or 32/64 instead, set `--hb 8` or `--hb 32`.
   - CRC fails at every SOF: check the polarity of the samples. Each pair must be `10` or `01`.
4. **Sniff for ground truth.** This is the best route. Put a second Proxmark next to the reference reader and tag and run `lf hitag sniff` (or `lf sniff` + `data plot`). Measure:
   - the reader gap and the `0`/`1` bit lengths;
   - the delay from the reader EOF to the first tag edge;
   - the tag's half-bit period and the SOF length.

   Set those with `lf hitag pro config`. `lf hitag list` shows what our own reader sent and received.
5. **Plain reads.** With GET_UID decoding, run `lf hitag pro info`. Then read a Plain segment with `lf hitag pro rdbl`.
6. **Authentication.** With a known key, run `lf hitag pro auth -k ...`. Note which rc a wrong key gives (2 or 3): that answers open question 3. Then try `rdbl -k` on a Ciphered segment.
7. **Writes, last.** Write only to a scratch page in a segment whose WRITE mode is Plain, for example `wrpg -s 4 ...`. Leave configuration and key pages alone until reads and auth are solid.

Record every working parameter set, and the tag type, so the defaults can be fixed later.

## Open protocol questions
^[Top](#top)

These are unknown from the reference tool and need a real tag:
- The RF layer: all of the table above.
- Whether a wrong key gives rc 2 or rc 3.
- Whether the tag advances its keystream after an encrypted WRITE. The reference reader does not advance it. C2Pwn/hitag3 does: its bulk write sends eight WRITEs in one session. This client follows C2Pwn, and `wrpg -k` still authenticates fresh for each write.
- The meaning of the SELECT and CMD17 reply bytes, of configuration page 4, and of the bit-7 flags (PWS / PWM).
- Whether READ mode "Ciphered" requires a session or only allows one.
