//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// Standalone, human-readable copy of the kernel embedded in hardnested_opencl.c.
// Crypto1 filter network + feedback, from hardnested_bf_core.c. Keep in sync.
#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))
#define F20A1(s) f20a((s)[47-9],(s)[47-11],(s)[47-13],(s)[47-15])
#define F20B1(s) f20b((s)[47-17],(s)[47-19],(s)[47-21],(s)[47-23])
#define F20B2(s) f20b((s)[47-25],(s)[47-27],(s)[47-29],(s)[47-31])
#define F20A2(s) f20a((s)[47-33],(s)[47-35],(s)[47-37],(s)[47-39])
#define F20B3(s) f20b((s)[47-41],(s)[47-43],(s)[47-45],(s)[47-47])
#define HN_FB(s) ((s)[47-0]^(s)[47-5]^(s)[47-9]^(s)[47-10]^(s)[47-12]^(s)[47-14]^(s)[47-15]^(s)[47-17]^(s)[47-19]^(s)[47-24]^(s)[47-25]^(s)[47-27]^(s)[47-29]^(s)[47-35]^(s)[47-39]^(s)[47-41]^(s)[47-42]^(s)[47-43])

// odd_states[oi] : raw odd half-state selected by the work-item's odd index.
// even[k*ng+g] : bit k of the even half-state, 32 states packed per group g.
// enc_nonce[t*24 + i] / enc_par[t*4 + i] : broadcast nonce/parity bits (0 or ~0).
__kernel void hn_crack_backend(__global const uint *odd_states, __global const uint *even, uint ng,
                               uint num_nonces, uint early,
                               __constant uint *enc_nonce, __constant uint *enc_par,
                               __global uint *results) {
    uint gid = get_global_id(0);
    uint oi = gid / ng;                           // odd state within this batch
    uint g  = gid % ng;                           // block of 32 packed even states
    uint o  = odd_states[oi];
    uint A[72];
    for (int k = 0; k < 24; k++) {
        A[24 + 2 * k]     = ((o >> k) & 1) ? ~0U : 0U; // odd bits, broadcast to 32 lanes
        A[24 + 2 * k + 1] = even[(ulong)k * ng + g];   // even bits at odd state indices
    }
    uint RES = ~0U;
    for (uint t = 0; t < num_nonces; t++) {
        __constant uint *nonce = enc_nonce + (ulong)t * 24;
        __constant uint *epar  = enc_par   + (ulong)t * 4;
        uint c2[24], c3[24];
        uint fb = HN_FB(A + 24);
        c2[0] = F20B2(A + 24);
        c3[0] = F20B3(A + 24);
        uint ks = f20c(F20A1(A + 24), F20B1(A + 24), c2[0], F20A2(A + 24), c3[0]);
        uint par = 0U;
        int wb = 24, pidx = 1;
#pragma unroll
        for (int ks_idx = 23; ks_idx >= 0; --ks_idx) {
            int st = 24 - ks_idx;
            uint dec = nonce[ks_idx] ^ ks;
            par ^= dec;
            wb--;
            A[wb] = fb ^ dec;
            uint a1 = F20A1(A + wb), a2 = F20A2(A + wb), b3 = F20B3(A + wb), b1, b2;
            if (ks_idx > 16)      { b1 = F20B1(A + wb); b2 = F20B2(A + wb); c2[st] = b2; c3[st] = b3; }
            else if (ks_idx > 8)  { b1 = c2[st - 8];    b2 = F20B2(A + wb); c2[st] = b2; }
            else if (ks_idx > 0)  { b1 = c2[st - 8];    b2 = c3[st - 16]; }
            else                  { b1 = F20B1(A + wb); b2 = F20B2(A + wb); }
            ks = f20c(a1, b1, b2, a2, b3);
            if ((ks_idx & 7) == 0) {
                uint dec_par = epar[pidx++] ^ ks;
                RES &= ~(par ^ dec_par);
                par = 0U;
            }
            if (ks_idx != 0) fb = HN_FB(A + wb);
        }
        if (early && RES == 0U) break;
    }
    results[gid] = RES;
}
