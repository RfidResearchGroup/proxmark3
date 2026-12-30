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
// GPU/OpenCL backend for the hardnested bitsliced brute force. See
// hardnested_opencl.h. The embedded kernel below is the single source of truth
// and is bit-for-bit equivalent to the CPU crack_states_bitsliced() (validated
// in tools/hardnested_opencl_poc).

#include "hardnested_opencl.h"
#include <stdlib.h>
#include <string.h>

#ifndef HARDNESTED_OPENCL

bool hardnested_opencl_available(void) { return false; }
void hardnested_set_opencl(bool on) { (void)on; }
bool hardnested_opencl_enabled(void) { return false; }
const char *hardnested_opencl_unavailable_reason(void) { return "client built without HARDNESTED_OPENCL"; }

uint64_t crack_states_bitsliced_opencl(uint32_t cuid, const uint8_t *best_first_bytes, statelist_t *p,
                                       uint32_t *keys_found, uint64_t *num_keys_tested,
                                       uint32_t nonces_to_bruteforce, const uint32_t *bf_test_nonce,
                                       const uint8_t *bf_test_nonce_par, noncelist_t *nonces) {
    (void)cuid; (void)best_first_bytes; (void)p; (void)keys_found; (void)num_keys_tested;
    (void)nonces_to_bruteforce; (void)bf_test_nonce; (void)bf_test_nonce_par; (void)nonces;
    return (uint64_t) - 1;
}

#else // HARDNESTED_OPENCL

#include <stdio.h>
#include <ctype.h>
#include "crapto1/crapto1.h"    // struct Crypto1State, lfsr_rollback_byte, crypto1_get_lfsr

#define CL_TARGET_OPENCL_VERSION 120
#include <CL/cl.h>
#include <pthread.h>

#define EVEN_STATE 0           // matches odd_even_t in hardnested_bf_core.c
#define ODD_STATE 1
#define LANES 32               // even states packed per work-item (32-bit lanes)
#define KEYSTREAM_SIZE 24
#define MAX_NONCES 256

static const char *kernel_src =
    "// Crypto1 filter network + feedback, from hardnested_bf_core.c. Keep in sync.\n"
    "#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))\n"
    "#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))\n"
    "#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))\n"
    "#define F20A1(s) f20a((s)[47-9],(s)[47-11],(s)[47-13],(s)[47-15])\n"
    "#define F20B1(s) f20b((s)[47-17],(s)[47-19],(s)[47-21],(s)[47-23])\n"
    "#define F20B2(s) f20b((s)[47-25],(s)[47-27],(s)[47-29],(s)[47-31])\n"
    "#define F20A2(s) f20a((s)[47-33],(s)[47-35],(s)[47-37],(s)[47-39])\n"
    "#define F20B3(s) f20b((s)[47-41],(s)[47-43],(s)[47-45],(s)[47-47])\n"
    "#define HN_FB(s) ((s)[47-0]^(s)[47-5]^(s)[47-9]^(s)[47-10]^(s)[47-12]^(s)[47-14]^(s)[47-15]^(s)[47-17]^(s)[47-19]^(s)[47-24]^(s)[47-25]^(s)[47-27]^(s)[47-29]^(s)[47-35]^(s)[47-39]^(s)[47-41]^(s)[47-42]^(s)[47-43])\n"
    "\n"
    "// odd_states[oi] : raw odd half-state selected by the work-item's odd index.\n"
    "// even[k*ng+g] : bit k of the even half-state, 32 states packed per group g.\n"
    "// enc_nonce[t*24 + i] / enc_par[t*4 + i] : broadcast nonce/parity bits (0 or ~0).\n"
    "__kernel void hn_crack_backend(__global const uint *odd_states, __global const uint *even, uint ng,\n"
    "                               uint num_nonces, uint early,\n"
    "                               __constant uint *enc_nonce, __constant uint *enc_par,\n"
    "                               __global uint *results) {\n"
    "    uint gid = get_global_id(0);\n"
    "    uint oi = gid / ng;                           // odd state within this batch\n"
    "    uint g  = gid % ng;                           // block of 32 packed even states\n"
    "    uint o  = odd_states[oi];\n"
    "    uint A[72];\n"
    "    for (int k = 0; k < 24; k++) {\n"
    "        A[24 + 2 * k]     = ((o >> k) & 1) ? ~0U : 0U; // odd bits, broadcast to 32 lanes\n"
    "        A[24 + 2 * k + 1] = even[(ulong)k * ng + g];   // even bits at odd state indices\n"
    "    }\n"
    "    uint RES = ~0U;\n"
    "    for (uint t = 0; t < num_nonces; t++) {\n"
    "        __constant uint *nonce = enc_nonce + (ulong)t * 24;\n"
    "        __constant uint *epar  = enc_par   + (ulong)t * 4;\n"
    "        uint c2[24], c3[24];\n"
    "        uint fb = HN_FB(A + 24);\n"
    "        c2[0] = F20B2(A + 24);\n"
    "        c3[0] = F20B3(A + 24);\n"
    "        uint ks = f20c(F20A1(A + 24), F20B1(A + 24), c2[0], F20A2(A + 24), c3[0]);\n"
    "        uint par = 0U;\n"
    "        int wb = 24, pidx = 1;\n"
    "#pragma unroll\n"
    "        for (int ks_idx = 23; ks_idx >= 0; --ks_idx) {\n"
    "            int st = 24 - ks_idx;\n"
    "            uint dec = nonce[ks_idx] ^ ks;\n"
    "            par ^= dec;\n"
    "            wb--;\n"
    "            A[wb] = fb ^ dec;\n"
    "            uint a1 = F20A1(A + wb), a2 = F20A2(A + wb), b3 = F20B3(A + wb), b1, b2;\n"
    "            if (ks_idx > 16)      { b1 = F20B1(A + wb); b2 = F20B2(A + wb); c2[st] = b2; c3[st] = b3; }\n"
    "            else if (ks_idx > 8)  { b1 = c2[st - 8];    b2 = F20B2(A + wb); c2[st] = b2; }\n"
    "            else if (ks_idx > 0)  { b1 = c2[st - 8];    b2 = c3[st - 16]; }\n"
    "            else                  { b1 = F20B1(A + wb); b2 = F20B2(A + wb); }\n"
    "            ks = f20c(a1, b1, b2, a2, b3);\n"
    "            if ((ks_idx & 7) == 0) {\n"
    "                uint dec_par = epar[pidx++] ^ ks;\n"
    "                RES &= ~(par ^ dec_par);\n"
    "                par = 0U;\n"
    "            }\n"
    "            if (ks_idx != 0) fb = HN_FB(A + wb);\n"
    "        }\n"
    "        if (early && RES == 0U) break;\n"
    "    }\n"
    "    results[gid] = RES;\n"
    "}\n"
    "\n";

static bool ocl_init_done = false;
static bool ocl_ok = false;
static bool opencl_requested = false;
static bool device_is_integrated = false;                     // iGPU: smaller launches
static char device_name[256] = {0};
static const char *ocl_unavailable_reason = NULL;
static pthread_mutex_t ocl_lock = PTHREAD_MUTEX_INITIALIZER;   // one GPU, serialize bucket threads

void hardnested_set_opencl(bool on) { opencl_requested = on; }
bool hardnested_opencl_enabled(void) { return opencl_requested && hardnested_opencl_available(); }
const char *hardnested_opencl_unavailable_reason(void) { return ocl_unavailable_reason; }
static cl_context ctx;
static cl_command_queue queue;
static cl_program program;
static cl_kernel kernel;

static uint32_t bswap32_(uint32_t x) {
    return (x >> 24) | ((x >> 8) & 0xff00u) | ((x << 8) & 0xff0000u) | (x << 24);
}

// Best-effort integrated-GPU test. CL_DEVICE_HOST_UNIFIED_MEMORY is unreliable
// (rusticl reports "No" for AMD APUs), so also match common integrated-GPU name
// markers. Errs toward "integrated" when a name looks shared, since the cost of a
// false positive (refuse, overridable) is lower than freezing the user's display.
static bool device_name_is_integrated(const char *name) {
    char low[256];
    size_t i = 0;
    for (; name[i] != '\0' && i < sizeof(low) - 1; i++) low[i] = (char)tolower((unsigned char)name[i]);
    low[i] = '\0';
    static const char *markers[] = {
        "rembrandt", "phoenix", "raphael", "cezanne", "renoir", "picasso", "raven",
        "lucienne", "barcelo", "mendocino", "strix", "hawk",        // AMD APU codenames
        "radeon graphics", "680m", "780m", "760m", "740m", "660m",  // AMD mobile iGPU
        "uhd graphics", "iris", "hd graphics",                      // Intel iGPU
    };
    for (size_t k = 0; k < sizeof(markers) / sizeof(markers[0]); k++)
        if (strstr(low, markers[k]) != NULL) return true;
    return false;
}

// Pick a device: prefer a discrete GPU. An integrated GPU is refused by default
// (roughly CPU parity here, and a heavy kernel can freeze the display it drives);
// set HARDNESTED_OPENCL_ALLOW_IGPU to use one anyway. Builds the kernel. Runs once.
static void ocl_init(void) {
    ocl_init_done = true;
    cl_uint nplat = 0;
    if (clGetPlatformIDs(0, NULL, &nplat) != CL_SUCCESS || nplat == 0) {
        ocl_unavailable_reason = "no OpenCL platform found";
        return;
    }
    cl_platform_id *plats = calloc(nplat, sizeof(cl_platform_id));
    clGetPlatformIDs(nplat, plats, NULL);

    // Prefer a discrete GPU (CL_DEVICE_HOST_UNIFIED_MEMORY == CL_FALSE); keep an
    // integrated one only as a fallback candidate.
    cl_device_id discrete = NULL, integrated = NULL;
    for (cl_uint i = 0; i < nplat && discrete == NULL; i++) {
        cl_uint nd = 0;
        if (clGetDeviceIDs(plats[i], CL_DEVICE_TYPE_GPU, 0, NULL, &nd) != CL_SUCCESS || nd == 0)
            continue;
        cl_device_id *ds = calloc(nd, sizeof(cl_device_id));
        clGetDeviceIDs(plats[i], CL_DEVICE_TYPE_GPU, nd, ds, NULL);
        for (cl_uint j = 0; j < nd; j++) {
            char nm[256] = {0};
            clGetDeviceInfo(ds[j], CL_DEVICE_NAME, sizeof(nm) - 1, nm, NULL);
            cl_bool unified = CL_FALSE;
            clGetDeviceInfo(ds[j], CL_DEVICE_HOST_UNIFIED_MEMORY, sizeof(unified), &unified, NULL);
            bool integ = (unified == CL_TRUE) || device_name_is_integrated(nm);
            if (!integ) {
                discrete = ds[j];
                break;
            }
            if (integrated == NULL) integrated = ds[j];
        }
        free(ds);
    }
    free(plats);

    cl_device_id dev = discrete;
    if (dev == NULL && integrated != NULL) {
        if (getenv("HARDNESTED_OPENCL_ALLOW_IGPU") != NULL) {
            dev = integrated;
            device_is_integrated = true;
        } else {
            ocl_unavailable_reason =
                "only an integrated GPU was found; refusing by default (roughly CPU "
                "parity, and a heavy kernel can freeze the display). Set "
                "HARDNESTED_OPENCL_ALLOW_IGPU=1 to use it anyway.";
            return;
        }
    }
    if (dev == NULL) {
        ocl_unavailable_reason = "no OpenCL GPU device found";
        return;
    }
    clGetDeviceInfo(dev, CL_DEVICE_NAME, sizeof(device_name) - 1, device_name, NULL);

    cl_int e;
    ctx = clCreateContext(NULL, 1, &dev, NULL, NULL, &e);
    if (e != CL_SUCCESS) { ocl_unavailable_reason = "clCreateContext failed"; return; }
    queue = clCreateCommandQueue(ctx, dev, 0, &e);
    if (e != CL_SUCCESS) { ocl_unavailable_reason = "clCreateCommandQueue failed"; return; }
    program = clCreateProgramWithSource(ctx, 1, &kernel_src, NULL, &e);
    if (e != CL_SUCCESS) { ocl_unavailable_reason = "clCreateProgramWithSource failed"; return; }
    if (clBuildProgram(program, 1, &dev, "", NULL, NULL) != CL_SUCCESS) {
        size_t n = 0;
        clGetProgramBuildInfo(program, dev, CL_PROGRAM_BUILD_LOG, 0, NULL, &n);
        char *log = malloc(n + 1);
        if (log != NULL) {
            clGetProgramBuildInfo(program, dev, CL_PROGRAM_BUILD_LOG, n, log, NULL);
            log[n] = 0;
            fprintf(stderr, "hardnested OpenCL build failed:\n%s\n", log);
            free(log);
        }
        ocl_unavailable_reason = "OpenCL kernel build failed";
        return;
    }
    kernel = clCreateKernel(program, "hn_crack_backend", &e);
    if (e != CL_SUCCESS) { ocl_unavailable_reason = "clCreateKernel failed"; return; }
    ocl_ok = true;
}

bool hardnested_opencl_available(void) {
    if (!ocl_init_done) ocl_init();
    return ocl_ok;
}

uint64_t crack_states_bitsliced_opencl(uint32_t cuid, const uint8_t *best_first_bytes, statelist_t *p,
                                       uint32_t *keys_found, uint64_t *num_keys_tested,
                                       uint32_t nonces_to_bruteforce, const uint32_t *bf_test_nonce,
                                       const uint8_t *bf_test_nonce_par, noncelist_t *nonces) {
    if (!hardnested_opencl_available()) return HN_OPENCL_ERR;
    if (nonces_to_bruteforce > MAX_NONCES) nonces_to_bruteforce = MAX_NONCES;

    const uint32_t len_even = p->len[EVEN_STATE];
    const uint32_t len_odd  = p->len[ODD_STATE];
    if (len_even == 0 || len_odd == 0) return (uint64_t) - 1;   // empty bucket, no key (not an error)
    const uint32_t ng = (len_even + LANES - 1) / LANES;         // work-items per odd state

    // All resources NULL/sentinel so the single cleanup path is safe from any
    // early exit. On any OpenCL/allocation failure we return HN_OPENCL_ERR and
    // the caller re-runs this bucket on the CPU, so a failure is never read as
    // "no key".
    uint64_t key = (uint64_t) - 1;
    bool error = false;
    uint32_t *enc_nonce = NULL, *enc_par = NULL, *even_packed = NULL, *results = NULL;
    cl_mem b_even = NULL, b_no = NULL, b_pa = NULL, b_odd = NULL, b_rs = NULL;
    cl_int e;

    pthread_mutex_lock(&ocl_lock);

    enc_nonce   = calloc((size_t)nonces_to_bruteforce * KEYSTREAM_SIZE, sizeof(uint32_t));
    enc_par     = calloc((size_t)nonces_to_bruteforce * 4, sizeof(uint32_t));
    even_packed = calloc((size_t)ng * KEYSTREAM_SIZE, sizeof(uint32_t));
    if (enc_nonce == NULL || enc_par == NULL || even_packed == NULL) {
        error = true;
        goto done;
    }

    // broadcast nonce + parity bits, matching bitslice_test_nonces() in bf_core
    for (uint32_t t = 0; t < nonces_to_bruteforce; t++) {
        uint32_t sw = bswap32_(bf_test_nonce[t] << 8);
        for (int b = 0; b < KEYSTREAM_SIZE; b++)
            enc_nonce[t * KEYSTREAM_SIZE + b] = ((sw >> (KEYSTREAM_SIZE - 1 - b)) & 1) ? ~0u : 0u;
        for (int b = 0; b < 4; b++)
            enc_par[t * 4 + b] = ((bf_test_nonce_par[t] >> (3 - b)) & 1) ? ~0u : 0u;
    }

    // transpose even half-states into lanes: even_packed[k*ng + g], bit k of 32 states
    for (uint32_t idx = 0; idx < len_even; idx++) {
        uint32_t g = idx / LANES, L = idx % LANES, ev = p->states[EVEN_STATE][idx];
        for (int k = 0; k < KEYSTREAM_SIZE; k++)
            if ((ev >> k) & 1) even_packed[(size_t)k * ng + g] |= (1u << L);
    }

    // Batch many odd states per launch so the fixed host<->GPU round-trip cost is
    // amortized over a large NDRange instead of paid once per odd state. One
    // work-item still handles one odd state x 32 packed even states.
    const uint32_t WI_PER_LAUNCH = device_is_integrated ? (512u * 1024u) : (8u * 1024u * 1024u);
    uint32_t chunk_odd = WI_PER_LAUNCH / ng;
    if (chunk_odd < 1) chunk_odd = 1;
    if (chunk_odd > len_odd) chunk_odd = len_odd;

    b_even = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, (size_t)ng * KEYSTREAM_SIZE * sizeof(uint32_t), even_packed, &e);
    if (e != CL_SUCCESS) { error = true; goto done; }
    b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, (size_t)nonces_to_bruteforce * KEYSTREAM_SIZE * sizeof(uint32_t), enc_nonce, &e);
    if (e != CL_SUCCESS) { error = true; goto done; }
    b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, (size_t)nonces_to_bruteforce * 4 * sizeof(uint32_t), enc_par, &e);
    if (e != CL_SUCCESS) { error = true; goto done; }
    b_odd = clCreateBuffer(ctx, CL_MEM_READ_ONLY, (size_t)chunk_odd * sizeof(uint32_t), NULL, &e);
    if (e != CL_SUCCESS) { error = true; goto done; }
    b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, (size_t)chunk_odd * ng * sizeof(uint32_t), NULL, &e);
    if (e != CL_SUCCESS) { error = true; goto done; }

    cl_uint nn = nonces_to_bruteforce, early = 1, ng_arg = ng;
    if (clSetKernelArg(kernel, 0, sizeof(cl_mem), &b_odd)  != CL_SUCCESS ||
            clSetKernelArg(kernel, 1, sizeof(cl_mem), &b_even) != CL_SUCCESS ||
            clSetKernelArg(kernel, 2, sizeof(cl_uint), &ng_arg) != CL_SUCCESS ||
            clSetKernelArg(kernel, 3, sizeof(cl_uint), &nn) != CL_SUCCESS ||
            clSetKernelArg(kernel, 4, sizeof(cl_uint), &early) != CL_SUCCESS ||
            clSetKernelArg(kernel, 5, sizeof(cl_mem), &b_no) != CL_SUCCESS ||
            clSetKernelArg(kernel, 6, sizeof(cl_mem), &b_pa) != CL_SUCCESS ||
            clSetKernelArg(kernel, 7, sizeof(cl_mem), &b_rs) != CL_SUCCESS) {
        error = true;
        goto done;
    }

    results = malloc((size_t)chunk_odd * ng * sizeof(uint32_t));
    if (results == NULL) { error = true; goto done; }

    for (uint32_t base = 0; base < len_odd && key == (uint64_t) - 1; base += chunk_odd) {
        if (keys_found && *keys_found) break;   // another thread won
        uint32_t this_chunk = (len_odd - base < chunk_odd) ? (len_odd - base) : chunk_odd;
        size_t gsz = (size_t)this_chunk * ng;
        if (clEnqueueWriteBuffer(queue, b_odd, CL_TRUE, 0, (size_t)this_chunk * sizeof(uint32_t), &p->states[ODD_STATE][base], 0, NULL, NULL) != CL_SUCCESS ||
                clEnqueueNDRangeKernel(queue, kernel, 1, NULL, &gsz, NULL, 0, NULL, NULL) != CL_SUCCESS ||
                clFinish(queue) != CL_SUCCESS ||
                clEnqueueReadBuffer(queue, b_rs, CL_TRUE, 0, gsz * sizeof(uint32_t), results, 0, NULL, NULL) != CL_SUCCESS) {
            error = true;
            goto done;
        }
        if (num_keys_tested) __sync_fetch_and_add(num_keys_tested, (uint64_t)this_chunk * len_even);
        for (uint32_t ol = 0; ol < this_chunk && key == (uint64_t) - 1; ol++) {
            uint32_t o = p->states[ODD_STATE][base + ol];
            const uint32_t *res_row = results + (size_t)ol * ng;
            for (uint32_t g = 0; g < ng && key == (uint64_t) - 1; g++) {
                uint32_t mask = res_row[g];
                while (mask) {
                    int L = __builtin_ctz(mask);
                    mask &= mask - 1;
                    uint32_t ei = g * LANES + L;
                    if (ei >= len_even) continue;
                    uint32_t ev = p->states[EVEN_STATE][ei];
                    if (verify_key(cuid, nonces, best_first_bytes, o, ev)) {
                        struct Crypto1State pcs;
                        pcs.odd = o;
                        pcs.even = ev;
                        lfsr_rollback_byte(&pcs, (cuid >> 24) ^ best_first_bytes[0], true);
                        crypto1_get_lfsr(&pcs, &key);
                        break;   // caller increments *keys_found, matching bf_core
                    }
                }
            }
        }
    }

done:
    if (b_even != NULL) clReleaseMemObject(b_even);
    if (b_no != NULL)   clReleaseMemObject(b_no);
    if (b_pa != NULL)   clReleaseMemObject(b_pa);
    if (b_odd != NULL)  clReleaseMemObject(b_odd);
    if (b_rs != NULL)   clReleaseMemObject(b_rs);
    free(enc_nonce);
    free(enc_par);
    free(even_packed);
    free(results);
    pthread_mutex_unlock(&ocl_lock);
    return error ? HN_OPENCL_ERR : key;
}

#endif // HARDNESTED_OPENCL
