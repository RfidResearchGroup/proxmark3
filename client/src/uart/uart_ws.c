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
// WebSocket client link for ws:// ports (RFC 6455, PM5 BWM login)
//-----------------------------------------------------------------------------

#include "uart_ws.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET ws_socket_t;
#else
#include <strings.h>      // strncasecmp
#include <sys/select.h>
#include <sys/socket.h>
typedef int ws_socket_t;
#endif

#include "uart.h"         // uart_parse_address_port
#include "ui.h"
#include "util.h"         // str_dup, hex_to_bytes
#include "util_posix.h"   // msclock
#include "mbedtls/sha1.h"
#include "mbedtls/base64.h"
#include "mbedtls/md.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"

#ifdef MSG_NOSIGNAL
#define WS_SEND_FLAGS MSG_NOSIGNAL
#else
#define WS_SEND_FLAGS 0
#endif

#define WS_RX_SIZE        4096
#define WS_MAX_FRAME      4096   // largest frame we send
#define WS_TIMEOUT_MS     5000   // the BWM drops a client that has not logged in by then
#define WS_NOKEY_WAIT_MS  1000   // a server with login on sends its challenge at once
#define WS_TX_TIMEOUT_MS  1000

// BWM login: "PM5A" | version | nonce(16) | max_frame(u16 LE), answered by HMAC-SHA256(key, nonce)
#define WS_CHALLENGE_LEN  23
#define WS_NONCE_LEN      16
#define WS_LOGIN_VERSION  1
#define WS_SMALL_MSG      64

#define WS_OP_BINARY      0x2
#define WS_OP_CLOSE       0x8
#define WS_OP_PING        0x9
#define WS_OP_PONG        0xA

struct ws_link {
    ws_socket_t s;
    uint8_t rx[WS_RX_SIZE];      // raw bytes from the socket
    uint32_t rx_len;
    uint64_t payload_left;       // data bytes still due in the current frame
    uint8_t tx[8 + WS_MAX_FRAME];
    uint32_t max_frame;
    uint16_t close_code;         // from the server's close frame
    bool closed;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
};

static void ws_consume(ws_link_t *ws, uint32_t n) {
    memmove(ws->rx, ws->rx + n, ws->rx_len - n);
    ws->rx_len -= n;
}

// > 0 ready, 0 timeout, < 0 error
static int ws_wait(const ws_link_t *ws, bool write, uint32_t ms) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(ws->s, &fds);
    struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };
#ifdef _WIN32
    int nfds = 0; // ignored on Windows
#else
    int nfds = ws->s + 1;
#endif
    return select(nfds, write ? NULL : &fds, write ? &fds : NULL, NULL, &tv);
}

static int ws_write_all(const ws_link_t *ws, const uint8_t *buf, uint32_t len) {
    uint32_t pos = 0;
    while (pos < len) {
        int res = ws_wait(ws, true, WS_TX_TIMEOUT_MS);
        if (res == 0) {
            return PM3_ETIMEOUT;
        }

        if (res < 0) {
            return PM3_ENOTTY;
        }

        res = send(ws->s, (const char *)buf + pos, len - pos, WS_SEND_FLAGS);
        if (res <= 0) {
            return PM3_EIO;
        }
        pos += res;
    }
    return PM3_SUCCESS;
}

// One masked frame, len <= max_frame
static int ws_send_frame(ws_link_t *ws, uint8_t opcode, const uint8_t *data, uint32_t len) {
    uint8_t *f = ws->tx;
    uint32_t n = 0;
    f[n++] = 0x80 | opcode;
    if (len < 126) {
        f[n++] = 0x80 | len;
    } else {
        f[n++] = 0x80 | 126;
        f[n++] = (len >> 8) & 0xFF;
        f[n++] = len & 0xFF;
    }

    uint8_t *mask = f + n;
    mbedtls_ctr_drbg_random(&ws->drbg, mask, 4);
    n += 4;
    for (uint32_t i = 0; i < len; i++) {
        f[n + i] = data[i] ^ mask[i & 3];
    }
    return ws_write_all(ws, f, n + len);
}

static void ws_fail(ws_link_t *ws, uint16_t code) {
    const uint8_t c[2] = { code >> 8, code & 0xFF };
    ws_send_frame(ws, WS_OP_CLOSE, c, sizeof(c));
    ws->closed = true;
}

// Frame header at the front of rx. False until all of it is there
static bool ws_header(const ws_link_t *ws, uint8_t *opcode, uint32_t *hlen, uint64_t *plen) {
    if (ws->rx_len < 2) {
        return false;
    }

    uint8_t l = ws->rx[1] & 0x7F;
    uint32_t n = 2 + ((l == 126) ? 2 : ((l == 127) ? 8 : 0)) + ((ws->rx[1] & 0x80) ? 4 : 0);
    if (ws->rx_len < n) {
        return false;
    }

    *opcode = ws->rx[0] & 0x0F;
    *hlen = n;
    if (l == 126) {
        *plen = ((uint64_t)ws->rx[2] << 8) | ws->rx[3];
    } else if (l == 127) {
        *plen = 0;
        for (int i = 0; i < 8; i++) {
            *plen = (*plen << 8) | ws->rx[2 + i];
        }
    } else {
        *plen = l;
    }
    return true;
}

// Takes the frame at the front of rx: a data header, or a whole control frame.
// 1 taken, 0 needs more bytes, < 0 link gone
static int ws_next_frame(ws_link_t *ws) {
    uint8_t op;
    uint32_t hlen;
    uint64_t plen;
    if (ws_header(ws, &op, &hlen, &plen) == false) {
        return 0;
    }

    // servers never mask
    if (ws->rx[1] & 0x80) {
        ws_fail(ws, 1002);
        return -1;
    }

    // continuation, text, binary: the payload is data
    if (op <= WS_OP_BINARY) {
        ws_consume(ws, hlen);
        ws->payload_left = plen;
        return 1;
    }

    if ((op < WS_OP_CLOSE) || (op > WS_OP_PONG) || (plen > 125)) {
        ws_fail(ws, 1002);
        return -1;
    }

    if (ws->rx_len < hlen + plen) {
        return 0;
    }

    const uint8_t *p = ws->rx + hlen;
    if (op == WS_OP_CLOSE) {
        ws->close_code = (plen >= 2) ? ((p[0] << 8) | p[1]) : 1005;
        ws_send_frame(ws, WS_OP_CLOSE, p, (plen >= 2) ? 2 : 0);
        ws->closed = true;
        return -1;
    }

    if (op == WS_OP_PING) {
        ws_send_frame(ws, WS_OP_PONG, p, (uint32_t)plen);
    }

    ws_consume(ws, hlen + (uint32_t)plen);
    return 1;
}

int ws_link_fill(ws_link_t *ws) {
    if (ws->closed) {
        return -1;
    }

    // full: ws_link_read() makes room
    if (ws->rx_len == sizeof(ws->rx)) {
        return 0;
    }

    int res = recv(ws->s, (char *)ws->rx + ws->rx_len, sizeof(ws->rx) - ws->rx_len, 0);
    if (res <= 0) {
        ws->closed = true;
        return -1;
    }
    ws->rx_len += res;
    return res;
}

int ws_link_read(ws_link_t *ws, uint8_t *out, uint32_t maxlen, uint32_t *outlen) {
    *outlen = 0;
    while (*outlen < maxlen) {
        if (ws->payload_left > 0) {
            uint32_t n = MIN(ws->rx_len, maxlen - *outlen);
            if (n > ws->payload_left) {
                n = (uint32_t)ws->payload_left;
            }

            if (n == 0) {
                break;
            }
            memcpy(out + *outlen, ws->rx, n);
            ws_consume(ws, n);
            ws->payload_left -= n;
            *outlen += n;
            continue;
        }

        if (ws->closed || (ws_next_frame(ws) <= 0)) {
            break;
        }
    }

    if ((*outlen == 0) && ws->closed) {
        return PM3_ENOTTY;
    }
    return PM3_SUCCESS;
}

int ws_link_send(ws_link_t *ws, const uint8_t *data, uint32_t len) {
    if (ws->closed) {
        return PM3_ENOTTY;
    }

    uint32_t pos = 0;
    while (pos < len) {
        uint32_t chunk = MIN(len - pos, ws->max_frame);
        int res = ws_send_frame(ws, WS_OP_BINARY, data + pos, chunk);
        if (res != PM3_SUCCESS) {
            return res;
        }
        pos += chunk;
    }
    return PM3_SUCCESS;
}

// Waits for a whole short data message at the front of rx, control frames handled.
// 1 found, 2 a longer data message, 0 timeout, < 0 link gone
static int ws_peek_message(ws_link_t *ws, uint32_t timeout_ms, const uint8_t **payload, uint32_t *plen, uint32_t *flen) {
    uint64_t deadline = msclock() + timeout_ms;
    for (;;) {
        uint8_t op;
        uint32_t hlen;
        uint64_t len;
        if (ws_header(ws, &op, &hlen, &len)) {
            if (op >= WS_OP_CLOSE) {
                int res = ws_next_frame(ws);
                if (res < 0) {
                    return -1;
                }

                if (res > 0) {
                    continue;
                }
            } else if (len > WS_SMALL_MSG) {
                return 2;
            } else if (ws->rx_len >= hlen + len) {
                *payload = ws->rx + hlen;
                *plen = (uint32_t)len;
                *flen = hlen + (uint32_t)len;
                return 1;
            }
        }

        uint64_t now = msclock();
        if (now >= deadline) {
            return 0;
        }

        int res = ws_wait(ws, false, (uint32_t)(deadline - now));
        if (res == 0) {
            return 0;
        }

        if ((res < 0) || (ws_link_fill(ws) < 0)) {
            return -1;
        }
    }
}

static void ws_print_close(const ws_link_t *ws) {
    switch (ws->close_code) {
        case 0:
            PrintAndLogEx(ERR, "error: WebSocket link lost");
            break;
        case 1008:
            PrintAndLogEx(ERR, "error: WebSocket login refused, wrong key?");
            break;
        case 1013:
            PrintAndLogEx(ERR, "error: WebSocket server busy, another client is connected");
            break;
        default:
            PrintAndLogEx(ERR, "error: WebSocket server closed the link ( " _RED_("%u") " )", ws->close_code);
            break;
    }
}

static bool ws_handshake(ws_link_t *ws, const char *host, bool isIPv6, const char *port, const char *path, bool slient) {
    uint8_t nonce[16];
    mbedtls_ctr_drbg_random(&ws->drbg, nonce, sizeof(nonce));
    unsigned char key[32] = {0};
    size_t keylen = 0;
    mbedtls_base64_encode(key, sizeof(key), &keylen, nonce, sizeof(nonce));

    char req[512];
    int n = snprintf(req, sizeof(req),
                     "GET /%s HTTP/1.1\r\n"
                     "Host: %s%s%s:%s\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "\r\n",
                     path, isIPv6 ? "[" : "", host, isIPv6 ? "]" : "", port, key
                    );
    if ((n <= 0) || ((size_t)n >= sizeof(req))) {
        if (slient == false) {
            PrintAndLogEx(ERR, "error: WebSocket host or path too long");
        }
        return false;
    }

    if (ws_write_all(ws, (const uint8_t *)req, n) != PM3_SUCCESS) {
        if (slient == false) {
            PrintAndLogEx(ERR, "error: WebSocket upgrade request failed");
        }
        return false;
    }

    // HTTP response; frames may follow it in the same read
    char *end = NULL;
    uint64_t deadline = msclock() + WS_TIMEOUT_MS;
    while (end == NULL) {
        uint64_t now = msclock();
        int res = -1;
        if ((now < deadline) && (ws->rx_len < sizeof(ws->rx) - 1)) {
            res = ws_wait(ws, false, (uint32_t)(deadline - now));
        }

        if (res > 0) {
            res = recv(ws->s, (char *)ws->rx + ws->rx_len, sizeof(ws->rx) - 1 - ws->rx_len, 0);
        }

        if (res <= 0) {
            if (slient == false) {
                PrintAndLogEx(ERR, "error: no WebSocket upgrade from the server");
            }
            return false;
        }
        ws->rx_len += res;
        ws->rx[ws->rx_len] = '\0';
        end = strstr((char *)ws->rx, "\r\n\r\n");
    }
    *end = '\0';
    const char *resp = (const char *)ws->rx;
    uint32_t resp_len = (uint32_t)(end - resp) + 4;

    if (strncmp(resp, "HTTP/1.1 101", 12) != 0) {
        if (slient == false) {
            const char *eol = strstr(resp, "\r\n");
            int l = (eol != NULL) ? (int)(eol - resp) : (int)strlen(resp);
            PrintAndLogEx(ERR, "error: WebSocket upgrade refused: " _RED_("%.*s"), l, resp);
        }
        return false;
    }

    // Sec-WebSocket-Accept = base64(SHA1(key | GUID))
    char kg[sizeof(key) + 40];
    snprintf(kg, sizeof(kg), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    uint8_t sha[20];
    mbedtls_sha1((const uint8_t *)kg, strlen(kg), sha);
    unsigned char expect[32] = {0};
    size_t explen = 0;
    mbedtls_base64_encode(expect, sizeof(expect), &explen, sha, sizeof(sha));

    bool ok = false;
    for (const char *line = strstr(resp, "\r\n"); line != NULL; line = strstr(line, "\r\n")) {
        line += 2;
        if (strncasecmp(line, "Sec-WebSocket-Accept:", 21) == 0) {
            const char *v = line + 21;
            while ((*v == ' ') || (*v == '\t')) {
                v++;
            }
            ok = (strncmp(v, (const char *)expect, explen) == 0) &&
                 ((v[explen] == '\r') || (v[explen] == '\0') || (v[explen] == ' '));
            break;
        }
    }

    if (ok == false) {
        if (slient == false) {
            PrintAndLogEx(ERR, "error: WebSocket upgrade with a wrong accept key");
        }
        return false;
    }

    ws_consume(ws, resp_len);
    ws->closed = false;
    return true;
}

static bool ws_is_challenge(const uint8_t *p, uint32_t len) {
    return (len == WS_CHALLENGE_LEN) && (memcmp(p, "PM5A", 4) == 0);
}

static bool ws_login(ws_link_t *ws, bool slient) {
    const uint8_t *p = NULL;
    uint32_t plen = 0, flen = 0;

    const char *hex = getenv(UART_WS_KEY_ENV);
    if ((hex == NULL) || (hex[0] == '\0')) {
        int res = ws_peek_message(ws, WS_NOKEY_WAIT_MS, &p, &plen, &flen);
        if (res < 0) {
            if (slient == false) {
                ws_print_close(ws);
            }
            return false;
        }

        if ((res == 1) && ws_is_challenge(p, plen)) {
            if (slient == false) {
                PrintAndLogEx(ERR, "error: WebSocket server wants a login, set " _YELLOW_(UART_WS_KEY_ENV) " to the key in hex");
            }
            return false;
        }
        // login is off, anything received is data
        return true;
    }

    uint8_t key[64] = {0};
    int keylen = hex_to_bytes(hex, key, sizeof(key));
    bool ok = false;
    if ((keylen < 16) || (keylen > 64)) {
        if (slient == false) {
            PrintAndLogEx(ERR, "error: " _YELLOW_(UART_WS_KEY_ENV) " must be 16..64 bytes in hex");
        }
        goto out;
    }

    int res = ws_peek_message(ws, WS_TIMEOUT_MS, &p, &plen, &flen);
    if ((res != 1) || (ws_is_challenge(p, plen) == false)) {
        if (slient == false) {
            if (res < 0) {
                ws_print_close(ws);
            } else if (res == 0) {
                PrintAndLogEx(ERR, "error: no login challenge from the WebSocket server, unset " _YELLOW_(UART_WS_KEY_ENV) " if login is off");
            } else {
                PrintAndLogEx(ERR, "error: unexpected first message from the WebSocket server");
            }
        }
        goto out;
    }

    if (p[4] != WS_LOGIN_VERSION) {
        if (slient == false) {
            PrintAndLogEx(ERR, "error: WebSocket login version %u not supported", p[4]);
        }
        goto out;
    }

    uint8_t mac[32];
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, keylen, p + 5, WS_NONCE_LEN, mac);
    uint16_t max_frame = p[5 + WS_NONCE_LEN] | (p[6 + WS_NONCE_LEN] << 8);
    if (max_frame > 0) {
        ws->max_frame = MIN(max_frame, WS_MAX_FRAME);
    }
    ws_consume(ws, flen);

    if (ws_send_frame(ws, WS_OP_BINARY, mac, sizeof(mac)) != PM3_SUCCESS) {
        if (slient == false) {
            PrintAndLogEx(ERR, "error: WebSocket login send failed");
        }
        goto out;
    }

    res = ws_peek_message(ws, WS_TIMEOUT_MS, &p, &plen, &flen);
    if ((res == 1) && (plen == 4) && (memcmp(p, "PM5K", 4) == 0)) {
        ws_consume(ws, flen);
        ok = true;
    } else if (slient == false) {
        if (res < 0) {
            ws_print_close(ws);
        } else {
            PrintAndLogEx(ERR, "error: no login answer from the WebSocket server");
        }
    }

out:
    memset(key, 0, sizeof(key));
    return ok;
}

static void ws_free(ws_link_t *ws) {
    mbedtls_ctr_drbg_free(&ws->drbg);
    mbedtls_entropy_free(&ws->entropy);
    free(ws);
}

ws_link_t *ws_link_open(const void *socket, const char *pcPortName, bool slient) {

    // ws://host[:port][/path][,bind=...]
    char *addrPortStr = str_dup(pcPortName + 5);
    if (addrPortStr == NULL) {
        return NULL;
    }

    char *cut = strstr(addrPortStr, ",bind=");
    if (cut != NULL) {
        *cut = '\0';
    }

    const char *path = UART_WS_DEFAULT_PATH;
    char *slash = strchr(addrPortStr, '/');
    if (slash != NULL) {
        *slash = '\0';
        path = slash + 1;
    }

    const char *host = NULL;
    const char *port = NULL;
    bool isIPv6 = false;
    if (uart_parse_address_port(addrPortStr, &host, &port, &isIPv6) != PM3_SUCCESS) {
        free(addrPortStr);
        return NULL;
    }

    ws_link_t *ws = calloc(1, sizeof(ws_link_t));
    if (ws == NULL) {
        free(addrPortStr);
        return NULL;
    }
#ifdef _WIN32
    ws->s = *(const SOCKET *)socket;
#else
    ws->s = *(const int *)socket;
#endif
    ws->max_frame = WS_MAX_FRAME;
    ws->closed = true;   // until the upgrade
    mbedtls_entropy_init(&ws->entropy);
    mbedtls_ctr_drbg_init(&ws->drbg);

    bool ok = (mbedtls_ctr_drbg_seed(&ws->drbg, mbedtls_entropy_func, &ws->entropy, NULL, 0) == 0) &&
              ws_handshake(ws, host, isIPv6, (port == NULL) ? UART_WS_DEFAULT_PORT : port, path, slient) &&
              ws_login(ws, slient);
    free(addrPortStr);

    if (ok == false) {
        ws_link_close(ws);
        return NULL;
    }
    return ws;
}

void ws_link_close(ws_link_t *ws) {
    if (ws == NULL) {
        return;
    }

    if (ws->closed == false) {
        const uint8_t c[2] = { 0x03, 0xE8 };   // 1000, normal closure
        ws_send_frame(ws, WS_OP_CLOSE, c, sizeof(c));
    }
    ws_free(ws);
}
