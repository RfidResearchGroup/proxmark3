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
// ws: drive this client from a web browser over a WebSocket
//-----------------------------------------------------------------------------
#include "cmdws.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netdb.h>
#include <unistd.h>
#endif

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "jansson.h"
#include "mbedtls/sha1.h"
#include "mbedtls/base64.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"

#include "cliparser.h"
#include "commonutil.h"   // ARRAYLEN
#include "cmdmain.h"     // CommandReceived
#include "fileutils.h"   // loadFile_safeEx
#include "ui.h"
#include "util.h"        // kbd_enter_pressed, kbd_set_hook, g_printAndLog
#include "util_posix.h"  // msclock

#ifdef _WIN32
typedef SOCKET ws_socket_t;
#define WS_NO_SOCKET     INVALID_SOCKET
#define ws_close_socket  closesocket
#else
typedef int ws_socket_t;
#define WS_NO_SOCKET     (-1)
#define ws_close_socket  close
#endif

#ifdef MSG_NOSIGNAL
#define WS_SEND_FLAGS    MSG_NOSIGNAL
#else
#define WS_SEND_FLAGS    0
#endif

#define WS_GUID          "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WS_MAX_MESSAGE   (64 * 1024)
#define WS_RX_SIZE       (WS_MAX_MESSAGE + 14)   // one whole frame: payload + longest header
#define WS_HTTP_MAX      8192
#define WS_TOKEN_LEN     16

// output frames are binary: flags byte, then the printed text with its ANSI codes
#define WS_OUT_LF        0x01
#define WS_OUT_INPLACE   0x02

typedef struct {
    ws_socket_t sock;
    uint8_t *rx;           // received, not parsed yet
    size_t rx_len;
    uint8_t *msg;          // text message being reassembled
    size_t msg_len;
    char *pending;         // command line received while idle
    bool busy;             // a command is running
    bool break_req;
    bool stop_req;
    pthread_mutex_t lock;  // socket access: main loop, print hook, kbd hook
} ws_session_t;

static ws_session_t s_ws = { .sock = WS_NO_SOCKET, .lock = PTHREAD_MUTEX_INITIALIZER };

static bool ws_send_all(ws_socket_t sock, const uint8_t *data, size_t len) {
    while (len > 0) {
        int n = send(sock, (const char *)data, (int)len, WS_SEND_FLAGS);
        if (n <= 0) {
            return false;
        }
        data += n;
        len -= n;
    }
    return true;
}

// lock held. Never prints: the print hook calls in here.
static void ws_drop_locked(void) {
    if (s_ws.sock != WS_NO_SOCKET) {
        ws_close_socket(s_ws.sock);
    }
    s_ws.sock = WS_NO_SOCKET;
    s_ws.rx_len = 0;
    s_ws.msg_len = 0;
    if (s_ws.busy) {
        s_ws.break_req = true;
    }
}

static void ws_send_frame_locked(uint8_t opcode, const uint8_t *payload, size_t len) {
    if (s_ws.sock == WS_NO_SOCKET) {
        return;
    }

    uint8_t hdr[10];
    size_t hlen = 2;
    hdr[0] = 0x80 | opcode;
    if (len < 126) {
        hdr[1] = (uint8_t)len;
    } else if (len < 0x10000) {
        hdr[1] = 126;
        hdr[2] = (uint8_t)(len >> 8);
        hdr[3] = (uint8_t)len;
        hlen = 4;
    } else {
        hdr[1] = 127;
        for (int i = 0; i < 8; i++) {
            hdr[2 + i] = (uint8_t)((uint64_t)len >> (56 - 8 * i));
        }
        hlen = 10;
    }

    if ((ws_send_all(s_ws.sock, hdr, hlen) == false) || (ws_send_all(s_ws.sock, payload, len) == false)) {
        ws_drop_locked();
    }
}

static void ws_send_text_locked(const char *text) {
    ws_send_frame_locked(0x1, (const uint8_t *)text, strlen(text));
}

static void ws_close_locked(uint16_t code) {
    uint8_t payload[2] = { (uint8_t)(code >> 8), (uint8_t)code };
    ws_send_frame_locked(0x8, payload, sizeof(payload));
    ws_drop_locked();
}

static void ws_on_message_locked(const char *text) {
    json_error_t error;
    json_t *root = json_loads(text, 0, &error);
    if (json_is_object(root) == false) {
        json_decref(root);
        return;
    }

    const char *type = json_string_value(json_object_get(root, "type"));
    const char *cmd = json_string_value(json_object_get(root, "cmd"));
    if ((type != NULL) && (strcmp(type, "stop") == 0)) {
        s_ws.stop_req = true;
        s_ws.break_req = s_ws.busy;
    } else if ((type != NULL) && (strcmp(type, "break") == 0)) {
        s_ws.break_req = s_ws.busy;
    } else if (cmd != NULL) {
        if (s_ws.busy || (s_ws.pending != NULL)) {
            ws_send_text_locked("{\"type\":\"busy\"}");
        } else {
            s_ws.pending = strdup(cmd);
        }
    }
    json_decref(root);
}

// Parse whole frames out of the receive buffer
static void ws_parse_locked(void) {
    size_t off = 0;
    while (s_ws.sock != WS_NO_SOCKET) {
        size_t avail = s_ws.rx_len - off;
        if (avail < 2) {
            break;
        }

        uint8_t *f = s_ws.rx + off;
        bool fin = (f[0] & 0x80);
        uint8_t opcode = f[0] & 0x0F;
        uint64_t plen = f[1] & 0x7F;
        size_t hlen = 2;
        if (plen == 126) {
            if (avail < 4) {
                break;
            }
            plen = ((uint64_t)f[2] << 8) | f[3];
            hlen = 4;
        } else if (plen == 127) {
            if (avail < 10) {
                break;
            }
            plen = 0;
            for (int i = 0; i < 8; i++) {
                plen = (plen << 8) | f[2 + i];
            }
            hlen = 10;
        }

        // clients must mask
        if ((f[1] & 0x80) == 0) {
            ws_close_locked(1002);
            return;
        }
        if (plen > WS_MAX_MESSAGE) {
            ws_close_locked(1009);
            return;
        }

        hlen += 4;
        if (avail < hlen + plen) {
            break;
        }

        const uint8_t *mask = f + hlen - 4;
        uint8_t *p = f + hlen;
        for (size_t i = 0; i < plen; i++) {
            p[i] ^= mask[i & 3];
        }
        off += hlen + plen;

        switch (opcode) {
            case 0x8:
                ws_close_locked(1000);
                return;
            case 0x9:
                ws_send_frame_locked(0xA, p, plen);
                break;
            case 0xA:
                break;
            case 0x0:
            case 0x1:
                if (s_ws.msg_len + plen > WS_MAX_MESSAGE) {
                    ws_close_locked(1009);
                    return;
                }
                memcpy(s_ws.msg + s_ws.msg_len, p, plen);
                s_ws.msg_len += plen;
                if (fin) {
                    s_ws.msg[s_ws.msg_len] = 0;
                    s_ws.msg_len = 0;
                    ws_on_message_locked((const char *)s_ws.msg);
                }
                break;
            default:
                // text only
                ws_close_locked(1003);
                return;
        }
    }

    if ((s_ws.sock != WS_NO_SOCKET) && (off > 0)) {
        memmove(s_ws.rx, s_ws.rx + off, s_ws.rx_len - off);
        s_ws.rx_len -= off;
    }
}

// Read whatever has arrived, without waiting
static void ws_poll_locked(void) {
    while (s_ws.sock != WS_NO_SOCKET) {
        if (s_ws.rx_len >= WS_RX_SIZE) {
            ws_close_locked(1009);
            return;
        }
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s_ws.sock, &rd);
        struct timeval tv = {0, 0};
        if (select((int)s_ws.sock + 1, &rd, NULL, NULL, &tv) <= 0) {
            return;
        }

        int n = recv(s_ws.sock, (char *)s_ws.rx + s_ws.rx_len, (int)(WS_RX_SIZE - s_ws.rx_len), 0);
        if (n <= 0) {
            ws_drop_locked();
            return;
        }
        s_ws.rx_len += n;
        ws_parse_locked();
    }
}

static void ws_print_hook(const char *text, bool linefeed, bool inplace) {
    // emoji like on the console; ANSI codes are kept, the page renders them
    static uint8_t out[1 + MAX_PRINT_BUFFER];
    memset(out, 0, sizeof(out));
    memcpy_filter_emoji(out + 1, sizeof(out) - 1, text, strlen(text) + 1, g_session.emoji_mode);
    out[0] = (linefeed ? WS_OUT_LF : 0) | (inplace ? WS_OUT_INPLACE : 0);

    pthread_mutex_lock(&s_ws.lock);
    ws_send_frame_locked(0x2, out, 1 + strlen((char *)out + 1));
    pthread_mutex_unlock(&s_ws.lock);
}

// kbd_enter_pressed() asks here too while a browser command runs
static bool ws_kbd_hook(void) {
    pthread_mutex_lock(&s_ws.lock);
    ws_poll_locked();
    bool brk = s_ws.break_req;
    s_ws.break_req = false;
    pthread_mutex_unlock(&s_ws.lock);
    return brk;
}

static bool ws_is_blocked(const char *cmd) {
    // would end the client, or nest this server
    const char *blocked[] = {"quit", "exit", "q", "ws"};
    size_t len = strcspn(cmd, " \t");
    for (size_t i = 0; i < ARRAYLEN(blocked); i++) {
        if ((len == strlen(blocked[i])) && (strncmp(cmd, blocked[i], len) == 0)) {
            return true;
        }
    }
    return false;
}

static void ws_run_command(bool echo) {
    pthread_mutex_lock(&s_ws.lock);
    char *cmd = s_ws.pending;
    s_ws.pending = NULL;
    pthread_mutex_unlock(&s_ws.lock);

    const char *line = cmd + strspn(cmd, " \t");
    if (ws_is_blocked(line)) {
        pthread_mutex_lock(&s_ws.lock);
        ws_send_text_locked("{\"type\":\"done\",\"ret\":-1,\"ms\":0,\"blocked\":true}");
        pthread_mutex_unlock(&s_ws.lock);
        free(cmd);
        return;
    }

    PrintAndLogEx(INFO, "ws --> " _YELLOW_("%s"), line);

    pthread_mutex_lock(&s_ws.lock);
    s_ws.busy = true;
    s_ws.break_req = false;
    pthread_mutex_unlock(&s_ws.lock);

    uint8_t old_printAndLog = g_printAndLog;
    if (echo == false) {
        g_printAndLog &= ~PRINTANDLOG_PRINT;
    }
    SetPrintHook(ws_print_hook);
    kbd_set_hook(ws_kbd_hook);

    uint64_t t0 = msclock();
    int ret = CommandReceived(line);
    uint64_t ms = msclock() - t0;

    kbd_set_hook(NULL);
    SetPrintHook(NULL);
    g_printAndLog = old_printAndLog;

    char done[80];
    snprintf(done, sizeof(done), "{\"type\":\"done\",\"ret\":%d,\"ms\":%" PRIu64 "}", ret, ms);
    pthread_mutex_lock(&s_ws.lock);
    s_ws.busy = false;
    s_ws.break_req = false;
    ws_send_text_locked(done);
    pthread_mutex_unlock(&s_ws.lock);
    free(cmd);
}

static bool ws_ci_equal(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca += 'a' - 'A';
        }

        if (cb >= 'A' && cb <= 'Z') {
            cb += 'a' - 'A';
        }

        if (ca != cb) {
            return false;
        }
    }
    return true;
}

// Value of header name (lowercase) in the request, copied into out
static bool ws_header(const char *req, const char *name, char *out, size_t outlen) {
    size_t nlen = strlen(name);
    const char *line = strstr(req, "\r\n");
    while (line != NULL) {
        line += 2;
        if ((strncmp(line, "\r\n", 2) == 0) || (*line == 0)) {
            return false;
        }
        if (ws_ci_equal(line, name, nlen) && (line[nlen] == ':')) {
            const char *v = line + nlen + 1;
            v += strspn(v, " \t");
            size_t vlen = strcspn(v, "\r\n");
            while ((vlen > 0) && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) {
                vlen--;
            }
            if (vlen >= outlen) {
                return false;
            }
            memcpy(out, v, vlen);
            out[vlen] = 0;
            return true;
        }
        line = strstr(line, "\r\n");
    }
    return false;
}

static void ws_http_reply(ws_socket_t sock, const char *status, const char *ctype, const uint8_t *body, size_t len) {
    char head[256];
    snprintf(head, sizeof(head),
             "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
             "Cache-Control: no-store\r\nConnection: close\r\n\r\n", status, ctype, len);
    if (ws_send_all(sock, (const uint8_t *)head, strlen(head)) && (len > 0)) {
        ws_send_all(sock, body, len);
    }
}

static bool ws_read_request(ws_socket_t sock, char *req, size_t size) {
    size_t len = 0;
    uint64_t deadline = msclock() + 5000;
    while (strstr(req, "\r\n\r\n") == NULL) {
        if ((len >= size - 1) || (msclock() > deadline)) {
            return false;
        }
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(sock, &rd);
        struct timeval tv = {0, 200000};
        if (select((int)sock + 1, &rd, NULL, NULL, &tv) <= 0) {
            continue;
        }
        int n = recv(sock, req + len, (int)(size - 1 - len), 0);
        if (n <= 0) {
            return false;
        }
        len += n;
        req[len] = 0;
    }
    return true;
}

typedef struct {
    const char *token;
    char origins[3][80];
    const uint8_t *page;
    size_t page_len;
} ws_server_t;

static void ws_accept(ws_socket_t lsock, const ws_server_t *srv) {
    ws_socket_t sock = accept(lsock, NULL, NULL);
    if (sock == WS_NO_SOCKET) {
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    char *req = calloc(WS_HTTP_MAX, sizeof(char));
    if (req == NULL || ws_read_request(sock, req, WS_HTTP_MAX) == false || strncmp(req, "GET ", 4) != 0) {
        ws_http_reply(sock, "400 Bad Request", "text/plain", NULL, 0);
        goto out;
    }

    char target[256] = {0};
    size_t tlen = strcspn(req + 4, " \r\n");
    if (tlen >= sizeof(target)) {
        ws_http_reply(sock, "414 URI Too Long", "text/plain", NULL, 0);
        goto out;
    }
    memcpy(target, req + 4, tlen);

    char upgrade[32] = {0};
    bool is_ws = ws_header(req, "upgrade", upgrade, sizeof(upgrade)) && ws_ci_equal(upgrade, "websocket", 10);

    if ((is_ws == false) && (strcmp(target, "/") == 0)) {
        ws_http_reply(sock, "200 OK", "text/html; charset=utf-8", srv->page, srv->page_len);
        goto out;
    }
    if ((is_ws == false) || (strncmp(target, "/ws?", 4) != 0)) {
        ws_http_reply(sock, "404 Not Found", "text/plain", NULL, 0);
        goto out;
    }

    // browsers always send Origin; a page from elsewhere must not get in
    char origin[128] = {0};
    if (ws_header(req, "origin", origin, sizeof(origin))) {
        bool ok = false;
        for (size_t i = 0; i < ARRAYLEN(srv->origins); i++) {
            ok |= (strcmp(origin, srv->origins[i]) == 0);
        }
        if (ok == false) {
            PrintAndLogEx(WARNING, "refused a browser from origin " _YELLOW_("%s"), origin);
            ws_http_reply(sock, "403 Forbidden", "text/plain", NULL, 0);
            goto out;
        }
    }

    const char *t = strstr(target, "?t=");
    if (t == NULL) {
        t = strstr(target, "&t=");
    }
    const char *given = (t != NULL) ? t + 3 : "";
    size_t glen = strcspn(given, "&");
    uint8_t diff = (glen != strlen(srv->token));
    for (size_t i = 0; i < glen && i < strlen(srv->token); i++) {
        diff |= given[i] ^ srv->token[i];
    }
    if (diff) {
        PrintAndLogEx(WARNING, "refused a browser with a wrong token");
        ws_http_reply(sock, "403 Forbidden", "text/plain", NULL, 0);
        goto out;
    }

    if (s_ws.sock != WS_NO_SOCKET) {
        ws_http_reply(sock, "409 Conflict", "text/plain", (const uint8_t *)"one browser at a time", 21);
        goto out;
    }

    char key[64] = {0};
    if (ws_header(req, "sec-websocket-key", key, sizeof(key) - sizeof(WS_GUID)) == false) {
        ws_http_reply(sock, "400 Bad Request", "text/plain", NULL, 0);
        goto out;
    }
    strcat(key, WS_GUID);
    uint8_t sha[20];
    mbedtls_sha1((const uint8_t *)key, strlen(key), sha);
    uint8_t accept_key[32] = {0};
    size_t alen = 0;
    mbedtls_base64_encode(accept_key, sizeof(accept_key), &alen, sha, sizeof(sha));

    char resp[200];
    snprintf(resp, sizeof(resp),
             "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
             "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept_key);
    if (ws_send_all(sock, (const uint8_t *)resp, strlen(resp)) == false) {
        goto out;
    }

    pthread_mutex_lock(&s_ws.lock);
    s_ws.sock = sock;
    s_ws.rx_len = 0;
    s_ws.msg_len = 0;
    ws_send_text_locked("{\"type\":\"hello\"}");
    pthread_mutex_unlock(&s_ws.lock);
    sock = WS_NO_SOCKET;
    PrintAndLogEx(SUCCESS, "browser connected");

out:
    free(req);
    if (sock != WS_NO_SOCKET) {
        ws_close_socket(sock);
    }
}

static int ws_make_token(char *token, size_t size) {
    uint8_t rnd[WS_TOKEN_LEN];
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    int res = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, NULL, 0);
    if (res == 0) {
        res = mbedtls_ctr_drbg_random(&ctr_drbg, rnd, sizeof(rnd));
    }
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    if (res != 0) {
        return PM3_ESOFT;
    }
    for (size_t i = 0; i < sizeof(rnd) && (2 * i + 2) < size; i++) {
        snprintf(token + 2 * i, 3, "%02x", rnd[i]);
    }
    return PM3_SUCCESS;
}

static ws_socket_t ws_listen(const char *host, uint16_t port) {
    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%u", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo *ai = NULL;
    if (getaddrinfo(host, portstr, &hints, &ai) != 0 || ai == NULL) {
        return WS_NO_SOCKET;
    }

    ws_socket_t sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (sock != WS_NO_SOCKET) {
        int one = 1;
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        if (bind(sock, ai->ai_addr, (int)ai->ai_addrlen) != 0 || listen(sock, 4) != 0) {
            ws_close_socket(sock);
            sock = WS_NO_SOCKET;
        }
    }
    freeaddrinfo(ai);
    return sock;
}

static int ws_serve(const char *host, uint16_t port, bool echo) {

    ws_server_t srv;
    memset(&srv, 0, sizeof(srv));

    void *page = NULL;
    if (loadFile_safeEx("ws_console", ".html", &page, &srv.page_len, false) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "can't load " _YELLOW_("resources/ws_console.html"));
        return PM3_EFILE;
    }
    srv.page = page;

    char token[2 * WS_TOKEN_LEN + 1] = {0};
    if (ws_make_token(token, sizeof(token)) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "can't make a token");
        free(page);
        return PM3_ESOFT;
    }
    srv.token = token;
    snprintf(srv.origins[0], sizeof(srv.origins[0]), "http://127.0.0.1:%u", port);
    snprintf(srv.origins[1], sizeof(srv.origins[1]), "http://localhost:%u", port);
    snprintf(srv.origins[2], sizeof(srv.origins[2]), "http://%s:%u", host, port);

#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        free(page);
        return PM3_EIO;
    }
#endif

    int res = PM3_SUCCESS;
    ws_socket_t lsock = ws_listen(host, port);
    s_ws.rx = calloc(WS_RX_SIZE, sizeof(uint8_t));
    s_ws.msg = calloc(WS_MAX_MESSAGE + 1, sizeof(uint8_t));
    if (lsock == WS_NO_SOCKET || s_ws.rx == NULL || s_ws.msg == NULL) {
        PrintAndLogEx(FAILED, "can't listen on " _YELLOW_("%s:%u"), host, port);
        res = PM3_EIO;
        goto out;
    }

    if (strcmp(host, "127.0.0.1") != 0 && strcmp(host, "localhost") != 0) {
        PrintAndLogEx(WARNING, "listening on " _YELLOW_("%s") ": anyone with the token can run any client command", host);
    }
    PrintAndLogEx(SUCCESS, "Open " _GREEN_("http://%s:%u/#t=%s"), strcmp(host, "0.0.0.0") ? host : "127.0.0.1", port, token);
    PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " here, or the page's Stop button, to stop");

    s_ws.stop_req = false;
    while (s_ws.stop_req == false) {
        if (kbd_enter_pressed()) {
            break;
        }

        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(lsock, &rd);
        int maxfd = (int)lsock;
        if (s_ws.sock != WS_NO_SOCKET) {
            FD_SET(s_ws.sock, &rd);
            if ((int)s_ws.sock > maxfd) {
                maxfd = (int)s_ws.sock;
            }
        }
        struct timeval tv = {0, 200000};
        if (select(maxfd + 1, &rd, NULL, NULL, &tv) <= 0) {
            continue;
        }

        if (FD_ISSET(lsock, &rd)) {
            ws_accept(lsock, &srv);
        }

        bool connected = (s_ws.sock != WS_NO_SOCKET);
        pthread_mutex_lock(&s_ws.lock);
        ws_poll_locked();
        pthread_mutex_unlock(&s_ws.lock);

        if (s_ws.pending != NULL) {
            ws_run_command(echo);
        }
        if (connected && (s_ws.sock == WS_NO_SOCKET)) {
            PrintAndLogEx(INFO, "browser disconnected");
        }
    }

    pthread_mutex_lock(&s_ws.lock);
    if (s_ws.stop_req) {
        ws_send_text_locked("{\"type\":\"bye\"}");
        ws_close_locked(1000);
    } else {
        // <Enter> on the console: going away
        ws_close_locked(1001);
    }
    pthread_mutex_unlock(&s_ws.lock);
    PrintAndLogEx(INFO, "ws stopped");

out:
    if (lsock != WS_NO_SOCKET) {
        ws_close_socket(lsock);
    }
    free(s_ws.pending);
    s_ws.pending = NULL;
    free(s_ws.rx);
    s_ws.rx = NULL;
    free(s_ws.msg);
    s_ws.msg = NULL;
    free(page);
#ifdef _WIN32
    WSACleanup();
#endif
    return res;
}

int CmdWs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "ws",
                  "Serve this client to a web browser over a WebSocket.\n"
                  "Open the printed URL: the page runs commands here and streams their output.\n"
                  "The WebSocket needs the URL's token and the page's own origin.",
                  "ws                    --> http://127.0.0.1:8080/\n"
                  "ws --port 9000 --echo --> other port, output also printed here"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "host", "<ip>", "address to listen on ( def 127.0.0.1 )"),
        arg_int0(NULL, "port", "<dec>", "port to listen on ( def 8080 )"),
        arg_lit0(NULL, "echo", "also print command output in this console"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    char host[64] = {0};
    int hlen = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)host, sizeof(host) - 1, &hlen);
    int port = arg_get_int_def(ctx, 2, 8080);
    bool echo = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (hlen == 0) {
        strcpy(host, "127.0.0.1");
    }
    if (port < 1 || port > 65535) {
        PrintAndLogEx(FAILED, "port must be 1..65535");
        return PM3_EINVARG;
    }
    return ws_serve(host, (uint16_t)port, echo);
}
