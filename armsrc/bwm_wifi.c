//-----------------------------------------------------------------------------
// BWM WiFi bring-up (PM5 / AT32 side). See bwm_wifi.h.
//-----------------------------------------------------------------------------
#include "bwm_wifi.h"
#include "bwm_uart_at32.h"   // bwm_uart_write / bwm_uart_rx_available / bwm_uart_read
#include "bwm_forward.h"     // app_com header bytes + BWM_CMD_* forward codes
#include "pm3_cmd.h"         // PM3_SUCCESS / PM3_ETIMEOUT / PM3_EFAILED / PM3_EOVFLOW
#include "ticks_apis.h"      // GetTickCount / GetTickCountDelta
#include "dbprint.h"
#include "string.h"
#include "commonutil.h"   // ARRAYLEN

// app_com CRC-16/CCITT-FALSE (same as bwm_forward)
static uint16_t wifi_crc16(const uint8_t *d, size_t n, uint16_t crc) {
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint16_t)d[i] << 8;
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif

#define BWM_CMD_PAYLOAD_MAX BWM_OTA_CHUNK_MAX   // frame is built on the stack
#define BWM_READY_PROBE_MS 50
// Limit link acquisition even when the command has a long timeout.
#define BWM_READY_MAX_MS 300

static bool s_link_confirmed;
static uint32_t s_confirmed_request_tick;
static uint32_t s_confirmed_baud;

static void bwm_confirm_reply(uint32_t sent_at) {
    s_link_confirmed = true;
    s_confirmed_request_tick = sent_at;
    s_confirmed_baud = bwm_uart_get_baud();
}

static uint32_t bwm_send_command(uint16_t cmd, const uint8_t *req, uint16_t req_len,
                                 uint8_t *resp, uint16_t capacity) {
    uint8_t frame[8 + BWM_CMD_PAYLOAD_MAX];
    size_t idx = 0;
    frame[idx++] = BWM_HDR_HOST_CMD_1;
    frame[idx++] = BWM_HDR_HOST_CMD_2;
    frame[idx++] = (uint8_t)(cmd & 0xFF);
    frame[idx++] = (uint8_t)(cmd >> 8);
    frame[idx++] = (uint8_t)(req_len & 0xFF);
    frame[idx++] = (uint8_t)(req_len >> 8);
    if (req_len) {
        memcpy(&frame[idx], req, req_len);
        idx += req_len;
    }
    uint16_t crc = wifi_crc16(frame, idx, 0xFFFF);
    frame[idx++] = (uint8_t)(crc & 0xFF);
    frame[idx++] = (uint8_t)(crc >> 8);

    // The shared parser owns the RX stream: forward acks and client data that
    // arrive meanwhile must reach bwm_forward, not be dropped. Parse what is
    // already queued before arming, so a late reply to a timed-out command is
    // not taken as this one's.
    bwm_fwd_pump();
    bwm_frame_expect(cmd, resp, capacity);
    uint32_t sent_at = GetTickCount();
    bwm_uart_write(frame, idx);
    return sent_at;
}

static int bwm_wait_reply(uint16_t cmd, uint16_t *resp_len, uint32_t t0, uint32_t timeout_ms) {
    int res = PM3_ETIMEOUT;
    while (GetTickCountDelta(t0) < timeout_ms) {
        bwm_fwd_pump();
        uint16_t rlen = 0;
        int32_t esp_err = 0;
        int8_t st = bwm_frame_expect_poll(&rlen, &esp_err);
        if (st > 0) {
            if (resp_len) {
                *resp_len = rlen;
            }
            res = PM3_SUCCESS;
            break;
        }

        if (st < 0) {
            // Expected in places (e.g. a status query while WiFi is
            // off): only worth seeing when debugging the link.
            if (g_dbglevel >= DBG_DEBUG) {
                Dbprintf("[bwm-wifi] cmd 0x%04x failed, esp_err=0x%08x", (unsigned)cmd, (unsigned)esp_err);
            }
            res = PM3_EFAILED;
            break;
        }

        if (bwm_uart_rx_available() == 0) {
            SpinDelay(1);
        }
    }
    bwm_frame_expect_end();
    return res;
}

static bool bwm_wait_ready(uint32_t start, uint32_t timeout_ms) {
    const uint32_t budget = MIN(BWM_READY_MAX_MS, timeout_ms / 2);
    uint32_t now = start;
    while (now - start < budget && budget - (now - start) > BWM_UART_WAKE_SETTLE_MS) {
        uint32_t window = MIN(BWM_READY_PROBE_MS, budget - (now - start));
        uint8_t ready[2];
        uint16_t len = sizeof(ready);
        bwm_uart_wake_next();
        uint32_t sent_at = bwm_send_command(BWM_CMD_GET_SYS_READY_STATUS, NULL, 0, ready, len);
        if (bwm_wait_reply(BWM_CMD_GET_SYS_READY_STATUS, &len, now, window) == PM3_SUCCESS &&
                len == 1 && ready[0] == 1) {
            bwm_confirm_reply(sent_at);
            return true;
        }
        while (GetTickCountDelta(now) < window) {
            bwm_fwd_pump();
            SpinDelay(1);
        }
        now = GetTickCount();
    }
    s_link_confirmed = false;
    return false;
}

static int bwm_command(uint16_t cmd, const uint8_t *req, uint16_t req_len,
                       uint8_t *resp, uint16_t *resp_len, uint32_t timeout_ms, bool *sent) {
    if (sent) {
        *sent = false;
    }

    if (req_len > BWM_CMD_PAYLOAD_MAX) {
        return PM3_EOVFLOW;
    }

    uint32_t start = 0;
    bool need_ready = (s_link_confirmed == false) || (s_confirmed_baud != bwm_uart_get_baud()) ||
                      (GetTickCountDelta(s_confirmed_request_tick) >= BWM_UART_IDLE_WAKE_MS);
    if (need_ready) {
        // UART wake can consume a whole frame. Send only READY until the ESP answers.
        start = GetTickCount();
        if (bwm_wait_ready(start, timeout_ms) == false) {
            return PM3_ETIMEOUT;
        }
    }

    bool want = resp && resp_len;
    uint32_t sent_at = bwm_send_command(cmd, req, req_len, want ? resp : NULL, want ? *resp_len : 0);
    if (sent) {
        *sent = true;
    }
    int result = bwm_wait_reply(cmd, want ? resp_len : NULL, need_ready ? start : GetTickCount(),
                                timeout_ms);
    if ((result == PM3_ETIMEOUT) || (cmd == BWM_CMD_REBOOT)) {
        s_link_confirmed = false;
    } else {
        // A reply proves activity since this request, even if we drained it late.
        bwm_confirm_reply(sent_at);
    }
    return result;
}

int bwm_cmd(uint16_t cmd, const uint8_t *req, uint16_t req_len,
            uint8_t *resp, uint16_t *resp_len, uint32_t timeout_ms) {
    return bwm_command(cmd, req, req_len, resp, resp_len, timeout_ms, NULL);
}

// ---------------------------------------------------------------------------

static int step(uint16_t cmd, const uint8_t *req, uint16_t rl,
                uint8_t *resp, uint16_t *resp_len, uint32_t to, const char *what) {
    int r = bwm_cmd(cmd, req, rl, resp, resp_len, to);
    if (r != PM3_SUCCESS) {
        Dbprintf("[bwm-wifi] %s failed (%d)", what, r);
    }
    return r;
}

// ESP-IDF wifi_err_reason_t values seen when a join fails
static const char *bwm_wifi_reason_str(uint8_t reason) {
    switch (reason) {
        case 2:
        case 15:
        case 202:
        case 204:
            return "wrong password?";
        case 201:
            return "network not found, BWM is 2.4 GHz only";
        case 210:
            return "no network with compatible security";
        default:
            return "join failed";
    }
}

int bwm_wifi_forward_up(const char *ssid, const char *password,
                        const char *hostname, uint16_t tcp_port, uint32_t *ip_out, uint8_t *fwd_out) {
    int r;
    uint8_t b;
    const uint32_t TO = 2000;   // per-config-step timeout (ms)

    // Keep the WebSocket server from `pm5 bwm ws on`: its status only answers while
    // it is the current forward type, and the disable below would lose that
    uint8_t ws_state = 0;
    uint16_t wsl = sizeof(ws_state);
    bool ws = (bwm_cmd(BWM_CMD_GET_WS_SERVER_STATUS, NULL, 0, &ws_state, &wsl, TO) == PM3_SUCCESS) && (wsl == 1);
    *fwd_out = ws ? BWM_WIFI_FORWARD_WS_SERVER : BWM_WIFI_FORWARD_TCP_SERVER;

    // 0) force a clean slate. If the BWM is already in forward mode (persisted
    //    NVS state or a failed boot auto-connect), SET_TO_WIFI_FORWARD_MODE
    //    takes an "already forward, skip init" path and leaves the WiFi context
    //    uninitialized, which then rejects SET_SSID. Disabling first guarantees
    //    the next forward-mode command runs the init path. Best-effort: the
    //    disable handler always acks, so ignore its result.
    (void)bwm_cmd(BWM_CMD_SET_TO_WIFI_DISABLE_MODE, NULL, 0, NULL, NULL, TO);

    // 1) forwarding target = TCP server, or the WebSocket server kept above
    b = *fwd_out;
    if ((r = step(BWM_CMD_SET_TO_WIFI_FORWARD_MODE, &b, 1, NULL, NULL, TO, "set forward mode")) != PM3_SUCCESS) return r;

    // 2) STA credentials
    if ((r = step(BWM_CMD_SET_WIFI_CONNECT_CFG_SSID, (const uint8_t *)ssid, (uint16_t)strlen(ssid), NULL, NULL, TO, "set ssid")) != PM3_SUCCESS) return r;
    if ((r = step(BWM_CMD_SET_WIFI_CONNECT_CFG_PWD, (const uint8_t *)password, (uint16_t)strlen(password), NULL, NULL, TO, "set password")) != PM3_SUCCESS) return r;

    // 3) TCP listen port (LE)
    uint8_t p2[2] = { (uint8_t)(tcp_port & 0xFF), (uint8_t)(tcp_port >> 8) };
    if ((r = step(BWM_CMD_SET_TCP_SERVER_PORT, p2, 2, NULL, NULL, TO, "set tcp port")) != PM3_SUCCESS) return r;

    // 3b) DHCP hostname - must be set before the join so it rides the DHCP request
    if ((r = step(BWM_CMD_SET_WIFI_CFG_HOST_NAME, (const uint8_t *)hostname, (uint16_t)strlen(hostname), NULL, NULL, TO, "set hostname")) != PM3_SUCCESS) return r;

    // 4) join the AP and wait for it to finish (up to ~15s)
    if ((r = step(BWM_CMD_START_WIFI_CONNECT_TASK, NULL, 0, NULL, NULL, TO, "start connect")) != PM3_SUCCESS) return r;
    uint8_t secs = 25;   // iPhone/phone hotspots can be slow to become joinable
    uint8_t wr[2] = { 2, 0 };   // "timed out" if the reply is short
    uint16_t wl = sizeof(wr);
    if ((r = step(BWM_CMD_WAIT_FOR_WIFI_CONNECT_TASK, &secs, 1, wr, &wl, 30000, "wait connect")) != PM3_SUCCESS) return r;

    // 5) wait for DHCP. The STA reports "connected" on association, before it
    //    has an address, so poll GET_IP until a non-zero IP appears. Phone
    //    hotspots can take several seconds to hand one out.
    uint32_t ip = 0;
    uint32_t dhcp_start = GetTickCount();
    for (;;) {
        uint8_t ipb[12];
        uint16_t il = sizeof(ipb);
        if ((bwm_cmd(BWM_CMD_GET_WIFI_CFG_IP_ADDR, NULL, 0, ipb, &il, TO) == PM3_SUCCESS) && (il >= 4)) {
            ip = (uint32_t)ipb[0] | ((uint32_t)ipb[1] << 8) | ((uint32_t)ipb[2] << 16) | ((uint32_t)ipb[3] << 24);
            if (ip != 0) {
                break;
            }
        }
        if (GetTickCountDelta(dhcp_start) > BWM_WIFI_DHCP_WAIT_MS) {
            break;   // gave up waiting for a lease
        }
        uint32_t t = GetTickCount();   // brief pause before re-polling
        while (GetTickCountDelta(t) < BWM_WIFI_DHCP_POLL_MS) { }
    }
    if (ip == 0) {
        // wr[0]: ESP join result, 0 joined / 1 failed (wr[1] = WiFi reason) / 2 timed out
        // PM3_ENODATA: may still come up (client hints at wifi status), PM3_EFAILED: join refused
        if (wr[0] == 0) {
            Dbprintf("[bwm-wifi] joined but no IP after DHCP wait");
        } else if (wr[0] == 1) {
            Dbprintf("[bwm-wifi] could not join: %s (reason %u)", bwm_wifi_reason_str(wr[1]), wr[1]);
            return PM3_EFAILED;
        } else {
            Dbprintf("[bwm-wifi] join timed out, no IP");
        }
        return PM3_ENODATA;
    }

    // 6) start the TCP server (binds the STA interface now that it has an IP)
    if (ws) {
        // Fails while login is on without a key; `pm5 bwm ws status` shows why
        (void)bwm_cmd(BWM_CMD_START_WS_SERVER, NULL, 0, NULL, NULL, TO);
    } else if ((r = step(BWM_CMD_START_TCP_SERVER, NULL, 0, NULL, NULL, TO, "start tcp server")) != PM3_SUCCESS) {
        return r;
    }

    *ip_out = ip;
    return PM3_SUCCESS;
}

int bwm_wifi_forward_status(uint8_t *state, uint32_t *ip_out) {
    const uint32_t TO = 2000;
    *ip_out = 0;
    *state  = BWM_WIFI_STATE_OFF;

    // Ask the ESP for the WiFi connect state (not just the IP): this tells apart
    // off / disconnected / connecting / connected, which the IP alone cannot.
    uint8_t st = 0;
    uint16_t sl = sizeof(st);
    int r = bwm_cmd(BWM_CMD_GET_WIFI_CONNECT_STATUS, NULL, 0, &st, &sl, TO);
    if (r == PM3_ETIMEOUT) {
        return r;                        // BWM genuinely not responding
    }
    if (r != PM3_SUCCESS || sl < 1) {
        *state = BWM_WIFI_STATE_OFF;      // BWM answered; WiFi subsystem is off (BLE-only)
        return PM3_SUCCESS;
    }
    *state = st;                         // 0 down, 1 connecting, 2 connected, 3 reconnecting, 4 stopped

    // Only chase an IP when actually connected.
    if (st == BWM_WIFI_STATE_CONNECTED) {
        uint8_t ipb[12];
        uint16_t il = sizeof(ipb);
        if ((bwm_cmd(BWM_CMD_GET_WIFI_CFG_IP_ADDR, NULL, 0, ipb, &il, TO) == PM3_SUCCESS) && (il >= 4)) {
            *ip_out = (uint32_t)ipb[0] | ((uint32_t)ipb[1] << 8) | ((uint32_t)ipb[2] << 16) | ((uint32_t)ipb[3] << 24);
        }
    }
    return PM3_SUCCESS;
}

int bwm_wifi_forward_down(void) {
    // The ESP tears down the STA + TCP server and persists to NVS BEFORE it acks,
    // and its command task blocks during the teardown - so that ack can outlast
    // any timeout or be dropped. A plain ack-wait therefore reports failure on a
    // disable that actually worked. Instead: fire the disable, then CONFIRM by
    // polling the connect status. Once WiFi is gone the status query returns a
    // non-timeout error (the subsystem is down) - that is our proof of success.
    (void)bwm_cmd(BWM_CMD_SET_TO_WIFI_DISABLE_MODE, NULL, 0, NULL, NULL, 3000);

    uint32_t t0 = GetTickCount();
    while (GetTickCountDelta(t0) < 12000) {   // overall cap
        uint8_t st = 0;
        uint16_t sl = sizeof(st);
        int q = bwm_cmd(BWM_CMD_GET_WIFI_CONNECT_STATUS, NULL, 0, &st, &sl, 500);
        // ETIMEOUT while the ESP is busy tearing down -> keep waiting.
        // SUCCESS with a state -> still up mid-teardown -> keep waiting.
        // any other (EFAILED etc.) -> BWM answered but WiFi is gone -> disabled.
        if (q != PM3_SUCCESS && q != PM3_ETIMEOUT) {
            return PM3_SUCCESS;
        }
        SpinDelay(300);
    }
    return PM3_ETIMEOUT;
}

// ---------------------------------------------------------------------------
// ESP OTA forwarders. Each maps a host request to one ESP OTA app_com command.
// esp_ota_begin erases the target partition and esp_ota_end finalizes + sets the
// boot slot, so those get generous timeouts.
// ---------------------------------------------------------------------------
// Read the ESP's running firmware version string (APP_CMD_GET_VERSION_INFO).
int bwm_esp_get_version(uint8_t *buf, uint16_t *buflen, uint32_t timeout_ms) {
    return bwm_cmd(BWM_CMD_GET_VERSION_INFO, NULL, 0, buf, buflen, timeout_ms);
}

// One u8-in / u8-out ESP setting round trip: send req (NULL/0 for a GET) and
// expect a one-byte reply in *out. PM3_EFAILED if the ESP acked without a payload.
static int bwm_esp_u8_cmd(uint16_t cmd, const uint8_t *req, uint16_t req_len, uint8_t *out, uint32_t timeout_ms) {
    uint16_t len = 1;
    int r = bwm_cmd(cmd, req, req_len, out, &len, timeout_ms);
    if (r == PM3_SUCCESS && len < 1) {
        r = PM3_EFAILED;
    }
    return r;
}

int bwm_esp_get_power_save(uint8_t *state, uint32_t timeout_ms) {
    return bwm_esp_u8_cmd(BWM_CMD_GET_SYS_POWER_SAVE, NULL, 0, state, timeout_ms);
}

int bwm_esp_get_ble_state(uint8_t *state, uint32_t timeout_ms) {
    return bwm_esp_u8_cmd(BWM_CMD_GET_BLE_SPP_STATUS, NULL, 0, state, timeout_ms);
}

int bwm_esp_get_free_heap(uint32_t heap[3], uint8_t *count, uint32_t timeout_ms) {
    uint8_t resp[12] = {0};
    uint16_t rlen = sizeof(resp);
    *count = 0;
    int r = bwm_cmd(BWM_CMD_GET_SYS_FREE_HEAP, NULL, 0, resp, &rlen, timeout_ms);
    if (r != PM3_SUCCESS) {
        return r;
    }
    if (rlen < 4) {
        return PM3_EFAILED;
    }
    *count = (rlen >= sizeof(resp)) ? 3 : 1;
    memcpy(heap, resp, *count * sizeof(uint32_t));
    return PM3_SUCCESS;
}

// makers seen on Espressif modules; 0x20 is XMC there, not Micron/ST
const char *bwm_flash_vendor(uint8_t mfr) {
    switch (mfr) {
        case 0x0B:
            return "XTX";
        case 0x20:
            return "XMC";
        case 0x5E:
            return "Zbit";
        case 0x68:
            return "Boya";
        case 0x85:
            return "Puya";
        case 0x9D:
            return "ISSI";
        case 0xA1:
            return "Fudan";
        case 0xC2:
            return "MXIC";
        case 0xC8:
            return "GD";
        case 0xEF:
            return "Winbond";
        default:
            return "?";
    }
}

static const char *esp_reset_str(uint8_t r) {
    // esp_reset_reason_t
    static const char *const names[] = {
        "unknown", "power-on", "external", "software", "panic", "int watchdog", "task watchdog",
        "watchdog", "deep sleep", "brownout", "sdio", "usb", "jtag", "efuse", "power glitch", "cpu lockup"
    };
    return (r < ARRAYLEN(names)) ? names[r] : "?";
}

void bwm_esp_print_runtime_stats(void) {
    uint8_t resp[512];
    uint16_t rlen = sizeof(resp);
    if ((bwm_cmd(BWM_CMD_GET_SYS_RUNTIME_STATS, NULL, 0, resp, &rlen, 300) != PM3_SUCCESS) || (rlen < 14)) {
        return;
    }
    uint32_t up = (uint32_t)resp[0] | ((uint32_t)resp[1] << 8) | ((uint32_t)resp[2] << 16) | ((uint32_t)resp[3] << 24);
    // ESP32-C2: a software restart reads as watchdog, the uptime is what tells
    Dbprintf("  BWM uptime.......... " _YELLOW_("%u") " s, last reset: %s", up, esp_reset_str(resp[4]));
    uint16_t err[4];
    for (int e = 0; e < 4; e++) {
        err[e] = (uint16_t)(resp[5 + 2 * e] | (resp[6 + 2 * e] << 8));
    }
    Dbprintf("  BWM uart rx errors.. fifo overflow " _YELLOW_("%u") ", ring full " _YELLOW_("%u") ", crc " _YELLOW_("%u") ", timeout " _YELLOW_("%u"),
             err[0], err[1], err[2], err[3]);

    // three tasks per line
    char name[3][17];
    uint16_t free_b[3];
    uint8_t k = 0;
    bool first = true;
    uint8_t count = resp[13];
    uint16_t i = 14;
    for (uint8_t t = 0; t < count; t++) {
        if (i >= rlen) {
            break;
        }
        uint8_t len = resp[i++];
        if ((i + len + 2) > rlen) {
            break;
        }
        memset(name[k], 0, sizeof(name[k]));
        memcpy(name[k], &resp[i], MIN(len, (uint8_t)16));
        i += len;
        free_b[k] = (uint16_t)(resp[i] | (resp[i + 1] << 8));
        i += 2;
        k++;
        if ((k == 3) || (t + 1 == count)) {
            const char *lead = first ? "BWM stack free......" : "                    ";
            if (k == 3) {
                Dbprintf("  %s %s " _YELLOW_("%u") ", %s " _YELLOW_("%u") ", %s " _YELLOW_("%u"), lead, name[0], free_b[0], name[1], free_b[1], name[2], free_b[2]);
            } else if (k == 2) {
                Dbprintf("  %s %s " _YELLOW_("%u") ", %s " _YELLOW_("%u"), lead, name[0], free_b[0], name[1], free_b[1]);
            } else {
                Dbprintf("  %s %s " _YELLOW_("%u"), lead, name[0], free_b[0]);
            }
            first = false;
            k = 0;
        }
    }
}

int bwm_esp_set_forward_tagged(bool on, uint8_t *applied) {
    uint8_t req = on ? 1 : 0;
    uint8_t resp = 0;
    uint16_t rlen = sizeof(resp);
    int r = bwm_cmd(BWM_CMD_SET_FORWARD_TAGGED, &req, 1, &resp, &rlen, 300);
    if (applied) {
        *applied = ((r == PM3_SUCCESS) && (rlen == 1)) ? resp : 0;
    }
    return r;
}

int bwm_esp_get_chip_info(bwm_chip_info_t *ci, uint32_t timeout_ms) {
    uint16_t rlen = sizeof(*ci);
    memset(ci, 0, sizeof(*ci));
    int r = bwm_cmd(BWM_CMD_GET_SYS_CHIP_INFO, NULL, 0, (uint8_t *)ci, &rlen, timeout_ms);
    if (r != PM3_SUCCESS) {
        return r;
    }
    return (rlen == sizeof(*ci)) ? PM3_SUCCESS : PM3_EFAILED;
}

int bwm_esp_host_value_set(uint8_t id, uint32_t value, uint32_t timeout_ms) {
    uint8_t req[5] = { id };
    memcpy(&req[1], &value, sizeof(value));
    return bwm_cmd(BWM_CMD_SET_SYS_HOST_VALUE, req, sizeof(req), NULL, NULL, timeout_ms);
}

int bwm_esp_host_value_get(uint8_t id, uint32_t *value, uint32_t timeout_ms) {
    uint8_t resp[5] = {0};
    uint16_t len = sizeof(resp);
    int res = bwm_cmd(BWM_CMD_GET_SYS_HOST_VALUE, &id, 1, resp, &len, timeout_ms);
    if (res != PM3_SUCCESS) {
        return res;
    }
    if (len < sizeof(resp) || resp[0] == 0) {
        return PM3_ENODATA;
    }
    memcpy(value, &resp[1], sizeof(*value));
    return PM3_SUCCESS;
}

int bwm_esp_set_ble_enable(bool on, uint8_t *stored) {
    uint8_t v = on ? 1 : 0;
    return bwm_esp_u8_cmd(BWM_CMD_SET_BLE_ENABLE, &v, 1, stored, 3000);
}

int bwm_esp_set_ble_bonding(bool on) {
    uint8_t v = on ? 1 : 0;
    return bwm_cmd(BWM_CMD_SET_BLE_BONDING_ENABLE, &v, 1, NULL, NULL, 3000);
}

int bwm_esp_set_ble_key(const uint8_t key[6]) {
    return bwm_cmd(BWM_CMD_SET_BLE_BONDING_KEY, key, 6, NULL, NULL, 3000);
}

int bwm_esp_ble_forget(uint8_t idx) {
    if (idx == 0xFF) {
        return bwm_cmd(BWM_CMD_CLEAR_BLE_BONDED, NULL, 0, NULL, NULL, 3000);
    }
    return bwm_cmd(BWM_CMD_DEL_BLE_BONDED, &idx, 1, NULL, NULL, 3000);
}

int bwm_esp_set_ble_txpower(uint8_t type, uint8_t level) {
    uint8_t req[2] = { type, level };
    return bwm_cmd(BWM_CMD_SET_BLE_TX_POWER, req, sizeof(req), NULL, NULL, 3000);
}

int bwm_esp_ble_restart(void) {
    uint8_t state = 0;
    int res = bwm_esp_get_ble_state(&state, 3000);
    if (res != PM3_SUCCESS || state == 0) {
        return res;   // stopped (or switched off): nothing to restart
    }
    res = bwm_cmd(BWM_CMD_STOP_BLE_SPP, NULL, 0, NULL, NULL, 3000);
    if (res != PM3_SUCCESS) {
        return res;
    }
    return bwm_cmd(BWM_CMD_START_BLE_SPP, NULL, 0, NULL, NULL, 3000);
}

int bwm_esp_ble_status(bwm_ble_status_t *st) {
    memset(st, 0xFF, sizeof(*st));
    // The first query wakes a light-sleeping module; the rest land while it is up.
    // Its timeout is also the only one we pay when no module answers at all.
    int res = bwm_esp_get_ble_state(&st->state, 1500);
    if (res == PM3_ETIMEOUT) {
        return res;
    }
    (void)bwm_esp_u8_cmd(BWM_CMD_GET_BLE_ENABLE, NULL, 0, &st->enabled, 800);   // older fw: CMD_ERROR or silence
    (void)bwm_esp_u8_cmd(BWM_CMD_GET_BLE_BONDING_ENABLE, NULL, 0, &st->bonding, 1500);
    uint16_t len = sizeof(st->passkey);
    (void)bwm_cmd(BWM_CMD_GET_BLE_BONDING_KEY, NULL, 0, (uint8_t *)st->passkey, &len, 1500);
    uint8_t type = 0;
    (void)bwm_esp_u8_cmd(BWM_CMD_GET_BLE_TX_POWER, &type, 1, &st->txp_adv, 1500);
    type = 1;
    (void)bwm_esp_u8_cmd(BWM_CMD_GET_BLE_TX_POWER, &type, 1, &st->txp_conn, 1500);
    len = sizeof(st->addr);
    (void)bwm_cmd(BWM_CMD_GET_BLE_DEVICE_ADDR, NULL, 0, st->addr, &len, 1500);
    memset(st->name, 0, sizeof(st->name));
    len = sizeof(st->name) - 1;
    if (bwm_esp_get_ble_name((uint8_t *)st->name, &len) != PM3_SUCCESS) {
        st->name[0] = 0;
    }
    st->bonded_count = 0;
    uint8_t n = 0;
    if (bwm_esp_u8_cmd(BWM_CMD_GET_BLE_BONDED_NUMS, NULL, 0, &n, 1500) == PM3_SUCCESS) {
        for (uint8_t i = 0; i < n && i < BWM_BLE_BONDED_MAX; i++) {
            len = 7;
            if (bwm_cmd(BWM_CMD_GET_BLE_BONDED_ADDR, &i, 1, st->bonded[i], &len, 1500) == PM3_SUCCESS && len == 7) {
                st->bonded_count++;
            } else {
                break;
            }
        }
    }
    return PM3_SUCCESS;
}

int bwm_esp_set_power_save(bool on, uint8_t *state) {
    // Applied at once on the ESP (no reboot) and saved to its NVS; the reply
    // carries the state the ESP ended up in.
    uint8_t v = on ? 1 : 0;
    return bwm_esp_u8_cmd(BWM_CMD_SET_SYS_POWER_SAVE, &v, 1, state, 3000);
}

int bwm_esp_full_speed_hold(bool hold, uint32_t timeout_ms) {
    uint8_t v = hold ? 1 : 0;
    uint8_t applied = 0;
    return bwm_esp_u8_cmd(BWM_CMD_SET_SYS_FULL_SPEED_HOLD, &v, 1, &applied, timeout_ms);
}

static int bwm_ws_restart_if_running(void) {
    uint8_t state = 0;
    if (bwm_esp_u8_cmd(BWM_CMD_GET_WS_SERVER_STATUS, NULL, 0, &state, 2000) != PM3_SUCCESS || state == 0) {
        return PM3_SUCCESS;
    }
    int res = bwm_cmd(BWM_CMD_STOP_WS_SERVER, NULL, 0, NULL, NULL, 5000);
    if (res != PM3_SUCCESS) {
        return res;
    }
    return bwm_cmd(BWM_CMD_START_WS_SERVER, NULL, 0, NULL, NULL, 5000);
}

static void bwm_ws_fill_status(bwm_ws_status_t *st) {
    memset(st, 0, sizeof(*st));
    st->state = BWM_WS_STATE_INACTIVE;
    uint8_t wifi_state = BWM_WIFI_STATE_OFF;
    uint32_t ip = 0;
    (void)bwm_wifi_forward_status(&wifi_state, &ip);
    st->wifi_state = wifi_state;
    st->ip = ip;
    if (bwm_esp_u8_cmd(BWM_CMD_GET_WS_SERVER_STATUS, NULL, 0, &st->state, 2000) != PM3_SUCCESS) {
        st->state = BWM_WS_STATE_INACTIVE;
        return;
    }
    uint8_t p[2] = {0};
    uint16_t len = sizeof(p);
    if (bwm_cmd(BWM_CMD_GET_WS_SERVER_PORT, NULL, 0, p, &len, 2000) == PM3_SUCCESS && len >= 2) {
        st->port = p[0] | (p[1] << 8);
    }
    len = BWM_WS_PATH_MAX;
    (void)bwm_cmd(BWM_CMD_GET_WS_SERVER_PATH, NULL, 0, (uint8_t *)st->path, &len, 2000);
    (void)bwm_esp_u8_cmd(BWM_CMD_GET_WS_SERVER_AUTH_ENABLE, NULL, 0, &st->login, 2000);
    (void)bwm_esp_u8_cmd(BWM_CMD_GET_WS_SERVER_AUTH_KEY_SET, NULL, 0, &st->key_set, 2000);
}

int bwm_esp_ws(uint8_t action, const uint8_t *arg, uint16_t alen, bwm_ws_status_t *st) {
    int res = PM3_SUCCESS;
    uint8_t type;
    switch (action) {
        case BWM_WS_ACTION_STATUS:
            break;
        case BWM_WS_ACTION_ON:
            type = BWM_WIFI_FORWARD_WS_SERVER;
            res = bwm_cmd(BWM_CMD_SET_TO_WIFI_FORWARD_MODE, &type, 1, NULL, NULL, 10000);
            if (res == PM3_SUCCESS) {
                // Fails while login is on without a key, or before WiFi has an IP; status shows why
                (void)bwm_cmd(BWM_CMD_START_WS_SERVER, NULL, 0, NULL, NULL, 5000);
            }
            break;
        case BWM_WS_ACTION_OFF:
            type = BWM_WIFI_FORWARD_TCP_SERVER;
            res = bwm_cmd(BWM_CMD_SET_TO_WIFI_FORWARD_MODE, &type, 1, NULL, NULL, 10000);
            break;
        case BWM_WS_ACTION_PORT:
            res = (alen == 2) ? bwm_cmd(BWM_CMD_SET_WS_SERVER_PORT, arg, 2, NULL, NULL, 3000) : PM3_EINVARG;
            if (res == PM3_SUCCESS) {
                res = bwm_ws_restart_if_running();
            }
            break;
        case BWM_WS_ACTION_PATH:
            res = (alen >= 1 && alen <= BWM_WS_PATH_MAX) ? bwm_cmd(BWM_CMD_SET_WS_SERVER_PATH, arg, alen, NULL, NULL, 3000) : PM3_EINVARG;
            if (res == PM3_SUCCESS) {
                res = bwm_ws_restart_if_running();
            }
            break;
        case BWM_WS_ACTION_LOGIN:
            res = (alen == 1) ? bwm_cmd(BWM_CMD_SET_WS_SERVER_AUTH_ENABLE, arg, 1, NULL, NULL, 3000) : PM3_EINVARG;
            break;
        case BWM_WS_ACTION_KEY:
            res = (alen >= BWM_WS_KEY_MIN && alen <= BWM_WS_KEY_MAX) ? bwm_cmd(BWM_CMD_SET_WS_SERVER_AUTH_KEY, arg, alen, NULL, NULL, 3000) : PM3_EINVARG;
            break;
        default:
            res = PM3_EINVARG;
            break;
    }
    if (res != PM3_SUCCESS) {
        return res;
    }
    bwm_ws_fill_status(st);
    return PM3_SUCCESS;
}

int bwm_esp_get_wifi_ps(uint8_t *mode) {
    return bwm_esp_u8_cmd(BWM_CMD_GET_WIFI_CFG_PS_MODE, NULL, 0, mode, 3000);
}

int bwm_esp_set_wifi_ps(uint8_t mode, uint8_t *applied) {
    return bwm_esp_u8_cmd(BWM_CMD_SET_WIFI_CFG_PS_MODE, &mode, 1, applied, 3000);
}

int bwm_esp_get_ble_name(uint8_t *buf, uint16_t *buflen) {
    return bwm_cmd(BWM_CMD_GET_BLE_DEVICE_NAME, NULL, 0, buf, buflen, 3000);
}

int bwm_esp_set_ble_name(const uint8_t *name, uint16_t len) {
    // The ESP validates length and stores the name in NVS; it applies at BLE
    // startup, so the caller reboots the ESP afterwards to make it take effect.
    return bwm_cmd(BWM_CMD_SET_BLE_DEVICE_NAME, name, len, NULL, NULL, 3000);
}

static bool s_ota_restart_ble;

int bwm_esp_ota_begin(uint32_t total_size, bool stop_ble) {
    // SILENCE ESP log forwarding for the OTA. With it on, the ESP's background
    // log broadcasts (WiFi/coex/BLE) interleave with the per-chunk acks across
    // the thousands of round-trips; one landing in an ack window drops that
    // chunk's reply -> random PM3_ETIMEOUT. Restored in bwm_esp_ota_end().
    // Best-effort: ignore failure.
    uint8_t off = 0;
    (void)bwm_cmd(BWM_CMD_LOG_FORWARD_ENABLE, &off, 1, NULL, NULL, 500);

    // Stop background BLE during the flash erase only on a known non-BLE link.
    if (stop_ble) {
        s_ota_restart_ble = true;
        (void)bwm_cmd(BWM_CMD_STOP_BLE_SPP, NULL, 0, NULL, NULL, 2000);
    }

    // Do NOT retune the UART here. Version already proved the current baud
    // works; dropping 921600 -> 460800/460000 can leave the ESP on one rate
    // and the AT32 on the other, after which every OTA_BEGIN times out.

    uint8_t p[4] = {
        (uint8_t)(total_size & 0xFF), (uint8_t)((total_size >> 8) & 0xFF),
        (uint8_t)((total_size >> 16) & 0xFF), (uint8_t)((total_size >> 24) & 0xFF)
    };
    return bwm_cmd(BWM_CMD_OTA_BEGIN, p, sizeof(p), NULL, NULL, BWM_OTA_BEGIN_TIMEOUT_MS);
}

int bwm_esp_ota_write(const uint8_t *data, uint16_t len) {
    // Documented OTA has no resume/offset: the payload is the raw chunk, written
    // sequentially. A dropped chunk cannot be re-sent (it would double-write and
    // fail the OTA_END size check) - recovery is to restart the whole OTA, which
    // the client does. Keep a generous timeout so a slow flash write is not
    // mistaken for a drop.
    return bwm_cmd(BWM_CMD_OTA_WRITE, data, len, NULL, NULL, BWM_OTA_WRITE_TIMEOUT_MS);
}

static void bwm_esp_ota_restore(void) {
    uint8_t on = 1;
    (void)bwm_cmd(BWM_CMD_LOG_FORWARD_ENABLE, &on, 1, NULL, NULL, 500);
    if (s_ota_restart_ble &&
            bwm_cmd(BWM_CMD_START_BLE_SPP, NULL, 0, NULL, NULL, 2000) == PM3_SUCCESS) {
        s_ota_restart_ble = false;
    }
}

int bwm_esp_ota_end(void) {
    int r = bwm_cmd(BWM_CMD_OTA_END, NULL, 0, NULL, NULL, 20000);
    bwm_esp_ota_restore();
    return r;
}

int bwm_esp_ota_abort(void) {
    // Restore logs + BLE. Leave the UART baud alone (see begin). The ESP's
    // incomplete OTA state is discarded by the next BEGIN.
    bwm_esp_ota_restore();
    return PM3_SUCCESS;
}

int bwm_esp_reboot(void) {
    // The ESP acks then calls esp_restart() - the ack itself may or may not
    // make it back before the UART goes away, so treat a timeout here as a
    // benign race, not a failure: the reboot was still requested.
    bool sent;
    int r = bwm_command(BWM_CMD_REBOOT, NULL, 0, NULL, NULL, 3000, &sent);
    return (sent && r == PM3_ETIMEOUT) ? PM3_SUCCESS : r;
}
