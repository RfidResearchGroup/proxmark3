//-----------------------------------------------------------------------------
// BWM WiFi bring-up (PM5 / AT32 side).
//
// Drives the BWM ESP32 into STA + TCP-server forward mode over the existing
// app_com UART4 link, so the pm3 client can connect with `tcp:<bwm-ip>:<port>`.
// This is the request/response counterpart to bwm_forward's transparent path:
// it is used at setup time, when no PM3 traffic is being forwarded.
//-----------------------------------------------------------------------------
#ifndef BWM_WIFI_H
#define BWM_WIFI_H

#include "common.h"
#include "pm3_cmd.h"   // bwm_ble_status_t

// app_com command codes (authoritative, from BWM main/app_com_defs.h)
#define BWM_CMD_SET_TO_WIFI_DISABLE_MODE   2000   // no payload: tear down WiFi, back to BLE-only
#define BWM_CMD_SET_TO_WIFI_FORWARD_MODE   2001   // payload: 1 byte forward type (0 = TCP server)
#define BWM_CMD_GET_WIFI_CFG_IP_ADDR       2020   // resp: 3x uint32 LE {ip, netmask, gw}

// After association the STA reports "connected" before DHCP completes, so we
// poll GET_IP until a non-zero address appears (or give up).
#ifndef BWM_WIFI_DHCP_WAIT_MS
#define BWM_WIFI_DHCP_WAIT_MS   20000   // total time to wait for a DHCP lease
#endif
#ifndef BWM_WIFI_DHCP_POLL_MS
#define BWM_WIFI_DHCP_POLL_MS   500     // gap between GET_IP polls
#endif
#define BWM_CMD_SET_WIFI_CONNECT_CFG_SSID  2023   // payload: SSID bytes
#define BWM_CMD_SET_WIFI_CONNECT_CFG_PWD   2025   // payload: password bytes
#define BWM_CMD_SET_WIFI_CFG_HOST_NAME     2021   // payload: hostname bytes (no NUL)
#define BWM_CMD_START_WIFI_CONNECT_TASK    2048   // no payload
#define BWM_CMD_GET_WIFI_CONNECT_STATUS    2050   // resp: 1 byte status
#define BWM_CMD_WAIT_FOR_WIFI_CONNECT_TASK 2051   // payload: 1 byte timeout(s); resp: {result, err_reason}
#define BWM_CMD_START_TCP_SERVER           2201   // no payload
#define BWM_CMD_SET_TCP_SERVER_PORT        2205   // payload: uint16 LE port

#define BWM_WIFI_FORWARD_TCP_SERVER        0      // wifi_forward_type_t::WIFI_FORWARD_TCP_SERVER
#ifndef BWM_CMD_CMD_ERROR
#define BWM_CMD_CMD_ERROR                  8091   // slave bcast: command error report
#endif
#define BWM_CMD_LOG_FORWARD_ENABLE         1014   // payload: u8 (0=stop, non-zero=start)
#define BWM_CMD_LOG_MESSAGE                8090   // slave bcast: ESP_LOGx output (string)

// Low-level: send one app_com HOST_CMD and wait for its SLAVE_RESP.
// resp/resp_len may be NULL if no response payload is expected.
// Returns PM3_SUCCESS on the matching ack, PM3_EFAILED on a CMD_ERROR report,
// PM3_ETIMEOUT if no response within timeout_ms.
int bwm_cmd(uint16_t cmd, const uint8_t *req, uint16_t req_len,
            uint8_t *resp, uint16_t *resp_len, uint32_t timeout_ms);

// High-level: full STA-join + TCP-server bring-up. On success writes the
// BWM's IPv4 (host byte order, a in low byte) to *ip_out.
// PM3_ENODATA: no IP yet but not refused (may still come up), PM3_EFAILED: join refused.
// *fwd_out: BWM_WIFI_FORWARD_TCP_SERVER, or _WS_SERVER when `pm5 bwm ws on` was kept.
int bwm_wifi_forward_up(const char *ssid, const char *password,
                        const char *hostname, uint16_t tcp_port, uint32_t *ip_out, uint8_t *fwd_out);

// Tear down WiFi forward mode (disconnect STA + stop TCP server, back to
// BLE-only). Persisted on the BWM so it stays off across reboots.
int bwm_wifi_forward_down(void);

// Query current forward-mode connection state without reconfiguring. Writes the
// BWM IPv4 (host order, a in low byte; 0 if none) to *ip_out and 1/0 to
// *connected (true == has a DHCP lease). Returns PM3_EFAILED if the BWM/UART
// does not answer.
// WiFi connect state reported by --status (mirrors the ESP enum; 0xFF = off).
#define BWM_WIFI_STATE_DISCONNECTED  0
#define BWM_WIFI_STATE_CONNECTING    1
#define BWM_WIFI_STATE_CONNECTED     2
#define BWM_WIFI_STATE_RECONNECT     3
#define BWM_WIFI_STATE_STOPPED       4
#define BWM_WIFI_STATE_OFF           0xFF
int bwm_wifi_forward_status(uint8_t *state, uint32_t *ip_out);

// ESP OTA over the BWM UART link (no header/soldering): drives the ESP's own
// OTA commands to reflash a *working* BWM to a new ESP image.
#define BWM_CMD_OTA_BEGIN   1800   // req: u32 total size
#define BWM_CMD_OTA_WRITE   1801   // req: firmware chunk
#define BWM_CMD_OTA_END     1802   // no payload: finalize + set boot partition
// After a working OTA_END, the ESP has marked the new partition bootable but
// does not reboot on its own - REBOOT must be sent explicitly (DEV.md 12.8).
#define BWM_CMD_REBOOT      1803
// BEGIN erases (or finishes aborting) an OTA slot. A 1.8 MB erase on ESP32-C2
// commonly takes 20-40 s, so this must be well above the old 15 s race.
#ifndef BWM_OTA_BEGIN_TIMEOUT_MS
#define BWM_OTA_BEGIN_TIMEOUT_MS   60000
#endif
#ifndef BWM_OTA_WRITE_TIMEOUT_MS
#define BWM_OTA_WRITE_TIMEOUT_MS   20000
#endif
#define BWM_CMD_GET_VERSION_INFO   1000   // resp: running firmware version string
#define BWM_CMD_GET_SYS_FREE_HEAP  1002   // resp: u32 free [+ u32 lowest since boot + u32 largest block]
#define BWM_CMD_GET_SYS_READY_STATUS 1018 // resp: u8 1=ready; bwm_cmd() probes it after idle
#define BWM_CMD_GET_SYS_CHIP_INFO  1023   // resp: bwm_chip_info_t. Newer ESP fw only
#define BWM_CMD_GET_SYS_RUNTIME_STATS 1024 // resp: u32 uptime s, u8 reset reason, 4 x u16 uart rx errors, u8 n, n x {u8 len, name, u16 stack free}
#define BWM_CMD_SET_SYS_FULL_SPEED_HOLD 1025  // req: u8 0=release 1=hold; resp: u8 applied. Not persisted, ESP drops it 300 s after the last hold
#define BWM_CMD_STOP_BLE_SPP       4022   // no payload: stop BLE during OTA (flash contention)
#define BWM_CMD_START_BLE_SPP      4021   // no payload: restore BLE after OTA
#define BWM_CMD_SET_BLE_DEVICE_NAME 4002   // req: name bytes
#define BWM_CMD_GET_BLE_DEVICE_NAME 4003   // resp: current BLE device name string
// ESP power-save switch (DFS + light sleep + low-duty advertising), persisted on
// the ESP. Both return the ESP's applied state in *state.
#define BWM_CMD_SET_SYS_POWER_SAVE 1019   // req: u8 0=off 1=on; resp: u8 applied state
#define BWM_CMD_GET_SYS_POWER_SAVE 1020   // resp: u8 state
int bwm_esp_get_power_save(uint8_t *state, uint32_t timeout_ms);
// Hold the ESP at full clock while the AT32 flashes itself; PM3_EFAILED on older ESP fw.
int bwm_esp_full_speed_hold(bool hold, uint32_t timeout_ms);
// Host settings the module stores for us (app_host NVS); the ids are ours.
#define BWM_CMD_SET_SYS_HOST_VALUE 1021   // req: [id u8][value u32]; resp: u32
#define BWM_CMD_GET_SYS_HOST_VALUE 1022   // req: [id u8]; resp: [present u8][value u32]
#define BWM_HOSTVAL_AUTOOFF_ENABLED 0
#define BWM_HOSTVAL_AUTOOFF_IDLE_S  1
#define BWM_HOSTVAL_AUTOOFF_UNPLUG  2
int bwm_esp_host_value_set(uint8_t id, uint32_t value, uint32_t timeout_ms);
// PM3_SUCCESS with the value, PM3_ENODATA if never stored, else the link error.
int bwm_esp_host_value_get(uint8_t id, uint32_t *value, uint32_t timeout_ms);
#define BWM_CMD_GET_BLE_SPP_STATUS 4020   // resp: u8 0=stopped 1=advertising 2=client connected
#define BWM_BLE_STATE_CONNECTED    2
int bwm_esp_get_ble_state(uint8_t *state, uint32_t timeout_ms);
// heap[0..2] = free, lowest since boot, largest block; *count = words filled (older ESP fw: 1)
int bwm_esp_get_free_heap(uint32_t heap[3], uint8_t *count, uint32_t timeout_ms);
typedef struct {
    uint8_t model;          // esp_chip_model_t, 12 = ESP32-C2
    uint8_t pkg;            // eFuse package version
    uint16_t revision;      // MXX, 102 = v1.2
    uint32_t features;
    uint32_t flash_id;      // JEDEC: manufacturer << 16 | type << 8 | capacity
    uint32_t flash_size;    // physical, bytes
} PACKED bwm_chip_info_t;
int bwm_esp_get_chip_info(bwm_chip_info_t *ci, uint32_t timeout_ms);
// Debug: ESP uptime, reset reason and per-task free stack (hw status at debug level)
void bwm_esp_print_runtime_stats(void);
// Per-host forwarding on/off (BWM_CMD_SET_FORWARD_TAGGED). PM3_EFAILED: ESP fw without it.
int bwm_esp_set_forward_tagged(bool on, uint8_t *applied);
// JEDEC manufacturer byte -> flash maker name, "?" if unknown
const char *bwm_flash_vendor(uint8_t mfr);

// BLE settings behind `pm5 bwm ble` (app_com_defs.h, BLE block @4000).
#define BWM_CMD_GET_BLE_DEVICE_ADDR    4007   // resp: 6 bytes
#define BWM_CMD_SET_BLE_BONDING_ENABLE 4008   // req: u8; takes effect at the next stack start
#define BWM_CMD_GET_BLE_BONDING_ENABLE 4009   // resp: u8
#define BWM_CMD_SET_BLE_BONDING_KEY    4010   // req: 6 ASCII digits
#define BWM_CMD_GET_BLE_BONDING_KEY    4011   // resp: 6 ASCII digits
#define BWM_CMD_GET_BLE_BONDED_NUMS    4012   // resp: u8 count
#define BWM_CMD_GET_BLE_BONDED_ADDR    4013   // req: u8 index; resp: addr[6] + type
#define BWM_CMD_DEL_BLE_BONDED         4014   // req: u8 index
#define BWM_CMD_CLEAR_BLE_BONDED       4015   // no payload
#define BWM_CMD_SET_BLE_TX_POWER       4018   // req: [type][level]
#define BWM_CMD_GET_BLE_TX_POWER       4019   // req: u8 type; resp: u8 level
#define BWM_CMD_SET_BLE_ENABLE         4023   // req: u8 (persisted, applied at once); resp: u8 stored. Newer ESP fw only
#define BWM_CMD_GET_BLE_ENABLE         4024   // resp: u8
int bwm_esp_set_ble_enable(bool on, uint8_t *stored);
int bwm_esp_set_ble_bonding(bool on);
int bwm_esp_set_ble_key(const uint8_t key[6]);
int bwm_esp_ble_forget(uint8_t idx);        // 0xFF = all
int bwm_esp_set_ble_txpower(uint8_t type, uint8_t level);
// Stop + start the stack so a bonding change applies; no-op while it is stopped.
int bwm_esp_ble_restart(void);
// Best-effort snapshot for `pm5 bwm ble`; fields the module cannot answer read 0xFF.
// PM3_ETIMEOUT (nothing filled in) when the module does not answer the first query.
int bwm_esp_ble_status(bwm_ble_status_t *st);
// ESP WiFi modem power-save type (0 none, 1 min, 2 max), persisted on the ESP.
#define BWM_CMD_SET_WIFI_CFG_PS_MODE 2052   // req: u8 mode; resp: u8 applied mode
#define BWM_CMD_GET_WIFI_CFG_PS_MODE 2053   // resp: u8 mode
// WebSocket server (app_com_defs.h, WS block @2700). Config commands need the
// WebSocket forward type to be selected.
#define BWM_WIFI_FORWARD_WS_SERVER         5
#define BWM_CMD_GET_WS_SERVER_STATUS       2700   // resp: u8 0 stopped 1 listening 2 logging in 3 logged in
#define BWM_CMD_START_WS_SERVER            2701
#define BWM_CMD_STOP_WS_SERVER             2702
#define BWM_CMD_SET_WS_SERVER_PORT         2703   // req: u16 LE
#define BWM_CMD_GET_WS_SERVER_PORT         2704   // resp: u16 LE
#define BWM_CMD_SET_WS_SERVER_PATH         2705   // req: path bytes
#define BWM_CMD_GET_WS_SERVER_PATH         2706   // resp: path string
#define BWM_CMD_SET_WS_SERVER_AUTH_ENABLE  2707   // req: u8
#define BWM_CMD_GET_WS_SERVER_AUTH_ENABLE  2708   // resp: u8
#define BWM_CMD_SET_WS_SERVER_AUTH_KEY     2709   // req: 16..64 bytes, write-only
#define BWM_CMD_GET_WS_SERVER_AUTH_KEY_SET 2710   // resp: u8
// Run one BWM_WS_ACTION_*, then fill *st. PM3_EFAILED if the module refused the action.
int bwm_esp_ws(uint8_t action, const uint8_t *arg, uint16_t alen, bwm_ws_status_t *st);
int bwm_esp_get_wifi_ps(uint8_t *mode);
int bwm_esp_set_wifi_ps(uint8_t mode, uint8_t *applied);
int bwm_esp_set_power_save(bool on, uint8_t *state);
int bwm_esp_get_version(uint8_t *buf, uint16_t *buflen, uint32_t timeout_ms);
int bwm_esp_get_ble_name(uint8_t *buf, uint16_t *buflen);
int bwm_esp_set_ble_name(const uint8_t *name, uint16_t len);
int bwm_esp_ota_begin(uint32_t total_size, bool stop_ble);
int bwm_esp_ota_write(const uint8_t *data, uint16_t len);
int bwm_esp_ota_end(void);
int bwm_esp_reboot(void);
int bwm_esp_ota_abort(void);

#endif
