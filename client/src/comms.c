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
// Code for communicating with the proxmark3 hardware.
//-----------------------------------------------------------------------------

#include "comms.h"

#include <inttypes.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <errno.h>
#include <sys/time.h>

#include "uart/uart.h"
#include "uart/ringbuffer.h"
#include "ui.h"
#include "crc16.h"
#include "util.h" // g_pendingPrompt
#include "util_posix.h" // msclock
#include "util_darwin.h" // en/dis-ableNapp();
#include "usart_defs.h"
#include "commonutil.h"   // sprint_bitrate

// #define COMMS_DEBUG
// #define COMMS_DEBUG_RAW

// Serial port that we are communicating with the PM3 on.
static serial_port sp = NULL;

communication_arg_t g_conn;
capabilities_t g_pm3_capabilities;

static pthread_t communication_thread;
static pthread_t reconnect_thread;

static bool reconnect_ok = false;

static bool comm_thread_dead = false;
static bool comm_raw_mode = false;
static uint8_t *comm_raw_data = NULL;
static size_t comm_raw_len = 0;
static size_t comm_raw_pos = 0;
static RingBuffer *comm_raw_stream = NULL;
static bool comm_raw_stream_mode = false;
static bool comm_raw_stream_stopping = false;
static int comm_raw_stream_status = PM3_SUCCESS;
static pthread_mutex_t comm_raw_stream_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t comm_raw_stream_sig = PTHREAD_COND_INITIALIZER;

// Transmit buffer.
// OLD frame, followed by zeros that pad it to whole 64 byte USB packets when asked
static struct {
    PacketCommandOLD c;
    uint8_t pad[64 - (sizeof(PacketCommandOLD) % 64)];
} PACKED txBuffer;
static size_t txBufferOLDLen;
static PacketCommandNGRaw txBufferNG;
static size_t txBufferNGLen;
static bool txBuffer_pending = false;
static pthread_mutex_t txBufferMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t txBufferSig = PTHREAD_COND_INITIALIZER;

// Used by PacketResponseReceived as a ring buffer for messages that are yet to be
// processed by a command handler (WaitForResponse{,Timeout})
static PacketResponseNG rxBuffer[CMD_BUFFER_SIZE];

// Points to the next empty position to write to
static int cmd_head = 0;

// Points to the position of the last unread command
static int cmd_tail = 0;

// to lock rxBuffer operations from different threads
static pthread_mutex_t rxBufferMutex = PTHREAD_MUTEX_INITIALIZER;

// Global start time for WaitForResponseTimeout & dl_it, so we can reset timeout when we get packets
// as sending lot of these packets can slow down things wuite a lot on slow links (e.g. hw status or lf read at 9600)
static uint64_t timeout_start_time;

static uint64_t last_packet_time;

static bool dl_it(uint8_t *dest, uint32_t bytes, PacketResponseNG *response, size_t ms_timeout, bool show_warning, bool show_progress, uint32_t rec_cmd, uint32_t req_cmd);

// Wait until the comm thread has actually put a queued command on the wire.
// Callers used to sleep a fixed guess instead, which was reasonable when a
// command could sit in the buffer for a whole receive timeout; it is now sent
// within a millisecond or so.
bool WaitForTxIdle(uint32_t ms_timeout) {

    uint64_t start = msclock();

    for (;;) {

        pthread_mutex_lock(&txBufferMutex);
        bool pending = txBuffer_pending;
        pthread_mutex_unlock(&txBufferMutex);

        if (pending == false) {
            return true;
        }
        if (msclock() - start >= ms_timeout) {
            return false;
        }

        xyield(); // just to avoid CPU busy loop
    }
}

static void send_command_old(uint64_t cmd, uint64_t arg0, uint64_t arg1, uint64_t arg2, const void *data, size_t len, bool pad) {

    PacketCommandOLD c = {CMD_UNKNOWN, {0, 0, 0}, {{0}}};

    if (len > PM3_CMD_DATA_SIZE_OLD) {
        PrintAndLogEx(WARNING, "Sending " _RED_("%zu") " bytes of payload is too much for OLD frames, abort", len);
        return;
        // return PM3_EOUTOFBOUND;
    }

    c.cmd = cmd;
    c.arg[0] = arg0;
    c.arg[1] = arg1;
    c.arg[2] = arg2;
    if (len && data) {
        memcpy(&c.d, data, len);
    }


#ifdef COMMS_DEBUG
    PrintAndLogEx(NORMAL, "Sending %s", "OLD");
#endif
#ifdef COMMS_DEBUG_RAW
    print_hex_break((uint8_t *)&c.cmd, sizeof(c.cmd), 32);
    print_hex_break((uint8_t *)&c.arg, sizeof(c.arg), 32);
    print_hex_break((uint8_t *)&c.d, sizeof(c.d), 32);
#endif

    if (g_session.pm3_present == false) {
        PrintAndLogEx(WARNING, "Sending bytes to Proxmark3 failed ( " _RED_("offline") " )");
        return;
    }

    pthread_mutex_lock(&txBufferMutex);
    /**
    This causes hangups at times, when the pm3 unit is unresponsive or disconnected. The main console thread is alive,
    but comm thread just spins here. Not good.../holiman
    **/
    while (txBuffer_pending && (IsCommunicationThreadDead() == false)) {
        // wait for communication thread to complete sending a previous command
        pthread_cond_wait(&txBufferSig, &txBufferMutex);
    }
    // a dead thread never sends it
    if (txBuffer_pending) {
        pthread_mutex_unlock(&txBufferMutex);
        return;
    }

    txBuffer.c = c;
    txBufferOLDLen = pad ? sizeof(txBuffer) : sizeof(PacketCommandOLD);
    txBuffer_pending = true;

    // tell communication thread that a new command can be send
    pthread_cond_signal(&txBufferSig);

    pthread_mutex_unlock(&txBufferMutex);

    // and interrupt its receive, which it would otherwise sit out in full
    // before looking at the send buffer at all
    uart_wakeup();

//__atomic_test_and_set(&txcmd_pending, __ATOMIC_SEQ_CST);
}

// Simple alias to track usages linked to the Bootloader, these commands must not be migrated.
// - commands sent to enter bootloader mode as we might have to talk to old firmwares
// - commands sent to the bootloader as it only supports OLD frames (which will always be the case for old BL)
void SendCommandBL(uint64_t cmd, uint64_t arg0, uint64_t arg1, uint64_t arg2, void *data, size_t len) {
    SendCommandOLD(cmd, arg0, arg1, arg2, data, len);
}

// Same, padded to 576 bytes so that back to back commands never share a USB packet.
// Only for bootroms with DEVICE_INFO_FLAG_UNDERSTANDS_WRITE_PIPELINE.
void SendCommandBLPadded(uint64_t cmd, uint64_t arg0, uint64_t arg1, uint64_t arg2, void *data, size_t len) {
    send_command_old(cmd, arg0, arg1, arg2, data, len, true);
}

void SendCommandOLD(uint64_t cmd, uint64_t arg0, uint64_t arg1, uint64_t arg2, const void *data, size_t len) {
    send_command_old(cmd, arg0, arg1, arg2, data, len, false);
}

void SendCommandNG(uint16_t cmd, uint8_t *data, size_t len) {
#ifdef COMMS_DEBUG
    PrintAndLogEx(INFO, "Sending NG");
#endif

    if (!g_session.pm3_present) {
        PrintAndLogEx(INFO, "Sending bytes to proxmark failed - offline");
        return;
    }
    uint16_t maxlen = g_conn.max_cmd_data_size;
    if (len > maxlen) {
        PrintAndLogEx(WARNING, "Sending " _RED_("%zu") " bytes of payload is too much for this device ( max " _YELLOW_("%u") " ), abort", len, maxlen);
        return;
    }

    PacketCommandNGPostamble *tx_post = (PacketCommandNGPostamble *)((uint8_t *)&txBufferNG + sizeof(PacketCommandNGPreamble) + len);

    pthread_mutex_lock(&txBufferMutex);
    /**
    This causes hangups at times, when the pm3 unit is unresponsive or disconnected. The main console thread is alive,
    but comm thread just spins here. Not good.../holiman
    **/
    while (txBuffer_pending && (IsCommunicationThreadDead() == false)) {
        // wait for communication thread to complete sending a previous command
        pthread_cond_wait(&txBufferSig, &txBufferMutex);
    }
    // a dead thread never sends it
    if (txBuffer_pending) {
        pthread_mutex_unlock(&txBufferMutex);
        return;
    }

    txBufferNG.pre.magic = COMMANDNG_PREAMBLE_MAGIC;
    txBufferNG.pre.ng = true;
    txBufferNG.pre.length = len;
    txBufferNG.pre.cmd = cmd;
    if (len > 0 && data) {
        memcpy(&txBufferNG.data, data, len);
    }

    if ((g_conn.send_via_fpc_usart && g_conn.send_with_crc_on_fpc) || ((!g_conn.send_via_fpc_usart) && g_conn.send_with_crc_on_usb)) {
        uint8_t first = 0, second = 0;
        compute_crc(CRC_14443_A, (uint8_t *)&txBufferNG, sizeof(PacketCommandNGPreamble) + len, &first, &second);
        tx_post->crc = (first << 8) + second;
    } else {
        tx_post->crc = COMMANDNG_POSTAMBLE_MAGIC;
    }

    txBufferNGLen = sizeof(PacketCommandNGPreamble) + len + sizeof(PacketCommandNGPostamble);

#ifdef COMMS_DEBUG_RAW
    print_hex_break((uint8_t *)&txBufferNG.pre, sizeof(PacketCommandNGPreamble), 32);
    print_hex_break((uint8_t *)&txBufferNG.data, len, 32);
    print_hex_break((uint8_t *)tx_post, sizeof(PacketCommandNGPostamble), 32);
#endif
    txBuffer_pending = true;

    // tell communication thread that a new command can be send
    pthread_cond_signal(&txBufferSig);

    pthread_mutex_unlock(&txBufferMutex);

    // and interrupt its receive, which it would otherwise sit out in full
    // before looking at the send buffer at all
    uart_wakeup();

//__atomic_test_and_set(&txcmd_pending, __ATOMIC_SEQ_CST);
}


/**
 * @brief This method should be called when sending a new command to the pm3. In case any old
 *  responses from previous commands are stored in the buffer, a call to this method should clear them.
 *  A better method could have been to have explicit command-ACKS, so we can know which ACK goes to which
 *  operation. Right now we'll just have to live with this.
 */
void clearCommandBuffer(void) {
    //This is a very simple operation
    pthread_mutex_lock(&rxBufferMutex);
    cmd_tail = cmd_head;
    pthread_mutex_unlock(&rxBufferMutex);
}
/**
 * @brief storeCommand stores a USB command in a circular buffer
 * @param UC
 */
static void storeReply(const PacketResponseNG *packet) {
    pthread_mutex_lock(&rxBufferMutex);
    if ((cmd_head + 1) % CMD_BUFFER_SIZE == cmd_tail) {
        //If these two are equal, we're about to overwrite in the
        // circular buffer.
        PrintAndLogEx(FAILED, "WARNING: Command buffer about to overwrite command! This needs to be fixed!");
        fflush(stdout);
    }
    //Store the command at the 'head' location
    PacketResponseNG *destination = &rxBuffer[cmd_head];
    memcpy(destination, packet, sizeof(PacketResponseNG));

    //increment head and wrap
    cmd_head = (cmd_head + 1) % CMD_BUFFER_SIZE;
    pthread_mutex_unlock(&rxBufferMutex);
}
/**
 * @brief getCommand gets a command from an internal circular buffer.
 * @param response location to write command
 * @return 1 if response was returned, 0 if nothing has been received
 */
static int getReply(PacketResponseNG *packet) {
    pthread_mutex_lock(&rxBufferMutex);
    //If head == tail, there's nothing to read, or if we just got initialized
    if (cmd_head == cmd_tail)  {
        pthread_mutex_unlock(&rxBufferMutex);
        return 0;
    }

    //Pick out the next unread command
    memcpy(packet, &rxBuffer[cmd_tail], sizeof(PacketResponseNG));

    //Increment tail - this is a circular buffer, so modulo buffer size
    cmd_tail = (cmd_tail + 1) % CMD_BUFFER_SIZE;

    pthread_mutex_unlock(&rxBufferMutex);
    return 1;
}

//-----------------------------------------------------------------------------
// Entry point into our code: called whenever we received a packet over USB
// that we weren't necessarily expecting, for example a debug print.
//-----------------------------------------------------------------------------
static void PacketResponseReceived(PacketResponseNG *packet) {

    // we got a packet, reset WaitForResponseTimeout timeout
    uint64_t prev_clk = __atomic_load_n(&last_packet_time, __ATOMIC_SEQ_CST);
    uint64_t clk = msclock();
    __atomic_store_n(&timeout_start_time,  clk, __ATOMIC_SEQ_CST);
    __atomic_store_n(&last_packet_time, clk, __ATOMIC_SEQ_CST);
    (void) prev_clk;
//    PrintAndLogEx(NORMAL, "[%07"PRIu64"] RECV %s magic %08x length %04x status %04x crc %04x cmd %04x",
//                clk - prev_clk, packet->ng ? "NG" : "OLD", packet->magic, packet->length, packet->status, packet->crc, packet->cmd);

    switch (packet->cmd) {
        // First check if we are handling a debug message
        case CMD_DEBUG_PRINT_STRING: {

            char s[PM3_CMD_DATA_SIZE + 1];
            memset(s, 0x00, sizeof(s));

            size_t len;
            uint16_t flag;
            if (packet->ng) {
                struct d {
                    uint16_t flag;
                    uint8_t buf[PM3_CMD_DATA_SIZE - sizeof(uint16_t)];
                } PACKED;
                const struct d *data = (struct d *)&packet->data.asBytes;
                len = packet->length - sizeof(data->flag);
                flag = data->flag;
                memcpy(s, data->buf, len);
            } else {
                len = MIN(packet->oldarg[0], PM3_CMD_DATA_SIZE);
                flag = packet->oldarg[1];
                memcpy(s, packet->data.asBytes, len);
            }

            if (flag & FLAG_LOG) {
                if (g_pendingPrompt) {
                    PrintAndLogEx(NORMAL, "");
                    g_pendingPrompt = false;
                }
                //PrintAndLogEx(NORMAL, "[" _MAGENTA_("pm3") "] ["_BLUE_("#")"] " "%s", s);
                PrintAndLogEx(NORMAL, "[" _BLUE_("#") "] %s", s);
            } else {
                if (flag & FLAG_INPLACE) {
                    PrintAndLogEx(NORMAL, "\r" NOLF);
                }

                PrintAndLogEx(NORMAL, "%s" NOLF, s);

                if (flag & FLAG_NEWLINE) {
                    PrintAndLogEx(NORMAL, "");
                }
            }
            break;
        }
        case CMD_DEBUG_PRINT_INTEGERS: {
            if (packet->ng == false) {
                PrintAndLogEx(NORMAL, "[" _MAGENTA_("pm3") "] ["_BLUE_("#")"] " "%" PRIx64 ", %" PRIx64 ", %" PRIx64 ""
                              , packet->oldarg[0]
                              , packet->oldarg[1]
                              , packet->oldarg[2]
                             );
            }
            break;
        }
        // iceman:  hw status - down the path on device, runs printusbspeed which starts sending a lot of
        // CMD_DOWNLOAD_BIGBUF packages which is not dealt with. I wonder if simply ignoring them will
        // work. lets try it.
        default: {
            storeReply(packet);
            break;
        }
    }
}

// The reconnect device thread.
// When communication thread is dead,   start up and try to start it again
void *uart_reconnect(void *targ) {

    const communication_arg_t *connection = (communication_arg_t *)targ;

#if defined(__MACH__) && defined(__APPLE__)
    disableAppNap("Proxmark3 polling UART");
#endif

    uint32_t speed = USART_BAUD_RATE;
    if (connection->uart_speed) {
        speed = connection->uart_speed;
    }

    while (1) {
        // throttle
        msleep(200);
        if (OpenProxmarkSilent(&g_session.current_device, connection->serial_port_name, speed) == false) {
            continue;
        }

        if (g_session.pm3_present && (TestProxmark(g_session.current_device) != PM3_SUCCESS)) {
            CloseProxmark(g_session.current_device);
        } else {
            break;
        }
    }


#if defined(__MACH__) && defined(__APPLE__)
    enableAppNap();
#endif

    __atomic_test_and_set(&reconnect_ok, __ATOMIC_SEQ_CST);

    pthread_exit(NULL);
    return NULL;
}

void StartReconnectProxmark(void) {
    pthread_create(&reconnect_thread, NULL, &uart_reconnect, &g_conn);
}

bool IsReconnectedOk(void) {
    bool ret = __atomic_load_n(&reconnect_ok, __ATOMIC_SEQ_CST);
    return ret;
}

// Longest a TCP link may stall inside a reply frame, WiFi power save runs past the rx timeout
#define COMM_TCP_FRAME_STALL_MS 3000

// TCP delivers a stalled frame late. USB, serial and BLE deliver it whole, UDP may lose it
static bool frame_may_stall(void) {
    return (g_conn.send_via_ip == PM3_TCPv4) || (g_conn.send_via_ip == PM3_TCPv6);
}

// Reads the rest of a started frame, on TCP until deadline
static int uart_receive_rest(uint8_t *buf, uint32_t len, uint32_t *rxlen, uint64_t deadline) {
    do {
        uint32_t got = 0;
        int res = uart_receive(sp, buf + *rxlen, len - *rxlen, &got);
        *rxlen += got;
        if ((res != PM3_SUCCESS) && (res != PM3_ENODATA)) {
            return res;
        }
    } while ((*rxlen < len) && frame_may_stall() && (msclock() < deadline));

    return (*rxlen == len) ? PM3_SUCCESS : PM3_ETIMEOUT;
}

// The communications thread.
// signals to main thread when a response is ready to process.
//
static void
#ifdef __has_attribute
#if __has_attribute(force_align_arg_pointer)
__attribute__((force_align_arg_pointer))
#endif
#endif
*uart_communication(void *targ) {
    const communication_arg_t *connection = (communication_arg_t *)targ;
    uint32_t rxlen;
    bool commfailed = false;
    PacketResponseNG rx;
    PacketResponseNGRaw rx_raw;
    // Stash the last state of is_receiving_raw, to detect if state changed
    bool is_receiving_raw_last = false;

#if defined(__MACH__) && defined(__APPLE__)
    disableAppNap("Proxmark3 polling UART");
#endif

    // is this connection->run a cross thread call?
    while (connection->run) {
        rxlen = 0;
        bool ACK_received = false;
        bool error = false;
        int res;

        // Signal to main thread that communications seems off.
        // main thread will kill and restart this thread.
        if (commfailed) {
            if (g_conn.last_command != CMD_HARDWARE_RESET &&
                    g_conn.last_command != CMD_START_FLASH) {
                PrintAndLogEx(WARNING, "\nCommunicating with Proxmark3 device " _RED_("failed"));
            }
            __atomic_test_and_set(&comm_thread_dead, __ATOMIC_SEQ_CST);
            break;
        }

        bool is_receiving_raw = __atomic_load_n(&comm_raw_mode, __ATOMIC_SEQ_CST);
        bool is_receiving_stream = __atomic_load_n(&comm_raw_stream_mode, __ATOMIC_SEQ_CST);

        if (is_receiving_stream) {
            pthread_mutex_lock(&comm_raw_stream_mutex);
            if (comm_raw_stream_stopping) {
                is_receiving_raw = false;
                is_receiving_stream = false;
                // Finish raw cleanup before another receive buffer can be installed.
                is_receiving_raw_last = false;
                __atomic_store_n(&comm_raw_data, NULL, __ATOMIC_SEQ_CST);
                __atomic_store_n(&comm_raw_mode, false, __ATOMIC_SEQ_CST);
                __atomic_store_n(&comm_raw_stream_mode, false, __ATOMIC_SEQ_CST);
                pthread_cond_broadcast(&comm_raw_stream_sig);
            }
            pthread_mutex_unlock(&comm_raw_stream_mutex);
        }

        if (is_receiving_raw && is_receiving_stream) {
            uint8_t data[COMM_RAW_RECEIVE_LEN];

            res = uart_receive(sp, data, sizeof(data), &rxlen);
            __atomic_add_fetch(&comm_raw_pos, rxlen, __ATOMIC_SEQ_CST);
            pthread_mutex_lock(&comm_raw_stream_mutex);
            if ((comm_raw_stream != NULL) && (comm_raw_stream_status == PM3_SUCCESS)) {
                if (res == PM3_SUCCESS) {
                    if (rxlen > (uint32_t)RingBuf_getAvailableSize(comm_raw_stream)) {
                        comm_raw_stream_status = PM3_EOVFLOW;
                    } else {
                        RingBuf_enqueueBatch(comm_raw_stream, data, rxlen);
                    }
                } else if (res != PM3_ENODATA) {
                    comm_raw_stream_status = res;
                }
                if ((rxlen != 0) || (comm_raw_stream_status != PM3_SUCCESS)) {
                    pthread_cond_broadcast(&comm_raw_stream_sig);
                }
            }
            pthread_mutex_unlock(&comm_raw_stream_mutex);
            if (res == PM3_ENOTTY) {
                commfailed = true;
            }
        } else if (is_receiving_raw) {
            uint8_t *bufferData = __atomic_load_n(&comm_raw_data, __ATOMIC_SEQ_CST); // read only
            size_t bufferLen = __atomic_load_n(&comm_raw_len, __ATOMIC_SEQ_CST); // read only
            size_t bufferPos = __atomic_load_n(&comm_raw_pos, __ATOMIC_SEQ_CST); // read and write
            if (bufferPos < bufferLen) {
                size_t rxMaxLen = bufferLen - bufferPos;

                rxMaxLen = MIN(COMM_RAW_RECEIVE_LEN, rxMaxLen);

                res = uart_receive(sp, bufferData + bufferPos, rxMaxLen, &rxlen);
                if (res == PM3_SUCCESS) {
                    uint64_t clk = msclock();
                    __atomic_store_n(&timeout_start_time,  clk, __ATOMIC_SEQ_CST);
                    __atomic_store_n(&comm_raw_pos, bufferPos + rxlen, __ATOMIC_SEQ_CST);
                } else if (res != PM3_ENODATA) {
                    PrintAndLogEx(WARNING, "Error when reading raw data: %zu/%zu, %d", bufferPos, bufferLen, res);
                    error = true;
                    if (res == PM3_ENOTTY) {
                        commfailed = true;
                    }
                }
            } else {
                // Ignore data when bufferPos >= bufferLen and is_receiving_raw has not been set to false
                uint8_t dummyData[64];
                uint32_t dummyLen;
                uart_receive(sp, dummyData, sizeof(dummyData), &dummyLen);
            }
        } else {
            if (is_receiving_raw_last) {
                // is_receiving_raw changed from true to false

                // Set the buffer as undefined
                // comm_raw_data == NULL is used in SetCommunicationReceiveMode()
                __atomic_store_n(&comm_raw_data, NULL, __ATOMIC_SEQ_CST);
            }
            res = uart_receive(sp, (uint8_t *)&rx_raw.pre, sizeof(PacketResponseNGPreamble), &rxlen);

            // one budget for the whole frame, counted from its first bytes
            uint64_t frame_deadline = msclock() + COMM_TCP_FRAME_STALL_MS;
            if ((res == PM3_SUCCESS) && (rxlen > 0) && (rxlen < sizeof(PacketResponseNGPreamble)) && frame_may_stall()) {
                res = uart_receive_rest((uint8_t *)&rx_raw.pre, sizeof(PacketResponseNGPreamble), &rxlen, frame_deadline);
            }

            if ((res == PM3_SUCCESS) && (rxlen == sizeof(PacketResponseNGPreamble))) {

                rx.magic = rx_raw.pre.magic;
                uint16_t length = rx_raw.pre.length;
                rx.ng = rx_raw.pre.ng;
                rx.status = rx_raw.pre.status;
                rx.reason = rx_raw.pre.reason;
                rx.cmd = rx_raw.pre.cmd;

                if (rx.magic == RESPONSENG_PREAMBLE_MAGIC) { // New style NG reply

                    if (length > PM3_CMD_DATA_SIZE) {
                        PrintAndLogEx(WARNING, "Received packet frame with incompatible length: 0x%04x", length);
                        error = true;
                    }

                    if ((!error) && (length > 0)) { // Get the variable length payload

                        rxlen = 0;
                        res = uart_receive_rest((uint8_t *)&rx_raw.data, length, &rxlen, frame_deadline);

                        if ((res != PM3_SUCCESS) || (rxlen != length)) {

                            PrintAndLogEx(WARNING, "Received packet frame with variable part too short? %d/%d", rxlen, length);
                            error = true;

                        } else {

                            if (rx.ng) {      // Received a valid NG frame

                                memcpy(&rx.data, &rx_raw.data, length);
                                rx.length = length;
                                if ((rx.cmd == g_conn.last_command) && (rx.status == PM3_SUCCESS)) {
                                    ACK_received = true;
                                }

                            } else {
                                uint64_t arg[3];
                                if (length < sizeof(arg)) {
                                    PrintAndLogEx(WARNING, "Received MIX packet frame with incompatible length: 0x%04x", length);
                                    error = true;
                                }

                                if (!error) { // Received a valid MIX frame

                                    memcpy(arg, &rx_raw.data, sizeof(arg));
                                    rx.oldarg[0] = arg[0];
                                    rx.oldarg[1] = arg[1];
                                    rx.oldarg[2] = arg[2];
                                    memcpy(&rx.data, ((uint8_t *)&rx_raw.data) + sizeof(arg), length - sizeof(arg));
                                    rx.length = length - sizeof(arg);

                                    if (rx.cmd == CMD_ACK) {
                                        ACK_received = true;
                                    }
                                }
                            }
                        }
                    } else if ((!error) && (length == 0)) { // we received an empty frame

                        if (rx.ng) {
                            rx.length = 0; // set received length to 0
                        } else {  // old frames can't be empty
                            PrintAndLogEx(WARNING, "Received empty MIX packet frame ( length: 0x00 )");
                            error = true;
                        }

                    }

                    if (!error) {                        // Get the postamble
                        rxlen = 0;
                        res = uart_receive_rest((uint8_t *)&rx_raw.foopost, sizeof(PacketResponseNGPostamble), &rxlen, frame_deadline);
                        if ((res != PM3_SUCCESS) || (rxlen != sizeof(PacketResponseNGPostamble))) {
                            PrintAndLogEx(WARNING, "Received packet frame without postamble");
                            error = true;
                        }
                    }

                    if (!error) {                        // Check CRC, accept MAGIC as placeholder
                        rx.crc = rx_raw.foopost.crc;

                        if (rx.crc != RESPONSENG_POSTAMBLE_MAGIC) {

                            uint8_t first, second;
                            compute_crc(CRC_14443_A, (uint8_t *)&rx_raw, sizeof(PacketResponseNGPreamble) + length, &first, &second);

                            if ((first << 8) + second != rx.crc) {
                                PrintAndLogEx(WARNING, "Received packet frame with invalid CRC %02X%02X <> %04X", first, second, rx.crc);
                                error = true;
                            }
                        }
                    }
                    if (!error) {             // Received a valid OLD frame
#ifdef COMMS_DEBUG
                        PrintAndLogEx(NORMAL, "Receiving %s:", rx.ng ? "NG" : "MIX");
#endif
#ifdef COMMS_DEBUG_RAW
                        print_hex_break((uint8_t *)&rx_raw.pre, sizeof(PacketResponseNGPreamble), 32);
                        print_hex_break((uint8_t *)&rx_raw.data, rx_raw.pre.length, 32);
                        print_hex_break((uint8_t *)&rx_raw.foopost, sizeof(PacketResponseNGPostamble), 32);
#endif
                        PacketResponseReceived(&rx);
                    }
                } else {                               // Old style reply
                    PacketResponseOLD rx_old;
                    memcpy(&rx_old, &rx_raw.pre, sizeof(PacketResponseNGPreamble));

                    rxlen = 0;
                    res = uart_receive_rest(((uint8_t *)&rx_old) + sizeof(PacketResponseNGPreamble), sizeof(PacketResponseOLD) - sizeof(PacketResponseNGPreamble), &rxlen, frame_deadline);
                    if ((res != PM3_SUCCESS) || (rxlen != sizeof(PacketResponseOLD) - sizeof(PacketResponseNGPreamble))) {
                        PrintAndLogEx(WARNING, "Received packet OLD frame with payload too short? %d/%zu", rxlen, sizeof(PacketResponseOLD) - sizeof(PacketResponseNGPreamble));
                        error = true;
                    }
                    if (!error) {
#ifdef COMMS_DEBUG
                        PrintAndLogEx(NORMAL, "Receiving OLD:");
#endif
#ifdef COMMS_DEBUG_RAW
                        print_hex_break((uint8_t *)&rx_old.cmd, sizeof(rx_old.cmd), 32);
                        print_hex_break((uint8_t *)&rx_old.arg, sizeof(rx_old.arg), 32);
                        print_hex_break((uint8_t *)&rx_old.d, sizeof(rx_old.d), 32);
#endif
                        rx.ng = false;
                        rx.magic = 0;
                        rx.status = 0;
                        rx.crc = 0;
                        rx.cmd = rx_old.cmd;
                        rx.oldarg[0] = rx_old.arg[0];
                        rx.oldarg[1] = rx_old.arg[1];
                        rx.oldarg[2] = rx_old.arg[2];
                        rx.length = PM3_CMD_DATA_SIZE_OLD;
                        memcpy(&rx.data, &rx_old.d, rx.length);
                        PacketResponseReceived(&rx);
                        if (rx.cmd == CMD_ACK) {
                            ACK_received = true;
                        }
                    }
                }
            } else {
                if (rxlen > 0) {
                    PrintAndLogEx(WARNING, "Received packet frame preamble too short: %d/%zu", rxlen, sizeof(PacketResponseNGPreamble));
                    error = true;
                }
                if (res == PM3_ENOTTY) {
                    commfailed = true;
                }
            }
        }

        is_receiving_raw_last = is_receiving_raw;

        // Resync after a framing error.
        if (error && (is_receiving_raw == false)) {
            uint8_t discard[256];
            uint32_t discarded = 0;
            for (uint8_t round = 0; round < 32; round++) {
                uint32_t drained = 0;
                if (uart_receive(sp, discard, sizeof(discard), &drained) != PM3_SUCCESS) {
                    break;
                }
                if (drained == 0) {
                    break;
                }
                discarded += drained;
            }
            PrintAndLogEx(WARNING, "Resynchronising, dropped %u byte(s)", discarded);
        }

        pthread_mutex_lock(&txBufferMutex);

        if (connection->block_after_ACK) {
            // if we just received an ACK, wait here until a new command is to be transmitted
            // This is only working on OLD frames, and only used by flasher and flashmem
            if (ACK_received) {
#ifdef COMMS_DEBUG
                PrintAndLogEx(NORMAL, "Received ACK, fast TX mode: ignoring other RX till TX");
#endif
                // CloseProxmark() clears run and signals, so a close without a next command ends the wait
                while ((txBuffer_pending == false) && connection->run) {
                    pthread_cond_wait(&txBufferSig, &txBufferMutex);
                }
            }
        }

        if (txBuffer_pending) {

            if (txBufferNGLen) { // NG packet
                res = uart_send(sp, (uint8_t *) &txBufferNG, txBufferNGLen);
                if (res == PM3_EIO) {
                    commfailed = true;
                }
                g_conn.last_command = txBufferNG.pre.cmd;
                txBufferNGLen = 0;
            } else {
                res = uart_send(sp, (uint8_t *) &txBuffer, txBufferOLDLen);
                if (res == PM3_EIO) {
                    commfailed = true;
                }
                g_conn.last_command = txBuffer.c.cmd;
            }

            txBuffer_pending = false;

            // main thread doesn't know send failed...

            // tell main thread that txBuffer is empty
            pthread_cond_signal(&txBufferSig);
        }

        pthread_mutex_unlock(&txBufferMutex);
    }

    // wake senders waiting on a buffer this thread will never send
    pthread_mutex_lock(&txBufferMutex);
    pthread_cond_broadcast(&txBufferSig);
    pthread_mutex_unlock(&txBufferMutex);

    pthread_mutex_lock(&comm_raw_stream_mutex);
    if (__atomic_load_n(&comm_raw_stream_mode, __ATOMIC_SEQ_CST)) {
        if (comm_raw_stream_status == PM3_SUCCESS) {
            comm_raw_stream_status = PM3_ENOTTY;
        }
        __atomic_store_n(&comm_raw_mode, false, __ATOMIC_SEQ_CST);
        __atomic_store_n(&comm_raw_stream_mode, false, __ATOMIC_SEQ_CST);
        pthread_cond_broadcast(&comm_raw_stream_sig);
    }
    pthread_mutex_unlock(&comm_raw_stream_mutex);

    // when thread dies, we close the serial port.
    uart_close(sp);
    sp = NULL;

#if defined(__MACH__) && defined(__APPLE__)
    enableAppNap();
#endif

    pthread_exit(NULL);
    return NULL;
}

bool IsCommunicationThreadDead(void) {
    bool ret = __atomic_load_n(&comm_thread_dead, __ATOMIC_SEQ_CST);
    return ret;
}



// To start raw receive mode:
// 1. Call SetCommunicationRawReceiveBuffer(...)
// 2. Call SetCommunicationReceiveMode(true)
//
// To stop raw receive mode:
// Call SetCommunicationReceiveMode(false)
//
// Note:
// 1. The receiving thread won't accept any normal packets after calling
// SetCommunicationReceiveMode(true). You need to call
// SetCommunicationReceiveMode(false) to stop the raw receiving process.
// 2. If the received size >= len used in SetCommunicationRawReceiveBuffer(),
// The receiving thread will ignore the incoming data to prevent overflow.
// 3. Normally you only need WaitForRawDataTimeout() rather than the
// low level functions like SetCommunicationReceiveMode(),
// SetCommunicationRawReceiveBuffer() and GetCommunicationRawReceiveNum()

bool SetCommunicationReceiveMode(bool isRawMode) {
    if (isRawMode) {
        const uint8_t *buffer = __atomic_load_n(&comm_raw_data, __ATOMIC_SEQ_CST);
        if (buffer == NULL) {
            PrintAndLogEx(ERR, "Buffer for raw data is not set");
            return false;
        }
    }
    __atomic_store_n(&comm_raw_mode, isRawMode, __ATOMIC_SEQ_CST);
    return true;
}

void SetCommunicationRawReceiveBuffer(uint8_t *buffer, size_t len) {
    __atomic_store_n(&comm_raw_data,  buffer, __ATOMIC_SEQ_CST);
    __atomic_store_n(&comm_raw_len,  len, __ATOMIC_SEQ_CST);
    __atomic_store_n(&comm_raw_pos,  0, __ATOMIC_SEQ_CST);
}

size_t GetCommunicationRawReceiveNum(void) {
    return __atomic_load_n(&comm_raw_pos, __ATOMIC_SEQ_CST);
}

int StartRawDataStream(size_t capacity) {
    if ((capacity == 0) || (capacity > INT_MAX)) {
        return PM3_EINVARG;
    }
    if (!g_session.pm3_present || !g_conn.run || IsCommunicationThreadDead()) {
        return PM3_ENOTTY;
    }

    pthread_mutex_lock(&comm_raw_stream_mutex);
    if ((comm_raw_stream != NULL) || __atomic_load_n(&comm_raw_mode, __ATOMIC_SEQ_CST)) {
        pthread_mutex_unlock(&comm_raw_stream_mutex);
        return PM3_EINIT;
    }
    comm_raw_stream = RingBuf_create(capacity);
    if (comm_raw_stream == NULL) {
        pthread_mutex_unlock(&comm_raw_stream_mutex);
        return PM3_EMALLOC;
    }
    comm_raw_stream_status = PM3_SUCCESS;
    comm_raw_stream_stopping = false;
    __atomic_store_n(&comm_raw_pos, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&comm_raw_stream_mode, true, __ATOMIC_SEQ_CST);
    __atomic_store_n(&comm_raw_mode, true, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&comm_raw_stream_mutex);
    uart_wakeup();
    return PM3_SUCCESS;
}

int ReadRawDataStream(uint8_t *buffer, size_t len, uint32_t ms_timeout) {
    struct timeval now;
    struct timespec deadline = {0};
    int ret = PM3_SUCCESS, waited = 0;

    if (((buffer == NULL) && (len != 0)) || (len > INT_MAX)) {
        return PM3_EINVARG;
    }
    if (len == 0) {
        return 0;
    }
    if (ms_timeout != 0) {
        if (gettimeofday(&now, NULL) != 0) {
            return PM3_EIO;
        }
        deadline.tv_sec = now.tv_sec + ms_timeout / 1000;
        deadline.tv_nsec = now.tv_usec * 1000 + (ms_timeout % 1000) * 1000000;
        if (deadline.tv_nsec >= 1000000000) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000;
        }
    }

    pthread_mutex_lock(&comm_raw_stream_mutex);
    while (true) {
        if (comm_raw_stream == NULL) {
            ret = PM3_EINIT;
            break;
        }
        if (!RingBuf_isEmpty(comm_raw_stream)) {
            ret = RingBuf_dequeueBatch(comm_raw_stream, buffer, len);
            break;
        }
        if (comm_raw_stream_status != PM3_SUCCESS) {
            ret = comm_raw_stream_status;
            break;
        }
        if (!g_conn.run || IsCommunicationThreadDead()) {
            ret = PM3_ENOTTY;
            break;
        }
        if (comm_raw_stream_stopping) {
            ret = PM3_EOPABORTED;
            break;
        }
        if ((ms_timeout == 0) || (waited == ETIMEDOUT)) {
            break;
        }
        if (waited != 0) {
            ret = PM3_EIO;
            break;
        }
        waited = pthread_cond_timedwait(&comm_raw_stream_sig, &comm_raw_stream_mutex, &deadline);
    }
    pthread_mutex_unlock(&comm_raw_stream_mutex);
    return ret;
}

void StopRawDataStream(void) {
    pthread_mutex_lock(&comm_raw_stream_mutex);
    if (comm_raw_stream != NULL) {
        comm_raw_stream_stopping = true;
        uart_wakeup();
        // The RX thread acknowledges between reads, before entering framed mode.
        while (__atomic_load_n(&comm_raw_stream_mode, __ATOMIC_SEQ_CST) && !IsCommunicationThreadDead() && g_conn.run) {
            pthread_cond_wait(&comm_raw_stream_sig, &comm_raw_stream_mutex);
        }
        RingBuf_destroy(comm_raw_stream);
        comm_raw_stream = NULL;
        __atomic_store_n(&comm_raw_mode, false, __ATOMIC_SEQ_CST);
        __atomic_store_n(&comm_raw_stream_mode, false, __ATOMIC_SEQ_CST);
        pthread_cond_broadcast(&comm_raw_stream_sig);
    }
    pthread_mutex_unlock(&comm_raw_stream_mutex);
}

bool OpenProxmarkSilent(pm3_device_t **dev, const char *port, uint32_t speed) {

    sp = uart_open(port, speed, true);

    // check result of uart opening
    if (sp == INVALID_SERIAL_PORT) {
        sp = NULL;
        return false;
    } else if (sp == CLAIMED_SERIAL_PORT) {
        sp = NULL;
        return false;
    } else {
        // start the communication thread
        if (port != g_conn.serial_port_name) {
            uint16_t len = MIN(strlen(port), FILE_PATH_SIZE - 1);
            memset(g_conn.serial_port_name, 0, FILE_PATH_SIZE);
            memcpy(g_conn.serial_port_name, port, len);
        }
        g_conn.run = true;
        g_conn.block_after_ACK = false;
        // Flags to tell where to add CRC on sent replies
        g_conn.send_with_crc_on_usb = false;
        g_conn.send_with_crc_on_fpc = true;
        // "Session" flag, to tell via which interface next msgs should be sent: USB or FPC USART
        g_conn.send_via_fpc_usart = false;

        pthread_create(&communication_thread, NULL, &uart_communication, &g_conn);
        __atomic_clear(&comm_thread_dead, __ATOMIC_SEQ_CST);
        __atomic_clear(&reconnect_ok, __ATOMIC_SEQ_CST);

        g_session.pm3_present = true; // TODO support for multiple devices

        fflush(stdout);
        if (*dev == NULL) {
            *dev = calloc(sizeof(pm3_device_t), sizeof(uint8_t));
            if (*dev == NULL) {
                PrintAndLogEx(ERR, "Failed to allocate memory for pm3_device_t");
                uart_close(sp);
                sp = NULL;
                return false;
            }
        }
        (*dev)->g_conn = &g_conn; // TODO g_conn shouldn't be global
        return true;
    }
}

bool OpenProxmark(pm3_device_t **dev, const char *port, bool wait_for_port, int timeout, bool flash_mode, uint32_t speed) {

    if (wait_for_port == false) {
        PrintAndLogEx(SUCCESS, "Using UART port " _GREEN_("%s"), port);
        sp = uart_open(port, speed, false);
    } else {
        PrintAndLogEx(SUCCESS, "Waiting for Proxmark3 to appear on " _YELLOW_("%s"), port);
        fflush(stdout);
        // Flasher mode polls serial ports every 100 ms, the countdown still counts 500 ms steps.
        // Not network ports: each failed connect prints an error.
        bool net = (strncmp(port, "tcp:", 4) == 0) || (strncmp(port, "udp:", 4) == 0) ||
                   (strncmp(port, "bt:", 3) == 0) || (strncmp(port, "ble:", 4) == 0) ||
                   (strncmp(port, "ws://", 5) == 0);
        const int polls_per_step = (flash_mode && (net == false)) ? 5 : 1;
        int openCount = 0;
        int polls = 0;
        PrintAndLogEx(INPLACE, "% 3i", timeout);
        do {
            sp = uart_open(port, speed, false);
            // flasher mode only waits before a retry, not once the port is open
            if ((flash_mode == false) || (sp == INVALID_SERIAL_PORT) || (sp == CLAIMED_SERIAL_PORT)) {
                msleep(500 / polls_per_step);
            }
            if ((++polls % polls_per_step) == 0) {
                PrintAndLogEx(INPLACE, "% 3i", timeout - openCount - 1);
                openCount++;
            }

        } while (openCount < timeout && (sp == INVALID_SERIAL_PORT || sp == CLAIMED_SERIAL_PORT));
    }

    // check result of uart opening
    if (sp == INVALID_SERIAL_PORT) {
        PrintAndLogEx(WARNING, "\n" _RED_("ERROR:") " invalid serial port " _YELLOW_("%s"), port);
        PrintAndLogEx(HINT, "Hint: Try the shell script `" _YELLOW_("`./pm3 --list") "` to get a list of possible serial ports");
        sp = NULL;
        return false;
    } else if (sp == CLAIMED_SERIAL_PORT) {
        PrintAndLogEx(WARNING, "\n" _RED_("ERROR:") " serial port " _YELLOW_("%s") " is claimed by another process", port);
        PrintAndLogEx(HINT, "Hint: Try the shell script `" _YELLOW_("./pm3 --list") "` to get a list of possible serial ports");

        sp = NULL;
        return false;
    } else {
        // start the communication thread
        if (port != g_conn.serial_port_name) {
            uint16_t len = MIN(strlen(port), FILE_PATH_SIZE - 1);
            memset(g_conn.serial_port_name, 0, FILE_PATH_SIZE);
            memcpy(g_conn.serial_port_name, port, len);
        }
        g_conn.run = true;
        g_conn.block_after_ACK = flash_mode;
        // Flags to tell where to add CRC on sent replies
        g_conn.send_with_crc_on_usb = false;
        g_conn.send_with_crc_on_fpc = true;
        // "Session" flag, to tell via which interface next msgs should be sent: USB or FPC USART
        g_conn.send_via_fpc_usart = false;

        pthread_create(&communication_thread, NULL, &uart_communication, &g_conn);
        __atomic_clear(&comm_thread_dead, __ATOMIC_SEQ_CST);
        g_session.pm3_present = true; // TODO support for multiple devices

        fflush(stdout);
        if (*dev == NULL) {
            *dev = calloc(1, sizeof(pm3_device_t));
            if (*dev == NULL) {
                PrintAndLogEx(ERR, "Failed to allocate memory for pm3_device_t");
                uart_close(sp);
                sp = NULL;
                return false;
            }
        }
        (*dev)->g_conn = &g_conn; // TODO g_conn shouldn't be global
        return true;
    }
}

int SetHfFieldTimeout(uint32_t timeout_sec, bool quiet) {
    if (g_session.pm3_present == false) {
        return PM3_ENOTTY;
    }

    uint32_t timeout_ms = timeout_sec * 1000U;

    clearCommandBuffer();
    SendCommandNG(CMD_SET_HF_FIELD_TIMEOUT, (uint8_t *)&timeout_ms, sizeof(timeout_ms));

    PacketResponseNG resp;
    if (WaitForResponseTimeoutW(CMD_SET_HF_FIELD_TIMEOUT, &resp, 1000, false) == false) {
        if (!quiet) {
            PrintAndLogEx(WARNING, "timeout while setting HF field timeout");
        }
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS && !quiet) {
        PrintAndLogEx(WARNING, "HF field timeout command failed ( %d )", resp.status);
    }
    return resp.status;
}

// check if we can communicate with Pm3
int TestProxmark(pm3_device_t *dev) {

    bool is_ble_conn = (memcmp(g_conn.serial_port_name, "ble:", 4) == 0);
    g_conn.max_cmd_data_size = CAPABILITIES_LEGACY_CMD_DATA_SIZE;

    uint16_t len = 32;
    uint8_t data[len];
    for (uint16_t i = 0; i < len; i++) {
        data[i] = i & 0xFF;
    }

    __atomic_store_n(&last_packet_time,  msclock(), __ATOMIC_SEQ_CST);
    clearCommandBuffer();
    SendCommandNG(CMD_PING, data, len);

    uint32_t timeout;

#ifdef USART_SLOW_LINK
    // 10s timeout for slow FPC, e.g. over BT
    // as this is the very first command sent to the pm3
    // that initiates the BT connection
    timeout = 10000;
#else
    timeout = 1000;
#endif

    PacketResponseNG resp;
    if (WaitForResponseTimeoutW(CMD_PING, &resp, timeout, false) == false) {
        if (is_ble_conn && !IsCommunicationThreadDead()) {
            PrintAndLogEx(WARNING, "BLE: PM3 did not answer the startup ping");
        }
        return PM3_ETIMEOUT;
    }

    if (memcmp(data, resp.data.asBytes, len) != 0) {
        if (is_ble_conn) {
            PrintAndLogEx(WARNING, "BLE: PM3 returned an invalid startup ping reply");
        }
        return PM3_EIO;
    }

    SendCommandNG(CMD_CAPABILITIES, NULL, 0);
    if (WaitForResponseTimeoutW(CMD_CAPABILITIES, &resp, 1000, false) == false) {
        if (is_ble_conn && !IsCommunicationThreadDead()) {
            PrintAndLogEx(WARNING, "BLE: PM3 did not answer the capabilities request");
        }
        return PM3_ETIMEOUT;
    }

    if ((resp.length != sizeof(g_pm3_capabilities)) ||
            (resp.data.asBytes[0] != CAPABILITIES_VERSION)) {
        PrintAndLogEx(ERR, _RED_("Capabilities structure version sent by Proxmark3 is not the one expected by this client!") " ( " _RED_("v%u != v%u") " )", resp.data.asBytes[0], CAPABILITIES_VERSION);
        PrintAndLogEx(ERR, _RED_("Please flash the Proxmark3 with a version matching the client."));
        return PM3_EDEVNOTSUPP;
    }

    memset(&g_pm3_capabilities, 0, sizeof(g_pm3_capabilities));
    memcpy(&g_pm3_capabilities, resp.data.asBytes, resp.length);

    g_conn.send_via_fpc_usart = g_pm3_capabilities.via_fpc;
    g_conn.uart_speed = g_pm3_capabilities.baudrate;
    g_conn.max_cmd_data_size = MIN(g_pm3_capabilities.max_cmd_data_size, (uint16_t)PM3_CMD_DATA_SIZE);
    g_conn.em_size = g_pm3_capabilities.em_size;

    bool is_tcp_conn = (g_conn.send_via_ip == PM3_TCPv4 || g_conn.send_via_ip == PM3_TCPv6);
    bool is_ws_conn = (strncmp(g_conn.serial_port_name, "ws://", 5) == 0);
    bool is_bt_conn = (memcmp(g_conn.serial_port_name, "bt:", 3) == 0);
    bool is_udp_conn = (g_conn.send_via_ip == PM3_UDPv4 || g_conn.send_via_ip == PM3_UDPv6);

    PrintAndLogEx(SUCCESS, "Communicating with PM3 over %s%s%s%s%s%s",
                  (g_conn.send_via_fpc_usart) ? _GREEN_("FPC UART") : _GREEN_("USB-CDC"),
                  (is_tcp_conn && (is_ws_conn == false)) ? " over " _GREEN_("TCP") : "",
                  (is_ws_conn) ? " over " _GREEN_("WebSocket") : "",
                  (is_bt_conn) ? " over " _GREEN_("BT") : "",
                  (is_ble_conn) ? " over " _GREEN_("BLE") : "",
                  (is_udp_conn) ? " over " _GREEN_("UDP") : ""
                 );
    PrintAndLogEx(SUCCESS, "Max frame size: " _GREEN_("%u") " bytes",
                  g_conn.max_cmd_data_size);
    PrintAndLogEx(SUCCESS, "Emulator memory: " _GREEN_("%u") " bytes%s",
                  g_conn.em_size,
                  (g_pm3_capabilities.em_allocated) ? " ( in use )" : "");
    if (g_conn.send_via_fpc_usart) {
        char baud[SPRINT_BITRATE_LEN];
        PrintAndLogEx(SUCCESS, "PM3 UART serial baudrate: " _GREEN_("%s") "\n", sprint_bitrate(baud, g_conn.uart_speed));
    } else {
        int res;
        if (g_conn.send_via_local_ip) {
            // (g_conn.send_via_local_ip == true) -> ((is_tcp_conn || is_udp_conn) == true)
            res = uart_reconfigure_timeouts(is_tcp_conn ? UART_TCP_LOCAL_CLIENT_RX_TIMEOUT_MS : UART_UDP_LOCAL_CLIENT_RX_TIMEOUT_MS);
        } else if (is_tcp_conn || is_udp_conn) {
            res = uart_reconfigure_timeouts(UART_NET_CLIENT_RX_TIMEOUT_MS);
        } else {
            res = uart_reconfigure_timeouts(UART_USB_CLIENT_RX_TIMEOUT_MS);
        }
        if (res != PM3_SUCCESS) {
            return res;
        }
    }

    if (g_session.hf_field_timeout_sec > 0) {
        int timeout_res = SetHfFieldTimeout(g_session.hf_field_timeout_sec, true);
        if (timeout_res != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Failed to apply HF field timeout ( " _YELLOW_("%u") " s )", g_session.hf_field_timeout_sec);
        }
    }
    return PM3_SUCCESS;
}

void CloseProxmark(pm3_device_t *dev) {
    dev->g_conn->run = false;
    // wake the comm thread if it waits for a next command after an ACK (block_after_ACK)
    pthread_mutex_lock(&txBufferMutex);
    pthread_cond_signal(&txBufferSig);
    pthread_mutex_unlock(&txBufferMutex);

#ifdef __BIONIC__
    if (communication_thread != 0) {
        pthread_join(communication_thread, NULL);
    }
#else
    pthread_join(communication_thread, NULL);
#endif

    if (sp) {
        uart_close(sp);
    }

    // Clean up our state
    sp = NULL;
#ifdef __BIONIC__
    if (communication_thread != 0) {
        memset(&communication_thread, 0, sizeof(pthread_t));
    }
#else
    memset(&communication_thread, 0, sizeof(pthread_t));
#endif

    g_session.pm3_present = false;
}

// Gives a rough estimate of the communication delay based on channel & baudrate
// Max communication delay is when sending largest frame and receiving largest frame
// Empirical measures on FTDI with physical cable:
// "hw pingng 512"
//    usb ->    6..32ms
// 460800 ->   40..70ms
//   9600 -> 1100..1150ms
//           ~ = 12000000 / USART_BAUD_RATE
// Let's take 2x (maybe we need more for BT link?)
static size_t communication_delay(void) {
    // needed also for Windows USB USART??
    if (g_conn.send_via_fpc_usart) {
        return 2 * (12000000 / g_conn.uart_speed);
    }
    return 0;
}


/**
 * @brief Wait for receiving a specified amount of bytes
 *
 * @param buffer The receive buffer
 * @param len The maximum receive byte size
 * @param ms_timeout the maximum timeout
 * @param show_process print how many bytes are received
 * @param wait_for_first_data wait without a timeout until data arrives
 * @return the number of received bytes
 */
size_t WaitForRawDataTimeout(uint8_t *buffer, size_t len, size_t ms_timeout, bool show_process, bool wait_for_first_data) {
    size_t last_pos = 0;
    uint64_t last_update = 0;
    bool printed_progress = false;

    // Add delay depending on the communication channel & speed
    if (ms_timeout != (size_t) - 1) {
        ms_timeout += communication_delay();
    }
    __atomic_store_n(&timeout_start_time,  msclock(), __ATOMIC_SEQ_CST);

    SetCommunicationRawReceiveBuffer(buffer, len);
    SetCommunicationReceiveMode(true);

    size_t pos = 0;
    while (pos < len) {

        if (kbd_enter_pressed()) {
            // Send anything to stop the transfer
            PrintAndLogEx(INFO, "Stopping");
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);

            // For ms_timeout == -1, pos < len might always be true
            // so user need a spectial way to break this loop
            if (ms_timeout == (size_t) - 1 || (wait_for_first_data && pos == 0)) {
                break;
            }
        }

        pos = __atomic_load_n(&comm_raw_pos, __ATOMIC_SEQ_CST);

        // Check the timeout if pos is not updated
        if (last_pos == pos) {
            uint64_t tmp_clk = __atomic_load_n(&timeout_start_time, __ATOMIC_SEQ_CST);
            // If ms_timeout == -1, the loop can only be breaked by pressing Enter or receiving enough data
            if ((wait_for_first_data == false || pos) && (ms_timeout != (size_t) - 1) && (msclock() - tmp_clk > ms_timeout)) {
                break;
            }
        } else {
            // one line that updates in place, not a line per update
            if (show_process && ((msclock() - last_update > 100) || (pos == len))) {
                PrintAndLogEx(INPLACE, "Received " _YELLOW_("%zu") " / " _YELLOW_("%zu") " bytes ( " _YELLOW_("%zu") "%% )"
                              , pos
                              , len
                              , (pos * 100) / len
                             );
                last_update = msclock();
                printed_progress = true;
            }
        }

        last_pos = pos;
        msleep(10);
    }

    if (ms_timeout != (size_t) - 1) {
        SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
        msleep(ms_timeout);
    }

    SetCommunicationReceiveMode(false);

    pos = __atomic_load_n(&comm_raw_pos, __ATOMIC_SEQ_CST);

    if (printed_progress) {
        // the loop only samples the counter every 10ms
        // Repeat it with the final count before ending the line.
        PrintAndLogEx(INPLACE, "Received " _YELLOW_("%zu") " / " _YELLOW_("%zu") " bytes ( " _YELLOW_("%zu") "%% )"
                      , pos
                      , len
                      , (pos * 100) / len
                     );
        PrintAndLogEx(NORMAL, "");
    }
    return pos;
}

/**
 * @brief Waits for a certain response type. This method waits for a maximum of
 * ms_timeout milliseconds for a specified response command.

 * @param cmd command to wait for, or CMD_UNKNOWN to take any command.
 * @param response struct to copy received command into.
 * @param ms_timeout display message after 3 seconds
 * @param show_warning display message after 3 seconds
 * @return true if command was returned, otherwise false
 */
bool WaitForResponseTimeoutW(uint32_t cmd, PacketResponseNG *response, size_t ms_timeout, bool show_warning) {

    // init to ZERO
    PacketResponseNG resp;
    memset(&resp, 0, sizeof(resp));

    if (response == NULL) {
        response = &resp;
    }

    // Add delay depending on the communication channel & speed
    if (ms_timeout != (size_t) - 1) {
        ms_timeout += communication_delay();
    }

    __atomic_store_n(&timeout_start_time,  msclock(), __ATOMIC_SEQ_CST);

    // Wait until the command is received
    while (true) {

        // if device gets disconnected or resets,  break out of this loop
        if (IsCommunicationThreadDead()) {
            break;
        }

        while (getReply(response)) {

            if (cmd == CMD_UNKNOWN || response->cmd == cmd) {
                return true;
            }

            if (response->cmd == CMD_WTX && response->length == sizeof(uint16_t)) {
                uint16_t wtx = response->data.asDwords[0] & 0xFFFF;
                PrintAndLogEx(DEBUG, "Got Waiting Time eXtension request %i ms", wtx);
                if (ms_timeout != (size_t) - 1) {
                    ms_timeout += wtx;
                }
            }
        }

        uint64_t tmp_clk = __atomic_load_n(&timeout_start_time, __ATOMIC_SEQ_CST);
        if ((ms_timeout != (size_t) - 1) && (msclock() - tmp_clk > ms_timeout)) {
            break;
        }

        if (msclock() - tmp_clk > 3000 && show_warning) {
            // 3 seconds elapsed (but this doesn't mean the timeout was exceeded)
            PrintAndLogEx(INFO, "You can cancel this operation by pressing the pm3 button");
            show_warning = false;
        }

        xyield(); // just to avoid CPU busy loop
    }
    return false;
}

bool WaitForResponseTimeout(uint32_t cmd, PacketResponseNG *response, size_t ms_timeout) {
    return WaitForResponseTimeoutW(cmd, response, ms_timeout, true);
}

bool WaitForResponse(uint32_t cmd, PacketResponseNG *response) {
    return WaitForResponseTimeoutW(cmd, response, -1, true);
}

// As WaitForResponseTimeout(), but the timeout does not restart at every packet,
// so a loop waiting for Enter returns while the device keeps printing
bool WaitForResponseTimeoutNoExtend(uint32_t cmd, PacketResponseNG *response, size_t ms_timeout) {
    PacketResponseNG resp;
    if (response == NULL) {
        response = &resp;
    }

    ms_timeout += communication_delay();
    const uint64_t start = msclock();

    while (IsCommunicationThreadDead() == false) {
        while (getReply(response)) {
            if (cmd == CMD_UNKNOWN || response->cmd == cmd) {
                return true;
            }
            if (response->cmd == CMD_WTX && response->length == sizeof(uint16_t)) {
                uint16_t wtx = response->data.asDwords[0] & 0xFFFF;
                PrintAndLogEx(DEBUG, "Got Waiting Time eXtension request %i ms", wtx);
                ms_timeout += wtx;
            }
        }
        if (msclock() - start > ms_timeout) {
            break;
        }
        xyield(); // just to avoid CPU busy loop
    }
    return false;
}

// The device allocates the emulator memory on first use, and the trace of an
// earlier command can leave no room for it
void PrintEmulatorAllocError(int status) {
    if (status == PM3_EMALLOC) {
        PrintAndLogEx(FAILED, "\nNot enough free device memory for the emulator memory");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("data clear") "` to free it, then try again");
    }
}

// Result of an emulator memory write. The first one can wait for an FPGA
// bitstream to load
int WaitForEmulatorWrite(uint32_t cmd) {
    PacketResponseNG resp;
    if (WaitForResponseTimeout(cmd, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        return PM3_ETIMEOUT;
    }
    PrintEmulatorAllocError(resp.status);
    return resp.status;
}

// Stops a simulation the device still runs. The device ends it with a last
// reply, which the next command waiting for that reply would take for its own
int StopSimulation(uint32_t cmd, PacketResponseNG *response) {
    SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
    PrintAndLogEx(INFO, "Waiting for the device to stop the simulation...");
    if (WaitForResponseTimeoutW(cmd, response, 3000, false) == false) {
        PrintAndLogEx(WARNING, "No simulation stop response");
        return PM3_ETIMEOUT;
    }
    return PM3_SUCCESS;
}

// Stays until the device ends a simulation, <Enter> stops it.
// Returns the status of the device's end reply
int WaitForSimulation(uint32_t cmd, PacketResponseNG *response) {
    for (;;) {
        if (WaitForResponseTimeoutNoExtend(cmd, response, 100)) {
            return response->status;
        }

        if (IsCommunicationThreadDead()) {
            return PM3_EIO;
        }

        if (kbd_enter_pressed()) {
            int res = StopSimulation(cmd, response);
            if (res != PM3_SUCCESS) {
                return res;
            }
            return response->status;
        }
    }
}

/**
* Data transfer from Proxmark to client. This method times out after
* ms_timeout milliseconds.
* @brief GetFromDevice
* @param memtype Type of memory to download from proxmark
* @param dest Destination address for transfer
* @param bytes number of bytes to be transferred
* @param start_index offset into Proxmark3 BigBuf[]
* @param data used by SPIFFS to provide filename
* @param datalen used by SPIFFS to provide filename length
* @param response struct to copy last command (CMD_ACK) into
* @param ms_timeout timeout in milliseconds
* @param show_warning display message after 2 seconds
* @return true if command was returned, otherwise false
*/
bool GetFromDevice(DeviceMemType_t memtype, uint8_t *dest, uint32_t bytes, uint32_t start_index, uint8_t *data, uint32_t datalen, PacketResponseNG *response, size_t ms_timeout, bool show_warning) {

    if (dest == NULL) {
        return false;
    }

    // init to ZERO
    PacketResponseNG resp;
    memset(&resp, 0, sizeof(resp));

    if (response == NULL) {
        response = &resp;
    }

    if (bytes == 0) return true;


    // clear
    clearCommandBuffer();

    switch (memtype) {
        case BIG_BUF: {
            download_req_t req = { .start_index = start_index, .bytes = bytes };
            SendCommandNG(CMD_DOWNLOAD_BIGBUF, (uint8_t *)&req, sizeof(req));
            return dl_it(dest, bytes, response, ms_timeout, show_warning, false, CMD_DOWNLOADED_BIGBUF, CMD_DOWNLOAD_BIGBUF);
        }
        case BIG_BUF_EML: {
            download_req_t req = { .start_index = start_index, .bytes = bytes };
            SendCommandNG(CMD_DOWNLOAD_EML_BIGBUF, (uint8_t *)&req, sizeof(req));
            return dl_it(dest, bytes, response, ms_timeout, show_warning, false, CMD_DOWNLOADED_EML_BIGBUF, CMD_DOWNLOAD_EML_BIGBUF);
        }
        case SPIFFS: {
            uint8_t sbuf[PM3_CMD_DATA_SIZE] = {0};
            download_req_t *sreq = (download_req_t *)sbuf;
            sreq->start_index = start_index;
            sreq->bytes = bytes;
            if (datalen && data) {
                memcpy(sreq->data, data, datalen);
            }
            SendCommandNG(CMD_SPIFFS_DOWNLOAD, sbuf, sizeof(download_req_t) + datalen);
            return dl_it(dest, bytes, response, ms_timeout, show_warning, true, CMD_SPIFFS_DOWNLOADED, CMD_SPIFFS_DOWNLOAD);
        }
        case FLASH_MEM: {
            download_req_t req = { .start_index = start_index, .bytes = bytes };
            SendCommandNG(CMD_FLASHMEM_DOWNLOAD, (uint8_t *)&req, sizeof(req));
            return dl_it(dest, bytes, response, ms_timeout, show_warning, true, CMD_FLASHMEM_DOWNLOADED, CMD_FLASHMEM_DOWNLOAD);
        }
        case SIM_MEM: {
            //SendCommandNG(CMD_DOWNLOAD_SIM_MEM, (uint8_t *)&req, sizeof(req));
            //return dl_it(dest, bytes, response, ms_timeout, show_warning, false, CMD_DOWNLOADED_SIMMEM);
            return false;
        }
        case FPGA_MEM: {
            SendCommandNG(CMD_FPGAMEM_DOWNLOAD, NULL, 0);
            return dl_it(dest, bytes, response, ms_timeout, show_warning, false, CMD_FPGAMEM_DOWNLOADED, CMD_FPGAMEM_DOWNLOAD);
        }
        case MCU_FLASH:
        case MCU_MEM: {
            uint32_t flags = (memtype == MCU_MEM) ? READ_MEM_DOWNLOAD_FLAG_RAW : 0;
            SendCommandBL(CMD_READ_MEM_DOWNLOAD, start_index, bytes, flags, NULL, 0);
            return dl_it(dest, bytes, response, ms_timeout, show_warning, true, CMD_READ_MEM_DOWNLOADED, CMD_READ_MEM_DOWNLOAD);
        }
    }
    return false;
}

static bool dl_it(uint8_t *dest, uint32_t bytes, PacketResponseNG *response, size_t ms_timeout, bool show_warning, bool show_progress, uint32_t rec_cmd, uint32_t req_cmd) {

    uint32_t bytes_completed = 0;
    __atomic_store_n(&timeout_start_time,  msclock(), __ATOMIC_SEQ_CST);

    // Inline feedback, only for the flash backed transfers the caller asked it
    // for.  BigBuf reads are a memcpy over USB and every command does them, so
    // a progress line there is just noise.  Small transfers finish before a
    // line could be read.
    show_progress = (show_progress && (bytes > 4096));
    uint64_t last_update = 0;

    // Add delay depending on the communication channel & speed
    if (ms_timeout != (size_t) - 1)
        ms_timeout += communication_delay();

    while (true) {

        if (getReply(response)) {

            // the terminator is answered on the request opcode itself, and carries
            // the status of the transfer, ie: PM3_EMALLOC / PM3_EFILE
            if (response->cmd == req_cmd) {
                if (show_progress) {
                    PrintAndLogEx(NORMAL, "");
                }
                if (response->status != PM3_SUCCESS) {
                    return false;
                }
                // A chunk lost on the way (seen over BLE / WiFi) leaves a hole in dest
                if (response->length >= sizeof(download_done_t)) {
                    const download_done_t *done = (const download_done_t *)response->data.asBytes;
                    uint32_t expected = MIN(bytes, done->bytes_sent);
                    if (bytes_completed < expected) {
                        PrintAndLogEx(FAILED, "Download incomplete, got " _RED_("%u") " of " _YELLOW_("%u") " bytes", bytes_completed, expected);
                        return false;
                    }
                }
                return true;
            }
            // CMD_READ_MEM_DOWNLOAD is served by the bootrom, which only speaks
            // OLD frames and still finishes with an anonymous ACK
            if (response->cmd == CMD_ACK) {
                if (show_progress) {
                    PrintAndLogEx(NORMAL, "");
                }
                return true;
            }

            if (response->cmd == rec_cmd) {

                uint32_t offset, copy_bytes;
                const uint8_t *src;

                if (response->ng) {
                    // NG chunk: offset in the header, size from the frame length
                    if (response->length < sizeof(download_chunk_t)) {
                        PrintAndLogEx(FAILED, "ERROR: short download chunk from device");
                        break;
                    }
                    const download_chunk_t *chunk = (const download_chunk_t *)response->data.asBytes;
                    offset = chunk->offset;
                    copy_bytes = response->length - sizeof(download_chunk_t);
                    src = chunk->data;
                } else {
                    // OLD chunk, bootrom path
                    offset = response->oldarg[0];
                    copy_bytes = response->oldarg[1];
                    src = response->data.asBytes;
                    // an OLD frame carries at most PM3_CMD_DATA_SIZE_OLD valid bytes,
                    // whatever oldarg[1] claims
                    copy_bytes = MIN(copy_bytes, (uint32_t)PM3_CMD_DATA_SIZE_OLD);
                }

                copy_bytes = MIN(bytes - bytes_completed, copy_bytes);

                // extended bounds check1.  upper limit is PM3_CMD_DATA_SIZE
                // shouldn't happen
                copy_bytes = MIN(copy_bytes, PM3_CMD_DATA_SIZE);

                // extended bounds check2.
                if (offset + copy_bytes > bytes) {
                    PrintAndLogEx(FAILED, "ERROR: Out of bounds when downloading from device,  offset %u | len %u | total len %u > buf_size %u", offset, copy_bytes,  offset + copy_bytes,  bytes);
                    break;
                }

                memcpy(dest + offset, src, copy_bytes);
                bytes_completed += copy_bytes;

                if (show_progress && ((msclock() - last_update > 100) || (bytes_completed == bytes))) {
                    PrintAndLogEx(INPLACE, "Received " _YELLOW_("%u") " / " _YELLOW_("%u") " bytes ( " _YELLOW_("%u") "%% )"
                                  , bytes_completed
                                  , bytes
                                  , (bytes_completed * 100) / bytes
                                 );
                    last_update = msclock();
                }
            } else if (response->cmd == CMD_WTX && response->length == sizeof(uint16_t)) {
                uint16_t wtx = response->data.asDwords[0] & 0xFFFF;
                PrintAndLogEx(DEBUG, "Got Waiting Time eXtension request %i ms", wtx);
                if (ms_timeout != (size_t) - 1)
                    ms_timeout += wtx;
            }
        } else {
            // nothing queued, let the RX thread run
            xyield();
        }

        uint64_t tmp_clk = __atomic_load_n(&timeout_start_time, __ATOMIC_SEQ_CST);
        if (msclock() - tmp_clk > ms_timeout) {
            PrintAndLogEx(FAILED, "Timed out while trying to download data from device");
            break;
        }


        if (msclock() - tmp_clk > 3000 && show_warning) {
            // 3 seconds elapsed (but this doesn't mean the timeout was exceeded)
            PrintAndLogEx(INFO, "Waiting for a response from the Proxmark3...");
            PrintAndLogEx(INFO, "You can cancel this operation by pressing the pm3 button");
            show_warning = false;
        }
    }

    if (show_progress) {
        PrintAndLogEx(NORMAL, "");
    }
    return false;
}
