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
// Generic uart / rs232/ serial port library
//-----------------------------------------------------------------------------

#include "uart.h"
#include "ringbuffer.h"
#include "uart_ws.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "comms.h"
#include "ui.h"

// The windows serial port implementation
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

typedef struct {
    HANDLE hPort;          // Serial port handle
    DCB dcb;               // Device control settings
    COMMTIMEOUTS ct;       // Serial port time-out configuration
    HANDLE hCommEvent;     // Event for the in-flight WaitCommEvent (EV_RXCHAR)
    HANDLE hIoEvent;       // Event for the single in-flight overlapped read/write
    SOCKET hSocket;        // Socket handle
    RingBuffer *udpBuffer; // Buffer for UDP
    ws_link_t *ws;         // WebSocket link for ws:// ports
} serial_port_windows_t;

// this is for TCP connection
struct timeval timeout = {
    .tv_sec  = 0, // 0 second
    .tv_usec = UART_NET_CLIENT_RX_TIMEOUT_MS * 1000
};

uint32_t newtimeout_value = 0;
bool newtimeout_pending = false;
uint8_t rx_empty_counter = 0;

// Manual-reset event set by uart_wakeup() to interrupt the comm thread's idle
// WaitCommEvent(). Only the serial (USB-CDC/FPC) path ever creates this; TCP/UDP
// keep their select() timeouts and are left untouched.
static HANDLE hWakeEvent = NULL;

// Interrupt a blocking serial wait so the comm thread can service a queued send
// right away instead of waiting out the COMMTIMEOUTS. This is a *soft* signal:
// it only wakes the comm thread's WaitCommEvent() wait; a pending data ReadFile()
// is never cancelled, so in-flight bytes are not discarded. TCP/UDP are
// unaffected: hWakeEvent is only ever a serial wake event.
void uart_wakeup(void) {
    if (hWakeEvent != NULL) {
        SetEvent(hWakeEvent);
    }
}

int uart_reconfigure_timeouts(uint32_t value) {
    newtimeout_value = value;
    newtimeout_pending = true;
    return PM3_SUCCESS;
}

uint32_t uart_get_timeouts(void) {
    return newtimeout_value;
}

static int uart_reconfigure_timeouts_polling(serial_port sp) {
    if (newtimeout_pending == false) {
        return PM3_SUCCESS;
    }
    newtimeout_pending = false;

    serial_port_windows_t *spw = (serial_port_windows_t *)sp;
    spw->ct.ReadIntervalTimeout         = newtimeout_value;
    spw->ct.ReadTotalTimeoutMultiplier  = 0;
    spw->ct.ReadTotalTimeoutConstant    = newtimeout_value;
    spw->ct.WriteTotalTimeoutMultiplier = newtimeout_value;
    spw->ct.WriteTotalTimeoutConstant   = 0;

    if (!SetCommTimeouts(spw->hPort, &spw->ct)) {
        uart_close(spw);
        return PM3_EIO;
    }

    PurgeComm(spw->hPort, PURGE_RXABORT | PURGE_RXCLEAR);
    return PM3_SUCCESS;
}

serial_port uart_open(const char *pcPortName, uint32_t speed, bool slient) {

    serial_port_windows_t *sp = calloc(sizeof(serial_port_windows_t), sizeof(uint8_t));
    if (sp == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return INVALID_SERIAL_PORT;
    }

    sp->hSocket = INVALID_SOCKET; // default: serial port

    sp->udpBuffer = NULL;
    rx_empty_counter = 0;
    g_conn.send_via_local_ip = false;
    g_conn.send_via_ip = PM3_NONE;

    char acPortName[255] = {0};

    char *prefix = str_dup(pcPortName);
    if (prefix == NULL) {
        PrintAndLogEx(ERR, "error: string duplication");
        free(sp);
        return INVALID_SERIAL_PORT;
    }
    str_lower(prefix);

    bool isTCP = false;
    bool isUDP = false;
    bool isWS = false;
    if (strlen(prefix) > 5) {
        isWS = (memcmp(prefix, "ws://", 5) == 0);
    }
    if (strlen(prefix) > 4) {
        // ws:// runs over a TCP socket
        isTCP = (memcmp(prefix, "tcp:", 4) == 0) || isWS;
        isUDP = (memcmp(prefix, "udp:", 4) == 0);
    }

    if (isTCP || isUDP) {

        free(prefix);

        struct addrinfo *addr = NULL, *rp;

        char *addrPortStr = str_dup(pcPortName + (isWS ? 5 : 4));
        if (addrPortStr == NULL) {
            PrintAndLogEx(ERR, "error: string duplication");
            free(sp);
            return INVALID_SERIAL_PORT;
        }

        timeout.tv_usec = UART_NET_CLIENT_RX_TIMEOUT_MS * 1000;

        // find the "bind" option
        char *bindAddrPortStr = strstr(addrPortStr, ",bind=");
        const char *bindAddrStr = NULL;
        const char *bindPortStr = NULL;
        bool isBindingIPv6 = false;

        if (bindAddrPortStr != NULL) {
            *bindAddrPortStr = '\0'; // as the end of target address (and port)
            bindAddrPortStr += 6; // strlen(",bind=")

            int result = uart_parse_address_port(bindAddrPortStr, &bindAddrStr, &bindPortStr, &isBindingIPv6);
            if (result != PM3_SUCCESS) {
                if (result == PM3_ESOFT) {
                    PrintAndLogEx(ERR, "error: wrong address: [] unmatched in bind option");
                } else {
                    PrintAndLogEx(ERR, "error: failed to parse address and port in bind option");
                }
                free(addrPortStr);
                free(sp);
                return INVALID_SERIAL_PORT;
            }

            // for bind option, it's possible to only specify address or port
            if (strlen(bindAddrStr) == 0) {
                bindAddrStr = NULL;
            }
            if (bindPortStr != NULL && strlen(bindPortStr) == 0) {
                bindPortStr = NULL;
            }
        }

        // ws://host[:port][/path], the path goes to ws_link_open()
        char *pathStr = isWS ? strchr(addrPortStr, '/') : NULL;
        if (pathStr != NULL) {
            *pathStr = '\0';
        }

        const char *addrStr = NULL;
        const char *portStr = NULL;
        bool isIPv6 = false;

        int result = uart_parse_address_port(addrPortStr, &addrStr, &portStr, &isIPv6);
        if (result != PM3_SUCCESS) {
            if (result == PM3_ESOFT) {
                PrintAndLogEx(ERR, "error: wrong address: [] unmatched");
            } else {
                PrintAndLogEx(ERR, "error: failed to parse address and port");
            }
            free(addrPortStr);
            free(sp);
            return INVALID_SERIAL_PORT;
        }

        g_conn.send_via_ip = isIPv6 ? (isTCP ? PM3_TCPv6 : PM3_UDPv6) : (isTCP ? PM3_TCPv4 : PM3_UDPv4);
        if (portStr == NULL) {
            portStr = isWS ? UART_WS_DEFAULT_PORT : "18888";
        }

        WSADATA wsaData;
        struct addrinfo info;
        int iResult;

        iResult = WSAStartup(MAKEWORD(2, 2), &wsaData);
        if (iResult != 0) {
            PrintAndLogEx(ERR, "error: WSAStartup failed with error: %d", iResult);
            free(addrPortStr);
            free(sp);
            return INVALID_SERIAL_PORT;
        }

        memset(&info, 0, sizeof(info));
        info.ai_family = AF_UNSPEC;
        info.ai_socktype = isTCP ? SOCK_STREAM : SOCK_DGRAM;
        info.ai_protocol = isTCP ? IPPROTO_TCP : IPPROTO_UDP;

        if ((strstr(addrStr, "localhost") != NULL) ||
                (strstr(addrStr, "127.0.0.1") != NULL) ||
                (strstr(addrStr, "::1") != NULL)) {
            g_conn.send_via_local_ip = true;
        }

        int s = getaddrinfo(addrStr, portStr, &info, &addr);
        if (s != 0) {
            PrintAndLogEx(ERR, "error: getaddrinfo: %d: %s", s, gai_strerrorA(s));
            freeaddrinfo(addr);
            free(addrPortStr);
            free(sp);
            WSACleanup();
            return INVALID_SERIAL_PORT;
        }

        SOCKET hSocket = INVALID_SOCKET;

        // --wait on a tcp: port -> act as a server: bind, listen, accept one client.
        if (isTCP && g_conn.listen_for_incoming) {
            SOCKET lsock = INVALID_SOCKET;
            for (rp = addr; rp != NULL; rp = rp->ai_next) {
                lsock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
                if (lsock == INVALID_SOCKET) {
                    continue;
                }
                int one = 1;
                setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one));
                if (bind(lsock, rp->ai_addr, (int)rp->ai_addrlen) == 0) {
                    break;  // bound
                }
                closesocket(lsock);
                lsock = INVALID_SOCKET;
            }

            freeaddrinfo(addr);
            free(addrPortStr);

            if (lsock == INVALID_SOCKET) {
                PrintAndLogEx(ERR, "error: could not bind for --wait listen. error: %u", WSAGetLastError());
                WSACleanup();
                free(sp);
                return INVALID_SERIAL_PORT;
            }
            if (listen(lsock, 1) != 0) {
                PrintAndLogEx(ERR, "error: listen() failed. error: %u", WSAGetLastError());
                closesocket(lsock);
                WSACleanup();
                free(sp);
                return INVALID_SERIAL_PORT;
            }

            SOCKET csock = accept(lsock, NULL, NULL);
            closesocket(lsock);
            if (csock == INVALID_SOCKET) {
                if (slient == false) {
                    PrintAndLogEx(ERR, "error: accept() failed. error: %u", WSAGetLastError());
                }
                WSACleanup();
                free(sp);
                return INVALID_SERIAL_PORT;
            }

            sp->hSocket = csock;
            int one = 1;
            if (setsockopt(sp->hSocket, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof(one)) != 0) {
                closesocket(csock);
                WSACleanup();
                free(sp);
                return INVALID_SERIAL_PORT;
            }
            return sp;
        }

        for (rp = addr; rp != NULL; rp = rp->ai_next) {
            hSocket = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);

            if (hSocket == INVALID_SOCKET) {
                continue;
            }

            if (!uart_bind(&hSocket, bindAddrStr, bindPortStr, isBindingIPv6)) {
                PrintAndLogEx(ERR, "error: Could not bind. error: %u", WSAGetLastError());
                closesocket(hSocket);
                hSocket = INVALID_SOCKET;
                freeaddrinfo(addr);
                free(addrPortStr);
                free(sp);
                WSACleanup();
                return INVALID_SERIAL_PORT;
            }

            if (connect(hSocket, rp->ai_addr, (int)rp->ai_addrlen) != INVALID_SOCKET) {
                break;
            }

            closesocket(hSocket);
            hSocket = INVALID_SOCKET;
        }

        freeaddrinfo(addr);
        free(addrPortStr);

        if (rp == NULL) {               /* No address succeeded */
            if (slient == false) {
                PrintAndLogEx(ERR, "error: Could not connect");
            }
            WSACleanup();
            free(sp);
            return INVALID_SERIAL_PORT;
        }

        sp->hSocket = hSocket;

        if (isTCP) {
            int one = 1;
            int res = setsockopt(sp->hSocket, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof(one));
            if (res != 0) {
                closesocket(hSocket);
                WSACleanup();
                free(sp);
                return INVALID_SERIAL_PORT;
            }
        } else if (isUDP) {
            sp->udpBuffer = RingBuf_create(MAX(sizeof(PacketResponseNGRaw), sizeof(PacketResponseOLD)) * 30);
        }

        if (isWS) {
            sp->ws = ws_link_open(&sp->hSocket, pcPortName, slient);
            if (sp->ws == NULL) {
                closesocket(hSocket);
                WSACleanup();
                free(sp);
                return INVALID_SERIAL_PORT;
            }
        }

        return sp;
    }

    // Copy the input "com?" to "\\.\COM?" format
    snprintf(acPortName, sizeof(acPortName), "\\\\.\\%s", pcPortName);
    _strupr(acPortName);

    // Try to open the serial port
    // r/w,  none-share comport, no security, existing, no overlapping, no templates
    // FILE_FLAG_OVERLAPPED is required for overlapped WaitCommEvent/ReadFile/WriteFile.
    sp->hPort = CreateFileA(acPortName, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (sp->hPort == INVALID_HANDLE_VALUE) {
        uart_close(sp);
        return INVALID_SERIAL_PORT;
    }

    sp->hCommEvent = CreateEvent(NULL, TRUE, FALSE, NULL); // manual reset, for WaitCommEvent
    sp->hIoEvent   = CreateEvent(NULL, TRUE, FALSE, NULL); // manual reset, for ReadFile/WriteFile
    hWakeEvent     = CreateEvent(NULL, TRUE, FALSE, NULL); // manual reset, for uart_wakeup()
    if (sp->hCommEvent == NULL || sp->hIoEvent == NULL || hWakeEvent == NULL) {
        uart_close(sp);
        return INVALID_SERIAL_PORT;
    }

    // Prepare the device control
    // doesn't matter since PM3 device ignores this CDC command:  set_line_coding in usb_cdc.c
    memset(&sp->dcb, 0, sizeof(DCB));
    sp->dcb.DCBlength = sizeof(DCB);
    if (!BuildCommDCBA("baud=115200 parity=N data=8 stop=1", &sp->dcb)) {
        uart_close(sp);
        PrintAndLogEx(WARNING, "UART error cdc setup\n");
        return INVALID_SERIAL_PORT;
    }

    // Update the active serial port
    if (!SetCommState(sp->hPort, &sp->dcb)) {
        uart_close(sp);
        PrintAndLogEx(WARNING, "UART error while setting com state\n");
        return INVALID_SERIAL_PORT;
    }

    uart_reconfigure_timeouts(UART_FPC_CLIENT_RX_TIMEOUT_MS);
    uart_reconfigure_timeouts_polling(sp);

    if (!uart_set_speed(sp, speed)) {
        // try fallback automatically
        speed = 115200;
        if (!uart_set_speed(sp, speed)) {
            uart_close(sp);
            PrintAndLogEx(WARNING, "UART error while setting baudrate\n");
            return INVALID_SERIAL_PORT;
        }
    }
    g_conn.uart_speed = uart_get_speed(sp);
    g_conn.send_via_ip = PM3_NONE;
    return sp;
}

void uart_close(const serial_port sp) {
    serial_port_windows_t *spw = (serial_port_windows_t *)sp;
    if (spw->hSocket != INVALID_SOCKET) {
        ws_link_close(spw->ws);
        shutdown(spw->hSocket, SD_BOTH);
        closesocket(spw->hSocket);
        WSACleanup();
    }
    RingBuf_destroy(spw->udpBuffer);
    if (spw->hPort != INVALID_HANDLE_VALUE) {
        CloseHandle(spw->hPort);
    }
    if (spw->hCommEvent != NULL) {
        CloseHandle(spw->hCommEvent);
    }
    if (spw->hIoEvent != NULL) {
        CloseHandle(spw->hIoEvent);
    }
    if (spw->hSocket == INVALID_SOCKET && hWakeEvent != NULL) {
        CloseHandle(hWakeEvent);
        hWakeEvent = NULL;
    }
    free(sp);
}

bool uart_set_speed(serial_port sp, const uint32_t uiPortSpeed) {
    serial_port_windows_t *spw = (serial_port_windows_t *)sp;

    // Set port speed (Input and Output)
    switch (uiPortSpeed) {
        case 9600:
        case 19200:
        case 38400:
        case 57600:
        case 115200:
        case 230400:
        case 460800:
        case 921600:
        case 1382400:
            break;
        default:
            return false;
    };

    spw->dcb.BaudRate = uiPortSpeed;
    bool result = SetCommState(spw->hPort, &spw->dcb);
    PurgeComm(spw->hPort, PURGE_RXABORT | PURGE_RXCLEAR);
    if (result)
        g_conn.uart_speed = uiPortSpeed;

    return result;
}

uint32_t uart_get_speed(const serial_port sp) {
    const serial_port_windows_t *spw = (serial_port_windows_t *)sp;
    if (!GetCommState(spw->hPort, (serial_port) & spw->dcb))
        return spw->dcb.BaudRate;

    return 0;
}

// Read data from the serial port after it has been reported available (via
// ClearCommError or WaitCommEvent). Reuses hIoEvent for the single in-flight
// overlapped operation in the comm thread.
static int uart_read_serial(const serial_port_windows_t *spw, uint8_t *pbtRx, uint32_t pszMaxRxLen, uint32_t *pszRxLen) {
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = spw->hIoEvent;
    ResetEvent(ov.hEvent);

    DWORD bytesRead = 0;
    BOOL ok = ReadFile(spw->hPort, pbtRx, pszMaxRxLen, &bytesRead, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        WaitForSingleObject(ov.hEvent, INFINITE);
        ok = GetOverlappedResult(spw->hPort, &ov, &bytesRead, FALSE);
    }
    if (!ok) {
        DWORD err = GetLastError();
        *pszRxLen = 0;
        if (err == ERROR_OPERATION_ABORTED) {
            return PM3_ENODATA;
        }
        if (err == ERROR_FILE_NOT_FOUND) {
            return PM3_EIO;
        }
        return PM3_ENOTTY;
    }
    *pszRxLen = bytesRead;
    return PM3_SUCCESS;
}

int uart_receive(const serial_port sp, uint8_t *pbtRx, uint32_t pszMaxRxLen, uint32_t *pszRxLen) {
    const serial_port_windows_t *spw = (serial_port_windows_t *)sp;
    if (spw->hSocket == INVALID_SOCKET) {
        // serial port
        uart_reconfigure_timeouts_polling(sp);

        DWORD rx_timeout_ms = spw->ct.ReadTotalTimeoutConstant;
        if (rx_timeout_ms == 0) {
            rx_timeout_ms = UART_USB_CLIENT_RX_TIMEOUT_MS;
        }

        // Fast path: if bytes are already queued, read them without waiting. This
        // also sidesteps WaitCommEvent's re-arm race, where data arriving between
        // two waits would otherwise be missed.
        DWORD comErrors;
        COMSTAT comStat;
        if (ClearCommError(spw->hPort, &comErrors, &comStat) && comStat.cbInQue > 0) {
            return uart_read_serial(spw, pbtRx, pszMaxRxLen, pszRxLen);
        }

        // Nothing queued yet: wait for EV_RXCHAR or a wake signal.
        SetCommMask(spw->hPort, EV_RXCHAR);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = spw->hCommEvent;
        ResetEvent(ov.hEvent);
        DWORD eventMask = 0;
        BOOL ok = WaitCommEvent(spw->hPort, &eventMask, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                *pszRxLen = 0;
                if (err == ERROR_OPERATION_ABORTED) {
                    return PM3_ENODATA;
                }
                return PM3_ENOTTY;
            }

            HANDLE handles[2] = {ov.hEvent, hWakeEvent};
            DWORD waitRes = WaitForMultipleObjects(2, handles, FALSE, rx_timeout_ms);

            if (waitRes == WAIT_TIMEOUT) {
                // No data within the COMMTIMEOUTS window: abort the *wait* (not a
                // data read) and report nothing, matching the old ReadFile timeout.
                CancelIoEx(spw->hPort, &ov);
                *pszRxLen = 0;
                return PM3_SUCCESS;
            }
            if (waitRes == WAIT_OBJECT_0 + 1) {
                // Woken to send: cancel the pending WaitCommEvent (the wait only),
                // leaving any already-queued bytes in the driver buffer.
                ResetEvent(hWakeEvent);
                CancelIoEx(spw->hPort, &ov);
                *pszRxLen = 0;
                return PM3_ENODATA;
            }
            if (waitRes == WAIT_FAILED) {
                CancelIoEx(spw->hPort, &ov);
                *pszRxLen = 0;
                return PM3_ENOTTY;
            }
            // EV_RXCHAR fired; finalize the wait.
            DWORD dummy;
            GetOverlappedResult(spw->hPort, &ov, &dummy, TRUE);
        }

        // Data is now available; read it.
        return uart_read_serial(spw, pbtRx, pszMaxRxLen, pszRxLen);
    } else {
        // TCP or UDP
        uint32_t byteCount;  // FIONREAD returns size on 32b
        fd_set rfds;
        struct timeval tv;

        if (newtimeout_pending) {
            timeout.tv_usec = newtimeout_value * 1000;
            newtimeout_pending = false;
        }
        // Reset the output count
        *pszRxLen = 0;
        do {
            int res;
            if (spw->udpBuffer != NULL) {
                // for UDP connection, try to use the data from the buffer

                byteCount = RingBuf_getAvailableSize(spw->udpBuffer);
                // Cap the number of bytes, so we don't overrun the buffer
                if (pszMaxRxLen - (*pszRxLen) < byteCount) {
                    // PrintAndLogEx(ERR, "UART:: RX prevent overrun (have %u, need %u)", pszMaxRxLen - (*pszRxLen), byteCount);
                    byteCount = pszMaxRxLen - (*pszRxLen);
                }
                res = RingBuf_dequeueBatch(spw->udpBuffer, pbtRx + (*pszRxLen), byteCount);
                *pszRxLen += res;

                if (*pszRxLen == pszMaxRxLen) {
                    // We have all the data we wanted.
                    return PM3_SUCCESS;
                }
            }

            if (spw->ws != NULL) {
                uint32_t got = 0;
                if (ws_link_read(spw->ws, pbtRx + (*pszRxLen), pszMaxRxLen - (*pszRxLen), &got) != PM3_SUCCESS) {
                    return (*pszRxLen > 0) ? PM3_SUCCESS : PM3_ENOTTY;
                }
                *pszRxLen += got;

                if (*pszRxLen == pszMaxRxLen) {
                    return PM3_SUCCESS;
                }
            }

            // Reset file descriptor
            FD_ZERO(&rfds);
            FD_SET(spw->hSocket, &rfds);
            tv = timeout;
            // the first argument nfds is ignored in Windows
            res = select(0, &rfds, NULL, NULL, &tv);

            // Read error
            if (res == SOCKET_ERROR) {
                return PM3_EIO;
            }

            // Read time-out
            if (res == 0) {
                if (*pszRxLen == 0) {
                    // We received no data
                    return PM3_ENODATA;
                } else {
                    // We received some data, but nothing more is available
                    return PM3_SUCCESS;
                }
            }

            // Retrieve the count of the incoming bytes
            res = ioctlsocket(spw->hSocket, FIONREAD, (u_long *)&byteCount);
            // PrintAndLogEx(ERR, "UART:: RX ioctl res %d byteCount %u", res, byteCount);
            if (res == SOCKET_ERROR) {
                // error occurred (maybe disconnected)
                // This happens when USB-CDC connection is lost
                return PM3_ENOTTY;
            } else if (byteCount == 0) {
                // select() > 0 && byteCount > 0 ===> data available
                // select() > 0 && byteCount always equals to 0 ===> maybe disconnected
                // This happens when TCP connection is lost
                rx_empty_counter++;
                if (rx_empty_counter > 3) {
                    return PM3_ENOTTY;
                }
            } else {
                rx_empty_counter = 0;
            }

            // For WebSocket, unwrap the frames in the next round
            if (spw->ws != NULL) {
                if (ws_link_fill(spw->ws) < 0) {
                    return PM3_ENOTTY;
                }
                continue;
            }

            // For UDP connection, put the incoming data into the buffer and handle them in the next round
            if (spw->udpBuffer != NULL) {
                if (RingBuf_getContinousAvailableSize(spw->udpBuffer) >= byteCount) {
                    // write to the buffer directly
                    res = recv(spw->hSocket, (char *)RingBuf_getRearPtr(spw->udpBuffer), RingBuf_getAvailableSize(spw->udpBuffer), 0);
                    if (res >= 0) {
                        RingBuf_postEnqueueBatch(spw->udpBuffer, res);
                    }
                } else {
                    // use transit buffer
                    uint8_t transitBuf[MAX(sizeof(PacketResponseNGRaw), sizeof(PacketResponseOLD)) * 30];
                    res = recv(spw->hSocket, (char *)transitBuf, RingBuf_getAvailableSize(spw->udpBuffer), 0);
                    RingBuf_enqueueBatch(spw->udpBuffer, transitBuf, res);
                }
                // Stop if the OS has some troubles reading the data
                if (res < 0) {
                    return PM3_EIO;
                }
                continue;
            }

            // Cap the number of bytes, so we don't overrun the buffer
            if (pszMaxRxLen - (*pszRxLen) < byteCount) {
                //            PrintAndLogEx(ERR, "UART:: RX prevent overrun (have %u, need %u)", pszMaxRxLen - (*pszRxLen), byteCount);
                byteCount = pszMaxRxLen - (*pszRxLen);
            }

            // There is something available, read the data
            res = recv(spw->hSocket, (char *)pbtRx + (*pszRxLen), byteCount, 0);

            // Stop if the OS has some troubles reading the data
            if (res <= 0) { // includes 0(gracefully closed) and -1(SOCKET_ERROR)
                return PM3_EIO;
            }

            *pszRxLen += res;

            if (*pszRxLen == pszMaxRxLen) {
                // We have all the data we wanted.
                return PM3_SUCCESS;
            }
        } while (byteCount);

        return PM3_SUCCESS;
    }
}

int uart_send(const serial_port sp, const uint8_t *p_tx, const uint32_t len) {
    const serial_port_windows_t *spw = (serial_port_windows_t *)sp;
    if (spw->hSocket == INVALID_SOCKET) { // serial port
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = spw->hIoEvent;
        ResetEvent(ov.hEvent);

        DWORD txlen = 0;
        BOOL ok = WriteFile(spw->hPort, p_tx, len, &txlen, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            WaitForSingleObject(ov.hEvent, INFINITE);
            ok = GetOverlappedResult(spw->hPort, &ov, &txlen, FALSE);
        }

        if (ok)
            return PM3_SUCCESS;

        int errorcode = GetLastError();
        if (errorcode == ERROR_FILE_NOT_FOUND) {
            return PM3_EIO;
        }
        return PM3_ENOTTY;
    } else if (spw->ws != NULL) {
        return ws_link_send(spw->ws, p_tx, len);
    } else { // TCP
        uint32_t pos = 0;
        fd_set wfds;
        struct timeval tv;

        while (pos < len) {
            // Reset file descriptor
            FD_ZERO(&wfds);
            FD_SET(spw->hSocket, &wfds);
            tv = timeout;
            // the first argument nfds is ignored in Windows
            int res = select(0, NULL, &wfds, NULL, &tv);

            // Write error
            if (res == SOCKET_ERROR) {
                PrintAndLogEx(ERR, "UART:: write error ( %d )", res);
                return PM3_ENOTTY;
            }

            // Write time-out
            if (res == 0) {
                PrintAndLogEx(ERR, "UART:: write time-out");
                return PM3_ETIMEOUT;
            }

            // Send away the bytes, UDP in datagrams that need no IP fragmentation
            uint32_t chunk = len - pos;
            if ((spw->udpBuffer != NULL) && (chunk > UART_UDP_MAX_DATAGRAM)) {
                chunk = UART_UDP_MAX_DATAGRAM;
            }
            res = send(spw->hSocket, (const char *)p_tx + pos, chunk, 0);

            // Stop if the OS has some troubles sending the data
            if (res <= 0)
                return PM3_EIO;

            pos += res;
        }
        return PM3_SUCCESS;

    }
}

#endif
