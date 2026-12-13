//-----------------------------------------------------------------------------
// Copyright (C) Jonathan Westhues, Mar 2006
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
// Main code for the bootloader
//-----------------------------------------------------------------------------

#include "commonutil.h"
#include "flash_code_apis.h"
#include "usb_cdc_apis.h"
#include "gpio_apis.h"
#include "sys_apis.h"
#include "ticks_apis.h"
#include "proxmark3_arm.h"

#ifdef WITH_FLASH
#include "flashmem.h"
#endif
#ifdef WITH_BWM_FORWARD
#include "bwm_boot.h"
#endif

#define DEBUG 0
// At present, in the case of at32 with a flash size of 4m byte, a sector is 4096 bytes.
// If there is a larger size sector in the future, remember to modify it here.
#define FLASH_MIN_UNIT_DATA_SIZE 4096

typedef struct {
    uint32_t count;
    uint32_t data[FLASH_MIN_UNIT_DATA_SIZE / sizeof(uint32_t)];
} flash_min_unit_data_t;

// An information segment memory shared between bootrom and osimage.
common_area_t g_common_area __attribute__((section(".commonarea")));
// The start address & end address of flash for writing.
uint32_t start_addr, end_addr;
// Is bootrom unlocked? if true, the bootrom can be overwritten.
bool bootrom_unlocked;
// Buffer the firmware block data from USB, and write it to FLASH once when the minimum write unit is reached.
flash_min_unit_data_t flash_min_unit_data;
// The last unit of a CMD_FINISH_WRITE is left programming while USB goes on. Its ACK is already
// sent, so a failure is kept here for the next CMD_FINISH_WRITE or CMD_START_FLASH to report.
static uint32_t s_write_error;
// Both banks may be programmed at the same time, asked by CMD_START_FLASH with START_FLASH_DUAL_PLANE.
static bool s_dual_plane;
// Our version magic, read from flash once so CMD_FINISH_WRITE doesn't read bank 0 while it programs.
static uint32_t s_version_magic;

// Define in link script(ld)
extern uint32_t _bootrom_start[], _bootrom_end[], _flash_start[], _flash_end[], __bss_start__[], __bss_end__[];
extern uint32_t _osimage_entry[], _stack_start[], _stack_end[];

#ifdef WITH_BWM_FORWARD
static bool g_pkt_from_bwm;
static uint32_t s_fw_addr;
static uint32_t s_fw_have;   // packets of the unit at s_fw_addr received, one bit each
#endif

// Send an old frame response packet.
// 32-bit arguments: no value sent needs more, and 64-bit ones cost every caller extra code.
static int reply_old(uint32_t cmd, uint32_t arg0, uint32_t arg1, uint32_t arg2, void *data, size_t len) {
    PacketResponseOLD txcmd;

    for (size_t i = 0; i < sizeof(PacketResponseOLD); i++)
        ((uint8_t *)&txcmd)[i] = 0x00;

    // Compose the outgoing command frame
    txcmd.cmd = cmd;
    txcmd.arg[0] = arg0;
    // NACKs put negative PM3_E* codes here, sent sign extended as before
    txcmd.arg[1] = (int64_t)(int32_t)arg1;
    txcmd.arg[2] = arg2;

    // Add the (optional) content to the frame, with a maximum size of PM3_CMD_DATA_SIZE_OLD
    if (data && len) {
        len = MIN(len, PM3_CMD_DATA_SIZE_OLD);
        for (size_t i = 0; i < len; i++) {
            txcmd.d.asBytes[i] = ((uint8_t *)data)[i];
        }
    }

#ifdef WITH_BWM_FORWARD
    if (g_pkt_from_bwm) {
        // A padded OLD frame is 544 B of BLE airtime for a few words. The client
        // parses the MIX form the same way: NG header, the args, only real data.
        size_t dlen = (data) ? len : 0;
        // Full data chunks stay OLD: MIX would be longer and overflow the forward frame
        if ((sizeof(PacketResponseNGPreamble) + sizeof(txcmd.arg) + dlen + sizeof(PacketResponseNGPostamble)) > sizeof(PacketResponseOLD)) {
            return bwm_boot_write((uint8_t *)&txcmd, sizeof(PacketResponseOLD));
        }
        uint8_t mix[sizeof(PacketResponseOLD)];
        PacketResponseNGPreamble *pre = (PacketResponseNGPreamble *)mix;
        pre->magic = RESPONSENG_PREAMBLE_MAGIC;
        pre->length = sizeof(txcmd.arg) + dlen;
        pre->ng = false;
        pre->status = PM3_SUCCESS;
        pre->reason = 0;
        pre->cmd = cmd;
        size_t n = sizeof(PacketResponseNGPreamble);
        for (size_t i = 0; i < sizeof(txcmd.arg) + dlen; i++) {
            mix[n++] = ((uint8_t *)&txcmd.arg)[i];   // args, then d, are contiguous
        }
        mix[n++] = RESPONSENG_POSTAMBLE_MAGIC & 0xFF;
        mix[n++] = RESPONSENG_POSTAMBLE_MAGIC >> 8;
        return bwm_boot_write(mix, n);
    }
#endif
    // Send frame and make sure all bytes are transmitted
    return usb_write((uint8_t *)&txcmd, sizeof(PacketResponseOLD));
}

// Check the table to see if the magic is valid.
// TODO DXL Reuse functions similar to CheckValidInformationMagic?
static bool is_valid_magic(int magic) {
    int magics[] = { VERSION_INFORMATION_MAGIC_PM3V, VERSION_INFORMATION_MAGIC_PM5V };
    for (int i = 0; i < ARRAYLEN(magics); i++) {
        if (magics[i] == magic) {
            return true;
        }
    }
    return false;
}

#if DEBUG
static void DbpString(char *str) {
    uint8_t len = 0;
    while (str[len] != 0x00) {
        len++;
    }
    reply_old(CMD_DEBUG_PRINT_STRING, len, 0, 0, (uint8_t *)str, len);
}
#endif

// Wait for a unit left programming, before the next write, a flash read or a reset.
static void flash_wait_idle(void) {
    uint32_t status = 0;
    if (FlashCodeWaitIdle(&status) == false) {
        s_write_error = status;
    }
}

// CRC32 as crc32_ex() in common/crc32.c: preset 0xFFFFFFFF, reflected 0xEDB88320, no final xor.
// The byte table is built in RAM on first use, so it costs no flash.
static uint32_t s_crc_table[256];

static uint32_t flash_crc32(const uint8_t *d, uint32_t len) {
    if (s_crc_table[1] == 0) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int b = 0; b < 8; b++) {
                c = (c & 1) ? ((c >> 1) ^ 0xEDB88320) : (c >> 1);
            }
            s_crc_table[i] = c;
        }
    }
    uint32_t crc = 0xFFFFFFFF;
    for (uint32_t i = 0; i < len; i++) {
        crc = (crc >> 8) ^ s_crc_table[(crc ^ d[i]) & 0xFF];
        if ((i & 0xFFF) == 0) {
            WDT_HIT();
        }
    }
    return crc;
}

#ifndef WITH_BWM_FORWARD
static void Fatal(void) {
    for (;;) {};
}
#endif

static void UsbPacketReceived(uint8_t *packet) {
    bool ack = true;
    PacketCommandOLD *c = (PacketCommandOLD *)packet;

    //if ( len != sizeof(PacketCommandOLD`)) Fatal();

    uint32_t arg0 = (uint32_t)c->arg[0];

    switch (c->cmd) {
        case CMD_DEVICE_INFO: {
            ack = false;
            arg0 = 0;
            arg0 = DEVICE_INFO_FLAG_BOOTROM_PRESENT |
                   DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM |
                   DEVICE_INFO_FLAG_UNDERSTANDS_START_FLASH |
                   DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_INFO |
                   DEVICE_INFO_FLAG_UNDERSTANDS_VERSION |
                   DEVICE_INFO_FLAG_UNDERSTANDS_READ_MEM |
                   DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_TYPE |
                   DEVICE_INFO_FLAG_UNDERSTANDS_WRITE_PIPELINE |
                   DEVICE_INFO_FLAG_UNDERSTANDS_FLASH_CRC;
#ifndef PM5
            arg0 |= DEVICE_INFO_FLAG_UNDERSTANDS_DUAL_PLANE;
#endif
#ifdef WITH_BWM_FORWARD
            arg0 |= DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM | DEVICE_INFO_FLAG_UNDERSTANDS_BWM_PIPELINE;
#endif

            if (g_common_area.flags.osimage_present) {
                arg0 |= DEVICE_INFO_FLAG_OSIMAGE_PRESENT;
            }

#ifdef WITH_BWM_FORWARD
            reply_old(CMD_DEVICE_INFO, arg0, 1, bwm_boot_baud(), 0, 0);
#else
            reply_old(CMD_DEVICE_INFO, arg0, 1, 2, 0, 0);
#endif
        }
        break;

        case CMD_CHIP_INFO: {
            ack = false;
            arg0 = GetChipId();
            reply_old(CMD_CHIP_INFO, arg0, 0, 0, 0, 0);
        }
        break;

        case CMD_CHIP_TYPE: {
            ack = false;
            arg0 = GetChipType();
            reply_old(CMD_CHIP_TYPE, arg0, 0, 0, 0, 0);
        }
        break;

        case CMD_BL_VERSION: {
            ack = false;
            arg0 = BL_VERSION_1_0_0;
            reply_old(CMD_BL_VERSION, arg0, 0, 0, 0, 0);
        }
        break;

        case CMD_READ_MEM_DOWNLOAD: {
            ack = false;
            LED_B_ON();
            flash_wait_idle();

            size_t offset = (size_t) c->arg[0];
            size_t count = (size_t) c->arg[1];
            uint32_t flags = (uint32_t) c->arg[2];

            bool isok = true;
            uint8_t *base = NULL;

            bool raw_address_mode = ((flags & READ_MEM_DOWNLOAD_FLAG_RAW) == READ_MEM_DOWNLOAD_FLAG_RAW);
            if (raw_address_mode == false) {

                base = (uint8_t *) _flash_start;

                size_t flash_size = GetChipFlashSize();

                // Boundary check the offset.
                if (offset > flash_size) {
                    isok = false;
                }

                // Clip the length if it goes past the end of the flash memory.
                count = MIN(count, flash_size - offset);

            } else {
                // Allow reading from any memory address and length in special 'raw' mode.
                base = NULL;
                // Boundary check against end of addressable space.
                if (offset > 0) {
                    count = MIN(count, -offset);
                }
            }

            if (isok) {
                for (size_t pos = 0; pos < count; pos += PM3_CMD_DATA_SIZE_OLD) {
                    size_t len = MIN((count - pos), PM3_CMD_DATA_SIZE_OLD);
                    isok = (0 == reply_old(CMD_READ_MEM_DOWNLOADED, pos, len, 0, &base[offset + pos], len));
                    if (!isok) {
                        break;
                    }
                }
            }

            if (isok) {
                reply_old(CMD_ACK, 1, 0, 0, 0, 0);
            } else {
                reply_old(CMD_NACK, 0, 0, 0, 0, 0);
            }

            LED_B_OFF();
            break;
        }

        case CMD_FLASH_CRC: {
            ack = false;
            flash_wait_idle();
            uint32_t addr = (uint32_t)c->arg[0];
            uint32_t len = (uint32_t)c->arg[1];
            if ((addr < (uint32_t)_flash_start) || (addr > (uint32_t)_flash_end) || (len > ((uint32_t)_flash_end - addr))) {
                reply_old(CMD_NACK, 0, PM3_EOUTOFBOUND, 0, 0, 0);
                break;
            }
            reply_old(CMD_FLASH_CRC, flash_crc32((const uint8_t *)addr, len), len, 0, 0, 0);
        }
        break;

        case CMD_FINISH_WRITE: {

            // For this COMMAND Note
            // ---
            // 20260604: In older versions, the response arg1 was 0x00; in newer versions, it will be changed to PM3_E* error codes.
            // These codes are used to transmit specific error information to the client in cases such as out-of-bounds access;
            // they are unrelated to the FLASH error status.
            // ---

            // Finish the unit the previous packet left programming, and report it if it failed.
            // In dual plane mode each write waits for its own bank instead.
            if (s_dual_plane == false) {
                flash_wait_idle();
            }
            if (s_write_error) {
                ack = false;
                flash_min_unit_data.count = 0;
                reply_old(CMD_NACK, s_write_error, 0, 0, 0, 0);
                s_write_error = 0;
                break;
            }

#if defined ICOPYX // ICopyX needs special parameters to unlock boot write.
            if (c->arg[1] != 0xff || c->arg[2] != 0x1fd) {
                // arg[1] must be 0xff, arg[2] must be 0x1fd
                // The reason why icopyx locks the boot is that the device cannot be used
                // due to the possibility of incorrect firmware flash. Because fpga and other hardware features are different.
                // If there is a better way to prevent the firmware from entering an inoperable state, this check is theoretically unnecessary.
                break;
            }
#endif
            // If a valid magic is passed in, we need to check if the magic is the same as the current firmware.
            if (is_valid_magic((int)c->arg[1]) && s_version_magic != c->arg[1]) {
                ack = false;
                reply_old(CMD_NACK, 0, PM3_EINVARG, 0, 0, 0);
                break;
            }
            // Get current flash min erase/write unit of platform in bytes(not u32).
            const uint16_t flash_ew_unit = FlashCodeGetEWMinUnit();
            const uint16_t flash_ew_unit_u32 = flash_ew_unit / sizeof(uint32_t); // count of min erase/write unit(u32)
            // The fixed data payload is 512 bytes, which is 128 u32.
            const uint16_t usb_payload_u32_len = sizeof(c->d) / sizeof(uint32_t);
            // Copy data from usb to flash_min_unit_data buffer. A single usb payload may hold more
            // than one erase/write unit (e.g. AT91 pages of 256 bytes), so always copy it in and flush
            // the whole units below instead of assuming the payload is no larger than one unit.
            bool copy_overflow = false;
#ifdef WITH_BWM_FORWARD
            if (g_pkt_from_bwm) {
                // arg[2] is the byte offset in the unit. Place, don't append.
                uint32_t off = (uint32_t)c->arg[2];
                uint32_t idx = off / sizeof(uint32_t);
                if ((off % sizeof(c->d)) ||
                        ((idx + usb_payload_u32_len) > flash_ew_unit_u32)) {
                    ack = false;
                    flash_min_unit_data.count = 0;
                    reply_old(CMD_NACK, 0, PM3_EINVARG, 0, 0, 0);
                    break;
                }
                if (s_fw_have && (s_fw_addr != arg0)) {
                    s_fw_have = 0;
                }
                s_fw_addr = arg0;
                for (int i = 0; i < usb_payload_u32_len; i++) {
                    flash_min_unit_data.data[idx + i] = c->d.asDwords[i];
                }
                s_fw_have |= 1u << (idx / usb_payload_u32_len);
                // Write the unit only once all its packets are in: a lost one must not leave a hole.
                const uint32_t all = (1u << (flash_ew_unit_u32 / usb_payload_u32_len)) - 1;
                flash_min_unit_data.count = 0;
                if ((s_fw_have & all) == all) {
                    flash_min_unit_data.count = flash_ew_unit_u32;
                    s_fw_have = 0;
                }
            } else
#endif
            {
                for (int i = 0; i < usb_payload_u32_len; i++) {
                    // Check data buffer is no overflow.
                    if (flash_min_unit_data.count >= ARRAYLEN(flash_min_unit_data.data)) {
                        copy_overflow = true;
                        break;
                    }
                    flash_min_unit_data.data[flash_min_unit_data.count++] = c->d.asDwords[i];
                }
            }
            if (copy_overflow) {
                ack = false;
                flash_min_unit_data.count = 0;
                reply_old(CMD_NACK, 0, PM3_EOVFLOW, 0, 0, 0);
                break;
            }
            // How many min unit are stored in the data buffer?
            const uint16_t flash_unit_num_u32 = flash_min_unit_data.count / flash_ew_unit_u32;
            for (int idx_unit = 0; idx_unit < flash_unit_num_u32; idx_unit++) {
                // Calculate the write start address of the new flash unit.
                uint32_t flash_address = arg0 + idx_unit * flash_ew_unit;
                // Check that the address that we are supposed to write to is within our allowed region
                if (((flash_address + flash_ew_unit - 1) >= end_addr) || (flash_address < start_addr)) {
                    ack = false; // Disallow write
                    reply_old(CMD_NACK, 0, PM3_EOUTOFBOUND, 0, 0, 0);
                    break;
                }
                uint32_t *flash_min_unit_addr = &flash_min_unit_data.data[idx_unit * flash_ew_unit_u32];
                // Call the cross-platform flash api to write firmware to flash.
                uint32_t status = 0x00;
                // The last unit is left programming while the ACK goes out and the next packet arrives.
                // Dual plane: every unit is queued, its bank programs it as soon as it is free.
                bool isok;
                if (s_dual_plane) {
                    isok = FlashCodeQueueUnit(flash_address, flash_min_unit_addr, _flash_start, &status);
                } else if (idx_unit == (flash_unit_num_u32 - 1)) {
                    isok = FlashCodeEWriteMinUnitStart(flash_address, flash_min_unit_addr, _flash_start, &status);
                } else {
                    isok = FlashCodeEWriteMinUnit(flash_address, flash_min_unit_addr, _flash_start, &status);
                }
#ifdef WITH_BWM_FORWARD
                bwm_boot_pump();
#endif
                if (!isok) {
                    ack = false;
                    reply_old(CMD_NACK, status, 0, 0, 0, 0);
                    break;
                }
            }
            if (ack) {
                // After flushing whole units, keep the remaining partial unit for the next transfer.
                flash_min_unit_data.count %= flash_ew_unit_u32;
            } else {
                flash_min_unit_data.count = 0; // Discard buffered data after a failed write.
            }
        }
        break;

        case CMD_HARDWARE_RESET: {
            flash_wait_idle(); // a reset mid page would leave it half written
            usb_disable();
            ResetChip();
        }
        break;

        case CMD_START_FLASH: {
            // Sent again after the last write, it reports a failure of the unit left programming.
            flash_wait_idle();
            if (s_write_error) {
                ack = false;
                reply_old(CMD_NACK, s_write_error, 0, 0, 0, 0);
                s_write_error = 0;
                break;
            }

            s_dual_plane = (c->arg[2] == START_FLASH_DUAL_PLANE);
            FlashCodeAllowConcurrentBanks(s_dual_plane);

            if (c->arg[2] == START_FLASH_MAGIC)
                bootrom_unlocked = true;
            else
                bootrom_unlocked = false;

            uint32_t cmd_start = c->arg[0]; // code flash start address
            uint32_t cmd_end = c->arg[1];   // code flash end address

            // New session: drop a unit half-sent by an interrupted flash, or the image lands shifted.
            flash_min_unit_data.count = 0;
#ifdef WITH_BWM_FORWARD
            s_fw_have = 0;
#endif

            /*
             * Only allow command if the bootrom is unlocked, or the parameters are outside of the protected
             * bootrom area. In any case they must be within the flash area.
             */
            if ((bootrom_unlocked || ((cmd_start >= (uint32_t)_bootrom_end) || (cmd_end < (uint32_t)_bootrom_start))) &&
                    (cmd_start >= (uint32_t)_flash_start) &&
                    (cmd_end <= (uint32_t)_flash_end)) {
                start_addr = cmd_start;
                end_addr = cmd_end;
            } else {
                start_addr = end_addr = 0;
                // In this command, flasher.c does not care what arg0 is;
                // it considers the process to have failed as long as a NACK response is received.
                ack = false;
                reply_old(CMD_NACK, 0, 0, 0, 0, 0);
            }
        }
        break;

        default: {
#ifdef WITH_BWM_FORWARD
            ack = false;
#else
            Fatal();
#endif
        }
        break;
    }

    if (ack) {
        reply_old(CMD_ACK, arg0, 0, 0, 0, 0);
    }
}

// Empty usb_read() calls, ~10 ms each, before a partial USB command is dropped
#define USB_PARTIAL_IDLE_READS 20

static void flash_mode(void) {
    start_addr = 0;
    end_addr = 0;
    bootrom_unlocked = false;
    flash_min_unit_data.count = 0;
    uint8_t rx[sizeof(PacketCommandOLD)];
    uint16_t rx_len = 0; // USB command bytes received so far
    uint8_t rx_idle = 0;
#ifdef WITH_BWM_FORWARD
    uint8_t bwm_rx[sizeof(PacketCommandOLD)]; // rx may hold a partial USB command
#endif
    g_common_area.command = COMMON_AREA_COMMAND_NONE;
    s_version_magic = g_version_information.magic;
    s_dual_plane = false;
    if (!g_common_area.flags.button_pressed && BUTTON_PRESS()) {
        g_common_area.flags.button_pressed = 1;
    }

#ifdef WITH_FLASH
    if (FlashInit()) { // checks for existence of flash also ... OK because bootrom was built for devices with flash
        uint64_t flash_uniqueID = 0;
        Flash_UniqueID((uint8_t *)&flash_uniqueID);
        FlashStop();
        usb_update_serial(flash_uniqueID);
    }
#endif

    usb_enable();

    // wait for reset to be complete?
    // Serve USB meanwhile: AT91 enumeration is polled, and a host request left
    // unanswered here costs seconds of host retries before the port appears.
    for (int i = 0; i < 300; i++) { // ~300ms
        usb_poll();
        SpinDelayUs(1000);
    }

#ifdef WITH_BWM_FORWARD
    bwm_boot_init();
#endif

    for (;;) {
        WDT_HIT();

        // Dual plane: start queued units on banks that became free
        if (s_dual_plane) {
            uint32_t status = 0;
            if (FlashCodeService(&status) == false) {
                s_write_error = status;
            }
        }

#ifdef WITH_BWM_FORWARD
        // Before the USB poll, not only after it: keep the UART4 DMA ring drained.
        bwm_boot_pump();
#endif

        // Check if there is a usb packet available
        // A command can arrive in pieces, keep it across passes until complete
        if (rx_len || usb_poll_validate_length()) {
            uint32_t n = usb_read(rx + rx_len, sizeof(rx) - rx_len);
            if (n) {
                rx_len += n;
                rx_idle = 0;
            } else if (++rx_idle >= USB_PARTIAL_IDLE_READS) {
                rx_len = 0;
                rx_idle = 0;
            }

            if (rx_len == sizeof(rx)) {
                rx_len = 0;
#ifdef WITH_BWM_FORWARD
                g_pkt_from_bwm = false;
#endif
                UsbPacketReceived(rx);
            }
        }

#ifdef WITH_BWM_FORWARD
        while (bwm_boot_poll(bwm_rx, sizeof(bwm_rx))) {
            g_pkt_from_bwm = true;
            UsbPacketReceived(bwm_rx);
        }
#endif

        bool button_state = BUTTON_PRESS();
#ifdef WITH_BWM_FORWARD
        // UART4 RX is a DMA ring, but a 10 ms sleep on every loop
        // would stall an inbound DATA_FORWARD, so only debounce on a press.
        if (button_state) {
            SpinDelayUs(10000);
            button_state = BUTTON_PRESS();
        }
#else
        // Debounce only a reading that would change the button state, not every pass
        if (button_state != (g_common_area.flags.button_pressed != 0)) {
            SpinDelayUs(10000); // ~10ms, prevent jitter
            if (button_state != BUTTON_PRESS()) {
                // in jitter state, ignore
                continue;
            }
        }
#endif
        if (g_common_area.flags.button_pressed && button_state == false) {
            g_common_area.flags.button_pressed = 0;
        }
        if (!g_common_area.flags.button_pressed && button_state) {
            /* Perform a reset to leave flash mode */
            g_common_area.flags.button_pressed = 1;
            flash_wait_idle();
            usb_disable();
            LED_B_ON();
            ResetChip();
            for (;;) {};
        }
    }
}

// On PM5 the button is also the power button, so a press at power up is not by
// itself a request for the bootloader and has to be qualified by a hold.
#ifdef PM5
#define BOOTROM_BUTTON_HOLD_MS  3000
#else
#define BOOTROM_BUTTON_HOLD_MS  0
#endif

static bool check_goto_flash_mode(void) {
    int common_area_present = 0;
    // Check if RESET is SRAM retention? if not, the content of g_common_area in RAM is not reliable, must to init.
    if (CheckRSTWithSRAMRetention()) {
        // In these cases the g_common_area in RAM should be ok, retain it if it's there
        if (g_common_area.magic == COMMON_AREA_MAGIC && g_common_area.version == 1) {
            common_area_present = 1;
        }
    }

    if (!common_area_present) {
        /* Common area not ok, initialize it */
        size_t i;
        /* Makeshift memset, no need to drag util.c into this */
        for (i = 0; i < sizeof(g_common_area); i++) {
            ((char *)&g_common_area)[i] = 0;
        }

        g_common_area.magic = COMMON_AREA_MAGIC;
        g_common_area.version = 1;
    }
    g_common_area.flags.bootrom_present = 1;

    // Handle the event of button startup separately.
    bool to_flash_mode = false;
    if (g_common_area.flags.button_pressed == 0 && BUTTON_PRESS()) {

        to_flash_mode = true;

        if (BOOTROM_BUTTON_HOLD_MS > 0) {
            for (int16_t ms = 0; ms < BOOTROM_BUTTON_HOLD_MS; ms++) {
                if (BUTTON_PRESS() == false) {
                    to_flash_mode = false; // released too early, this was not a bootloader request
                    break;
                }
                SpinDelayUs(1000); // 1ms
            }
        }
    }

    // Checked whatever the button did
    if (to_flash_mode == false) {
        if ((g_common_area.command == COMMON_AREA_COMMAND_ENTER_FLASH_MODE) || (*_osimage_entry == 0xffffffffU)) {
            to_flash_mode = true;
        }
    }

    return to_flash_mode;
}

void BootROM(void);
void BootROM(void) {
    // __BKPT(0); // For debug

    /* Set up (that is: clear) BSS. */
    uint32_t *bss_dst = __bss_start__;
    while (bss_dst < __bss_end__) *bss_dst++ = 0;

    //------------
    // First set up all the I/O pins; GPIOs configured directly, other ones
    // just need to be assigned to the appropriate peripheral.
    gpio_sysboot_setup();

    // Turn off all leds
    LED_A_OFF();
    LED_B_OFF();
    LED_C_OFF();
    LED_D_OFF();

    // USB_D_PLUS_PULLUP_OFF();
    usb_disable();

    // Initialize the FLASH area for firmware/code.
    FlashCodeInit();

    // Initialize all system clocks
    ConfigSystemClocks();

    // Light C before the decision
    LED_C_ON();

    // Check whether to enter the FLASH mode.
    const bool to_flash_mode = check_goto_flash_mode();

    LED_A_ON();

    // Keep running in BOOT or jump to App image?
    if (to_flash_mode) {
        flash_mode();
    } else {
        // clear button status, even if button still pressed
        g_common_area.flags.button_pressed = 0;
        // jump to OS image
        JumpToAnyImage((uint32_t)_stack_end, (uint32_t)_osimage_entry);
    }
}
