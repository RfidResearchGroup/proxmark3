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
// Flashing utility functions
//-----------------------------------------------------------------------------

#ifndef __FLASH_H__
#define __FLASH_H__

#include "common.h"
#include "elf.h"

#define FLASH_MAX_FILES 4

typedef struct {
    void *data;
    uint32_t start;
    uint32_t length;
} flash_seg_t;

typedef struct {
    char *filename;
    uint8_t *elf;
    Elf32_Phdr_t *phdrs;
    uint16_t num_phdrs;
    struct version_information_t *ver_info; // point to an address in *elf, no need to free.
    int can_write_bl;
    int num_segs;
    flash_seg_t *segments;
} flash_file_t;

typedef struct {
    uint32_t chiptype; // see: main_chip_type_t
    uint32_t block_size;
    uint32_t flash_start;
    uint32_t flash_end;
    uint32_t boot_size; // Boot must be at the top of the flash, so flash_start is boot_start.
    uint32_t boot_end;
    uint32_t pipeline_depth; // CMD_FINISH_WRITE packets kept in flight, 0 or 1 = wait for each ACK
    bool can_crc;            // bootrom answers CMD_FLASH_CRC, see flash_verify()
    bool can_readback;       // bootrom answers CMD_READ_MEM_DOWNLOAD
    bool dual_plane;         // packets alternate between the two SAM7S512 flash banks
    bool start_flash_sent;   // CMD_START_FLASH and its arguments, sent again by flash_finish_writes()
    uint32_t start_addr;
    uint32_t start_magic;
    bool pipeline; // send a whole block before collecting its ACKs
    bool wireless; // BWM link, the bootrom places each packet by its offset
    uint32_t os_pipeline_depth; // pipeline_depth once the bootloader is written
    bool os_dual_plane; // dual_plane once the bootloader is written
} flash_dev_t;

int flash_reboot_bootloader(char *serial_port_name, bool wait_appear);
int flash_load(flash_file_t *ctx, bool force);
int flash_prepare(flash_file_t *ctx, int can_write_bl, flash_dev_t *flash_dev);
int flash_start_flashing(int enable_bl_writes, char *serial_port_name, flash_dev_t *flash_dev, flash_file_t *files, uint8_t num_files);
int flash_write(flash_file_t *ctx, flash_dev_t *flash_dev);
bool flash_file_targets_bootloader(flash_file_t *ctx, const flash_dev_t *flash_dev);
int flash_lock_bootloader(flash_dev_t *flash_dev);
int flash_finish_writes(flash_dev_t *flash_dev);
int flash_verify(flash_file_t *ctx, flash_dev_t *flash_dev);
void flash_free(flash_file_t *ctx);
int flash_stop_flashing(void);
#endif
