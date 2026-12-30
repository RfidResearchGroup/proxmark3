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
// ELF file flasher
//-----------------------------------------------------------------------------

#include "flash.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <signal.h>

#include "ui.h"
#include "elf.h"
#include "proxendian.h"
#include "util_posix.h"
#include "comms.h"
#include "commonutil.h"
#include "fileutils.h"
#include "frame_progress.h"
#include "crc32.h"

#include "at91sam7s512.h"
// #include "at32f435_437_flash.h" TODO DXL makefile include dirs need add 'armlib/at32_sys/drivers/inc'

// #define BLOCK_SIZE_AT32             0x800 // For at32, if flash size is 4m, the sector size is 4096byte, otherwise 2048byte.
#define FLASH_START_AT32            0x08000000
#define BOOTLOADER_SIZE_AT32        0x4000 // defined in 'ldscript.defs.at32'
#define BOOTLOADER_END_AT32         (FLASH_START_AT32 + BOOTLOADER_SIZE_AT32)

// AT91 series universal definition.
#define BLOCK_SIZE_AT91             0x200 // For at91, 512byte = 2page
#define FLASH_START_AT91            0x100000
#define BOOTLOADER_SIZE_AT91        0x2000 // defined in 'ldscript.defs.at91'
#define BOOTLOADER_END_AT91         (FLASH_START_AT91 + BOOTLOADER_SIZE_AT91)

// It is best for the version number of the flasher to be consistent with the version number of the bootrom,
// otherwise some capabilities may be missing.
#define FLASHER_VERSION        BL_VERSION_1_0_0

static const uint8_t elf_ident[] = {
    0x7f, 'E', 'L', 'F',
    ELFCLASS32,
    ELFDATA2LSB,
    EV_CURRENT
};

// TODO DXL It's best to encapsulate and reuse the code here, and put it in commonutil
static int chipid_to_mem_avail(uint32_t iChipID) {
    int mem_avail = 0;
    switch ((iChipID & 0xF00) >> 8) {
        case 0:
            mem_avail = 0;
            break;
        case 1:
            mem_avail = 8;
            break;
        case 2:
            mem_avail = 16;
            break;
        case 3:
            mem_avail = 32;
            break;
        case 5:
            mem_avail = 64;
            break;
        case 7:
            mem_avail = 128;
            break;
        case 9:
            mem_avail = 256;
            break;
        case 10:
            mem_avail = 512;
            break;
        case 12:
            mem_avail = 1024;
            break;
        case 14:
            mem_avail = 2048;
    }
    return mem_avail;
}

// TODO DXL It's best to encapsulate and reuse the code here, and put it in commonutil
static int chipid_to_mem_avail_at32(uint32_t idcode) {
    struct {
        uint32_t id;         // idcode
        uint32_t flash_size; // KB
    } at32_idcode_mem_map[] = {
        {0x70084540, 4032},   // AT32F435ZMT7
        {0x70083341, 1024},   // AT32F435ZGT7
        {0x70083242, 256},    // AT32F435ZCT7
        {0x70084543, 4032},   // AT32F435VMT7
        {0x70083344, 1024},   // AT32F435VGT7
        {0x70083245, 256},    // AT32F435VCT7
        {0x70084546, 4032},   // AT32F435RMT7
        {0x70083347, 1024},   // AT32F435RGT7
        {0x70083248, 256},    // AT32F435RCT7
        {0x70084549, 4032},   // AT32F435CMT7
        {0x7008334A, 1024},   // AT32F435CGT7
        {0x7008324B, 256},    // AT32F435CCT7
        {0x7008454C, 4032},   // AT32F435CMU7
        {0x7008334D, 1024},   // AT32F435CGU7
        {0x7008324E, 256},    // AT32F435CCU7
        {0x7008454F, 4032},   // AT32F437ZMT7
        {0x70083350, 1024},   // AT32F437ZGT7
        {0x70083251, 256},    // AT32F437ZCT7
        {0x70084552, 4032},   // AT32F437VMT7
        {0x70083353, 1024},   // AT32F437VGT7
        {0x70083254, 256},    // AT32F437VCT7
        {0x70084555, 4032},   // AT32F437RMT7
        {0x70083356, 1024},   // AT32F437RGT7
        {0x70083257, 256},    // AT32F437RCT7
    };
    for (size_t i = 0; i < ARRAYLEN(at32_idcode_mem_map); i++) {
        if (at32_idcode_mem_map[i].id == idcode) {
            return at32_idcode_mem_map[i].flash_size;
        }
    }
    return 256; // No idcode found? return a min size.
}

// Turn PHDRs into flasher segments, checking for PHDR sanity and merging adjacent
// unaligned segments if needed
static int build_segs_from_phdrs(flash_file_t *ctx, flash_dev_t *flash_dev) {
    Elf32_Phdr_t *phdr = ctx->phdrs;
    flash_seg_t *seg;
    uint32_t last_end = 0;

    ctx->segments = calloc(sizeof(flash_seg_t) * ctx->num_phdrs, sizeof(uint8_t));
    if (!ctx->segments) {
        PrintAndLogEx(ERR, "Out of memory");
        return PM3_EMALLOC;
    }
    ctx->num_segs = 0;
    seg = ctx->segments;

    PrintAndLogEx(SUCCESS, "Loading usable ELF segments:");
    for (int i = 0; i < ctx->num_phdrs; i++) {
        if (le32(phdr->p_type) != PT_LOAD) {
            phdr++;
            continue;
        }
        uint32_t vaddr = le32(phdr->p_vaddr);
        uint32_t paddr = le32(phdr->p_paddr);
        uint32_t filesz = le32(phdr->p_filesz);
        uint32_t memsz = le32(phdr->p_memsz);
        uint32_t offset = le32(phdr->p_offset);
        uint32_t flags = le32(phdr->p_flags);
        if (!filesz) {
            phdr++;
            continue;
        }
        PrintAndLogEx(SUCCESS, "   "_YELLOW_("%d")": V 0x%08x P 0x%08x ( 0x%08x->0x%08x ) [%c%c%c] @0x%x",
                      i, vaddr, paddr, filesz, memsz,
                      (flags & PF_R) ? 'R' : ' ',
                      (flags & PF_W) ? 'W' : ' ',
                      (flags & PF_X) ? 'X' : ' ',
                      offset);
        if (filesz != memsz) {
            PrintAndLogEx(ERR, "Error: PHDR file size does not equal memory size\n"
                          "(DATA+BSS PHDRs do not make sense on ROM platforms!)");
            return PM3_EFILE;
        }
        if (paddr < last_end) {
            PrintAndLogEx(ERR, "Error: PHDRs not sorted or overlap");
            return PM3_EFILE;
        }
        if (paddr < flash_dev->flash_start || (paddr + filesz) > flash_dev->flash_end) {
            PrintAndLogEx(ERR, "Error: PHDR is not contained in Flash");
            if ((paddr + filesz) > flash_dev->flash_end) {
                PrintAndLogEx(ERR, "Firmware is probably too big for your device");
                PrintAndLogEx(ERR, "See README.md for information on compiling for platforms with 256KB of flash memory");
            }
            return PM3_EFILE;
        }
        if (vaddr >= flash_dev->flash_start && vaddr < flash_dev->flash_end && (flags & PF_W)) {
            PrintAndLogEx(ERR, "Error: Flash VMA segment is writable");
            return PM3_EFILE;
        }

        uint8_t *data;
        // make extra space if we need to move the data forward
        data = calloc(filesz + flash_dev->block_size, sizeof(uint8_t));
        if (!data) {
            PrintAndLogEx(ERR, "Error: Out of memory");
            return PM3_EMALLOC;
        }
        memcpy(data, ctx->elf + offset, filesz);

        uint32_t block_offset = paddr & (flash_dev->block_size - 1);
        if (block_offset) {
            if (ctx->num_segs) {
                flash_seg_t *prev_seg = seg - 1;
                uint32_t this_end = paddr + filesz;
                uint32_t this_firstblock = paddr & ~(flash_dev->block_size - 1);
                uint32_t prev_lastblock = (last_end - 1) & ~(flash_dev->block_size - 1);

                if (this_firstblock == prev_lastblock) {
                    uint32_t new_length = this_end - prev_seg->start;
                    uint32_t this_offset = paddr - prev_seg->start;
                    uint32_t hole = this_offset - prev_seg->length;
                    uint8_t *new_data = calloc(new_length, sizeof(uint8_t));
                    if (!new_data) {
                        PrintAndLogEx(ERR, "Error: Out of memory");
                        free(data);
                        return PM3_EMALLOC;
                    }
                    memset(new_data, 0xff, new_length);
                    memcpy(new_data, prev_seg->data, prev_seg->length);
                    memcpy(new_data + this_offset, data, filesz);
                    PrintAndLogEx(INFO, "Note: Extending previous segment from 0x%x to 0x%x bytes",
                                  prev_seg->length, new_length);
                    if (hole)
                        PrintAndLogEx(INFO, "Note: 0x%x-byte hole created", hole);
                    free(data);
                    free(prev_seg->data);
                    prev_seg->data = new_data;
                    prev_seg->length = new_length;
                    last_end = this_end;
                    phdr++;
                    continue;
                }
            }
            PrintAndLogEx(WARNING, "Warning: segment does not begin on a block boundary, will pad");
            memmove(data + block_offset, data, filesz);
            memset(data, 0xFF, block_offset);
            filesz += block_offset;
            paddr -= block_offset;
        }

        seg->data = data;
        seg->start = paddr;
        seg->length = filesz;
        seg++;
        ctx->num_segs++;

        last_end = paddr + filesz;
        phdr++;
    }
    return PM3_SUCCESS;
}

// Sanity check segments and check for bootloader writes
static int check_segs(flash_file_t *ctx, int can_write_bl, flash_dev_t *flash_dev) {
    for (int i = 0; i < ctx->num_segs; i++) {
        flash_seg_t *seg = &ctx->segments[i];

        if (seg->start & (flash_dev->block_size - 1)) {
            PrintAndLogEx(ERR, "Error: Segment is not aligned");
            return PM3_EFILE;
        }
        if (seg->start < flash_dev->flash_start) {
            PrintAndLogEx(ERR, "Error: Segment is outside of flash bounds");
            return PM3_EFILE;
        }
        if (seg->start + seg->length > flash_dev->flash_end) {
            PrintAndLogEx(ERR, "Error: Segment is outside of flash bounds");
            return PM3_EFILE;
        }
        if (!can_write_bl && seg->start < flash_dev->boot_end) {
            PrintAndLogEx(ERR, "Attempted to write bootloader but bootloader writes are not enabled");
            return PM3_EINVARG;
        }
        if (can_write_bl && seg->start < flash_dev->boot_end && (seg->start + seg->length > flash_dev->boot_end)) {
            PrintAndLogEx(ERR, "Error: Segment is outside of bootloader bounds");
            return PM3_EFILE;
        }
    }
    return PM3_SUCCESS;
}

// Check version information section for sanity and compatibility with the client, and print it if valid
static int print_and_validate_version(flash_file_t *ctx) {
    if (!CheckValidInformationMagic(ctx->ver_info)) {
        PrintAndLogEx(ERR, _RED_("ELF file does not contain valid version information"
                                 "(magic = 0x%08x)"), ctx->ver_info->magic);
        return PM3_EFILE;
    }

    // same limit as for ARM image
    char temp[PM3_CMD_DATA_SIZE - 12] = {0};
    FormatVersionInformation(temp, sizeof(temp), "", ctx->ver_info);
    PrintAndLogEx(SUCCESS, _CYAN_("ELF file version") _YELLOW_(" %s"), temp);

    if (strlen(g_version_information.armsrc) == 9) {
        if (strncmp(ctx->ver_info->armsrc, g_version_information.armsrc, 9) != 0) {
            PrintAndLogEx(WARNING, _RED_("ARM firmware does not match the source at the time the client was compiled"));
            return PM3_EINVARG;
        } else {
            return PM3_SUCCESS;
        }
    }
    return PM3_EUNDEF;
}

// True if len bytes at off lie inside the file
static bool elf_in_file(long fsize, uint64_t off, uint64_t len) {
    return (off + len) <= (uint64_t)fsize;
}

// Load an ELF file for flashing
int flash_load(flash_file_t *ctx, bool force) {
    FILE *fd;
    Elf32_Ehdr_t *ehdr;
    Elf32_Shdr_t *shdrs = NULL;
    uint8_t *shstr = NULL;
    int res = PM3_EUNDEF;

    fd = fopen(ctx->filename, "rb");
    if (fd == NULL) {
        PrintAndLogEx(ERR, _RED_("Could not open file") " %s  >>> ", ctx->filename);
        res = PM3_EFILE;
        goto fail;
    }

    PrintAndLogEx(SUCCESS, _CYAN_("Loading ELF file") _YELLOW_(" %s"), ctx->filename);

    // get filesize in order to malloc memory
    fseek(fd, 0, SEEK_END);
    long fsize = ftell(fd);
    fseek(fd, 0, SEEK_SET);

    if (fsize <= 0) {
        PrintAndLogEx(ERR, "Error, when getting filesize");
        res = PM3_EFILE;
        fclose(fd);
        goto fail;
    }

    ctx->elf = calloc(fsize + 1, sizeof(uint8_t));
    if (ctx->elf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        res = PM3_EMALLOC;
        fclose(fd);
        goto fail;
    }

    size_t bytes_read = fread(ctx->elf, 1, fsize, fd);
    fclose(fd);

    if (bytes_read != fsize) {
        PrintAndLogEx(ERR, "Error, bytes read mismatch file size");
        res = PM3_EFILE;
        goto fail;
    }

    ehdr = (Elf32_Ehdr_t *)ctx->elf;
    if ((elf_in_file(fsize, 0, sizeof(Elf32_Ehdr_t)) == false)
            || memcmp(ehdr->e_ident, elf_ident, sizeof(elf_ident))
            || le32(ehdr->e_version) != 1) {
        PrintAndLogEx(ERR, "Not an ELF file or wrong ELF type");
        res = PM3_EFILE;
        goto fail;
    }

    if (le16(ehdr->e_type) != ET_EXEC) {
        PrintAndLogEx(ERR, "ELF is not executable");
        res = PM3_EFILE;
        goto fail;
    }

    if (le16(ehdr->e_machine) != EM_ARM) {
        PrintAndLogEx(ERR, "Wrong ELF architecture");
        res = PM3_EFILE;
        goto fail;
    }

    if (!ehdr->e_phnum || !ehdr->e_phoff) {
        PrintAndLogEx(ERR, "ELF has no PHDRs");
        res = PM3_EFILE;
        goto fail;
    }

    if (le16(ehdr->e_phentsize) != sizeof(Elf32_Phdr_t)) {
        // could be a structure padding issue...
        PrintAndLogEx(ERR, "Either the ELF file or this code is made of fail");
        res = PM3_EFILE;
        goto fail;
    }

    // a truncated or damaged file must not take us past the end of the buffer
    const uint16_t shnum = le16(ehdr->e_shnum);
    const uint16_t shstrndx = le16(ehdr->e_shstrndx);
    bool damaged = (elf_in_file(fsize, le32(ehdr->e_phoff), (uint64_t)le16(ehdr->e_phnum) * sizeof(Elf32_Phdr_t)) == false) ||
                   (elf_in_file(fsize, le32(ehdr->e_shoff), (uint64_t)shnum * sizeof(Elf32_Shdr_t)) == false) ||
                   (shstrndx >= shnum);

    ctx->num_phdrs = le16(ehdr->e_phnum);
    ctx->phdrs = (Elf32_Phdr_t *)(ctx->elf + le32(ehdr->e_phoff));
    shdrs = (Elf32_Shdr_t *)(ctx->elf + le32(ehdr->e_shoff));

    // flash_prepare copies the PT_LOAD data out
    for (uint16_t i = 0; (damaged == false) && (i < ctx->num_phdrs); i++) {
        if ((le32(ctx->phdrs[i].p_type) == PT_LOAD) &&
                (elf_in_file(fsize, le32(ctx->phdrs[i].p_offset), le32(ctx->phdrs[i].p_filesz)) == false)) {
            damaged = true;
        }
    }

    if ((damaged == false) && (le32(shdrs[shstrndx].sh_offset) >= fsize)) {
        damaged = true;
    }

    if (damaged) {
        PrintAndLogEx(ERR, "ELF file is truncated or damaged");
        res = PM3_EFILE;
        goto fail;
    }

    const uint32_t shstr_off = le32(shdrs[shstrndx].sh_offset);
    shstr = ctx->elf + shstr_off;

    for (uint16_t i = 0; i < shnum; i++) {

        // names are NUL terminated at the latest by the extra byte after the file
        if (((uint64_t)shstr_off + le32(shdrs[i].sh_name)) >= (uint64_t)fsize) {
            continue;
        }

        if (strcmp(((char *)shstr) + shdrs[i].sh_name, ".version_information") == 0) {
            if (elf_in_file(fsize, le32(shdrs[i].sh_offset), sizeof(struct version_information_t))) {
                ctx->ver_info = (struct version_information_t *)(ctx->elf + le32(shdrs[i].sh_offset));
                res = print_and_validate_version(ctx);
            }
            break;
        }

        if (strcmp(((char *)shstr) + shdrs[i].sh_name, ".bootphase1") == 0) {
            if ((le32(shdrs[i].sh_size) < sizeof(uint32_t)) ||
                    (elf_in_file(fsize, le32(shdrs[i].sh_offset), le32(shdrs[i].sh_size)) == false)) {
                break;
            }
            uint32_t offset;
            memcpy(&offset, ctx->elf + le32(shdrs[i].sh_offset) + le32(shdrs[i].sh_size) - 4, sizeof(uint32_t));
            if (offset >= le32(shdrs[i].sh_addr)) {
                offset -= le32(shdrs[i].sh_addr);
                if ((offset < le32(shdrs[i].sh_size)) &&
                        elf_in_file(fsize, (uint64_t)le32(shdrs[i].sh_offset) + offset, sizeof(struct version_information_t))) {
                    ctx->ver_info = (struct version_information_t *)(ctx->elf + le32(shdrs[i].sh_offset) + offset);
                    res = print_and_validate_version(ctx);
                }
            }
            break;
        }
    }

    if (res == PM3_SUCCESS) {
        return res;
    }

    // We could not find proper version_information
    if (res == PM3_EUNDEF) {
        PrintAndLogEx(WARNING, "Unable to check version_information");
    }

    // the version magic is what flash_prepare checks the chip type against, --force can't skip it
    if (ctx->ver_info == NULL) {
        PrintAndLogEx(ERR, "No version information, this file can't be flashed");
        res = PM3_EFILE;
        goto fail;
    }

    if (force) {
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO,  "Make sure to flash a correct and up-to-date version");
    PrintAndLogEx(INFO,  "You can force flashing this firmware by using the option '--force'");
fail:
    flash_free(ctx);
    return res;
}

// Prepare an ELF file for flashing
int flash_prepare(flash_file_t *ctx, int can_write_bl, flash_dev_t *flash_dev) {
    int res = PM3_EUNDEF;

    // Check elf file is build for currently connected device?
    if (!CheckInformationMagicAndChipType(ctx->ver_info, flash_dev->chiptype)) {
        PrintAndLogEx(ERR, "The elf file is not applicable to the currently connected device.");
        res = PM3_EFILE;
        goto fail;
    }

    res = build_segs_from_phdrs(ctx, flash_dev);
    if (res != PM3_SUCCESS) {
        goto fail;
    }

    res = check_segs(ctx, can_write_bl, flash_dev);
    if (res != PM3_SUCCESS) {
        goto fail;
    }

    return PM3_SUCCESS;

fail:
    flash_free(ctx);
    return res;
}

static bool port_is_wireless(const char *name) {
    if (name == NULL) {
        return false;
    }
    return (strncmp(name, "tcp:", 4) == 0) ||
           (strncmp(name, "udp:", 4) == 0) ||
           (strncmp(name, "bt:", 3) == 0) ||
           (strncmp(name, "ble:", 4) == 0) ||
           (strncmp(name, "ws://", 5) == 0);
}

// Get the state of the proxmark, backwards compatible
// report: print the bootloader's BWM link probe (once per flash, not on every query)
static int get_proxmark_state(uint32_t *state, const char *serial_port_name, bool report) {
    PacketResponseNG resp;
    bool got = false;
    for (int attempt = 0; (attempt < 3) && (got == false); attempt++) {
        clearCommandBuffer();
        SendCommandBL(CMD_DEVICE_INFO, 0, 0, 0, NULL, 0);
        got = WaitForResponseTimeout(CMD_UNKNOWN, &resp, 3000);
    }
    if (got == false) {
        if (port_is_wireless(serial_port_name)) {
            PrintAndLogEx(ERR, "No reply from bootloader. Wireless bootrom is not talking BWM.");
            PrintAndLogEx(INFO, "Flash a BWM-capable bootrom over USB: " _YELLOW_("make clean && make bootrom") " then ./pm3-flash-bootrom");
        } else {
            PrintAndLogEx(ERR, "No reply from bootloader.");
        }
        // the reset that follows likely won't get through either
        PrintAndLogEx(INFO, "Nothing was written. Short-press the button if it stays in flash mode.");
        return PM3_ETIMEOUT;
    }

    // Three outcomes:
    // 1. The old bootrom code will ignore CMD_DEVICE_INFO, but respond with an ACK
    // 2. The old os code will respond with CMD_DEBUG_PRINT_STRING and "unknown command"
    // 3. The new bootrom and os codes will respond with CMD_DEVICE_INFO and flags

    switch (resp.cmd) {
        case CMD_ACK: {
            *state = DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM;
            break;
        }
        case CMD_DEBUG_PRINT_STRING: {
            *state = DEVICE_INFO_FLAG_CURRENT_MODE_OS;
            break;
        }
        case CMD_DEVICE_INFO: {
            // bootloader replies are OLD frames by design, see doc/new_frame_format.md
            *state = resp.oldarg[0];
            PrintAndLogEx(DEBUG, "DEVICE_INFO flags 0x%08x", *state);
            // A BWM bootrom reports the baud it probed in oldarg[2]; 0 means no ESP answered.
            if (report && ((*state & DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM) == DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM)) {
                if (resp.oldarg[2]) {
                    char baud[SPRINT_BITRATE_LEN];
                    PrintAndLogEx(INFO, "Bootloader BWM link at " _YELLOW_("%s"), sprint_bitrate(baud, (uint32_t)resp.oldarg[2]));
                } else {
                    PrintAndLogEx(WARNING, "Bootloader found no BWM module ( no ESP answered on 921600 or 460800 )");
                }
            }
            break;
        }
        default: {
            PrintAndLogEx(ERR, _RED_("Error:") " Couldn't get Proxmark3 state, bad response type: 0x%04x", resp.cmd);
            return PM3_EFATAL;
        }
    }
    return PM3_SUCCESS;
}

// True if the bootloader answers on the port just opened
static bool bootloader_answers(void) {
    PacketResponseNG resp;
    clearCommandBuffer();
    SendCommandBL(CMD_DEVICE_INFO, 0, 0, 0, NULL, 0);
    if (WaitForResponseTimeout(CMD_UNKNOWN, &resp, 1000) == false) {
        return false;
    }
    // Old bootroms ACK CMD_DEVICE_INFO, the others report their mode
    if (resp.cmd == CMD_ACK) {
        return true;
    }
    return (resp.cmd == CMD_DEVICE_INFO) &&
           ((resp.oldarg[0] & DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM) == DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM);
}

// Enter the bootloader to be able to start flashing
static int enter_bootloader(char *serial_port_name, bool wait_appear) {

    uint32_t state = 0;
    int ret = get_proxmark_state(&state, serial_port_name, false);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    /* Already in flash state, we're done. */
    if ((state & DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM) == DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM) {
        return PM3_SUCCESS;
    }

    if ((state & DEVICE_INFO_FLAG_CURRENT_MODE_OS) == DEVICE_INFO_FLAG_CURRENT_MODE_OS) {
        PrintAndLogEx(SUCCESS, _CYAN_("Entering bootloader..."));
        const uint64_t t_handover = msclock();

        if (
            ((state & DEVICE_INFO_FLAG_BOOTROM_PRESENT) == DEVICE_INFO_FLAG_BOOTROM_PRESENT) &&
            ((state & DEVICE_INFO_FLAG_OSIMAGE_PRESENT) == DEVICE_INFO_FLAG_OSIMAGE_PRESENT)) {
            // New style handover: Send CMD_START_FLASH, which will reset the board
            // and enter the bootrom on the next boot.
            SendCommandBL(CMD_START_FLASH, 0, 0, 0, NULL, 0);
            PrintAndLogEx(SUCCESS, "( Press and release the button only to " _YELLOW_("abort") " )");
            // wait for the command to go out instead of a fixed 500ms, small margin before closing
            WaitForTxIdle(500);
            msleep(100);
        } else {
            // Old style handover: Ask the user to press the button, then reset the board
            SendCommandBL(CMD_HARDWARE_RESET, 0, 0, 0, NULL, 0);
            PrintAndLogEx(SUCCESS, "Press and hold down button NOW if your bootloader requires it.");
            msleep(500);
        }
        PrintAndLogEx(SUCCESS, _CYAN_("Trigger restart..."));
        const uint64_t t_close = msclock();
        CloseProxmark(g_session.current_device);
        const uint64_t t_closed = msclock();
        // Let time to OS to make the port disappear
        msleep(300);
        const uint64_t t_waited = msclock();

        if (wait_appear == false) {
            return PM3_SUCCESS;
        }

        // A port opened that soon can still be the old one: reopen until the bootloader answers,
        // then carry on as before if it never does
        for (int attempt = 0; ; attempt++) {
            if (OpenProxmark(&g_session.current_device, serial_port_name, true, 60, true, FLASHMODE_SPEED) == false) {
                PrintAndLogEx(ERR, _RED_("Error:") " Proxmark3 not found.");
                return PM3_ETIMEOUT;
            }
            PrintAndLogEx(NORMAL, _GREEN_(" found"));
            if (bootloader_answers() || (attempt == 4)) {
                break;
            }
            PrintAndLogEx(DEBUG, "No answer from the bootloader yet, reopening the port");
            CloseProxmark(g_session.current_device);
            msleep(100);
        }
        PrintAndLogEx(DEBUG, "Timing: handover %u ms, close %u ms, fixed wait %u ms, reappear %u ms",
                      (uint32_t)(t_close - t_handover), (uint32_t)(t_closed - t_close),
                      (uint32_t)(t_waited - t_closed), (uint32_t)(msclock() - t_waited));
        return PM3_SUCCESS;
    }

    PrintAndLogEx(ERR, _RED_("Error:") " Unknown Proxmark3 mode");
    return PM3_EFATAL;
}

// Wait for the device to respond with either ACK or NACK.
// skip_stale: ignore other replies (a lost byte or retried wireless block can leave them behind).
static int wait_for_ack(PacketResponseNG *ack, uint32_t timeout_ms, bool skip_stale) {
    uint64_t deadline = msclock() + timeout_ms;
    for (;;) {
        uint64_t now = msclock();
        if (now >= deadline) {
            PrintAndLogEx(ERR, "No ACK from bootloader ( timeout )");
            return PM3_ETIMEOUT;
        }
        if (WaitForResponseTimeout(CMD_UNKNOWN, ack, deadline - now) == false) {
            PrintAndLogEx(ERR, "No ACK from bootloader ( timeout )");
            return PM3_ETIMEOUT;
        }
        if (ack->cmd == CMD_ACK) {
            return PM3_SUCCESS;
        }
        if (skip_stale && (ack->cmd != CMD_NACK)) {
            PrintAndLogEx(DEBUG, "Discarding stale reply 0x%04x while waiting for ACK", ack->cmd);
            continue;
        }
        PrintAndLogEx(ERR, "\nError: Unexpected reply 0x%04x %s ( expected ACK )",
                      ack->cmd,
                      (ack->cmd == CMD_NACK) ? "NACK" : ""
                     );
        return PM3_ESOFT;
    }
}

// If the BOOTLOADER is too old or damaged, we can suggest that the user update the BOOT.
// If the current session is already (re)flashing the bootloader (--unlock-bootloader), there is
// nothing more to suggest: the fix is already under way.
static void flash_suggest_update_bootloader(bool bootloader_being_flashed) {
    // Since it's only used internally, we can define it internally.
    static bool gs_printed_msg = false;
    if (gs_printed_msg) {
        return;
    }

    if (bootloader_being_flashed) {
        PrintAndLogEx(WARNING, _YELLOW_("Your bootloader is outdated, but this operation will update it"));
        gs_printed_msg = true;
        return;
    }

    PrintAndLogEx(ERR, _RED_("It is recommended that you first" _YELLOW_(" update your bootloader") _RED_(" alone,")));
    PrintAndLogEx(ERR, _RED_("reboot the Proxmark3 then only update the main firmware") "\n");
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(ERR, "------------- " _CYAN_("Follow these steps") " -------------------");
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(ERR, " 1)   ./pm3-flash-bootrom");
    PrintAndLogEx(ERR, " 2)   ./pm3-flash-fullimage");
    PrintAndLogEx(ERR, " 3)   ./pm3");
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "---------------------------------------------------");
    PrintAndLogEx(NORMAL, "");
    gs_printed_msg = true;
    if (g_session.stdinOnTTY) {
        PrintAndLogEx(INFO, "Press ENTER to continue or CTRL-C to cancel...");
        fflush(stdout);
        while (kbd_enter_pressed() == false) {
            msleep(100);
        }
    }
}

// If the device's boot is newer than the current flasher, we can suggest the user update the flasher.
static void flash_suggest_update_flasher(void) {
    PrintAndLogEx(ERR, _RED_("It is recommended that you first " _YELLOW_("update your flasher")));
}

// AT32 series has a wide range of flash sizes, so we check the chipinfo to set the flash end address and block size.
static void flash_dev_at32_init(uint32_t chipinfo, flash_dev_t *flash_dev) {
    flash_dev->flash_start = FLASH_START_AT32;
    uint32_t flash_size = chipid_to_mem_avail_at32(chipinfo);
    if (flash_size > 1024) {
        flash_dev->block_size = 0x1000; // 4K block size for >1M flash
    } else {
        flash_dev->block_size = 0x800; // 2K block size for <=1M flash
    }
    flash_dev->flash_end = FLASH_START_AT32 + flash_size * 1024;
    flash_dev->boot_size = BOOTLOADER_SIZE_AT32;
    flash_dev->boot_end = BOOTLOADER_END_AT32;
}

// AT91 series has some variations in flash size, so we check the chipinfo to set the flash end address
// and warn the user if they have a large flash but an old bootloader that doesn't support it.
static void flash_dev_at91_init(uint32_t chipinfo, flash_dev_t *flash_dev, int version, bool bl_targeted) {
    flash_dev->block_size = BLOCK_SIZE_AT91;
    flash_dev->flash_start = FLASH_START_AT91;
    flash_dev->flash_end = FLASH_START_AT91 + AT91C_IFLASH_PAGE_SIZE * AT91C_IFLASH_NB_OF_PAGES / 2; // Default 256K MAX
    flash_dev->boot_size = BOOTLOADER_SIZE_AT91;
    flash_dev->boot_end = BOOTLOADER_END_AT91;
    // Check the flash capacity based on the idcode returned by the device, that is, enable support for 512K FLASH.
    int mem_avail = chipid_to_mem_avail(chipinfo);
    if (mem_avail != 0) {
        PrintAndLogEx(INFO, "Available memory on this board: "_YELLOW_("%uK") " bytes\n", mem_avail);
        if (mem_avail > 256) {
            if (BL_VERSION_MAJOR(version) < BL_VERSION_MAJOR(BL_VERSION_1_0_0)) {
                PrintAndLogEx(ERR, _RED_("====================== OBS ! ======================"));
                PrintAndLogEx(ERR, _RED_("Your bootloader does not support writing above 256k"));
                flash_suggest_update_bootloader(bl_targeted);
            } else {
                // The capacity of the main chip of the device is greater than 256K,
                // and BL also supports OTA for chips with such a large capacity.
                flash_dev->flash_end = FLASH_START_AT91 + AT91C_IFLASH_PAGE_SIZE * AT91C_IFLASH_NB_OF_PAGES;
            }
        }
    } else {
        PrintAndLogEx(INFO, "Available memory on this board: "_RED_("UNKNOWN")"\n");
        PrintAndLogEx(ERR, _RED_("====================== OBS ! ======================================"));
        PrintAndLogEx(ERR, _RED_("Note: Your bootloader does not understand the new" _YELLOW_(" CHIP_INFO") _RED_(" command")));
        flash_suggest_update_bootloader(bl_targeted);
    }
}

// True if at least one loaded ELF file has a PHDR starting in the bootrom area,
// i.e. this operation actually writes bootloader code (as opposed to merely being allowed to via --unlock-bootloader).
static bool files_target_bootloader(flash_file_t *files, uint8_t num_files, uint32_t boot_start, uint32_t boot_end) {
    for (uint8_t f = 0; f < num_files; f++) {
        Elf32_Phdr_t *phdr = files[f].phdrs;
        for (uint16_t i = 0; i < files[f].num_phdrs; i++, phdr++) {
            if (le32(phdr->p_type) != PT_LOAD || !le32(phdr->p_filesz)) {
                continue;
            }
            uint32_t paddr = le32(phdr->p_paddr);
            if ((paddr >= boot_start) && (paddr < boot_end)) {
                return true;
            }
        }
    }
    return false;
}

static void print_dual_plane(const flash_dev_t *flash_dev) {
    if (flash_dev->dual_plane) {
        PrintAndLogEx(INFO, "Programming both flash banks at the same time ( PM3_FLASH_DUALPLANE=0 to turn off )");
    }
}

// True if at least one loaded ELF file writes at or past bank_end,
// i.e. into the second SAM7S512 bank. A PLATFORM_SIZE=256 image stays in the first one.
static bool files_reach_second_bank(flash_file_t *files, uint8_t num_files, uint32_t bank_end) {
    for (uint8_t f = 0; f < num_files; f++) {
        Elf32_Phdr_t *phdr = files[f].phdrs;
        for (uint16_t i = 0; i < files[f].num_phdrs; i++, phdr++) {
            if (le32(phdr->p_type) != PT_LOAD || !le32(phdr->p_filesz)) {
                continue;
            }
            if (le32(phdr->p_paddr) + le32(phdr->p_filesz) > bank_end) {
                return true;
            }
        }
    }
    return false;
}

// Sending simple cmd without any parameters or data payload, just for arg0.
// Only for commands the bootloader says it understands, so no reply is a link fault.
static int send_cmd_for_arg0(const uint64_t cmd, uint32_t *arg0) {
    for (int attempt = 0; attempt < 2; attempt++) {
        clearCommandBuffer();
        SendCommandBL(cmd, 0, 0, 0, NULL, 0);
        PacketResponseNG resp;
        if (WaitForResponseTimeout(cmd, &resp, 8000)) {
            *arg0 = resp.oldarg[0];
            return PM3_SUCCESS;
        }
    }
    PrintAndLogEx(ERR, "No reply from bootloader to command 0x%04x", (uint16_t)cmd);
    PrintAndLogEx(INFO, "Nothing was written.");
    return PM3_ETIMEOUT;
}

// Go into flashing mode
int flash_start_flashing(int enable_bl_writes, char *serial_port_name, flash_dev_t *flash_dev, flash_file_t *files, uint8_t num_files) {

    int ret = enter_bootloader(serial_port_name, true);
    if (ret != PM3_SUCCESS) {
        return ret;
    }
    const uint64_t t_queries = msclock();

    uint32_t state = 0;
    ret = get_proxmark_state(&state, serial_port_name, true);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    // a button press booted the OS again, or the handover got lost (wireless)
    if ((state & DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM) != DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM) {
        PrintAndLogEx(ERR, "Proxmark3 is running the OS, not the bootloader. Nothing was written.");
        return PM3_EFAILED;
    }

    if (port_is_wireless(serial_port_name) &&
            ((state & DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM) != DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM)) {
        PrintAndLogEx(ERR, "This bootloader cannot flash over a wireless link ( flags 0x%08x )", state);
        PrintAndLogEx(INFO, "Flash the bootrom over USB once, then retry.");
        PrintAndLogEx(INFO, "Nothing was written.");
        return PM3_EOPABORTED;
    }

    flash_dev->chiptype = MAIN_CHIP_TYPE_NONE;
    if ((state & DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_TYPE) == DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_TYPE) {
        ret = send_cmd_for_arg0(CMD_CHIP_TYPE, &flash_dev->chiptype);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }

    uint32_t chipinfo = 0;
    if ((state & DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_INFO) == DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_INFO) {
        ret = send_cmd_for_arg0(CMD_CHIP_INFO, &chipinfo);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }

    // --unlock-bootloader only permits bootloader writes, it doesn't mean the loaded files actually contain one,
    // so derive the real intent from the PHDR address ranges of the files being flashed.
    uint32_t boot_start_guess = (flash_dev->chiptype == MAIN_CHIP_TYPE_AT32) ? FLASH_START_AT32 : FLASH_START_AT91;
    uint32_t boot_end_guess = (flash_dev->chiptype == MAIN_CHIP_TYPE_AT32) ? BOOTLOADER_END_AT32 : BOOTLOADER_END_AT91;
    bool bl_targeted = files_target_bootloader(files, num_files, boot_start_guess, boot_end_guess);

    int version = BL_VERSION_INVALID;
    if ((state & DEVICE_INFO_FLAG_UNDERSTANDS_VERSION) == DEVICE_INFO_FLAG_UNDERSTANDS_VERSION) {
        // Get bootrom version for features and sanity checks
        ret = send_cmd_for_arg0(CMD_BL_VERSION, (uint32_t *)&version);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
        // Is version invalid or outside of expected range? maybe bootrom is very old or corrupted?
        if ((BL_VERSION_MAJOR(version) < BL_VERSION_FIRST_MAJOR) || (BL_VERSION_MAJOR(version) > BL_VERSION_LAST_MAJOR)) {
            version = BL_VERSION_INVALID; // version info seems fishy
            PrintAndLogEx(ERR, _RED_("====================== OBS ! ==========================="));
            PrintAndLogEx(ERR, _RED_("Note: Your bootloader reported an invalid version number"));
            flash_suggest_update_bootloader(bl_targeted);
        } else if (BL_VERSION_MAJOR(version) < BL_VERSION_MAJOR(FLASHER_VERSION)) {
            PrintAndLogEx(ERR, _RED_("====================== OBS ! ==================================="));
            PrintAndLogEx(ERR, _RED_("Note: Your bootloader reported a version older than this flasher"));
            flash_suggest_update_bootloader(bl_targeted);
        } else if (BL_VERSION_MAJOR(version) > BL_VERSION_MAJOR(FLASHER_VERSION)) {
            PrintAndLogEx(ERR, _RED_("====================== OBS ! ========================="));
            PrintAndLogEx(ERR, _RED_("Note: Your bootloader is more recent than this flasher"));
            flash_suggest_update_flasher();
        }
    } else {
        PrintAndLogEx(ERR, _RED_("====================== OBS ! ==========================================="));
        PrintAndLogEx(ERR, _RED_("Note: Your bootloader does not understand the new" _YELLOW_(" CMD_BL_VERSION") _RED_(" command")));
        flash_suggest_update_bootloader(bl_targeted);
    }

    // 1. The old bootloader does not support pm5, nor does it support the 'CMD_CHIP_TYPE' command.
    // 2. In the absence of CMD_CHIP_TYPE cmd support, pm3 (at91 platform) is selected as a backup solution.
    // 3. Only by combining the parameters of chiptype and chipinfo can the detailed information of the chip currently used by the device be correctly obtained
    // 4. This function does not check if the elf file is compatible with the device, so it needs to be checked within the flash_prepare function
    switch (flash_dev->chiptype) {
        case MAIN_CHIP_TYPE_NONE:
            PrintAndLogEx(ERR, _RED_("Bootloader does not support CMD_CHIP_TYPE, assuming AT91 platform"));
            flash_dev->chiptype = MAIN_CHIP_TYPE_AT91;
            flash_suggest_update_bootloader(bl_targeted);
        // break; -> Don't break !!! We want to execute the code for MAIN_CHIP_TYPE_AT91 as well to initialize flash_dev with correct values.

        case MAIN_CHIP_TYPE_AT91:
        default:
            flash_dev_at91_init(chipinfo, flash_dev, version, bl_targeted);
            break;

        case MAIN_CHIP_TYPE_AT32:
            flash_dev_at32_init(chipinfo, flash_dev);
            break;
    }

    // One packet more than a block keeps a sector streaming while the previous one is programmed.
    // Not over wireless links: the BWM path is paced by its own UART.
    // Not when writing the bootloader: it is small, and a failure there is the one that bricks.
    // Not on macOS: the USB-CDC TTY stack splits queued writes at non-64-byte boundaries,
    // stranding zero padding at the start of the next command.
    flash_dev->os_pipeline_depth = 1;
#if !defined(ICOPYX) && !defined(__APPLE__)
    if (((state & DEVICE_INFO_FLAG_UNDERSTANDS_WRITE_PIPELINE) == DEVICE_INFO_FLAG_UNDERSTANDS_WRITE_PIPELINE) &&
            (port_is_wireless(serial_port_name) == false) &&
            ((flash_dev->block_size % PM3_CMD_DATA_SIZE_OLD) == 0)) {
        flash_dev->os_pipeline_depth = (flash_dev->block_size / PM3_CMD_DATA_SIZE_OLD) + 1;
    }
#endif
    // the rest of the image gets os_pipeline_depth once the bootloader is written
    flash_dev->pipeline_depth = bl_targeted ? 1 : flash_dev->os_pipeline_depth;
    PrintAndLogEx(DEBUG, "Write pipeline depth %u", flash_dev->pipeline_depth);

    // Wireless: a whole block in flight, so no round trip per packet. Only with a bootrom that says it
    // takes that, and never for the bootloader itself, as on USB.
    flash_dev->wireless = port_is_wireless(serial_port_name);
    flash_dev->pipeline = flash_dev->wireless &&
                          ((state & DEVICE_INFO_FLAG_UNDERSTANDS_BWM_PIPELINE) == DEVICE_INFO_FLAG_UNDERSTANDS_BWM_PIPELINE) &&
                          (bl_targeted == false);
    if (flash_dev->pipeline) {
        // Several ACKs are in flight; the comms thread must keep reading after the first.
        g_conn.block_after_ACK = false;
    }
    PrintAndLogEx(DEBUG, "Wireless block pipelining %s", flash_dev->pipeline ? "on" : "off");
    flash_dev->can_crc = ((state & DEVICE_INFO_FLAG_UNDERSTANDS_FLASH_CRC) == DEVICE_INFO_FLAG_UNDERSTANDS_FLASH_CRC);
    flash_dev->can_readback = ((state & DEVICE_INFO_FLAG_UNDERSTANDS_READ_MEM) == DEVICE_INFO_FLAG_UNDERSTANDS_READ_MEM);

    // SAM7S512: program both flash banks at the same time, off with PM3_FLASH_DUALPLANE=0. The datasheet
    // only promises reading one bank while the other programs, so it needs the bootrom CRC to verify.
    const uint32_t at91_bank_size = (AT91C_IFLASH_NB_OF_PAGES / 2) * AT91C_IFLASH_PAGE_SIZE;
    const char *dual_env = getenv("PM3_FLASH_DUALPLANE");
    flash_dev->os_dual_plane = ((dual_env == NULL) || (strcmp(dual_env, "0") != 0)) &&
                               ((state & DEVICE_INFO_FLAG_UNDERSTANDS_DUAL_PLANE) == DEVICE_INFO_FLAG_UNDERSTANDS_DUAL_PLANE) &&
                               flash_dev->can_crc &&
                               (flash_dev->chiptype == MAIN_CHIP_TYPE_AT91) &&
                               (flash_dev->block_size == PM3_CMD_DATA_SIZE_OLD) &&
                               (flash_dev->os_pipeline_depth > 1) &&
                               ((flash_dev->flash_end - flash_dev->flash_start) > at91_bank_size) &&
                               files_reach_second_bank(files, num_files, FLASH_START_AT91 + at91_bank_size);
    // CMD_START_FLASH carries either the unlock magic or the dual plane flag
    flash_dev->dual_plane = flash_dev->os_dual_plane &&
                            (flash_dev->pipeline_depth > 1) &&
                            (enable_bl_writes == false);
    print_dual_plane(flash_dev);

    // If you need to flash bootrom, the start addr must be 'flash_start', otherwise, it can be 'boot_end' to skip the bootrom area and save some time.
    uint32_t start_flash_addr = enable_bl_writes ? flash_dev->flash_start : flash_dev->boot_end;
    PrintAndLogEx(INFO, "Permitted flash range: 0x%08x-0x%08x", start_flash_addr, flash_dev->flash_end);

    if ((state & DEVICE_INFO_FLAG_UNDERSTANDS_START_FLASH) == DEVICE_INFO_FLAG_UNDERSTANDS_START_FLASH) {
        if (enable_bl_writes) {
            SendCommandBL(CMD_START_FLASH, start_flash_addr, flash_dev->flash_end, START_FLASH_MAGIC, NULL, 0);
        } else {
            SendCommandBL(CMD_START_FLASH, start_flash_addr, flash_dev->flash_end, flash_dev->dual_plane ? START_FLASH_DUAL_PLANE : 0, NULL, 0);
        }
        PacketResponseNG resp;
        ret = wait_for_ack(&resp, 15000, true);
        PrintAndLogEx(DEBUG, "Timing: bootloader queries %u ms", (uint32_t)(msclock() - t_queries));
        flash_dev->start_flash_sent = (ret == PM3_SUCCESS);
        flash_dev->start_addr = start_flash_addr;
        flash_dev->start_magic = enable_bl_writes ? START_FLASH_MAGIC : (flash_dev->dual_plane ? START_FLASH_DUAL_PLANE : 0);
        return ret;
    } else {
        PrintAndLogEx(ERR, _RED_("====================== OBS ! ========================================"));
        PrintAndLogEx(ERR, _RED_("Note: Your bootloader does not understand the new" _YELLOW_(" START_FLASH") _RED_(" command")));
        flash_suggest_update_bootloader(bl_targeted);
    }
    return PM3_SUCCESS;
}

// Reboot into bootloader
int flash_reboot_bootloader(char *serial_port_name, bool wait_appear) {
    return enter_bootloader(serial_port_name, wait_appear);
}

// Show error information after write failed on AT91 platform.
static void flash_write_err_on_at91(uint32_t err) {
    if (err) {
        uint32_t lock_bits = err >> 16;
        bool lock_error = err & AT91C_MC_LOCKE;
        bool prog_error = err & AT91C_MC_PROGE;
        bool security_bit = err & AT91C_MC_SECURITY;
        PrintAndLogEx(NORMAL, "%s", lock_error ? "       Lock Error" : "");
        PrintAndLogEx(NORMAL, "%s", prog_error ? "       Invalid Command or bad Keyword" : "");
        PrintAndLogEx(NORMAL, "%s", security_bit ? "       Security Bit is set!" : "");
        PrintAndLogEx(NORMAL, "       Lock Bits:      0x%04x", lock_bits);
    }
}

// Show error information after write failed on AT32 platform.
static void flash_write_err_on_at32(uint32_t err) {
    // TODO DXL Need to add the header file path of at32 in the makefile/cake of the client(for flash_status_type).
    //  In order to quickly compile and verify, we will temporarily define constant value.
    //  However, later on, the types in the header file should be used.
    switch (err) {
        case 0: // FLASH_OPERATE_BUSY
            PrintAndLogEx(ERR, "Flash is busy");
            break;
        case 1: // FLASH_PROGRAM_ERROR
            PrintAndLogEx(ERR, "Flash program error");
            break;
        case 2: // FLASH_EPP_ERROR
            PrintAndLogEx(ERR, "Erase/Program protection error");
            break;
        case 3: // FLASH_OPERATE_DONE
            // Nothing to do...
            break;
        case 4: // FLASH_OPERATE_TIMEOUT
            PrintAndLogEx(ERR, "Flash operation timeout");
            break;
        default:
            PrintAndLogEx(ERR, "Unknown flash error");
            break;
    }
}

// The error did not occur while writing to the flash memory, but rather during data copying and write boundary checks.
// This is a software error and is unrelated to the hardware.
static void flash_write_err_software(int pm3_err) {
    if (pm3_err == PM3_EINVARG) {
        PrintAndLogEx(ERR, _RED_("Error:") " Device rejected the firmware, invalid argument");
        PrintAndLogEx(ERR, "This may be because the firmware is not compatible with the device or the bootloader is too old");
        PrintAndLogEx(ERR, "Make sure to use a compatible ELF file and try updating the bootloader if it's old");
    } else if (pm3_err == PM3_EOVFLOW) {
        PrintAndLogEx(ERR, _RED_("Error:") " Device rejected the firmware, overflow");
        PrintAndLogEx(ERR, "This may be because the firmware is too large for the device");
        PrintAndLogEx(ERR, "Make sure to use a compatible ELF file and try updating the bootloader if it's old");
    } else if (pm3_err == PM3_EOUTOFBOUND) {
        PrintAndLogEx(ERR, _RED_("Error:") " Device rejected the firmware, out of bound");
        PrintAndLogEx(ERR, "This may be because the firmware is trying to write outside of the flash bounds");
        PrintAndLogEx(ERR, "Make sure to use a compatible ELF file and try updating the bootloader if it's old");
    } else {
        PrintAndLogEx(ERR, _RED_("Error:") " Device rejected the firmware with error code 0x%02x", pm3_err);
        PrintAndLogEx(ERR, "Make sure to use a compatible ELF file and try updating the bootloader if it's old");
    }
}

// Send finish write cmd, without waiting for the response.
// The send_buf length is always 512byte(PM3_CMD_DATA_SIZE_OLD)
// block_off is the byte offset within the erase/write unit (unused on ICOPYX).
// padded: pipelined writes, see SendCommandBLPadded (never on ICOPYX).
static void send_finish_write_pkt(uint32_t address, int magic, uint32_t block_off, uint8_t *send_buf, bool padded) {
    // The sending length is always PM3_CMD_DATA_SIZE_OLD, which is 512 bytes, because of the limitation of the old frame.
    const int send_len = PM3_CMD_DATA_SIZE_OLD;
#if defined ICOPYX
    // To prevent users from flashing unsupported firmware, icopyx checks arg1 and arg2 in this command.
    // Therefore, when sending magic to the device, we should not choose a value that happens to be the same as icopyx.
    // In fact, neither PM3V nor PM5V will be 0xff or 0x1fd, so this should have strong robustness.
    (void)block_off;
    (void)padded;
    SendCommandBL(CMD_FINISH_WRITE, address, 0xff, 0x1fd, send_buf, send_len);
#else
    // If it's an older version of the flasher or a flasher specific to icopyx, then arg1 should be 0x00 or 0xff,
    //  not a valid magic value. The client is specifically designed for icopyx.
    // ---
    // For devices with older firmware, it doesn't care about arg1,
    //  so OTA can be performed regardless of whether it's a new version of flasher (sending arg1)
    //  or an old version of flasher (arg1 is not a valid magic).
    // ---
    // For devices with new firmware, if the sent magic is a valid magic value,
    //  but the firmware cannot work on the device, the device will refuse to write the firmware.
    // ---
    // The older client version could always OTA update older devices,
    //  but it couldn't OTA update newer PM5 versions.
    //  This met our needs because the older client version didn't support PM5's ELF files.
    // ---
    // The new client version can always continue to OTA update the device version,
    //  and can also OTA update the latest version of PM5.
    // arg[2] is the byte offset within the unit. Old bootroms ignore it; BWM bootroms place at arg[2]/4.
    if (padded) {
        SendCommandBLPadded(CMD_FINISH_WRITE, address, magic, block_off, send_buf, send_len);
    } else {
        SendCommandBL(CMD_FINISH_WRITE, address, magic, block_off, send_buf, send_len);
    }
#endif
}

// Decode the error carried by a NACK to CMD_FINISH_WRITE
static void report_write_nack(const PacketResponseNG *resp, const flash_dev_t *flash_dev) {
    // On new version of flasher, the arg1 is error code of PM3_E*, old version is 0x00, so we can always check it.
    if (resp->oldarg[1]) { // 0x00 == PM3_SUCCESS
        flash_write_err_software(resp->oldarg[1]);
    } else {
        // If not PM3_E*, maybe some errors of flash write occurred. Or is old version boot.
        if (flash_dev->chiptype == MAIN_CHIP_TYPE_AT91) {
            flash_write_err_on_at91(resp->oldarg[0]);
        } else if (flash_dev->chiptype == MAIN_CHIP_TYPE_AT32) {
            flash_write_err_on_at32(resp->oldarg[0]);
        } else {
            PrintAndLogEx(ERR, "Unknown chip type, cannot decode error information");
        }
    }
}

// Write a block of data to flash, padding to the block size if needed. The bootloader will read the entire block,
// so we need to make sure to pad it with 0xFF if the data is smaller than the block size.
static int write_block(uint32_t address, int magic, uint8_t *data, uint32_t length, flash_dev_t *flash_dev) {
    // Align length to PM3_CMD_DATA_SIZE_OLD or block_size
    // It is necessary to align with the minimum write unit of the target chip,
    // otherwise it may cause the device to lose the data or offset errors.
    uint32_t padded_len = length % MAX(PM3_CMD_DATA_SIZE_OLD, flash_dev->block_size);
    if (padded_len) {
        padded_len = MAX(PM3_CMD_DATA_SIZE_OLD, flash_dev->block_size) - padded_len;
    }
    // After aligning PM3_CMD_DATA_SIZE_OLD, allocate a new buffer, copy the data, and pad the end with 0xFF.
    uint32_t aligned_len = length + padded_len;
    uint8_t *block_buf = malloc(aligned_len);
    if (block_buf == NULL) {
        return PM3_EMALLOC;
    }
    memset(block_buf, 0xFF, aligned_len); // fill 0xFF by aligned length
    memcpy(block_buf, data, length); // copy data by valid length
    // Send in packets
    int ret = PM3_SUCCESS;
    for (int attempt = 0; attempt < 4; attempt++) {
        uint32_t sent = 0;
        uint32_t acked = 0;
        ret = PM3_SUCCESS;
        while (acked < aligned_len) {
            PacketResponseNG resp;
            while ((sent < aligned_len) && ((sent == acked) || flash_dev->pipeline)) {
                send_finish_write_pkt(address, magic, sent, block_buf + sent, false);
                sent += PM3_CMD_DATA_SIZE_OLD;
            }
            // A pipelined wireless ACK takes ~60 ms; one is lost now and then, so retry the block soon.
            ret = wait_for_ack(&resp, flash_dev->pipeline ? 2000 : 15000, true);
            if (ret) {
                if (ret == PM3_ETIMEOUT) {
                    PrintAndLogEx(WARNING, "No ACK at 0x%08x ( packet %u ), retrying block",
                                  address, acked / PM3_CMD_DATA_SIZE_OLD);
                    if (flash_dev->pipeline) {
                        // a link that loses pipelined packets (older BWM firmware) gets one per ACK
                        flash_dev->pipeline = false;
                        PrintAndLogEx(INFO, "Sending one packet per ACK from here on");
                    }
                    msleep(400);
                    clearCommandBuffer(); // late ACKs of this attempt must not count for the next
                    // USB: the bootrom appends packets to the unit, so drop the ones it has or the retry lands shifted
                    if (flash_dev->wireless == false) {
                        int res = flash_finish_writes(flash_dev);
                        if (res != PM3_SUCCESS) {
                            free(block_buf);
                            return res;
                        }
                    }
                    break;
                }
                report_write_nack(&resp, flash_dev);
                free(block_buf); // remember to free buffer
                return ret;
            }
            acked += PM3_CMD_DATA_SIZE_OLD;
        }
        if (ret == PM3_SUCCESS && acked >= aligned_len) {
            break;
        }
    }
    free(block_buf); // remember to free buffer
    return ret;
}

// Write a whole segment with up to pipeline_depth packets in flight.
// The bootrom handles packets in order, so each ACK belongs to the oldest unacked packet.
// max_gap_ms: longest wait between two ACKs, for the timing report
static int write_seg_pipelined(const flash_seg_t *seg, int magic, flash_dev_t *flash_dev, uint32_t *block, bool animate, uint32_t blocks, uint32_t *max_gap_ms) {
    const uint32_t pkt_len = PM3_CMD_DATA_SIZE_OLD;
    const uint32_t bs = flash_dev->block_size;
    // Pad to whole blocks with 0xFF, same as write_block
    const uint32_t total = ((seg->length + bs - 1) / bs) * bs;
    uint8_t *buf = calloc(total, sizeof(uint8_t));
    if (buf == NULL) {
        return PM3_EMALLOC;
    }
    memset(buf, 0xFF, total);
    memcpy(buf, seg->data, seg->length);

    // Packet offsets in sending order: address order, or alternating banks in dual plane mode,
    // so each page write overlaps one in the other bank. AT91 packets are whole pages, any order works.
    const uint32_t n_pkts = total / pkt_len;
    uint32_t *order = calloc(n_pkts, sizeof(uint32_t));
    if (order == NULL) {
        free(buf);
        return PM3_EMALLOC;
    }
    uint32_t k = 0;
    if (flash_dev->dual_plane) {
        const uint32_t bank_end = flash_dev->flash_start + (AT91C_IFLASH_NB_OF_PAGES / 2) * AT91C_IFLASH_PAGE_SIZE;
        const uint32_t split = (bank_end > seg->start) ? MIN(bank_end - seg->start, total) : 0;
        uint32_t a = 0;
        uint32_t b = split;
        while ((a < split) || (b < total)) {
            if (a < split) {
                order[k++] = a;
                a += pkt_len;
            }
            if (b < total) {
                order[k++] = b;
                b += pkt_len;
            }
        }
    } else {
        for (uint32_t pos = 0; pos < total; pos += pkt_len) {
            order[k++] = pos;
        }
    }

    // Flasher mode stops reading after each ACK until the next send, which would strand the last ACKs
    bool old_block_after_ack = g_conn.block_after_ACK;
    g_conn.block_after_ACK = false;

    uint32_t sent = 0;  // packets
    uint32_t acked = 0; // packets
    int ret = PM3_SUCCESS;
    uint64_t t_last_ack = msclock();
    *max_gap_ms = 0;

    while (acked < n_pkts) {

        while ((sent < n_pkts) && ((sent - acked) < flash_dev->pipeline_depth)) {
            uint32_t pos = order[sent];
            uint32_t off = pos % bs;
            send_finish_write_pkt(seg->start + pos - off, magic, off, buf + pos, true);
            sent++;
        }

        PacketResponseNG resp;
        ret = wait_for_ack(&resp, 15000, false);
        if (ret == PM3_ETIMEOUT) {
            // No resend: late ACKs from the window would be counted for the resent packets
            break;
        }
        if (ret != PM3_SUCCESS) {
            if (resp.cmd == CMD_NACK) {
                report_write_nack(&resp, flash_dev);
            }
            break;
        }

        uint32_t exp_addr = seg->start + order[acked] - (order[acked] % bs);
        if ((uint32_t)resp.oldarg[0] != exp_addr) {
            PrintAndLogEx(ERR, "\nError: ACK for 0x%08x, expected 0x%08x ( pipeline out of sync )",
                          (uint32_t)resp.oldarg[0], exp_addr);
            ret = PM3_ESOFT;
            break;
        }

        uint64_t now = msclock();
        *max_gap_ms = MAX(*max_gap_ms, (uint32_t)(now - t_last_ack));
        t_last_ack = now;

        acked++;
        if (((acked * pkt_len) % bs) == 0) {
            *block = (acked * pkt_len) / bs;
            if (animate) {
                hadouken_set_progress((int)(*block * 100) / blocks);
            }
        }
    }

    g_conn.block_after_ACK = old_block_after_ack;
    free(order);
    free(buf);
    return ret;
}

// Hand the signals back to whoever had them. The client needs SIGINT to be
// able to quit on CTRL-C once the flashing is done
static void restore_progress_signals(void (*old_sigint)(int), void (*old_sigwinch)(int)) {

    if (old_sigint != SIG_ERR) {
        signal(SIGINT, old_sigint);
    }

#ifndef _WIN32
    if (old_sigwinch != SIG_ERR) {
        signal(SIGWINCH, old_sigwinch);
    }
#else
    (void) old_sigwinch;
#endif
}

// Write a file's segments to Flash
int flash_write(flash_file_t *ctx, flash_dev_t *flash_dev) {

    PrintAndLogEx(SUCCESS, "Writing segments for file: %s", ctx->filename);

    for (int i = 0; i < ctx->num_segs; i++) {
        flash_seg_t *seg = &ctx->segments[i];

        uint32_t length = seg->length;
        uint32_t blocks = (length + flash_dev->block_size - 1) / flash_dev->block_size;
        uint32_t end = seg->start + length;

        PrintAndLogEx(SUCCESS, " 0x%08x..0x%08x [0x%x / %u blocks]", seg->start, end - 1, length, blocks);

        fflush(stdout);
        uint32_t block = 0;
        uint8_t *data = seg->data;
        uint32_t baddr = seg->start;

        int pct = 0;
        void (*old_sigint)(int) = SIG_ERR;
        void (*old_sigwinch)(int) = SIG_ERR;

        // escape sequences only where they work, not in a redirected stdout
        bool animate = (blocks > 50) && g_session.stdoutOnTTY;
        if (animate) {

            old_sigint = signal(SIGINT, hadouken_on_sigint);
#ifndef _WIN32
            old_sigwinch = signal(SIGWINCH, hadouken_on_sigwinch);
#endif

            hadouken_start(30.0, 0, 1);
        }

        const uint64_t t_seg = msclock();
        uint32_t max_gap = 0;
        if (flash_dev->pipeline_depth > 1) {
            if (write_seg_pipelined(seg, ctx->ver_info->magic, flash_dev, &block, animate, blocks, &max_gap) != PM3_SUCCESS) {
                if (animate) {
                    hadouken_stop();
                    restore_progress_signals(old_sigint, old_sigwinch);
                }
                PrintAndLogEx(ERR, "Error writing block %d of %u", block, blocks);
                return PM3_EFATAL;
            }
            length = 0; // whole segment written, skip the per block loop
        }

        while (length) {

            uint32_t block_size = length;
            if (block_size > flash_dev->block_size) {
                block_size = flash_dev->block_size;
            }

            if (write_block(baddr, ctx->ver_info->magic, data, block_size, flash_dev) < 0) {
                if (animate) {
                    hadouken_stop();
                    restore_progress_signals(old_sigint, old_sigwinch);
                }
                PrintAndLogEx(ERR, "Error writing block %d of %u", block, blocks);
                return PM3_EFATAL;
            }

            data += block_size;
            baddr += block_size;
            length -= block_size;
            block++;

            if (animate) {
                pct = (int)(block * 100) / blocks;
                hadouken_set_progress(pct);
            }
        }

        if (animate) {
            hadouken_stop();
            restore_progress_signals(old_sigint, old_sigwinch);
        }
        uint32_t seg_ms = (uint32_t)(msclock() - t_seg);
        uint32_t packets = (blocks * MAX(flash_dev->block_size, PM3_CMD_DATA_SIZE_OLD)) / PM3_CMD_DATA_SIZE_OLD;
        if (flash_dev->pipeline_depth > 1) {
            PrintAndLogEx(DEBUG, "Timing: %u packets in %u ms, %.1f ms/packet, depth %u, longest ACK gap %u ms",
                          packets, seg_ms, (float)seg_ms / packets, flash_dev->pipeline_depth, max_gap);
        } else {
            PrintAndLogEx(DEBUG, "Timing: %u packets in %u ms, %.1f ms/packet, one ACK at a time",
                          packets, seg_ms, (float)seg_ms / packets);
        }
        fflush(stdout);
    }
    return PM3_SUCCESS;
}

// CMD_START_FLASH and its ACK, a NACK reports an earlier write failure
static int start_flash_wait(const flash_dev_t *flash_dev, uint32_t addr, uint32_t magic) {
    SendCommandBL(CMD_START_FLASH, addr, flash_dev->flash_end, magic, NULL, 0);
    PacketResponseNG resp;
    int ret = wait_for_ack(&resp, 15000, true);
    if (ret == PM3_ESOFT) {
        report_write_nack(&resp, flash_dev);
    }
    return ret;
}

// After the last write, CMD_START_FLASH again with the same arguments. A bootrom that left the
// last unit programming waits for it and reports a failure; older ones just ACK it.
int flash_finish_writes(flash_dev_t *flash_dev) {
    if (flash_dev->start_flash_sent == false) {
        return PM3_SUCCESS;
    }
    return start_flash_wait(flash_dev, flash_dev->start_addr, flash_dev->start_magic);
}

bool flash_file_targets_bootloader(flash_file_t *ctx, const flash_dev_t *flash_dev) {
    return files_target_bootloader(ctx, 1, flash_dev->flash_start, flash_dev->boot_end);
}

// Once the bootloader is written, CMD_START_FLASH for the OS area only. Like flash_finish_writes()
// it waits for the last unit and reports a failure; it also locks the bootloader again, so the
// rest of the image can use the pipeline and dual plane that bootloader writes leave off.
int flash_lock_bootloader(flash_dev_t *flash_dev) {
    if ((flash_dev->start_flash_sent == false) || (flash_dev->start_magic != START_FLASH_MAGIC)) {
        return PM3_SUCCESS;
    }
    uint32_t magic = flash_dev->os_dual_plane ? START_FLASH_DUAL_PLANE : 0;
    int ret = start_flash_wait(flash_dev, flash_dev->boot_end, magic);
    if (ret != PM3_SUCCESS) {
        return ret;
    }
    flash_dev->start_addr = flash_dev->boot_end;
    flash_dev->start_magic = magic;
    flash_dev->pipeline_depth = flash_dev->os_pipeline_depth;
    flash_dev->dual_plane = flash_dev->os_dual_plane;
    PrintAndLogEx(DEBUG, "Bootloader locked, write pipeline depth %u", flash_dev->pipeline_depth);
    print_dual_plane(flash_dev);
    return PM3_SUCCESS;
}

// Read a segment back and report the first byte that differs
static int verify_readback(const flash_seg_t *seg, flash_dev_t *flash_dev) {
    uint8_t *buf = calloc(seg->length, sizeof(uint8_t));
    if (buf == NULL) {
        return PM3_EMALLOC;
    }
    if (GetFromDevice(MCU_FLASH, buf, seg->length, seg->start - flash_dev->flash_start, NULL, 0, NULL, 2000, false) == false) {
        PrintAndLogEx(ERR, "Verify: could not read back 0x%08x..0x%08x", seg->start, seg->start + seg->length - 1);
        free(buf);
        return PM3_ESOFT;
    }
    const uint8_t *data = seg->data;
    for (uint32_t j = 0; j < seg->length; j++) {
        if (buf[j] != data[j]) {
            PrintAndLogEx(ERR, "Verify " _RED_("failed") " at 0x%08x: read 0x%02x, expected 0x%02x", seg->start + j, buf[j], data[j]);
            free(buf);
            return PM3_ESOFT;
        }
    }
    free(buf);
    return PM3_SUCCESS;
}

// Ask the bootrom for the CRC32 of a segment, as crc32_ex() computes it
static int verify_crc(const flash_seg_t *seg, bool *match) {
    clearCommandBuffer();
    SendCommandBL(CMD_FLASH_CRC, seg->start, seg->length, 0, NULL, 0);
    PacketResponseNG resp;
    uint64_t deadline = msclock() + 5000;
    for (;;) {
        uint64_t now = msclock();
        if ((now >= deadline) || (WaitForResponseTimeout(CMD_UNKNOWN, &resp, deadline - now) == false)) {
            PrintAndLogEx(ERR, "Verify: no CRC from bootloader ( timeout )");
            return PM3_ETIMEOUT;
        }
        if (resp.cmd == CMD_NACK) {
            PrintAndLogEx(ERR, "Verify: bootloader refused the CRC of 0x%08x..0x%08x", seg->start, seg->start + seg->length - 1);
            return PM3_ESOFT;
        }
        if (resp.cmd == CMD_FLASH_CRC) {
            break;
        }
    }
    uint8_t c[4];
    crc32_ex(seg->data, seg->length, c);
    uint32_t expected = (uint32_t)c[0] | ((uint32_t)c[1] << 8) | ((uint32_t)c[2] << 16) | ((uint32_t)c[3] << 24);
    *match = ((uint32_t)resp.oldarg[0] == expected) && ((uint32_t)resp.oldarg[1] == seg->length);
    PrintAndLogEx(DEBUG, "Verify 0x%08x..0x%08x: CRC32 device %08x, file %08x",
                  seg->start, seg->start + seg->length - 1, (uint32_t)resp.oldarg[0], expected);
    return PM3_SUCCESS;
}

// Check the written segments, once the last write has finished. With a bootrom that answers
// CMD_FLASH_CRC only a CRC comes back, otherwise every byte is read back. A bootrom that can do
// neither would stop in Fatal() on CMD_READ_MEM_DOWNLOAD, so it is not checked.
int flash_verify(flash_file_t *ctx, flash_dev_t *flash_dev) {
    if ((flash_dev->can_crc == false) && (flash_dev->can_readback == false)) {
        PrintAndLogEx(WARNING, "Not verified: this bootloader can't read its flash back, update it with " _YELLOW_("./pm3-flash-bootrom"));
        return PM3_SUCCESS;
    }
    uint32_t verified = 0;
    for (int i = 0; i < ctx->num_segs; i++) {
        const flash_seg_t *seg = &ctx->segments[i];
        int ret;
        if (flash_dev->can_crc) {
            bool match = false;
            ret = verify_crc(seg, &match);
            if ((ret == PM3_SUCCESS) && (match == false)) {
                // read back to say where
                ret = verify_readback(seg, flash_dev);
                if (ret == PM3_SUCCESS) {
                    PrintAndLogEx(ERR, "Verify " _RED_("failed") ": CRC differs for 0x%08x..0x%08x", seg->start, seg->start + seg->length - 1);
                    ret = PM3_ESOFT;
                }
            }
        } else {
            ret = verify_readback(seg, flash_dev);
        }
        if (ret != PM3_SUCCESS) {
            return ret;
        }
        verified += seg->length;
    }
    PrintAndLogEx(SUCCESS, "Verified " _GREEN_("%u") " bytes ( %s )", verified, flash_dev->can_crc ? "CRC32" : "read back");
    return PM3_SUCCESS;
}

// free a file context
void flash_free(flash_file_t *ctx) {

    if (ctx == NULL) {
        return;
    }

    if (ctx->filename != NULL) {
        free(ctx->filename);
        ctx->filename = NULL;
    }

    if (ctx->elf) {
        free(ctx->elf);
        ctx->elf = NULL;
        ctx->phdrs = NULL;
        ctx->num_phdrs = 0;
    }

    if (ctx->segments) {

        for (int i = 0; i < ctx->num_segs; i++) {
            free(ctx->segments[i].data);
        }

        free(ctx->segments);
        ctx->segments = NULL;
        ctx->num_segs = 0;
    }
}

// just reset the unit
// No reply to a reset, so only a reset that never left the host is caught
int flash_stop_flashing(void) {
    SendCommandBL(CMD_HARDWARE_RESET, 0, 0, 0, NULL, 0);
    if ((g_session.pm3_present == false) || (WaitForTxIdle(500) == false)) {
        PrintAndLogEx(WARNING, "Reset not sent, short-press the button to leave flash mode");
        return PM3_ETIMEOUT;
    }
    msleep(100);
    return PM3_SUCCESS;
}
