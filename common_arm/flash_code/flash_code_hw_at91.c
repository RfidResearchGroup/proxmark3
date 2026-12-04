//
// Created by dxl on 2026/5/27.
//
#include "flash_code_apis.h"

// Nothing here is RAMFUNC: the bootrom runs from RAM anyway, and RAMFUNC builds ARM code, about twice
// the size of Thumb plus interworking stubs, which the bootrom can't afford.

// Banks with a page write started and not yet seen done, bit 0 EFC0, bit 1 EFC1.
// Each SAM7S512 bank has its own EFC, so a write only waits for its own bank.
static uint8_t s_busy_banks = 0;
// Status register of a failed page write, 0 if none. MC_FSR clears the error bits when read.
static uint32_t s_error = 0;
// Bank of the last page write started
static uint8_t s_last_bank = 0;
// Off: a write waits for both banks, so they are never programmed at the same time.
static bool s_concurrent_banks = false;

// Pages accepted by FlashCodeQueueUnit() and not yet started, per bank, oldest first
#define QUEUED_PAGES 3
typedef struct {
    uint32_t address;
    uint32_t data[AT91C_IFLASH_PAGE_SIZE / sizeof(uint32_t)];
} queued_page_t;
static queued_page_t s_queue[2][QUEUED_PAGES];
static uint8_t s_queue_head[2] = {0, 0};
static uint8_t s_queue_count[2] = {0, 0};
static uint32_t *s_queue_flash_start = NULL;

void FlashCodeAllowConcurrentBanks(bool allow) {
    s_concurrent_banks = allow;
}

static uint8_t bank_of(uint32_t flash_address, const uint32_t *flash_start) {
    uint32_t page_n = (flash_address - (uint32_t) flash_start) / AT91C_IFLASH_PAGE_SIZE;
    return (page_n >= AT91C_IFLASH_NB_OF_PAGES / 2) ? 1 : 0;
}

// Non blocking: true once the bank has no page write running
static bool bank_idle(uint8_t bank) {
    if ((s_busy_banks & (1 << bank)) == 0) {
        return true;
    }
    AT91PS_EFC efc_bank = (bank == 0) ? AT91C_BASE_EFC0 : AT91C_BASE_EFC1;
    uint32_t sr = efc_bank->EFC_FSR;
    if (sr & (AT91C_MC_LOCKE | AT91C_MC_PROGE)) {
        s_error = sr;
    }
    if ((sr & AT91C_MC_FRDY) == 0) {
        return false;
    }
    s_busy_banks &= ~(1 << bank);
    return true;
}

// Report and clear a failed page write
static bool take_error(uint32_t *status) {
    if (s_error == 0) {
        return true;
    }
    *status = s_error;
    s_error = 0;
    return false;
}

static void start_page(uint8_t bank, uint32_t flash_address, const uint32_t *data, uint32_t *flash_start) {
    // The default is AT91C_BASE_EFC0. If the current write address exceeds AT91C_BASE_EFC0,
    // it will automatically switch to AT91C_BASE_EFC1.
    AT91PS_EFC efc_bank = AT91C_BASE_EFC0;
    // If bank1 is currently being writing, we need to calculate the offset to get the starting position of bank1 in flash.
    int offset = 0;
    // Calculate how many pages have been written in total.
    uint32_t page_n = (flash_address - (uint32_t) flash_start) / AT91C_IFLASH_PAGE_SIZE;
    if (bank == 1) {
        // When writing to bank2, we need to recalculate the page from 0 to 1023.
        page_n -= AT91C_IFLASH_NB_OF_PAGES / 2;
        // Switch to AT91C_BASE_EFC1
        efc_bank = AT91C_BASE_EFC1;
        // We need to offset the writes or it will not fill the correct bank write buffer.
        // offset = 65535, 65535 * 4(u32) = 262,140, for write bank1 not bank0.
        offset = (AT91C_IFLASH_NB_OF_PAGES / 2) * AT91C_IFLASH_PAGE_SIZE / sizeof(uint32_t);
    }
    // The Flash of the SAM7S512/256/128 contains a 256-byte write buffer, accessible through a 32-bit interface.
    // The Flash of the SAM7S64/321/32/161/16 contains a 128-byte write buffer, accessible through a 32-bit interface.
    // The writing is not directly written to the flash, but committed to the latch buffer,
    // and then to write the EFC register triggers the erase and write.
    // In addition, the write operation only considers the address of the lower eight bits,
    // so actually only needs to write data to flash_start,
    // and the chip will automatically copy the data to the latch buffer and increase count.
    for (int i = 0; i < FlashCodeGetEWMinUnit() / sizeof(uint32_t); i++) {
        flash_start[offset + i] = data[i];
    }
    efc_bank->EFC_FCR = MC_FLASH_COMMAND_KEY |
                        MC_FLASH_COMMAND_PAGEN(page_n) |
                        AT91C_MC_FCMD_START_PROG;
    s_busy_banks |= (1 << bank);
    s_last_bank = bank;
}

bool FlashCodeService(uint32_t *status) {
    for (uint8_t bank = 0; bank < 2; bank++) {
        if (bank_idle(bank) == false) {
            continue;
        }
        if (s_queue_count[bank]) {
            queued_page_t *page = &s_queue[bank][s_queue_head[bank]];
            start_page(bank, page->address, page->data, s_queue_flash_start);
            // no %: the bootrom has no room for a division routine
            if (++s_queue_head[bank] == QUEUED_PAGES) {
                s_queue_head[bank] = 0;
            }
            s_queue_count[bank]--;
        }
    }
    return take_error(status);
}

// Wait until the bank has no queued page and no page write running
static bool wait_bank(uint8_t bank, uint32_t *status) {
    bool ok = true;
    while (s_queue_count[bank] || (s_busy_banks & (1 << bank))) {
        ok = FlashCodeService(status) && ok;
    }
    return ok;
}

bool FlashCodeWaitIdle(uint32_t *status) {
    bool ok0 = wait_bank(0, status);
    bool ok1 = wait_bank(1, status);
    return ok0 && ok1;
}

bool FlashCodeQueueUnit(uint32_t flash_address, const uint32_t *data, uint32_t *flash_start, uint32_t *status) {
    *status = 0x00;
    bool ok = true;
    uint8_t bank = bank_of(flash_address, flash_start);
    s_queue_flash_start = flash_start;
    // Room in the bank's queue, both banks kept busy meanwhile
    while (s_queue_count[bank] == QUEUED_PAGES) {
        ok = FlashCodeService(status) && ok;
    }
    uint8_t slot = s_queue_head[bank] + s_queue_count[bank];
    if (slot >= QUEUED_PAGES) {
        slot -= QUEUED_PAGES;
    }
    queued_page_t *page = &s_queue[bank][slot];
    page->address = flash_address;
    for (int i = 0; i < AT91C_IFLASH_PAGE_SIZE / sizeof(uint32_t); i++) {
        page->data[i] = data[i];
    }
    s_queue_count[bank]++;
    // Starts it at once if the bank is idle
    return FlashCodeService(status) && ok;
}

bool FlashCodeEWriteMinUnitStart(uint32_t flash_address, const uint32_t *data, uint32_t *flash_start, uint32_t *status) {
    *status = 0x00;
    uint8_t bank = bank_of(flash_address, flash_start);
    // This bank's latch buffer is only free once its previous page is written.
    if (wait_bank(bank, status) == false) {
        return false;
    }
    if ((s_concurrent_banks == false) && (FlashCodeWaitIdle(status) == false)) {
        return false;
    }
    start_page(bank, flash_address, data, flash_start);
    return true;
}

bool FlashCodeEWriteMinUnit(uint32_t flash_address, const uint32_t *data, uint32_t *flash_start, uint32_t *status) {
    if (FlashCodeEWriteMinUnitStart(flash_address, data, flash_start, status) == false) {
        return false;
    }
    return wait_bank(s_last_bank, status);
}
