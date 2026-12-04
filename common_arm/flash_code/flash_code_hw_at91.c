//
// Created by dxl on 2026/5/27.
//
#include "flash_code_apis.h"

// Banks with a page write started and not yet waited for, bit 0 EFC0, bit 1 EFC1.
// Each SAM7S512 bank has its own EFC, so a write only waits for its own bank.
static uint8_t s_busy_banks = 0;
// Bank of the last page write started
static uint8_t s_last_bank = 0;
// Off: a write waits for both banks, so they are never programmed at the same time.
static bool s_concurrent_banks = false;

void FlashCodeAllowConcurrentBanks(bool allow) {
    s_concurrent_banks = allow;
}

RAMFUNC
static bool wait_bank(uint8_t bank, uint32_t *status) {
    if ((s_busy_banks & (1 << bank)) == 0) {
        return true;
    }
    AT91PS_EFC efc_bank = (bank == 0) ? AT91C_BASE_EFC0 : AT91C_BASE_EFC1;
    // Wait until flashing of page finishes
    uint32_t sr;
    while (!((sr = efc_bank->EFC_FSR) & AT91C_MC_FRDY));
    s_busy_banks &= ~(1 << bank);
    if (sr & (AT91C_MC_LOCKE | AT91C_MC_PROGE)) {
        *status = sr;
        return false;
    }
    return true;
}

RAMFUNC
bool FlashCodeWaitIdle(uint32_t *status) {
    bool ok0 = wait_bank(0, status);
    bool ok1 = wait_bank(1, status);
    return ok0 && ok1;
}

RAMFUNC
bool FlashCodeEWriteMinUnitStart(uint32_t flash_address, const uint32_t *data, uint32_t *flash_start, uint32_t *status) {
    *status = 0x00;
    // The default is AT91C_BASE_EFC0. If the current write address exceeds AT91C_BASE_EFC0,
    // it will automatically switch to AT91C_BASE_EFC1.
    AT91PS_EFC efc_bank = AT91C_BASE_EFC0;
    uint8_t bank = 0;
    // If bank1 is currently being writing, we need to calculate the offset to get the starting position of bank1 in flash.
    int offset = 0;
    // Calculate how many pages have been written in total.
    uint32_t page_n = (flash_address - (uint32_t) flash_start) / AT91C_IFLASH_PAGE_SIZE;
    if (page_n >= AT91C_IFLASH_NB_OF_PAGES / 2) {
        // When writing to bank2, we need to recalculate the page from 0 to 1023.
        page_n -= AT91C_IFLASH_NB_OF_PAGES / 2;
        // Switch to AT91C_BASE_EFC1
        efc_bank = AT91C_BASE_EFC1;
        bank = 1;
        // We need to offset the writes or it will not fill the correct bank write buffer.
        // offset = 65535, 65535 * 4(u32) = 262,140, for write bank1 not bank0.
        offset = (AT91C_IFLASH_NB_OF_PAGES / 2) * AT91C_IFLASH_PAGE_SIZE / sizeof(uint32_t);
    }
    // This bank's latch buffer is only free once its previous page is written.
    if (wait_bank(bank, status) == false) {
        return false;
    }
    if ((s_concurrent_banks == false) && (FlashCodeWaitIdle(status) == false)) {
        return false;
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
    return true;
}

RAMFUNC
bool FlashCodeEWriteMinUnit(uint32_t flash_address, const uint32_t *data, uint32_t *flash_start, uint32_t *status) {
    if (FlashCodeEWriteMinUnitStart(flash_address, data, flash_start, status) == false) {
        return false;
    }
    return wait_bank(s_last_bank, status);
}
