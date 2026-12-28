//
// Created by dxl on 2026/11/16.
//

#ifndef I2C_HW_AT91_H
#define I2C_HW_AT91_H

// Bus timing lives here alongside the timeouts derived from it, so the two
// cannot drift apart.
//
// Bit banged bus timing. 1CLK is spent twice per bit, 2CLK once, so the bit
// period is 2 * 1CLK + 2CLK, 62 us or about 16 kHz. Every timeout below derives
// from these, so they are the only two numbers to change.
//
// 4/2 (100 kHz) is too fast: about one in eight module version reads fails, also
// with SIM module firmware v4.67. 20/22 had none in 120. 5/7 (59 kHz) was reported
// too fast earlier.
#define I2C_DELAY_1CLK_US       20
#define I2C_DELAY_2CLK_US       22

#endif //I2C_HW_AT91_H
