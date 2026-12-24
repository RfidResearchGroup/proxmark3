//-----------------------------------------------------------------------------
// Copyright (C) BoomCoder, 2025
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
// HF_15CLONEUID: Clones an ISO15693 SLIX tag
//-----------------------------------------------------------------------------
// Continuously scans for the source tag, reads its UID,
// and then clones only the UID onto a magic tag.
//
// Note: The source UID must be 8 bytes and start with 0xE0.
//  loosely based on hf_tmudford.c (thanks tmudford!)
//
// 1. Start by holding the proxmark button until you see the ledshow start (about 3 seconds)
//      PM5: one start tone tells you it's ready to read the source tag to be cloned.
//      Note: You can exit by holding the button 1 second
//      LEDA (green) blinks for each attempted read of the source tag.
//      NOTE: Prints 'Failed to select card' on each attempted read until a tag is found.
// 2. Place the source tag onto the Proxmark.
//      Once read, LEDA (green) stays on and the UID is printed in the terminal.
//      Unsupported tag: 3 LEDC (orange) flashes, a warning in the terminal, and the tag is ignored.
// 3. LED D (blue) indicates it's ready for the target tag. PM5: plays ready tone (3 beeps)
//      Remove the source tag and place the target magic tag.
// 4. Click the button. LED B is on and LED D (blue) blinks while the target tag is found and written.
//      NOTE: Prints 'Failed to select card' on each attempted read until a tag is found.
//      Write order, each verified by reading the UID back:
//        v3 - tried first. It only writes to a tag carrying the magic V3 signature, and leaves it un-finalized,
//             so its UID can be changed again!!
//             You can lock it with `hf 15 cfinalize -y` from the CLI client later if desired.
//        v1 - then v1, then v2 if the UID still did not change.
//      Result (PM5: success or failure tone first):
//        1, 2 or 3 LEDA (green) flashes - success using v1, v2 or v3.
//        8 flashes of all four LEDs     - failure.
//      Note: if LED_ORDER=PM3EASY is not correct in your Makefile.platform file, then the LED colors and order may be wrong!
// 5. Remove the written tag with the new UID.
// 6. To program another tag, start again at step 1
//-----------------------------------------------------------------------------

#include "standalone.h"
#include "proxmark3_arm.h"
#include "appmain.h"
#include "fpga_loader.h"
#include "util.h"
#include "dbprint.h"
#include "ticks_apis.h"

#include "iso15693.h"
#include "iso15.h"

#include "string.h"

#ifdef PM5
#include "buzzer.h"
#endif

#define STATE_READ  0
#define STATE_WRITE 1

#define HF15_UID_LENGTH 8
#define HF15_BLINK_MS   300     // per on or off, one flash = 600 ms

void ModInfo(void) {
    DbpString("HF 15CLONEUID stand-alone mode - Clone 15693 UID to magic tag (BoomCoder)");
}

static void start_tone(void) {
#ifdef PM5
    static const char melody[] = "Start:d=8,o=5,b=240:a";
    BuzzerPlayRtttl(melody, sizeof(melody) - 1);
#endif
}

static void ready_tone(void) {
#ifdef PM5
    static const char melody[] = "Ready:d=16,o=5,b=240:a,p,a,p,a";
    BuzzerPlayRtttl(melody, sizeof(melody) - 1);
#endif
}

static void success_tone(void) {
#ifdef PM5
    static const char melody[] = "Success:d=8,o=5,b=160:g,2c6";
    BuzzerPlayRtttl(melody, sizeof(melody) - 1);
#endif
}

static void failure_tone(void) {
#ifdef PM5
    static const char melody[] = "Failure:d=8,o=4,b=160:g#,d,g#,d,g#,d";
    BuzzerPlayRtttl(melody, sizeof(melody) - 1);
#endif
}

// SpinErr counts toggles, one flash is two
static void hf15_blink(uint8_t leds, uint8_t flashes) {
    SpinErr(leds, HF15_BLINK_MS, flashes * 2);
}

// re-read the UID up to 5 times, true when it matches uid
static bool hf15_verify_uid(const uint8_t *uid, iso15_card_select_t *out, const char *ver) {

    SpinDelay(300); // brief pause for tag to settle after UID write

    // Retry read up to 5 times to get a valid response from the tag
    Dbprintf("Reading to check if %s write was successful", ver);
    memset(out, 0, sizeof(*out));
    for (int retry = 0; retry < 5 && out->uidlen == 0; retry++) {
        Iso15693InitReader();
        memset(out, 0, sizeof(*out));
        ReaderIso15693(out);
        if (out->uidlen == 0) SpinDelay(300);
    }

    if (out->uidlen == 0) {
        Dbprintf("Warning: Tag did not respond after %s write!", ver);
        return false;
    }

    if (out->uidlen != HF15_UID_LENGTH || memcmp(out->uid, uid, HF15_UID_LENGTH)) {
        Dbprintf("Warning: Failed to write new UID with %s of CSETUID!", ver);
        Dbhexdump(out->uidlen, out->uid, 0);
        return false;
    }
    return true;
}

void RunMod(void) {

    // LED show
    StandAloneMode();
    // Inform of starting
    Dbprintf(_GREEN_("HF 15CLONEUID stand-alone mode started"));

    // This Targets HF mode, this is HF 15 specific for iso15693
    FpgaDownloadAndGo(FPGA_BITSTREAM_HF_15);

    // main loop - everything runs here
    for (;;) {
        WDT_HIT();
        if (data_available()) break;

        SpinDelay(500);

        // 0 = read, 1 = write
        int state = STATE_READ;
        iso15_card_select_t card;

        DbpString("HOLD the " _GREEN_("Proxmark button") " for at least 1 second to exit");
        DbpString("Scanning...");
        start_tone();

        int button_pressed = BUTTON_NO_CLICK;
        for (;;) {
            // Was our button held down or pressed?
            button_pressed = BUTTON_HELD(1000);

            if (button_pressed != BUTTON_NO_CLICK || data_available())
                break;
            else if (state == STATE_READ) {
                Iso15693InitReader();
                memset(&card, 0, sizeof(card));  // clear buffer before read.
                ReaderIso15693(&card);          // read the card

                if (card.uidlen == 0) { // wait for card to be read
                    LED_D_OFF();
                    SpinDelay(500);
                    continue;
                } else {
                    // card read, check if it's a supported type
                    LED_A_OFF();    // LED A OFF (OK)
                    Dbprintf("Found card with UID: ");
                    Dbhexdump(card.uidlen, card.uid, 0);

                    if (card.uidlen != HF15_UID_LENGTH) {   // only supporting slix for now which has an HF15_UID_LENGTH byte UID
                        hf15_blink(LED_C, 3);   // blink orange for 3 times
                        LED_C_ON();     // LED C ON (orange)
                        Dbprintf("Warning: " _RED_("Ignoring this tag") ", UID must be 8 bytes, may not be SLIX, found %i, UID: ", card.uidlen);
                        Dbhexdump(card.uidlen, card.uid, 0);
                        SpinDelay(500);     // wait a bit
                        continue;
                    }

                    if (card.uid[0] != 0xE0) { // check possible slix chip, abort if not
                        hf15_blink(LED_C, 3);   // blink orange for 3 times
                        LED_C_ON();     // LED C ON
                        Dbprintf("Warning: " _RED_("Ignoring this tag") ", UID must begin with the byte " _RED_("E0"));
                        Dbhexdump(card.uidlen, card.uid, 0);
                        SpinDelay(500);
                        continue;
                    }

                    // got supported UID, wait for button press
                    Dbprintf("Click the " _GREEN_("Proxmark button") " when the magic tag is in place!");
                    ready_tone();
                    for (;;) {
                        WDT_HIT();  // no RF in this loop to feed the watchdog

                        LED_A_ON();     // turn on green LED showing waiting for button press

                        // Was our button held down or pressed?
                        button_pressed = BUTTON_HELD(1000);

                        if (button_pressed != BUTTON_NO_CLICK || data_available()) {
                            LED_A_OFF();
                            break;
                        }
                    }

                    // wait for button release + debounce before proceeding to write
                    while (BUTTON_PRESS()) { WDT_HIT(); }
                    SpinDelay(100);                   // debounce
                    button_pressed = BUTTON_NO_CLICK; // prevent outer exit check from triggering
                    state = STATE_WRITE;              // move to write state

                }
            } else if (state == STATE_WRITE) {
                LED_B_ON();

                // Before writing, confirm the target magic tag is present and responding.
                // Loop until a tag responds or the button is held to abort.
                Dbprintf("Waiting for target magic tag to be detected...");
                iso15_card_select_t targetcard;
                bool target_found = false;
                bool same_warned = false;
                for (;;) {
                    button_pressed = BUTTON_HELD(1000);
                    if (button_pressed != BUTTON_NO_CLICK || data_available()) {
                        break; // abort
                    }
                    LED_D_ON();
                    Iso15693InitReader();
                    memset(&targetcard, 0, sizeof(targetcard));
                    ReaderIso15693(&targetcard);
                    LED_D_OFF();
                    if (targetcard.uidlen > 0) {
                        // check to be sure the user replaced the source tag with the target tag
                        if (targetcard.uidlen == card.uidlen && memcmp(targetcard.uid, card.uid, card.uidlen) == 0) {
                            if (same_warned == false) {
                                DbpString(_YELLOW_("Target has the source UID, swap tags"));
                                same_warned = true;
                            }
                            SpinDelay(300);
                            continue;
                        }
                        Dbprintf("Target tag detected, current UID:");
                        Dbhexdump(targetcard.uidlen, targetcard.uid, 0);
                        target_found = true;
                        break;
                    }
                    same_warned = false; // field empty, warn again on next match
                    SpinDelay(300);
                }

                if (!target_found) {
                    // aborted waiting for target tag
                    button_pressed = BUTTON_HOLD;
                    DbpString("-=[ Aborted waiting for target tag ]=-");
                    break;
                }

                // write the new UID: v3, then v1, then v2
                uint8_t method = 0;     // 1..3 = version that wrote the UID
                iso15_card_select_t checkcard;

                // v3 checks its own signature and writes nothing to other tags
                Dbprintf("Attempting v3 write of UID");
                SetTag15693Uid_v3(card.uid);
                if (hf15_verify_uid(card.uid, &checkcard, "v3")) {
                    method = 3;
                } else {
                    Dbprintf("Attempting v1 write of UID");
                    SetTag15693Uid(card.uid);
                    if (hf15_verify_uid(card.uid, &checkcard, "v1")) {
                        method = 1;
                    } else {
                        // if set UID fails, try version 2 of set UID
                        Dbprintf("Attempting v2 write of UID");
                        SetTag15693Uid_v2(card.uid);
                        if (hf15_verify_uid(card.uid, &checkcard, "v2")) {
                            method = 2;
                        }
                    }
                }

                button_pressed = BUTTON_HOLD; // fake button held to exit

                if (method == 0) {
                    DbpString("-=[ " _RED_("FAILURE exit") " ]=-");
                    failure_tone();
                    hf15_blink(LED_A | LED_B | LED_C | LED_D, 8);
                    break;          // exit
                }

                Dbprintf(_GREEN_("SUCCESS!") " New tag UID written using v%u!", method);
                Dbprintf("Confirmed new UID:");
                Dbhexdump(checkcard.uidlen, checkcard.uid, 0);
                if (method == 3) {
                    Dbprintf("V3 tag is not finalized, UID can be changed again. Lock it with " _YELLOW_("hf 15 cfinalize -y"));
                }
                success_tone();
                hf15_blink(LED_A, method);  // one green flash per version number

                DbpString("-=[ " _GREEN_("Success") " ]=-");
                break;          // exit
            }
        }
        if (button_pressed == BUTTON_HOLD)
            break;
    }

    Dbprintf("-=[ exit ]=-");
    LEDsoff(); // shut off all LEDs on exit
}
