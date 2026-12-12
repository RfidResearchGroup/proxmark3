# Getting Started with the Proxmark5

## Contents

- [Assumptions](#Assumptions)
- [Prepare The Environment](#Prepare-The-Environment)
- [Makefile Changes](#Makefile-Changes)
- [Build](#Build)
- [Flashing](#Flashing)
- [Flash the Bootrom](#Flash-The-Bootrom)
- [Flash the Fullimage](#Flash-The-Fullimage)
- [Flash the BWM](#Flash-the-BWM)
- [Update over WiFi or BLE](#Update-over-WiFi-or-BLE)
- [DFU Install](#DFU-Install)
- [Use with a Flipper Zero](#Use-with-a-Flipper-Zero)
- [Build Extras](#Build-Extras)
- [Standalone Modes](#Standalone-Modes)
- [The Danger Zone](#Specific-commands)
- [Further Reading](#Links-to-Further-Reading)
---


## Assumptions
* If the Bluetooth and WiFi Module (BWM) is connected, disconnect it for the first full flashing. (Bootrom and Fullimage)
  * [Physically uninstall the BWM and Battery](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)

## Prepare The Environment

- Clone this repo to your local (The author uses Ubuntu, things may be slightly different for you.)
- `git clone https://github.com/RfidResearchGroup/proxmark3.git`
- `cd proxmark3`
- Run the Configuration Script.  This script will ask you about your target device and other various environment questions.
- `./configure_environment.sh`

## Build


```
make clean
make -j
```

If your `make -j` fails, try `make -j$(nproc)` because some environments (of note, some versions of Proxspace) don't like `-j` without a number.

For more options, look [here](#Build-Extras)

## Flashing

### Flashing Considerations
* [disable ModemManager](../Installation_Instructions/ModemManager-Must-Be-Discarded.md) This has bitten a bunch of people lately, many of whom know better, so it's best to always check this before continuing.
* There can be only one proxmark plugged into your PC.  Do not plug in both a pm3 and pm5 during flashing.


## Flash the Bootrom

* DO NOT use the USB Port on the side.
* DO use the USB Port on the same side as the button (Yellow)
* Put your Proxmark5 into *Boot Mode*.  Plug in your Proxmark5 while holding the button for about 4 seconds until you see 2 LEDs (B and D) illuminated.  You are now in *Boot Mode*.
* If you see 2 lights (B & D) go on and then OFF, you're in *DFU mode*.  Unplug, and try the previous step again.
* Run `./pm3-flash-bootrom`
  * If you see "🚨 The elf file is not applicable to the currently connected device.", you probably forgot to add `PLATFORM=PM5` in your `Makefile.platform`
  * `./pm3-flash-bootrom` uses the repo version.
  * `pm3-flash-bootrom` uses the system installed version.  This is almost always a mistake, don't do this.
  * Using the wrong version can throw unexpected errors for the Proxmark5 like these:
  * `[=] Permitted flash range: 0x08000000-0x08100000`
  * `[!!]  The elf file is not applicable to the currently connected device.`
* If the above hangs or thows and error, try this: [DFU Install](#DFU-Install)
* Unplug.

## Flash the FullImage
* Put your Proxmark5 into Boot Mode. (See above)
* Run `./pm3-flash-fullimage`
  * Once the firmware is flashed, it reconnects and upgrades the FPGA when its usercode differs from `client/resources/fpga_pm5.bin`.
  * Then it upgrades the BWM when its firmware is an older release than `client/resources/proxmark5_ble_wifi_module.bin`. A dev build or a newer release is left alone.
  * `./pm3-flash-fullimage --no-fpga` skips the FPGA step, `--no-bwm` the BWM step.


### Did you Proxmark5 come with a battery pre-installed?  Do this next:

The end goal of this step is to end up with your battery at over 50% as measured by `hw status`.  The BWM firmware is MORE stable than it was when it was initally released.  It's still considered "unstable" and a work in progress, '"bleeding edge baby!" -Iceman' so things can break or become problematic without advanced notice.  If you require stability, use the Proxmark3 for engagements/etc.

* **IF AND ONLY IF** your Proxmark5 came with a battery pre-installed. 
* [Reinstall the BWM now](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)
* Plug a USB cable into the USB-C to the top USB port on your Proxmark5 (NOT the CEP/side port.)  Let it charge for a while (about an hour should do.)
  * What if both B and D are quickly flashing:
    * Possibly a bad cable, try the cable that came with your Proxmark5
    * Possibly a bad/not usable USB port, try a Laptop USB port, NOT a Wall charger USB port.
    * Possibly the battery cable in on backwards.  Contact RRG. [Verify That Here.](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)
* Then [Flash the BWM](#Flash-the-BWM)

Without a BWM, you've completed your first full flashing!  Now go do amazing things!

## Flash the BWM

You acknowledge that the BWM firmware in it's current state is "unstable" and things break/stop working without advanced warning or notice.  Things may break and you accept that.  If you need stability, it's currently recommended that you use your Proxmark3.

* Make sure your BWM has enough charge in the battery `hw status` 50%+ should work.
```
./pm3
script run first_flash_update_bwm
```
* Run `hw status` and verify that the BWM `Firmware` line starts with a version `V#` at or above `V7`
```
[#] BWM
                           ___
[#]   Firmware............ |V9| on ESP32-C2, link 1.5 Mbps, BLE off
                           ````
```
  * You have finished flashing the BWM.


### Operation
* Power on: Briefly pressing the button will wake the Proxmark5.
  * The RGB will turn green.
* Power off: Press and hold the button.
  * The LEDs will start running.
  * Releasing the button will power off the Proxmark5.


You've completed your first full flashing!  Now go do amazing things!


## Update over WiFi or BLE

Once the BWM is installed and running, later updates don't need the USB cable. Give the flasher the wireless port instead:
```
./pm3-flash-fullimage -p tcp:<ip>:18888
./pm3-flash-fullimage -p udp:<ip>:18888
./pm3-flash-fullimage -p ble:<address>
```
* It flashes the fullimage, reconnects, then upgrades the FPGA and the BWM, the same as over USB. `--no-fpga` and `--no-bwm` work here too.
* `tcp:` / `udp:` need WiFi on first (`pm5 bwm wifi on`), see the [BWM Usage Document](./PM5-BWM-USAGE.md) for this and for `ble:` ports.
* It takes about half a minute, up to a minute and a half when the BWM is upgraded too.
* The bootrom and the first full flashing still go over USB.
* Keep the PM5 charged and in range. If a wireless flash fails, finish it over USB with `./pm3-flash-fullimage`.


## DFU Install

### Prepare for DFU
* Install dfu-util
```
sudo apt-get install dfu-util
```


### DFU Mode
* Press and hold the button while plugging in the Proxmark5 to the USB port on the same side as the button.  You will know that you are in DFU Mode when the lights go off.  Continue to hold the button down the entire time you are running `dfu-util` commands.


### You're here because your Proxmark5 failed to flash or is unresponsive/won't enter *Boot Mode*.

* The Proxmark5 does not require J-Link or similar tools for unbricking.
* Put your Proxmark5 into [DFU Mode](#DFU-Mode)
* Backup the existing firmware ( technically optional )
```
sudo dfu-util -d 2e3c:df11 -a 0 -s 0x08000000:1048576 -U pm5-full-flash-backup.bin
```
* Flash All to recovery version
```
sudo dfu-util -d 2e3c:df11 -a 0 -s 0x08000000:leave -D recovery/recovery.bin
```
* Unplug
* If this is your first time through this document [Go back where you were in the process and continue from there.](#Flash-the-Bootrom)


## Use with a Flipper Zero
* The PM5's side USB-C port (CEP) connects to a Flipper Zero running the [Proxmark5 app](https://github.com/RfidResearchGroup/Proxmark5_FlipperZero_FAP).
* CEP support is built in by default. Flash the FPGA first, as above, for RF functions.
* See [PM5 <--> Flipper Usage](./PM5-FLIPPER-USAGE.md) for install and status.


### Windows Options

On Windows, you can try the following:
- Download and extract the [AT32 ISP Programmer](https://www.arterychip.com/file/download/1764)
- Install the USB driver present in `Artery_DFU_DriverInstall/`
- Enter DFU mode as explained above
- Open the `Artery ISP Programmer` , select `HEX` file to flash, and use the Bootrom & Fullimage is required.
- When flash done, disconnect usb and reconnect for restart device to exit ISP mode.
- Open the proxmark client to try to connect to verify your device is re-working.


##

## Build Extras
The Proxmark5 platform must be specified when compiling the firmware.
You have several options:
* Update your `Makefile.platform` with `PLATFORM=PM5` then `make -j`
* Specify it on-the-fly with `make -j PLATFORM=PM5`
* If you have both Proxmark3 and Proxmark5, you can maintain a separate file like `Makefile.pm5.platform` and specify it when compiling, with `make -j PLATFORM_FILE=Makefile.pm5.platform`.
* Order matters in your `Makefile.platform`  If you have `PLATFORM_EXTRAS` before `PLATFORM` you're in for a bad/confusing time.


## Standalone Modes

Standalone modes are disabled for now, to ease debugging.

## Specific commands

Do not use them unless you fully understand what you're doing.

* `pm5 fpga upgrade`: to upload the FPGA firmware by hand, `./pm3-flash-fullimage` already does it. `-s` loads it into SRAM only, for testing
* `pm5 fpga pwrpwm`: to adjust the antenna's drive voltage TODO: acceptable ranges?
* `pm5 ant -m --set <8bit data>` command can be used to modify the frequency and Q value. Note: High Q is only allowed at 125kHz/134kHz to prevent excessive resonant voltage from damaging the device.
  > 8bit map: 125 134 250 375 500 HFLED LFLED Q (lsb)
* `pm5 qc`: factory quality check command, will activate the RBG, the buzzer and the antenna LEDs. Press the button to report success. Use `-t/--timeout <s>` to change how long the test sequence runs before it fails (default 20 seconds).
* `pm5 factory`: read/write the factory data (originality signature etc)


## Links to Further Reading
- [PM5 <--> Flipper Usage](./PM5-FLIPPER-USAGE.md)
- [PM5 HID SAM in a USB Reader](./PM5-CCID-SAM-USAGE.md)
- [BWM Usage Document](./PM5-BWM-USAGE.md)
- [PM5 ANT Controller](./PM5_Controllers/PM5_ANT_Controller_RM.md)
- [PM5 Button Controller](./PM5_Controllers/PM5_Button_Controller_RM.md)
- [PM5 RGB Controller](./PM5_Controllers/PM5_RGB_Controller_RM.md)
- [PM5 BWM Install](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)
- [Compile the FPGA Image From Source](./Compiling_the_FGPA.md)

