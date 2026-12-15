# Getting Started with the Proxmark5

## Contents

- [Assumptions](#Assumptions)
- [Prepare The Environment](#Prepare-The-Environment)
- [Build](#Build)
- [Flashing](#Flashing)
- [Flash the Bootrom](#Flash-The-Bootrom)
- [Flash the Fullimage](#Flash-the-FullImage-FPGA-and-BWM)
- [BWM Button Operations](#BWM-Button-Operations)
- [DFU Install](#DFU-Install)
- [Use with a Flipper Zero](#Use-with-a-Flipper-Zero)
- [Build Extras](#Build-Extras)
- [Standalone Modes](#Standalone-Modes)
- [The Danger Zone](./PM5-Specific-Commands.md)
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
- `./configure_environment.sh && echo "Completed Successfully" || echo "Did not Complete, look for hints in the output."`
  - KNOWN REASONS `./configure_environment.sh` didn't complete successfully.
    - ProxSpace build and you're missing an up to date arm-none-eabi-gcc, so if you try your `make clean && make -j && ./pm3-flash-bootrom` you get an error indicating that bootrom.elf can't be found. Please use [ProxSpace2](https://github.com/Antiklesys/ProxSpace2) which ships a current toolchain and try again.
    - Arch: Realine errors, unknown cause, suggestions welcome for resolution.

## Build


```
make clean
make -j
```

If your `make -j` fails, try `make -j$(nproc)` because some environments don't like `-j` without a number.

For more options, look [here](#Build-Extras)

## Flashing

### Flashing Considerations
* [disable ModemManager](../Installation_Instructions/ModemManager-Must-Be-Discarded.md) This has bitten a bunch of people lately, many of whom know better, so it's best to always check this before continuing.
* There can be only one proxmark plugged into your PC.  Do not plug in both a pm3 and pm5, or two pm5s during flashing.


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
  * ARCH USERS: If you get weird issues trying this, try `sudo ./pm3-flash-bootrom` if this works, you have a permisisons problem (and now you have a workaround.)
* If the above hangs or thows and error, try this: [DFU Install](#DFU-Install)
* Unplug.

## Flash the FullImage FPGA and BWM

The end goal of the first step here is to end up with your battery at over 50% as measured by `hw status`.  The BWM firmware is MORE stable than it was when it was initally released.  It's still considered "unstable" and a work in progress, '"bleeding edge baby!" -Iceman' so things can break or become problematic without advanced notice.  If you require stability, use the Proxmark3 for engagements/etc.

* **IF AND ONLY IF** your Proxmark5 came with a battery pre-installed. 
  * [Reinstall the BWM now](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)
  * Plug a USB cable into the USB-C to the top USB port on your Proxmark5 (NOT the CEP/side port.)  Let it charge for a while (about an hour should do.)
    * What if both B and D are quickly flashing:
      * Possibly a bad cable, try the cable that came with your Proxmark5
      * Possibly a not usable/low power USB port, try a Laptop USB port, NOT a Wall charger USB port.
      * Possibly the battery cable in on backwards.  Contact RRG. [Verify That Here.](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)

* Put your Proxmark5 into Boot Mode. (See above)
* The next step will update (in order) the `fullimage`, `FPGA` if not the most current, and finally the `BWM`, all 3 of these with the most recent copies that exist in
  `./client/resources/` of `fpga_pm5.bin` and `proxmark5_ble_wifi_module.bin` respectively
* Run `./pm3-flash-fullimage`
* Now we verify versions: FPGA verification first: Run `./pm3 -c 'hw verions' | grep -i usercode` It'll look something like this:

```
$ ./pm3 -c 'hw version' | grep -i usercode
  Usercode... 0x0000817E ( ok )
```

  * If you see the word "ok" at the end of the line, your FPGA up to date!
  * If you see the word "outdated" something went wrong.
  * Optional: BWM verification: Run `./pm3 -c `hw status` | grep -i firmware`  

```
$ ./pm3 -c 'hw status' | grep -i firmware
[#]   Firmware............ V10 on ESP32-C2, link 1.5 Mbps, BLE advertising
```

  * You're looking for the first entry after Firmware to be V10 OR LATER.
  * If you don't see a version of V10 or later, something went wrong.

With or without a BWM, you've completed your first full flashing!  You never have to remove your BWM again, unless you brick it or you WANT to.  Now go do amazing things!

You've completed your first full flashing!  Now go do amazing things!

## BWM Button Operations

### PRE ~Dec 14th 2026
* Power on: Briefly pressing the button will wake the Proxmark5.
  * The RGB will turn green.
* Power off: Press and hold the button.
  * The LEDs will start running.
  * Releasing the button will power off the Proxmark5.


### POST ~Dec 14th 2026
* Power on: Briefly pressing the button will wake the Proxmark5.
  * The RGB will turn green.
* Power off: DOUBLE CLICK the button
  * The LEDs will start running.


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


## Build Extras
The Proxmark5 platform must be specified when compiling the firmware.
You have several options:
* Update your `Makefile.platform` with `PLATFORM=PM5` then `make -j`
* You can specify options on the fly like this: `make -j PLATFORM=PM5`
* If you have both Proxmark3 and Proxmark5, you can maintain a separate file like `Makefile.pm5.platform` and specify it when compiling, with `make -j PLATFORM_FILE=Makefile.pm5.platform`.
* Order matters in your `Makefile.platform`  If you have `PLATFORM_EXTRAS` before `PLATFORM` you're in for a bad/confusing time.

## Standalone Modes

Standalone modes are disabled for now, to ease debugging.

## Links to Further Reading

- [Fun things to try with your PM5](./Fun_Things_to_Try.md)
- [PM5 <--> Flipper Usage](./PM5-FLIPPER-USAGE.md)
- [Flash the PM5 Over Wifi or BLE](./PM5-Wireless-Flashing.md)
- [BWM Usage Document](./PM5-BWM-USAGE.md)
- [PM5 ANT Controller](./PM5_Controllers/PM5_ANT_Controller_RM.md)
- [PM5 Button Controller](./PM5_Controllers/PM5_Button_Controller_RM.md)
- [PM5 RGB Controller](./PM5_Controllers/PM5_RGB_Controller_RM.md)
- [PM5 BWM Install](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)
- [Compile the FPGA Image From Source](./Compiling_the_FGPA.md)
