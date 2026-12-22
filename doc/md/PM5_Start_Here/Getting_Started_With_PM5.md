# Getting Started with the PM5

## Contents

- **[Before You Start](#Before-You-Start)**
- **[Prepare The Environment](#Prepare-The-Environment)**
- **[Build](#Build)**
- **[Flashing](#Flashing)**
- **[Flash The Bootrom](#Flash-The-Bootrom)**
- **[Flash The Fullimage](#Flash-The-FullImage-FPGA-And-BWM)**
- **[BWM Button Operations](#BWM-Button-Operations)**
- **[DFU Install](#DFU-Install)**
- **[Connecting To A Flipper Zero](#Connecting-To-A-Flipper-Zero)**
- **[Build Extras](#Build-Extras)**
- **[Standalone Modes](#Standalone-Modes)**
- **[Further Reading](#Further-Reading)**
---
## Before You Start
1. Prior to the running the below command for the first time, disconnect the:
    - Battery; and,
    - Bluetooth and Wi-Fi Module (BWM).
```
./pm3-flash-bootrom && ./pm3-flash-fullimage
```    
   - **[Disassembly Instructions](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)**
2. Unplug any other PM3s/PM5s from your PC prior to initialising your target PM5.
    - There can be **only one** PM present during flashing.
3. Insert the provided USB-C cable to the PM5's USB-C port *that is on the same side as the orange button*.
## Prepare The Environment
*This Wiki's original author uses Ubuntu.*<br>*Some of the below steps may be slightly different for you.*

1. Clone the below GitHub repository to your local distro:
```
git clone https://github.com/RfidResearchGroup/proxmark3.git && cd proxmark3
```
2. Run the below configuration shell script:
```
./configure_environment.sh && echo "PM5 Configuration Successful!" || echo "PM5 Configuration Failed! Please look for hints in the above command output."
```
  - *The shell script will ask you about your target device and various environment questions.*
### If Step 2 Fails
- You might be using **[ProxSpace](https://github.com/Gator96100/ProxSpace)** and are therefore missing an up-to-date `arm-none-eabi-gcc`; you will get an error indicating that `bootrom.elf` can't be found *when you try running `make clean && make -j && ./pm3-flash-bootrom`*.
- ProxSpace is publicly archived; install **[ProxSpace2](https://github.com/Antiklesys/ProxSpace2)** *which ships a current toolchain* and then retry Step 2.
- You might have not disconnected the battery and/or detached the BWM.
    - Unplug your target PM5 *if it sequentially cycles between a blue LED light and orange B+D lights* then disconnect the battery/BWM.
- **Arch:** Realine errors / unknown cause; suggestions are welcome for resolution.
## Build
```
make clean && make -j
```
### If Build Fails
- Try `make -j$(nproc)` *if `make -j` fails*.
  - Some versions of **[ProxSpace](https://github.com/Gator96100/ProxSpace)** don't like `-j` without an appended number *e.g., `-j8`.
  - **[ProxSpace2](https://github.com/Antiklesys/ProxSpace2)** *by default* runs `make` in parallel.
  - Look **[here](#Build-Extras)** for more options.
## Flashing
### Before You Flash
1. Disable **[ModemManager](../Installation_Instructions/ModemManager-Must-Be-Discarded.md)**.
2. Remove any other PMs plugged into your PC.
3. The provided PM5 cable is USB-C on both sides.
    - You might need to use the provided USB-C-to-USB-A adapter to plug in your PM5 to your PC.

> [!CAUTION]
>
> Your target PM5 must be the only plugged-in PM during flashing.
>
> ***Do not plug in both a PM3 and PM5 during flashing.***

## Flash The Bootrom
1. Ensure `PLATFORM=PM5` is uncommented in `makefile.platform`.
    - `🚨 The elf file is not applicable to the currently connected device.` will be the error if `PLATFORM=PM5` is left commented.
2. Set your target PM5 to **Boot Mode**.
    - *Make sure you use the provided USB-C cable and insert one side of the cable to the USB-C port that is on the same side as the PM5's orange button*.
    - *Plug in the other side of the USB-C cable to your PC* ***while holding the button for about 4 seconds until you see 2 LEDs (B and D) illuminated***.
        - ***DFU Mode:*** *Orange B & D light goes on and then off.* **Unplug, then try again.**
        - ***BWM Still Attached:*** *Blue LED light and orange B & D lights cyclically light up.* **Disconnect the battery and BWM, then try again.**
3. Run `./pm3-flash-bootrom`.
    - *`./pm3-flash-bootrom` uses the repo version.*
    - *`pm3-flash-bootrom` uses the system-installed version.*
        - *This is almost always a mistake; don't run `pm3-flash-bootrom`.*
    - *Using the wrong version can throw unexpected errors for the PM5 such as:*
```
[=] Permitted flash range: 0x08000000-0x08100000
```
```
[!!]  The elf file is not applicable to the currently connected device.
```
  - ***ARCH USERS:*** *If you get weird issues trying this, try `sudo ./pm3-flash-bootrom`.*
      - *If this works, you have a permisisons-related issue *and used a workaround.*
  - *Try* ***[DFU Install](#DFU-Install)*** *if the above either hangs or throws an error.*
4. Unplug your PM5 from the PC-side.
## Flash The FullImage FPGA And BWM
- The end-goal of the first step here is to end up with your battery at >50% *as measured by `hw status`*.
- The BWM firmware is MORE stable than it was when it was initally released.
- It's still considered "unstable" and a work in progress.
> bleeding edge, baby
>
> *-Iceman.*
- Things can break or become problematic without advanced notice.
- If you require stability, use a PM3 for engagements/etc.

### If Your PM5 Came With A Pre-Installed BWM and Battery:
1. Reattach the BWM and reconnect the battery.
    - **[BWM And Battery Installation](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)**
2. Plug in the provided USB-C cable into the USB-C port on the same side as the orange button.
    - What if the orange B and D lights are quickly flashing?
        - Possibly a bad cable; try the PM5-provided cable that
        - Possibly a non-usable/low power USB port; try a Laptop USB port ***not*** a wall charger USB port.
        - Possibly the battery cable is connected upside-down.
            - Check **[here](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)**.
3. Let the battery charge for about an hour.
4. Put your PM5 into **[Boot Mode](#Flash-The-Bootrom)**.
    - The next step will sequentially update `fullimage`, `FPGA` *if not the most current*, and then `BWM`.
    - All 3 use the most recent copies that exist in `./client/resources/` of `fpga_pm5.bin` and `proxmark5_ble_wifi_module.bin` respectively.
5. Run `./pm3-flash-fullimage`.
6. **Verify FPGA:** Run `./pm3 -c 'hw verions' | grep -i usercode`.
    - It'll look something like this:
```
$ ./pm3 -c 'hw version' | grep -i usercode
  Usercode... 0x0000817E ( ok )
```
  - If you see `( ok )` at the end of the line, your FPGA is up-to-date!
  - If you see `outdated`, then the update failed.
7. **Verify BWM** ***where installed***: Run `./pm3 -c 'hw status' | grep -i firmware`.  
```
$ ./pm3 -c 'hw status' | grep -i firmware
[#]   Firmware............ V10 on ESP32-C2, link 1.5 Mbps, BLE advertising
```
  - You're looking for the first entry after `Firmware` to be `V10` *or later*.
  - If you don't see a version of `V10` *or later*, then the update failed.

You've completed your first full flashing!<br>If you have a BWM and followed these steps, then you never have to remove your BWM again *unless you either brick it or you choose to*.<br>Now go do amazing things!
## BWM Button Operations
- **Power On:** Briefly pressing the orange button will wake the PM5.
    - The RGB will turn green.
- **Power Off:** Press and hold the orange button.
    - The LEDs will start running.
    - Releasing the orange button will power off the PM5.
## DFU Install
### Prepare For DFU
1. Install dfu-util
```
sudo apt-get install dfu-util
```
### DFU Mode
1. Press and hold the orange button while plugging in the PM5 to the USB-C port on the same side as the button.
    - You will know that you are in DFU Mode when the lights go off.
    - Continue to hold the button down the entire time you are running `dfu-util` commands.
### You're Here Because Your PM5 Failed To Flash Or Is Unresponsive / Won't Enter *Boot Mode*
*The PM5 does not require J-Link or similar tools for unbricking.*
    - Put your PM5 into **[DFU Mode](#DFU-Mode)**
1. **Optional:** Backup the existing firmware:
```
sudo dfu-util -d 2e3c:df11 -a 0 -s 0x08000000:1048576 -U pm5-full-flash-backup.bin
```
2. Flash All to recovery version
```
sudo dfu-util -d 2e3c:df11 -a 0 -s 0x08000000:leave -D recovery/recovery.bin
```
3. Unplug the PM5 from your PC.
    - If this is your first time through this document, then **[go back where you were in the process and continue from there](#Flash-the-Bootrom)**.
## Connecting To A Flipper Zero
The PM5's side USB-C port (CEP) connects to a Flipper Zero running the **[PM5 App](https://github.com/RfidResearchGroup/Proxmark5_FlipperZero_FAP)** via the provided GPIO attachment.
    - CEP support is built in by default. Flash the FPGA first, as above, for RF functions.
    - See **[PM5 <--> Flipper Usage](./PM5-FLIPPER-USAGE.md)** for install and status.
### Windows Options
On Windows, you can try the following:
    - Download and extract the **[AT32 ISP Programmer](https://www.arterychip.com/file/download/1764)**.
    - Install the USB driver present in `Artery_DFU_DriverInstall/`.
    - Enter **[DFU Mode](#DFU-Mode)**.
    - Open the `Artery ISP Programmer` , select `HEX` file to flash, and use the `Bootrom & Fullimage is required`.
    - When flash is done, disconnect USB then reconnect to restart device and exit ISP mode.
    - Open the PM client to try to connect and verify your PM5 is re-working.
## Build Extras
The PM5 platform must be specified when compiling the firmware.<br>You have several options:
  - Update your `Makefile.platform` with `PLATFORM=PM5` then `make -j`.
  - You can specify options on the fly like this: `make -j PLATFORM=PM5`.
  - If you have both a PM3 and PM5, you can maintain a separate file like `Makefile.pm5.platform` and specify it when compiling via *`make -j PLATFORM_FILE=Makefile.pm5.platform`*.
  - Order matters in your `Makefile.platform`.
    - You're in for a bad/confusing time if you have `PLATFORM_EXTRAS` before `PLATFORM`.
## Standalone Modes
Standalone modes are disabled for now *to ease debugging*.
## Further Reading
- **[Fun things to try with your PM5](./Fun_Things_to_Try.md)**
- **[PM5 <--> Flipper Usage](./PM5-FLIPPER-USAGE.md)**
- **[Flash the PM5 Over Wifi or BLE](./PM5-Wireless-Flashing.md)**
- **[BWM Usage Document](./PM5-BWM-USAGE.md)**
- **[PM5 ANT Controller](./PM5_Controllers/PM5_ANT_Controller_RM.md)**
- **[PM5 Button Controller](./PM5_Controllers/PM5_Button_Controller_RM.md)**
- **[PM5 RGB Controller](./PM5_Controllers/PM5_RGB_Controller_RM.md)**
- **[PM5 BWM Install](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)**
- **[Compile the FPGA Image From Source](./Compiling_the_FGPA.md)**
