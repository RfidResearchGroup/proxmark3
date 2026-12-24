# Getting Started With The Proxmark5
## Contents
- **[What's In The Box](#What's-In-The-Box)**
- **[Before You Start](#Before-You-Start)**
- **[Prepare The Environment](#Prepare-The-Environment)**
- **[Build](#Build)**
- **[Flashing](#Flashing)**
- **[Flash The Bootrom](#Flash-The-Bootrom)**
- **[Flash The Fullimage](#Flash-The-FullImage,-FPGA,-And-BWM)**
- **[BWM Button Operations](#BWM-Button-Operations)**
- **[DFU Install](#DFU-Install)**
- **[Connecting To A Flipper Zero](#Connecting-To-A-Flipper-Zero)**
- **[Build Extras](#Build-Extras)**
- **[Standalone Modes](#Standalone-Modes)**
- **[Further Reading](#Further-Reading)**
## What's In The Box

   <img width="300" alt="Getting Started: What's In The Box" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-a.jpg">
   
### Proxmark5 Box
The following items come standard in all Proxmark5 boxes:
- 1 × Proxmark5
    - *The transparent case shown in this guide was available to Proxmark5 Indiegogo campaign backers.*
    - *Standard Proxmark5s come with a black case.*
- 1 × Proxmark5 Sticker
    - *Stick on to the Proxmark5 host cover.*
- 1 × Proxmark Flipper Transfer Module
    - *For use with a Flipper Zero.*
- 1 × USB-C Male to USB-C Male Cable
- 1 × USB-C Female to USB-A Male Adapter
    - *In case your PC does not have a USB-C port.*
- 1 × T5577 Card
    - *Low Frequency RFID Card.*
- 1 × Gen1A *UID* Magic Card
    - *High Frequency RFID Card.*
### Bluetooth and Wi-Fi Module Add-On Box
If you did not purchase this optional add-on, then please go to **[Step 7](#For-Everyone)**.<br><br>If you purchased this optional add-on, then the add-on box includes:
- 1 × Bluetooth and Wi-Fi Module
- 1 × Battery
- 1 × Presentation Box
    - *The presentation box might only contain the foam cut-out.*
    - *Start from **[Step 1](#Before-You-Start)** if the BWM and battery arrived pre-installed.*
  
## Before You Start
### If You Purchased The Bluetooth And Wi-Fi Module (BWM) Add-On
If you purchased the Bluetooth and Wi-Fi Module (**BWM**) and battery *and both arrived pre-installed*:
1. Remove any USB-C cables that might be plugged in to your Proxmark5.

      <img width="300" alt="Getting Started: Unplug USB-C Cables" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-b.jpg">
   
2. Remove the Proxmark5's antenna cover by carefully wiggling it then sliding it out of place.

      <img width="300" alt="Getting Started: Remove Antenna Cover" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-c.jpg">

3. Remove the Proxmark5's host cover by using either a fingernail or flat tool to undo the four clips as shown below.

   <img width="300" alt="Getting Started: Remove Top Cover" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-d.jpg">

4. Disconnect the battery cable from the Bluetooth & Wi-Fi Module.

    <img width="300" alt="Getting Started: Disconnect Battery" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-e.jpg">

5. Lift the Bluetooth and Wi-Fi Module (BWM) away from the Proxmark5 host *making sure to not damage the two clips circled below.

    <img width="300" alt="Getting Started: Detach BWM" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-f.jpg">

6. Your Proxmark5 should look like this prior to continuing.

    <img width="300" alt="Getting Started: Disconnected Battery and BWM" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-g.jpg">

### For Everyone
7. Unplug all other Proxmark3s / Proxmark5s from your PC.
    - There can be **only one** Proxmark plugged in during flashing.
8. Plug in the provided USB-C cable to the Proxmark5 via the USB-C port shown below.

    <img width="300" alt="Getting Started: Plug In USB-C Cable" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-h.jpg">

## Prepare The Environment
*The document's original author uses Ubuntu.*<br>*Some of the below steps may be slightly different for you.*<br><br>
9. Clone the below GitHub repository to your local distro by running the following commands:
```
git clone https://github.com/RfidResearchGroup/proxmark3.git
cd proxmark3
```
10. Run the below configuration shell script:
```
./configure_environment.sh && echo "Configuration Successful!" || echo "Configuration Failed! Please look for hints in the above command output."
```
  - *The shell script will ask you about your device and various environment questions.*
### If Step 10 (Configuration) Fails
- You might be using ProxSpace and are therefore missing an up-to-date `arm-none-eabi-gcc`.
    - You will get an error *in **[Step 11](#Build)*** indicating that `bootrom.elf` cannot be found.
- ProxSpace is publicly archived.
    - Install **[ProxSpace2](https://github.com/Antiklesys/ProxSpace2)** *which ships a current toolchain* and then retry **[Step 10](#Prepare-The-Environment)**.
- You might have not properly disconnected the battery and/or detached the Bluetooth and Wi-Fi Module.
    - See **[Step 6](#If-You-Purchased-The-Bluetooth-And-Wi-Fi-Module-(BWM)-Add-On)** for the Proxmark5 with a detached battery and Bluetooth and Wi-Fi Module.
- **Arch:** Realine errors / unknown cause.
    - Suggestions are welcome for resolution.
## Build
11. Run the following commands:
```
make clean
make -j
```
### If Step 11 (Build) Fails
- Try `make -j$(nproc)` *if `make -j` fails*.
  - Some versions of **ProxSpace** do not like `-j` without an appended number *e.g., `-j8`*.
  - **[ProxSpace2](https://github.com/Antiklesys/ProxSpace2)** *by default* runs `make` in parallel.
  - Click **[here](#Build-Extras)** for more options.
## Flashing
### Before You Flash
12. Disable **[ModemManager](../Installation_Instructions/ModemManager-Must-Be-Discarded.md)**.
    - *If you are using your Proxmark5 via Linux or Windows Subsystem for Linux (WSL).*
13. Remove any other Proxmarks plugged into your PC.
14. Check whether you need to attach the USB-A adapter to the PC-side of the provided USB-C cable.

> [!CAUTION]
>
> Your Proxmark5 must be the only plugged-in Proxmark during flashing.
>
> ***Do not plug in both a Proxmark3 and Proxmark5 during flashing.***

## Flash The Bootrom
15. Uncomment `PLATFORM=PM5` in `makefile.platform`.
    - `🚨 The elf file is not applicable to the currently connected device.` will be the error if `PLATFORM=PM5` is left commented.
16. Uncomment `PLATFORM_EXTRAS=BWM` in `makefile.platform` *if you have purchased a Bluetooth and Wi-Fi Module*.
    - *Make sure this uncommented line is **below** the `PLATFORM=PM5` uncommented line because order matters in `makefile.platform`*.
17. Set your Proxmark5 to **Boot Mode**.

    <img width="300" alt="Getting Started: Hold Orange Button" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-i.jpg">

    - *Plug in the USB cable to your PC* ***while holding the orange button for ~4 seconds until you see 2 orange LEDs (B & D) illuminate***.
        - ***DFU Mode:*** *Orange B & D LED lights go on and then back off.* **Unplug, then try again.**
        - ***BWM Still Attached:*** *Blue LED blinks on and off.* **Disconnect the battery and Bluetooth and Wi=Fi Module, then try again.**
18. Run the following command:
```
./pm3-flash-bootrom
```
  - *`./pm3-flash-bootrom` uses the repo version.*
  - *`pm3-flash-bootrom` uses the system-installed version.*
    - *This is almost always a mistake; don't run `pm3-flash-bootrom`.*
  - *Using the wrong version can throw unexpected errors for the Proxmark5 such as:*
```
[=] Permitted flash range: 0x08000000-0x08100000
```
```
[!!]  The elf file is not applicable to the currently connected device.
```
  - ***Arch:*** *If you get weird issues trying this step, try `sudo ./pm3-flash-bootrom` instead.*
      - *If this works, you have a permissions-related issue and used a workaround to resolve it.*
  - *Try* ***[DFU Install](#DFU-Install)*** *if the above either hangs or throws an error.*
19. Unplug your Proxmark5 from the PC-side.
## Flash The FullImage, FPGA, And BWM
The end-goal of the first step here is to end up with your battery at >50% *as measured by `hw status`*.<br>The current Bluetooth and Wi-Fi Module firmware is more stable than its initial release.<br>
> bleeding edge, baby
>
> *-Iceman.*

Things can break or become problematic without advanced notice, so consider using a Proxmark3 for engagements instead if you require stability.

### If Your Proxmark5 Came With A Pre-Installed BWM and Battery:
20. Reconnect the battery to the Bluetooth and Wi-Fi Module.

    <img width="300" alt="Getting Started: Reconnect Battery To BWM" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-j.jpg">

21. Reconnect the Bluetooth and Wi-Fi Module to the Proxmark5 host by ensuring the two clips position it into place.

    <img width="300" alt="Getting Started: Reattach BWM To PM5 Host" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-k.jpg">

22. Plug the provided USB-C cable to the Proxmark5 into the USB-C port shown below:

    <img width="300" alt="Getting Started: Plug In USB-C Cable" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-h.jpg">

    - What if the orange B and D lights are quickly flashing?
        - Bad cable?
            - Try the Proxmark5-provided cable.
        - Bad USB port?
            - Try a laptop USB port instead of a wall charger USB port.
        - Battery cable is connected upside-down?
            - See **[Step 4](#If-You-Purchased-The-Bluetooth-And-Wi-Fi-Module-(BWM)-Add-On)** to see the battery cable correctly connected.
23. Charge the battery for ~1 hour.
24. Put your Proxmark5 into **[Boot Mode](#Flash-The-Bootrom)**.
    - The next step will sequentially update `fullimage`, `FPGA` *if not the most current*, and then `BWM`.
    - All 3 use the most recent copies that exist in `./client/resources/` of `fpga_pm5.bin` and `proxmark5_ble_wifi_module.bin` respectively.
25. Run `./pm3-flash-fullimage`.
26. **Verify FPGA:** Run `./pm3 -c 'hw verions' | grep -i usercode`.
    - The command output should look similar to:
```
$ ./pm3 -c 'hw version' | grep -i usercode
  Usercode... 0x0000817E ( ok )
```
  - If you see `( ok )` at the end of the line, your FPGA is up-to-date!
  - If you see `outdated`, then the update failed.
27. **Verify BWM** ***where installed***: Run `./pm3 -c 'hw status' | grep -i firmware`.  
```
$ ./pm3 -c 'hw status' | grep -i firmware
[#]   Firmware............ V10 on ESP32-C2, link 1.5 Mbps, BLE advertising
```
  - You're looking for the first entry after `Firmware` to be `V10` *or later*.
  - If you don't see a version of `V10` *or later*, then the update failed.

You've completed your first full flashing!<br>If you have a Bluetooth and Wi-Fi Module *and followed these steps*, then you never have to remove your BWM again *unless you either brick it or you choose to*.
## BWM Button Operations
### Power On
Briefly pressing the orange button will wake the Proxmark5.
  - The orange B & D LED lights will briefly illuminate.
  - The RGB LED light will be green until it is powered off.
### Power Off
Quickly press the orange button twice.<br>*Slowly pressing the orange button twice will do nothing.*
  - The orange LEDs will start running from D to A.
  - The orange D LED will then blink twice before powering off.
  - The RGB LED light will then turn off.
## DFU Install
### Prepare For DFU
1. Install `dfu-util` by running the below command:
```
sudo apt-get install dfu-util
```
### DFU Mode
2. Plug in the provided USB-C cable to the Proxmark5 via the USB-C port shown below.

    <img width="300" alt="Getting Started: Plug In USB-C Cable" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-h.jpg">
   
3. Press and hold the orange button while plugging in your Proxmark5 to the PC.

    <img width="300" alt="Getting Started: Hold Orange Button" src="https://github.com/ry4000/proxmark3/blob/master/doc/img/pm5/getting-started-i.jpg">

    - You will know that you are in DFU Mode when the lights go off.
    - Continue to hold the button down the entire time you are running `dfu-util` commands.
### You're Here Because Your Proxmark5 Failed To Flash Or Is Unresponsive / Will Not Enter *Boot Mode*
*The Proxmark5 does not require J-Link or similar tools for unbricking.*

4. Put your Proxmark5 into **[DFU Mode](#DFU-Mode)**,
5. **Optional:** Backup the existing firmware by running the below command.
```
sudo dfu-util -d 2e3c:df11 -a 0 -s 0x08000000:1048576 -U pm5-full-flash-backup.bin
```
6. Flash All to recovery version by running the below command.
```
sudo dfu-util -d 2e3c:df11 -a 0 -s 0x08000000:leave -D recovery/recovery.bin
```
7. Unplug the Proxmark5 from your PC.
    - If this is your first time through this document, then **[go back where you were in the process and continue from there](#Flash-the-Bootrom)**.
## Connecting To A Flipper Zero
The Proxmark5's side USB-C port (CEP) connects to a Flipper Zero running the **[Proxmark5 App](https://github.com/RfidResearchGroup/Proxmark5_FlipperZero_FAP)** via the provided Proxmark Flipper Transfer Module.
- CEP support is built in by default.
  - Flash the FPGA first *as above* for RF functions.
- See **[Proxmark5 <--> Flipper Zero Usage](./PM5-FLIPPER-USAGE.md)** for install and status.
### Windows Options
On Windows, you can try the following:
- Download and extract the **[AT32 ISP Programmer](https://www.arterychip.com/file/download/1764)**.
- Install the USB driver present in `Artery_DFU_DriverInstall/`.
- Enter **[DFU Mode](#DFU-Mode)**.
- Open the `Artery ISP Programmer` , select `HEX` file to flash, and use the `Bootrom & Fullimage is required`.
- When flash is done, disconnect USB then reconnect to restart device and exit ISP mode.
- Open the Proxmark client to try to connect and verify that your Proxmark5 is re-working.
## Build Extras
The Proxmark5 platform must be specified when compiling the firmware.<br>You have several options:
- Update your `Makefile.platform` with `PLATFORM=PM5` then `make -j`.
- You can specify options on the fly like this: `make -j PLATFORM=PM5`.
- If you have both a Proxmark3 and Proxmark5, you can maintain a separate file like `Makefile.pm5.platform` and specify it when compiling via *`make -j PLATFORM_FILE=Makefile.pm5.platform`*.
- Order matters in your `Makefile.platform`.
  - You will be in for a bad/confusing time if you have `PLATFORM_EXTRAS` above/before `PLATFORM`.
## Standalone Modes
Standalone modes are disabled for now *to ease debugging*.
## Further Reading
- **[Fun Things To Try With Your Proxmark5](./Fun_Things_to_Try.md)**
- **[Proxmark5 <--> Flipper Zero Usage](./PM5-FLIPPER-USAGE.md)**
- **[Flash The Proxmark5 via Wi-Fi or BLE](./PM5-Wireless-Flashing.md)**
- **[Bluetooth and Wi-Fi Module Usage Document](./PM5-BWM-USAGE.md)**
- **[Proxmark5 ANT Controller](./PM5_Controllers/PM5_ANT_Controller_RM.md)**
- **[Proxmark5 Button Controller](./PM5_Controllers/PM5_Button_Controller_RM.md)**
- **[Proxmark5 RGB Controller](./PM5_Controllers/PM5_RGB_Controller_RM.md)**
- **[Proxmark5 Bluetooth and Wi-Fi Module Install](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/INSTALL.md)**
- **[Compile the FPGA Image From Source](./Compiling_the_FGPA.md)**
