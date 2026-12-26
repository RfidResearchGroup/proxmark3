<a id="Top"></a>

# HarmonyOS Installation Instructions

# Table of Contents
- [HarmonyOS Installation Instructions](#harmonyos-installation-instructions)
- [Important information](#important-information)
- [Table of Contents](#table-of-contents)
- [Install the required dependencies](#install-the-required-dependencies)
- [Clone the repository](#clone-the-repository)
- [Compile and use the project](#compile-and-use-the-project)
  - [Compile client](#compile-client)
  - [Compile firmware](#compile-firmware)
- [Connect device](#connect-device)
  - [With a second device](#with-a-second-device)
  - [Using the android container](#using-the-android-container)
  - [Using native programs](#using-native-programs)
  - [Directly](#directly)

# Important information
^[Top](#top)

Due to the limitations imposed by HarmonyOS, SELinux (?!), HMDFS and lack of developers able to troubleshoot any potentially present bugs with devices running HMOS, these setups are **not** officially supported.
Do not open issues regarding any compilation or runtime errors when using the proxmark client on HarmonyOS 7.

Before setting up the client, make sure to update your system to the latest version. Currently, the latest release (7.0.0.130 SP16) shows extremely good results.
Make sure to also update your system parameters to version AP.GENC.10.10.26.206.

# Install the required dependencies
^[Top](#top)

Since HarmonyOS does not have a proper package manager, dependencies have to be manually compiled.

### 1. Set up higet 

Use the command as provided in HiShell: `curl -fsSL https://ohpcd.atomgit.com/api/higet/setup | sh`

Afterwards, run `higet` and install brew, git. Make sure to uncheck node from runtimes to save network and disk space, as it is not needed but checked by default.

Install basic compiler tools:

```sh
brew install make llvm lld ohos-sdk-native
```

### 2. Build the dependencies

Use the following repositories to set up libbz2, liblz4, readline.

* bz2 - https://github.com/libarchive/bzip2
* lz4 - https://github.com/lz4/lz4
* readline - https://ftp.gnu.org/gnu/readline/ (download readline 8.2's tar.gz, 8.3 has a regression that breaks typing)
* ncurses - https://github.com/mirror/ncurses

Before running the commands below make sure you are in the root directory of the tool you are about to compile.

#### 2.1. Compile bz2

```sh
mkdir build && cd build
cmake .. -DENABLE_STATIC_LIB=on
make -j
```

#### 2.2. Compile lz4

```sh
make -j CC=clang
```

#### 2.3. Compile ncurses and readline

**WARNING:** you must do the build in /tmp, otherwise HMDFS and SELinux will cause `configure` to fail.

```sh
TMPDIR=/tmp ./configure CC=clang --build=aarch64-unknown-linux-musl
make -j
```

Copy the files `libbz2_static.a`, `liblz4.a`, `libncurses.a`, `libreadline.a` to client/deps/ after you [clone the repository](#clone-the-repository).

# Clone the repository
^[Top](#top)

```sh
git clone https://github.com/RfidResearchGroup/proxmark3.git
cd proxmark3
```

# Compile and use the project
^[Top](#top)

## Compile client

You need to manually link the libraries that were previously built and redirect the compiler binary to clang.

Due to an unexplained bug in the compiler's behavior, you must also pass warning bypass flags.
Edit `client/Makefile` to include the following line:

`MYCFLAGS += -Wno-error=unused-but-set-global -Wno-error=strict-prototypes`

Afterwards, run

```sh
make -j client CC=clang CXX=clang++ LDLIBS="$LDLIBS ./deps/libbz2_static.a ./deps/liblz4.a ./deps/libreadline.a ./deps/libncurses.a" SKIPREVENGTEST=1
```

## Compile firmware

As running the ARM cross-compiler is not possible on HarmonyOS directly, you will need to use openEuler.
Make sure to install the Integrated Engine for Developers from AppGallery if it's not preinstalled.

Set up the ARM cross-compiler as described on their [site](https://learn.arm.com/install-guides/gcc/arm-gnu/) as well as other dependencies with `sudo dnf install git make`.
Afterwards, run

```sh
make -j armsrc/clean bootrom recovery
```

which will produce the firmware in `armsrc/obj/`, which can be flashed with the client binary as follows (in this example, PM5 firmware only):

```sh
client/proxmark3 -p udp:192.168.43.4:1111 --flash --image armsrc/obj/fullimage.elf --no-fpga --no-bwm --force
```

# Connect device
^[Top](#top)

## With a second device

The most stable way to connect your proxmark to a client on HarmonyOS is by using an android device that can run a serial-network translator as described [here](/doc/termux_notes.md#tcpudp-bridge-method).
Connect the proxmark to your 2nd device, and connect that device to a WLAN hotspot provided by the host, or the same network as the host (provided that it does not have LAN access restrictions).

## Using the android container

The host can also work as the android device by using the built-in android container, however this tends to cause unexplained issues during communication. Using TCP is recommended (for no good reason).
Install a serial translator of your choice using DroiTong and then connect the client to it. The IP address can be found with `ifconfig` and is usually the 2nd device in the network range of device `ancowlan0`/`ancowlan1`.

**WARNING:** Builds of HarmonyOS 7 before 7.0.0.130 cannot access USB devices from Android. HarmonyOS 6 devices and updated HarmonyOS 7 devices can.
**WARNING:** For whatever reason the `ancowlan0` device **cannot** be accessed by the HarmonyOS system. `ancowlan1` however can be. What changes the network device is currently unknown.

## Using native programs

This assumes using an ArkTS-based application to use serial + TCP APIs provided by HarmonyOS itself. At present, no such app exists on AppGallery, nor for manual compilation.
At present using these apps seems to cause severe packet loss.

## Directly

Not possible. Attempting to connect to `/dev/ttyACM0` causes an error that cannot be bypassed with `sudo`:
```
[!] ERROR: serial port /dev/ttyACM0 is claimed by another process
```

Unless Huawei removes the limits, this will not work.
