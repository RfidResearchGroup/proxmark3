# Proxmark5 BWM — Battery, BLE & WiFi

The **Battery / Wireless Module (BWM)** adds a battery + charger and an ESP32 that
bridges the Proxmark5 to **BLE** and **WiFi**. Everything below is **PM5-only** and
is compiled in with the BWM platform extra.

## Contents

- [Build](#build)
- [1. Battery / BWM control](#1-battery--bwm-control)
- [2. BLE](#2-ble)
- [3. WiFi](#3-wifi)
- [4. Update BWM firmware](#4-update-bwm-firmware)
- [Notes](#notes)

---

## Build

Build the firmware with the BWM extra — this enables `WITH_BWM_FORWARD` (the
UART4 / `app_com` driver, battery telemetry, and BLE/WiFi forwarding):

```
make clean
make PLATFORM=PM5 PLATFORM_EXTRAS=BWM
make client        # or your usual client build
```

Or set it persistently in `Makefile.platform`:

```
PLATFORM=PM5
PLATFORM_EXTRAS=BWM
```

> [!NOTE]
> Without `PLATFORM_EXTRAS=BWM` the firmware builds a plain PM5 with **none** of the
> battery / BLE / WiFi commands below.

---

## 1. Battery / BWM control

These run over any active connection — USB, BLE, or WiFi.

### `hw status` — battery + charger telemetry

```
[usb] pm3 --> hw status
```

```
[#] Battery
[#]   Charge.............. 83 %  4.07 V  34.7 C  charge done
[#]   Capacity............ 392 / 473 mAh, health 94 %
[#] BWM
[#]   Firmware............ V10 on ESP32-C2, link 1.5 Mbps, BLE off
[#] Power
[#]   Power save.......... on, auto-off on USB unplug
[#]   Flipper............. not attached
```

The **Battery** section shows the **BQ27427** fuel gauge (state of charge, voltage,
temperature, charge state, remaining/full capacity, health) and, while discharging,
the draw and estimated runtime. An **AW32001** charger fault is shown only when present.
`hw dbg -3` adds the raw gauge values, the charger status and its charge profile
(input limit, charge current/voltage), the BWM chip and memory details, and the
power-save counters.

### `pm5 bwm setcap` — set fuel-gauge design capacity

Program the BQ27427 **Design Capacity** for the fitted cell, select its 4.2 V
chemistry profile (chem ID 1202, the gauge ships on the 4.35 V one) and set the
gauge Terminate Voltage (0 %) to 3300 mV, the firmware low-battery shutdown floor.
The firmware re-applies these at boot after a gauge reset, keeping a capacity set here.

| Argument      | Description                            |
| ------------- | -------------------------------------- |
| `--cap <mAh>` | Design capacity in mAh (default `500`) |

```
pm5 bwm setcap             # set design capacity to the default 500 mAh
pm5 bwm setcap --cap 500   # set design capacity to 500 mAh
```

> [!WARNING]
> Run this **once** after fitting or replacing the battery. Running it repeatedly
> triggers a gauge config-update and disrupts the Impedance Track learning cycle.

### `pm5 bwm charge` — enable/disable charging (one-shot)

Clears/sets the AW32001E charge-enable bit (`CEB`, `REG01[3]`).

| Sub-action | Description       |
| ---------- | ----------------- |
| `on`       | Enable charging   |
| `off`      | Disable charging  |

```
pm5 bwm charge --on     # enable charging
pm5 bwm charge --off    # disable charging
```

> [!NOTE]
> **One-shot:** the charger watchdog reverts this after ~160 s unless serviced, so
> charging may stop on its own. Use it to nudge a top-up.

### `pm5 bwm vchg` — set charge-voltage limit

Sets the AW32001E charge-voltage regulation target (`VBAT_REG`, `REG04[7:2]`).
Lowering it below 4.2 V reduces top-of-charge stress and extends cell life.

| Argument    | Description                                                  |
| ----------- | ----------------------------------------------------------- |
| `--mv <mV>` | Charge voltage in mV (default `4200`, clamped `3600`..`4200`) |

```
pm5 bwm vchg            # set the default 4200 mV target
pm5 bwm vchg --mv 4100  # set 4100 mV (-> 4.095 V)
```

The value snaps to the nearest 15 mV hardware step, and the command reports the
voltage actually applied (e.g. `4100` → `4.095 V`; `4110` would be the next step).

> [!NOTE]
> The firmware applies the `4200` mV default at **every boot**, the full charge of
> the fitted 3.7 V / 4.2 V cell. It is a runtime register write, but
> because the boot config disables the charger watchdog the value then holds until
> the next power cycle (which re-applies it), so you don't need to re-run it per
> charge.

### Auto power-off: `pm5 bwm unplug` and `pm5 bwm idle`

The PM5 powers itself off for two reasons, each with its own command. Button
power-on is unaffected. Both print the same status block.

#### `pm5 bwm unplug` — power-off when USB is pulled

USB was present and the cable is pulled: off at once, so a BWM-equipped PM5 doesn't
silently drain the battery. **Default `on`.**

| Option  | Description                                             |
| ------- | ------------------------------------------------------- |
| (none)  | Show the current state                                  |
| `--on`  | Power off when the USB cable is pulled (default)        |
| `--off` | Keep running; pulling USB only restarts the idle clock  |

#### `pm5 bwm idle` — power-off after idle on battery

On battery with no command, button press or BLE/WiFi client for the timeout: off.
**Default off.**

| Option          | Description                                   |
| --------------- | --------------------------------------------- |
| (none)          | Show the current state                        |
| `-t <sec>`      | Idle timeout on battery in seconds            |
| `--off`         | No idle power-off (default)                   |

```
pm5 bwm unplug --off    # move from USB to battery without powering off
pm5 bwm idle -t 300     # ... and still go off after 5 min idle
```

> [!NOTE]
> Both settings are stored on the BWM and reloaded at boot. Without a module the
> defaults hold: unplug on, idle off.

---

## 2. BLE

The BWM advertises as:

| Property  | Value                                          |
| --------- | ---------------------------------------------- |
| Name      | `Proxmark5`                                    |
| Address   | `58:2A:BD:34:F1:82` (LE Public, Espressif OUI) |
| Service   | `0xAE86` (16-bit)                              |
| Data char | `0xAE88` (`WRITE` / `WRITE_NO_RSP` / `NOTIFY`) |
| Security  | pairing off by default; when enabled with [`pm5 bwm ble`](#pm5-bwm-ble--ble-onoff-pairing-bonded-devices), an authenticated bond is required (see [2.1.1](#211-connecting-with-pairing-enabled)) |

> [!NOTE]
> `58:2A:BD:34:F1:82` is just an example — each module has its own address. Find
> yours with `btmgmt find`, or use the bridge's name-scan (`-n Proxmark5`), which
> avoids needing the address at all.

There are three ways to connect: a **native transport** (macOS and Linux), a **cross-platform
Python bridge** (Linux / macOS / Windows / WSL / iOS), and a **bridge app** on Android
([2.4](#24-android--termux--ble-bridge-app)).

### `pm5 bwm name` — get/set the BLE advertising name

Reads or changes the name the BWM advertises over BLE. With no argument it prints
the current name; `--set` changes it (1–31 characters).

| Argument        | Description                                          |
| --------------- | ---------------------------------------------------- |
| `--set <name>`  | New BLE name, 1–31 chars; omit to read current name  |

```
pm5 bwm name                # show the current BLE name
pm5 bwm name --set MyPM5    # set the BLE name to 'MyPM5'
```

The name is stored on the BWM in NVS, so it persists across power cycles. The BWM
applies the advertised name at BLE start-up, so setting a name reboots the BWM to
make it take effect — this briefly drops a BLE or WiFi connection, so reconnect
after a few seconds. Over USB the reboot is not noticeable, since the client stays
connected to the PM5 while only the BWM's ESP restarts.

> [!NOTE]
> If a device is connected over BLE when you change the name, the running
> advertisement can't change mid-connection; the new name shows up on the next
> scan after the reboot.

### `pm5 bwm ble` — BLE on/off, pairing, bonded devices

The module ships with BLE on and pairing **off**: anyone in range can connect and
run commands. `pm5 bwm ble status` shows the current settings (on/off, name,
address, pairing and passkey, bonded devices, TX power) and warns while access is open.

```
pm5 bwm ble status                    # show BLE settings
pm5 bwm ble pairing --on              # require pairing
pm5 bwm ble pairing --on -k 482913    # require pairing with this passkey
pm5 bwm ble pairing -k 482913         # change the passkey only
pm5 bwm ble pairing --off             # open access again
pm5 bwm ble forget --all              # remove all bonded devices (or -i <n>)
```

With pairing on, a client must pair once with the 6-digit passkey (LE Secure
Connections, MITM protection) and the data characteristic only works over the
encrypted link; bonded devices reconnect without the key until you forget them.
The factory passkey is `123456`, so set your own. The settings persist on the
module. Turning pairing on or off restarts the BLE stack, which drops a connected
client; reconnect (and pair) afterwards.

### 2.1 Native BLE transport

#### macOS

Build the client with Bluetooth support enabled (the default). On macOS 10.15
or later, `./pm3` checks USB first and also polls for BLE if Bluetooth access
has already been granted. Automatic BLE scans return as soon as a PM5 is
found or after 12 seconds, with a two-second pause before another scan.
For automatic and explicit BLE connections, the client tries up to three times
to connect and get a startup ping reply before running any commands.

`./pm3 --list` lists USB devices first, then PM5 BLE ports from a three-second
scan if Bluetooth access has been granted. `./pm3 -n <N>` selects one from that
list. Connect once by name as below to grant Bluetooth access.

To select a PM5 by name, run

```
./pm3 -p ble:Proxmark5
```

Use the configured BLE advertising name if you changed it with `pm5 bwm name`.
With BWM power saving on, the module switches to advertising about once a
second after 30 seconds without a connection. Discovery can take more than
one scan. If you know its CoreBluetooth UUID on this Mac, connect directly with
`./pm3 -p ble:<UUID>`. Run `pm5 bwm ble status` to read the module's BLE MAC
address.
If macOS asks for Bluetooth access, allow it for the app running the client.

#### Linux

Uses a raw L2CAP/ATT socket — no `bleak`, no `bluetoothd` daemon dependency.
Needs the Bluetooth dev headers at build time:

```
sudo apt install libbluetooth-dev
make client            # rebuild so HAVE_BLUEZ is picked up
```

Then connect by address:

```
./pm3 -p ble:58:2A:BD:34:F1:82
```

On success you'll see e.g. `BLE connected, MTU 512, char handle 0x0014`.

#### 2.1.1 Connecting with pairing enabled

With `pm5 bwm ble pairing` on, the BWM gates the SPP characteristic behind an
**authenticated** bond. An unauthenticated "Just Works" bond is not enough: the
subscription is answered with ATT `Insufficient Authentication (0x05)`. Use
passkey entry to create a bond the BWM accepts.

The client cannot do passkey entry itself — it speaks raw L2CAP and registers no SMP
agent — so the bond has to be created out of band, once, with an agent that can enter
a passkey. Read the passkey first, over USB:

```
pm5 bwm ble status
```

Then bond, using an agent capability that resolves to passkey entry against the
module's `DisplayOnly`:

```
bluetoothctl
[bluetoothctl]> agent KeyboardDisplay
[bluetoothctl]> default-agent
[bluetoothctl]> scan on
                ... wait for [NEW] Device <addr> <name>
[bluetoothctl]> scan off
[bluetoothctl]> pair <addr>
[agent] Enter passkey (number in 0-999999): <passkey>
[bluetoothctl]> disconnect <addr>
[bluetoothctl]> exit
```

```
./pm3 -p ble:<addr>
```

If the BWM rejects the initial subscription, the client asks the kernel to encrypt
the link with the stored bond and retries. A successful session reports
`BLE connected`. The bond persists on both sides, so later sessions connect
without pairing again.

> [!IMPORTANT]
> Use the **interactive** `bluetoothctl` shell as above. A one-shot
> `bluetoothctl pair <addr>` registers no agent — `client/main.c` skips
> `agent_register` in non-interactive mode — so nothing can enter the passkey and
> bluetoothd answers `org.bluez.Error.AuthenticationFailed`. The error names
> authentication, but the cause is the missing agent, and no passkey will fix it.

> [!IMPORTANT]
> Do **not** pair from the GNOME or KDE Bluetooth settings panel. Their agent's IO
> capability resolves to Just Works against the BWM's `DisplayOnly`, so they bond
> without ever asking for the passkey and then report success. That bond cannot reach
> the SPP characteristic, and it occupies the module's only bond slot. Clear it as
> under *Starting over* below, then bond as above.

> [!NOTE]
> `bluetoothd` has to stay running: the client relies on the kernel holding the LTK to
> encrypt the link, so this is the one case where the native transport is not fully
> daemon-independent.

> [!NOTE]
> Pairing leaves the device connected, and the kernel allows one L2CAP/ATT channel per
> peer, so `disconnect` before starting the client — otherwise the connect fails with
> `Device or resource busy`. A desktop Bluetooth panel may reconnect on its own; switch
> the device off there rather than removing it, which would drop the bond.

> [!NOTE]
> The BWM keeps a single bond (`CONFIG_BT_NIMBLE_MAX_BONDS=1`) and evicts round-robin,
> so pairing a phone replaces the laptop's bond, and pairing the laptop again
> replaces the phone's bond.

##### Starting over

A bond can become stale after pairing another host, or be unusable if it was
half-made or made with Just Works. Clear it on **both** sides before retrying. Over USB:

```
pm5 bwm ble forget --all
pm5 bwm ble status          # Bonded devices should read 0
```

and on the host, using the BWM's MAC address:

```
bluetoothctl remove <mac>
```

Then bond again as above. Leave the USB cable connected for power throughout — only
bluetoothd needs to release the link, not the board.

### 2.2 BLE bridge — cross-platform (`pm5_ble_bridge.py`)

Requires Python 3 and `bleak` (`python3 -m pip install -r client/requirements.txt`,
or just `pip install bleak`). It bridges the BWM's BLE SPP to a PTY or a TCP
socket that the pm3 client then opens.

> [!IMPORTANT]
> Run the bridge on the machine that has the **Bluetooth radio**.

Common options:

| Option                | Description                                       |
| --------------------- | ------------------------------------------------- |
| `-n, --name <name>`   | Advertised name to scan for (default `Proxmark5`) |
| `-a, --address <mac>` | Connect by address instead of scanning by name    |
| `--dump`              | Hexdump traffic both directions (debug)           |
| `-v, --verbose`       | Verbose logging                                   |

**a) PTY** (Linux/macOS) — simplest, one process:

```
python3 pm5_ble_bridge.py --pty        # default link /tmp/pm5-ble
./pm3 -p /tmp/pm5-ble
```

**b) TCP listener** — bridge listens, client connects in:

```
python3 pm5_ble_bridge.py --tcp 18888   # or HOST:PORT
./pm3 -p tcp:127.0.0.1:18888
```

**c) Outbound TCP** (`--connect`) — bridge dials **out** to a listener. Pairs with
the client's `--wait` mode ([2.3](#23-client-listen-mode--pm3----wait)) and crosses
the WSL2 NAT boundary:

```
python3 pm5_ble_bridge.py --connect 127.0.0.1:18888
```

**d) Relay only** (no BLE) — TCP listener ↔ PTY, for chaining:

```
python3 pm5_ble_bridge.py --relay --listen 18888 --pty
```

> [!NOTE]
> **Windows / WSL:** run the bridge on Windows (where the radio is) with `py`, and
> let only TCP cross into WSL.

### 2.3 Client listen mode — `pm3 … --wait`

With a `tcp:` port, `--wait` makes the client **bind / listen** and wait for an
incoming connection instead of dialing out. Start the client first, then point the
bridge at it with `--connect`. This removes the relay/PTY hop.

```
# window 1 — client listens (blocks until something connects)
./pm3 -p tcp:127.0.0.1:18888 --wait

# window 2 — bridge dials in (on the machine with the radio)
python3 pm5_ble_bridge.py --connect 127.0.0.1:18888
```

> [!NOTE]
> For a plain **serial** port, `--wait` keeps its original meaning: wait ~20 s for
> the device node to appear.

### 2.4 Android — Termux + BLE bridge app

Termux has no Bluetooth access, so a bridge app exposes the BWM's BLE characteristic
as a local TCP port that the client then opens — same idea as
[termux_notes.md](../../termux_notes.md), just BLE instead of classic Bluetooth.
Tested with the paid
[BT/USB/TCP Bridge](https://play.google.com/store/apps/details?id=masar.bluetoothbridge.pro)
app, which lets you pick the GATT characteristic; the free version works too but is
limited to 10 minutes per session (the limit resets after quitting the app).

1. Build the client in Termux (see [termux_notes.md](../../termux_notes.md)).
2. In the bridge app:

| Setting          | Value                                                             |
| ---------------- | ----------------------------------------------------------------- |
| Device A         | Start TCP server, use client default port:`18888`                 |
| Device B         | Connect to BLE device → `Proxmark5`                               |
| Characteristic   | the last one: service `0000ae86-…`, characteristic `0000ae88-…`, for RX+TX |

1. In Termux, connect over the local port:

```
./client/proxmark3 tcp:localhost:18888
```
Or, as we're using the default port, just
```
./client/proxmark3 tcp:localhost
```

With pairing off, no bonding is needed. With
[`pm5 bwm ble pairing --on`](#pm5-bwm-ble--ble-onoff-pairing-bonded-devices),
bond the app with the passkey first. The same app also does classic Bluetooth,
so one setup covers a Blueshark-equipped Proxmark3 too.

> [!NOTE]
> If you would rather not use a bridge app, put the phone in hotspot mode and use
> WiFi instead ([3](#3-wifi-sta--tcp-server)): the client then connects straight to
> the BWM's TCP server, with no app in between.

---

## 3. WiFi (STA + TCP server)

`pm5 bwm wifi on` joins your WiFi network as a **station** and starts a **TCP server** on
the BWM. You then connect the client over plain TCP. Run `pm5 bwm wifi on` over an
existing link (USB, or an existing BLE connection). Use `pm5 bwm wifi status` to check an
existing connection without touching the config.

### 3.1 Bring up WiFi

```
pm5 bwm wifi on --ssid <ssid> [--pwd <password>] [--port <n>] [--hostname <name>] [--udp]
```

| Argument            | Description                              |
| ------------------- | ---------------------------------------- |
| `--ssid <ssid>`     | WiFi network to join **(required)**      |
| `--pwd <password>`  | WiFi password (omit for an open network) |
| `--port <dec>`      | TCP / UDP server listen port (default `18888`) |
| `--hostname <name>` | DHCP hostname (default `Proxmark5`)      |
| `--udp`             | UDP server instead of TCP, for a `udp:` connection |

`pm5 bwm wifi status`, `pm5 bwm wifi off` and `pm5 bwm wifi sleep` are separate
subcommands (see 3.3, 3.4 and 3.5).

```
pm5 bwm wifi on --ssid Home --pwd secret
pm5 bwm wifi on --ssid Home --pwd secret --port 9000 --hostname pm5-lab
pm5 bwm wifi on --ssid OpenGuestWiFi                       # open network
pm5 bwm wifi on --ssid Home --pwd secret --udp             # UDP server
```

The join can take ~15 s. On success it prints the assigned IP and the connect
strings:

```
[+] BWM on WiFi at 192.168.1.77
[?] Connect with: pm3 -p tcp:192.168.1.77:18888
[?] Or by name (router-dependent): pm3 -p tcp:pm5-lab:18888
```

> [!IMPORTANT]
> Provision WiFi over **USB**. The BLE link is unencrypted unless you have bonded as
> in [2.1.1](#211-connecting-with-pairing-enabled), so `--pwd` sent over an unpaired
> BLE connection puts your WiFi password on the air in the clear. The TCP server
> itself has no authentication either, so prefer a network you are happy to expose it on.

### 3.2 Connect over WiFi

```
./pm3 -p tcp:192.168.1.77:18888
```
Or, as we're using the default port, just
```
./pm3 -p tcp:192.168.1.77
```
With `--udp`, connect with `udp:` instead, e.g. `./pm3 -p udp:192.168.1.77:18888`.
UDP has no retransmission, so prefer TCP unless you need UDP.

> [!NOTE]
> Connecting **by hostname** works only if your router registers DHCP client names
> in its local DNS (some need a suffix like `<name>.lan` or `<name>.home`; some
> don't do it at all). BWM firmware with mDNS also answers `<name>.local`, e.g.
> `./pm3 -p tcp:pm5-lab.local:18888`; this needs an mDNS-capable resolver on the host
> (Avahi/nss-mdns or systemd-resolved on Linux; built in on macOS and Windows 10+).

### 3.3 Check WiFi status — `pm5 bwm wifi status`

Queries the BWM's current connection state, IP and modem sleep type **without** reconnecting or
changing the WiFi config. Handy to confirm a join actually completed — the
bring-up occasionally reports failure if the DHCP lease lands late, even though
the STA connected a moment later.

```
pm5 bwm wifi status
```

```
[+] BWM WiFi connected, IP 192.168.1.77
[?] Connect with: pm3 -p tcp:192.168.1.77:<port>
```

> [!NOTE]
> "Connected" here means the STA has a DHCP lease (a usable IP). If it reports
> not connected right after a bring-up, wait a few seconds and re-check — the
> lease may still be in flight.

### 3.4 Stop WiFi — `pm5 bwm wifi off`

Tears down the WiFi station and TCP server and returns the BWM to **BLE-only**.
Persisted, and the default state. Run it over an existing link (USB or BLE).

```
pm5 bwm wifi off
```

> [!NOTE]
> If you issue `pm5 bwm wifi off` over the **WiFi** connection itself, that connection
> drops as the TCP server goes away — reconnect over USB or BLE afterwards.

### 3.5 Modem sleep — `pm5 bwm wifi sleep`

Shows or sets how deep the WiFi modem sleeps while WiFi is up. Stored on the BWM,
and independent of `pm5 bwm powersave`.

```
pm5 bwm wifi sleep           # show the current type
pm5 bwm wifi sleep -m none   # modem always on while WiFi is up
pm5 bwm wifi sleep -m min    # ESP-IDF default, sleeps between DTIM beacons
pm5 bwm wifi sleep -m max    # sleeps for the whole listen interval
```

---

## 4. Update BWM firmware — `pm5 bwm upgrade`

Reflashes the BWM (ESP32-C2) firmware **over the existing BWM link** — no 5-pin
header, no soldering, no `esptool`. Run it over whatever link you already have
(USB or BLE). It updates a BWM that still responds; it **cannot** recover a fully
bricked one — that still needs the production 5-pin header + `esptool`, see
[4.1](#41-recover-a-bricked-bwm--5-pin-header--esptool).

```
pm5 bwm upgrade -f <bwm_esp32.bin> [--delay <ms>]
```

| Argument       | Description                                                   |
| -------------- | ------------------------------------------------------------- |
| `-f`, `--file` | ESP32-C2 firmware image `.bin` **(required)**                 |
| `--delay <ms>` | Per-chunk delay pacing the slow AT32-ESP UART (default `0`)  |

The image needs its `<name>.sha512.txt` (`sha512sum` format) next to it, as
`client/resources/proxmark5_ble_wifi_module.sha512.txt` ships with the bundled image.
A missing or mismatching hash refuses the upgrade. For your own build, create it with
`sha512sum proxmark5_ble_wifi_module.bin > proxmark5_ble_wifi_module.sha512.txt`.

The client refuses to flash anything that is not an ESP32-C2 app image (it checks
the ESP image magic `0xE9` and `chip_id 0x000C`), so a wrong-chip image can't
brick the module.

The client prints the running version before uploading the image. After the BWM
finalizes the upload, the client requests a PM5 reset. The PM5 reboots the BWM
into the new image and resyncs the UART. Reconnect and run `hw status` to check
the running BWM version.

> [!NOTE]
> There is **no resume**: a chunk dropped mid-transfer restarts the whole upload,
> and the client retries automatically (up to 6 attempts). If uploads keep failing
> on the slow link, raise the pacing, e.g. `--delay 40`.

> [!NOTE]
> If the final reply is missing or times out, the command reports that the
> result is unknown. The BWM may already have finalized the upload. Check the
> running version after reconnecting before trying the upgrade again.

### 4.1 Recover a bricked BWM — 5-pin header + `esptool`

When the BWM no longer boots or answers, `pm5 bwm upgrade` can't reach it. Write the
full flash image instead, with a 3.3 V USB-UART adapter on the BWM's 5-pin header
(BOOT/RXD/TXD/3V3/GND) and the module held in download mode, see
[BWM-ESP-BUILDING.md](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/blob/master/BWM-ESP-BUILDING.md).

1. Download `proxmark5_bwm_allinone.bin` from the
   [BWM releases](https://github.com/RfidResearchGroup/Proxmark5_BWM_esp32/releases),
   the same version as the bundled `proxmark5_ble_wifi_module.bin`.
2. Write it at offset 0:
   ```
   esptool.py --chip esp32c2 -p <port> write_flash 0x0 proxmark5_bwm_allinone.bin
   ```

It holds the ESP bootloader, the partition table and the app, so it rebuilds the
module from scratch. It also erases the BWM settings (WiFi, BLE name, pairing and
bonded devices); set them up again afterwards.

> [!NOTE]
> `proxmark5_ble_wifi_module.bin` is the app alone, for `pm5 bwm upgrade` (it refuses
> the all-in-one image). `proxmark5_bwm_allinone.bin` is only for the header.

---

## Notes

- Bulk transfers over BLE/WiFi (`lf read`, `mem dump`, trace download) are paced by
  the BWM flow control so they don't drop — expect them to be **slower than USB**.
- COTAG / large realtime LF reads use a separate streaming
  path and are **not** covered by this flow control.
- All BWM commands are **PM5-only** and require the firmware built with
  `PLATFORM_EXTRAS=BWM`.
