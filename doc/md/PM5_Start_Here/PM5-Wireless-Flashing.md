## Update over WiFi or BLE

* The First Full Flashing MUST be completed over USB.

Once the BWM is installed and running, later updates don't need the USB cable.

Example wireless fullimage flash commands below: Run `./pm3-flash-fullimage -h` for more detailed help on this process.

```
./pm3-flash-fullimage -p tcp:192.168.0.10:18888
./pm3-flash-fullimage -p udp:192.168.0.10:18888
./pm3-flash-fullimage -p ble:<Bluetooth Hardware Address>
```

* These commands (only use one of them)  flashes the fullimage, reconnects, then upgrades the FPGA and the BWM, the same as over USB. `--no-fpga` and `--no-bwm` work here.
* `tcp:` / `udp:` needs WiFi to be turned on first (`pm5 bwm wifi on`), see the [BWM Usage Document](./PM5-BWM-USAGE.md) for this and for `ble:` ports.
* Timing of the command completion varies from computer to computer and location to location based on a variety of things.  If you notice it taking longer than 3 minutes, please file a github issue.
* Remember to keep the PM5 charged (and if Bluetooth in range.)
* Recovery: If a wireless flash fails, You can finish it over USB with `./pm3-flash-fullimage`.

