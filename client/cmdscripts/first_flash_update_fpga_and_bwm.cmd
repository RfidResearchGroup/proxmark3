#!/usr/bin/env -S pm3 -s
pm5 fpga upgrade -f fpga_pm5.bin
hf 14a read --drop

pm5 bwm setcap --cap 500
pm5 bwm upgrade -f proxmark5_ble_wifi_module.bin

