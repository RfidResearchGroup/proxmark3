## Specific commands for the Proxmark5

DO NOT USE THEM UNLESS YOU FULLY UNDERSTAND THE IMPACT OF THE COMMANDS.

* `pm5 fpga upgrade`: to upload the FPGA firmware by hand, `./pm3-flash-fullimage` already does it. `-s` loads it into SRAM only, for testing
* `pm5 fpga pwrpwm`: to adjust the antenna's drive voltage TODO: acceptable ranges?
* `pm5 ant -m --set <8bit data>` command can be used to modify the frequency and Q value. Note: High Q is only allowed at 125kHz/134kHz to prevent excessive resonant voltage from damaging the device.
  > 8bit map: 125 134 250 375 500 HFLED LFLED Q (lsb)
* `pm5 qc`: factory quality check command, will activate the RBG, the buzzer and the antenna LEDs. Press the button to report success. Use `-t/--timeout <s>` to change how long the test sequence runs before it fails (default 20 seconds).
* `pm5 factory`: read/write the factory data (originality signature etc)

