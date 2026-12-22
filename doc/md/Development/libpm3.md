# libpm3 and the SWIG bindings
<a id="Top"></a>

# Table of Contents
- [libpm3 and the SWIG bindings](#libpm3-and-the-swig-bindings)
- [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Building](#building)
  - [C API](#c-api)
  - [Python](#python)
  - [Lua](#lua)
  - [Streaming output](#streaming-output)
  - [Regenerating the wrappers](#regenerating-the-wrappers)


## Overview
^[Top](#top)

The client can be driven from code through a small API, `client/include/pm3.h`.
SWIG wrappers expose the same API to Python and Lua.

They are used in two ways:

* embedded: a Python or Lua script run by the client (`script run foo.py`) imports `pm3` and talks to the device the client already has open.
* library: `libpm3rrg_rdv4.so`, built from `client/experimental_lib`, is loaded by a C program, Python or Lua without the client.

Working examples are in `client/experimental_lib/example_c`, `example_py` and `example_lua`.


## Building
^[Top](#top)

The embedded bindings are part of the normal client build, Makefile or CMake, when the wrappers `client/src/pm3_pywrap.c` / `pm3_luawrap.c` are present (they are committed) and Python is found.

The library is CMake only:

```sh
cmake -S client/experimental_lib -B client/experimental_lib/build
cmake --build client/experimental_lib/build -j
```

Python needs `client/pyscripts/pm3.py` on its path and the library named `_pm3.so` next to it; Lua needs the library named `pm3.so` in its `LUA_CPATH`.
The `01link_lib.sh` scripts in `example_py` and `example_lua` make those links.


## C API
^[Top](#top)

| Function | Remarks |
|---|---|
| `pm3_open(port)` | `"/dev/ttyACM0"`, `"tcp:192.168.1.77:18888"`, ... Returns NULL on failure. With NULL, starts offline and never fails |
| `pm3_console(dev, cmd, capture, quiet)` | runs a client command. `capture`: keep the output for `pm3_grabbed_output_get()`. `quiet`: don't print it |
| `pm3_console_stream(dev, cmd, cb, ctx, quiet)` | runs a client command, output to `cb` while it is printed. See [Streaming output](#streaming-output) |
| `pm3_grabbed_output_get(dev)` | output captured since the last call, then empties it |
| `pm3_name_get(dev)` | port name |
| `pm3_get_current_dev()` | the device the client has open, for embedded use |
| `pm3_flash(port, images, nimages, unlock_bootloader, force)` | flashes firmware images |
| `pm3_close(dev)` | |

Commands return the client's `PM3_*` status codes, `PM3_SUCCESS` (0) when fine.
Captured and streamed output has no ANSI colour codes and shows emoji as alt text.

```c
pm3 *p = pm3_open("/dev/ttyACM0");
pm3_console(p, "hw status", true, true);
printf("%s", pm3_grabbed_output_get(p));
pm3_close(p);
```


## Python
^[Top](#top)

```python
import pm3
p = pm3.pm3("/dev/ttyACM0")   # pm3.pm3() in a script run by the client, pm3.pm3(None) offline

p.console("hw version")                                 # capture=True, quiet=True by default
print(p.grabbed_output)
p.console("rem hello", capture=False, quiet=False)      # print only
p.console_stream("hw tune", lambda s: print(s, end=''))
print(p.name)
```

`pm3.pm3(...)` raises `OSError` when no device can be opened.


## Lua
^[Top](#top)

```lua
local pm3 = require("pm3")
local p = pm3.pm3("/dev/ttyACM0")

p:console("hw version")
print(p.grabbed_output)
p:console("rem hello", false, false)
p:console_stream("hw tune", function(s) io.write(s) end)
print(p.name)
```


## Streaming output
^[Top](#top)

`pm3_console_stream()` / `console_stream()` hand output to a callback as it is printed, for long commands such as sniffing or `hw tune`.

* each call gets text as `pm3_console()` would capture it: usually one line ending in `\n`.
* progress updates (the client's spinner lines) start with `\r` and have no `\n`, so writing them to a terminal redraws the line.
* `quiet` defaults to true; with false the output also goes to the terminal.
* device debug messages are printed by the comms thread, so the callback may run on that thread. It runs under the client's print lock: it must not call any `pm3_*` function.
* in Python the GIL is released for the command and taken for each callback. An exception in the callback is reported and the command goes on.
* in Lua an error in the callback is printed to stderr and the command goes on.
* a `console(capture=True)` nested in a streamed command still captures; its output doesn't go to the callback.


## Regenerating the wrappers
^[Top](#top)

The wrappers are generated from `client/src/pm3.i` with SWIG 4.2.1 and committed, so building doesn't need SWIG.
After changing `pm3.i`:

```sh
make -C client src/pm3_luawrap.c src/pm3_pywrap.c
```

then copy any change in the generated `client/src/pm3.py` into `client/pyscripts/pm3.py` (which keeps a few extra lines at the end) and delete the generated one.
`make style` formats the wrappers like the rest of the code.
