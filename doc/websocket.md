# WebSocket support
<a id="top"></a>

The client speaks WebSocket in two places:

- **`-p ws://`**: a port, like `tcp:` and `udp:`. The client reaches the device through any WebSocket server that passes the PM3 byte stream in binary frames.
- **`ws` command**: the client serves itself to a web browser. A page runs client commands and shows their output as it is printed.

The two are independent and work with any Proxmark3 or Proxmark5. You can use either one, or both at once.

# Table of Contents
- [WebSocket support](#websocket-support)
- [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Connect to a device over WebSocket](#connect-to-a-device-over-websocket)
    - [What you need](#what-you-need)
    - [Connect](#connect)
    - [Port syntax](#port-syntax)
    - [Errors](#errors)
  - [Use the client from a web browser](#use-the-client-from-a-web-browser)
    - [Start it](#start-it)
    - [Use the page](#use-the-page)
    - [Options](#options)
    - [Security](#security)
    - [Limits](#limits)
  - [Design](#design)
    - [The ws:// port](#the-ws-port)
    - [The ws console](#the-ws-console)
  - [Protocol reference](#protocol-reference)
    - [Console endpoints](#console-endpoints)
    - [Console messages](#console-messages)
    - [Close codes](#close-codes)
  - [Write your own console client](#write-your-own-console-client)
  - [Source files](#source-files)


## Overview
^[Top](#top)

```
 browser page                       pm3 client                          device side
 ------------                       ----------                          -----------
 http://127.0.0.1:8080/  <--ws-->   `ws` console   ...   -p ws://...  <--ws-->  WebSocket server  -->  device
                                    (commands in,        (PM3 frames in
                                     text out)            binary frames)
```

- The `ws://` port carries the same PM3 frames as USB or `tcp:`. To the rest of the client it is one more way to reach a device.
- The `ws` console carries command lines and printed text. Any device port works behind it: USB, `tcp:`, `ws://`, or none at all.


## Connect to a device over WebSocket
^[Top](#top)

### What you need
^[Top](#top)

A WebSocket server in front of the device. It must pass the bytes of each binary frame to the device unchanged, and send the device's bytes back in binary frames. Frame boundaries don't matter: the client treats the link as a byte stream, as it does `tcp:`.

For example, [websockify](https://github.com/novnc/websockify) (`pip install websockify`) puts a WebSocket in front of any TCP endpoint that the client could also reach with `tcp:`, such as a PM5's WiFi TCP server:

```
websockify 8081 192.168.1.50:18888
```

websockify accepts any path.

### Connect
^[Top](#top)

```
./pm3 -p ws://<server>:8081
```

The client prints `Communicating with PM3 over USB-CDC over WebSocket`. From then on, every command works as it does over USB. The prompt shows `tcp`, because the link runs over a TCP socket.

### Port syntax
^[Top](#top)

```
ws://<host>[:<port>][/<path>]
```

| Part | Default | Example |
|---|---|---|
| host | (required) | `192.168.1.50`, `myhost.local`, `[fe80::1]` |
| port | `80` | `ws://192.168.1.50:8081` |
| path | `/` | `ws://192.168.1.50:8081/mypath` |

A `.local` name works where your system resolves mDNS names.

### Errors
^[Top](#top)

| Message | Cause |
|---|---|
| `Could not connect` | Nothing listens there: wrong address or port, or the server is not running |
| `WebSocket upgrade refused: HTTP/1.1 404 Not Found` | The server doesn't serve that path |
| `no WebSocket upgrade from the server` | The server didn't answer the upgrade within 5 s, or isn't a WebSocket server |
| `WebSocket upgrade with a wrong accept key` | The server answered the upgrade wrongly |
| `Communicating with Proxmark3 device failed` | The server closed the link, or no device answers behind it |


## Use the client from a web browser
^[Top](#top)

### Start it
^[Top](#top)

Run `ws` at the client prompt, or start the client with it:

```
./pm3 -c ws
```

The client prints a URL with a one-time token:

```
[+] Open http://127.0.0.1:8080/#t=9f2c...e41a
[=] Press <Enter> here, or the page's Stop button, to stop
```

Open that URL in a browser on the same computer.

### Use the page
^[Top](#top)

- Type a command and press Enter. Output appears as the client prints it, in the client's colours. Progress lines, such as those of `hw tune`, update in place.
- Up and down arrows recall earlier commands.
- **Break** stops a command that waits for a keypress, for example `lf em 410x reader -@` or a simulation. It acts like pressing `<Enter>` in the terminal.
- **Stop server** ends `ws`. The client then returns to its normal prompt.

While `ws` runs, the terminal shows each command the page runs but not its output (see `--echo`). Output still goes to the session log as usual.

### Options
^[Top](#top)

| Option | Default | Meaning |
|---|---|---|
| `--port <n>` | `8080` | Port to listen on |
| `--host <ip>` | `127.0.0.1` | Address to listen on |
| `--echo` | off | Also print command output in the terminal |

### Security
^[Top](#top)

The page can run any client command, so the server only lets in the page it served:

- **Local only.** By default it listens on 127.0.0.1, so other computers can't reach it. With any other `--host`, the client prints a warning: anyone who has the token can then run commands, over plain HTTP.
- **Token.** Each start draws a random 128-bit token, which the WebSocket upgrade must present. The token sits in the URL fragment (`#t=`), so the browser does not send it when it loads the page. It is only sent with the WebSocket request.
- **Origin check.** A browser always sends the page's origin. Only `http://127.0.0.1:<port>`, `http://localhost:<port>` and `http://<host>:<port>` are accepted, so a page from another site can't connect, even from the same browser. Programs that send no `Origin` header still need the token.
- **One browser at a time.** A second one gets `409 Conflict`.
- **No client exit.** The page can't run `quit`, `exit`, `q` or `ws`. They come back as blocked.

### Limits
^[Top](#top)

- One command at a time. A command sent while another runs is answered with `busy` and is not queued.
- Break only stops commands that check the keyboard. Others run to the end.
- While `ws` runs, you can't type commands in the terminal.
- No TLS: use it on the local computer, or through an SSH tunnel.


## Design
^[Top](#top)

### The ws:// port
^[Top](#top)

`uart_open()` treats `ws://` like `tcp:`. It looks up the host, connects a TCP socket and sets `TCP_NODELAY`. Then it hands the socket to `ws_link_open()` in `uart_ws.c`, which:

1. sends the HTTP upgrade request (RFC 6455) and checks `Sec-WebSocket-Accept`;
2. returns a link that the receive and send paths use from then on.

The PM3 frame stream is a byte stream. WebSocket frame boundaries carry no meaning:

- **Send.** `ws_link_send()` cuts the bytes into masked binary frames of at most 4096 bytes.
- **Receive.** `ws_link_read()` decodes frames as a stream. It copies payload bytes out as they arrive and never holds a whole frame, so frames of any size work. Continuation frames are data. Pings are answered with pongs. A close frame ends the link, and its code is reported.

`uart_posix.c` and `uart_win32.c` call the link where they serve the UDP buffer: decoded bytes first, then `select()` on the socket, then `ws_link_fill()` when it is readable. Everything the TCP path has keeps working:

- `uart_wakeup()` interrupts the wait when a command is queued;
- a closed socket is detected as a lost link;
- receive timeouts are the same as for `tcp:` (500 ms, or 40 ms to localhost).

`ws://` counts as a wireless port, like `tcp:`, for the port wait and the flasher. Flashing over `ws://` has not been tried yet.

### The ws console
^[Top](#top)

`ws` runs a single-threaded `select()` loop on the client's main thread. It owns the listening socket and the one browser connection.

- **Commands** arrive as JSON text messages. Each runs with `CommandReceived()`, exactly as if typed at the prompt, so every client command works.
- **Output** comes from a print hook in `ui.c` (`SetPrintHook()`). `PrintAndLogEx()` calls it for every line under the print lock, before ANSI codes are stripped. The hook turns emoji aliases into emoji, as the terminal does, and sends the text as one binary frame. It catches everything printed, including help tables and progress lines.
- **Break** uses a keyboard hook in `util.c` (`kbd_set_hook()`). Commands poll `kbd_enter_pressed()`, which now also asks the hook. The hook reads the socket and reports a pending break.
- **Local printing** is turned off for the command's duration (`g_printAndLog`) unless `--echo` is given. The session log still gets everything.

The page is `client/resources/ws_console.html`, a single file with no dependencies. The client loads it from its resources folder, like other resource files, and serves it at `/`.


## Protocol reference
^[Top](#top)

### Console endpoints
^[Top](#top)

| Request | Answer |
|---|---|
| `GET /` | The console page |
| `GET /ws?t=<token>` with WebSocket upgrade | `101`, then `{"type":"hello"}` |
| wrong or missing token, foreign `Origin` | `403 Forbidden` |
| a second browser while one is connected | `409 Conflict` |
| anything else | `404 Not Found` |

### Console messages
^[Top](#top)

Page to client, JSON in text frames:

| Message | Effect |
|---|---|
| `{"cmd": "<command line>"}` | Runs the command, or answers `busy` if one is running |
| `{"type": "break"}` | Breaks the running command |
| `{"type": "stop"}` | Ends `ws` |

Client to page, JSON in text frames:

| Message | Meaning |
|---|---|
| `{"type":"hello"}` | Connected |
| `{"type":"busy"}` | A command is running. The new one was not run |
| `{"type":"done","ret":<n>,"ms":<n>}` | The command finished: its return code (0 is success) and run time |
| `{"type":"done","ret":-1,"ms":0,"blocked":true}` | The command is not allowed over `ws` |
| `{"type":"bye"}` | `ws` is stopping |

Client to page, output in binary frames:

| Byte | Content |
|---|---|
| 0 | Flags: `0x01` the line ends here, `0x02` the line replaces the current one (in-place progress) |
| 1.. | Printed text, UTF-8, with ANSI colour codes |

Text frames from the page are limited to 64 KB per message.

### Close codes
^[Top](#top)

| Code | Sent by | Meaning |
|---|---|---|
| 1000 | either | Normal close: Stop server, or `quit` on a `ws://` link |
| 1001 | console | `ws` stopped with `<Enter>` in the terminal |
| 1002 | either | Protocol error, e.g. an unmasked client frame |
| 1003 | console | The page sent a binary frame |
| 1009 | console | Message too large |


## Write your own console client
^[Top](#top)

Anything that speaks WebSocket can drive the console. This Python example runs one command and prints its output. It needs `pip install websockets`.

```python
#!/usr/bin/env python3
# usage: ws_run.py "<URL printed by ws>" "<command>"
import asyncio, json, sys
import websockets

async def run(page_url, cmd):
    host = page_url.split("//")[1].split("/")[0]
    token = page_url.split("#t=")[1]
    async with websockets.connect(f"ws://{host}/ws?t={token}") as ws:
        await ws.recv()                                  # {"type":"hello"}
        await ws.send(json.dumps({"cmd": cmd}))
        async for m in ws:
            if isinstance(m, bytes):                     # flags byte, then text
                end = "\n" if m[0] & 0x01 else ""
                start = "\r" if m[0] & 0x02 else ""
                print(start + m[1:].decode(errors="replace"), end=end, flush=True)
            else:
                msg = json.loads(m)
                if msg["type"] in ("done", "busy"):
                    return msg.get("ret", -1)

sys.exit(asyncio.run(run(sys.argv[1], sys.argv[2])) != 0)
```

```
python3 ws_run.py "http://127.0.0.1:8080/#t=9f2c...e41a" "hw version"
```


## Source files
^[Top](#top)

| File | Role |
|---|---|
| `client/src/uart/uart_ws.c` | `ws://` port: upgrade, frames |
| `client/src/uart/uart_posix.c`, `uart_win32.c` | Open the socket, call the link |
| `client/src/cmdws.c` | `ws` console server |
| `client/resources/ws_console.html` | Console page |
| `client/src/ui.c` (`SetPrintHook`), `client/src/util.c` (`kbd_set_hook`) | Output and break hooks |
| `client/pyscripts/ws_console.py` | Earlier Python prototype of the console (`script run ws_console`). It shows output only when a command ends and has no break |
