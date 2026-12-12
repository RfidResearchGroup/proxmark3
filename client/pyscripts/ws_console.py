#!/usr/bin/env python3
"""
Prototype: drive this pm3 client from a web browser over a WebSocket.

    script run ws_console [--port 8080] [--host 127.0.0.1] [--echo]

Serves a console page at http://127.0.0.1:<port>/#t=<token> and runs every
command line the page sends, returning the captured output. The URL with the
token is printed at start. One browser at a time, one command at a time.

Anyone with the page can run any client command, scripts included, so the
WebSocket needs the token, accepts only the page's own origin, and the server
listens on 127.0.0.1 unless --host says otherwise.

Stop it with <Enter> in the pm3 client or the page's "Stop server" button;
Ctrl-C ends the whole client.
Python standard library only.

Prototype limits: output arrives when a command ends, a running command can't
be stopped from the page, and command tables (`help`, `hf help`...) are not
captured by the client, so they come back empty; `<cmd> -h` works.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import select
import socket
import struct
import sys
import time
import urllib.parse

import pm3

try:
    import msvcrt
except ImportError:
    msvcrt = None

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MESSAGE = 64 * 1024
# would end the client, or nest this script
BLOCKED = ("quit", "exit", "q", "script run ws_console")


class WsClosed(Exception):
    pass


class StopServer(Exception):
    pass


def enter_pressed():
    """True when <Enter> was pressed in the pm3 client console."""
    if msvcrt is not None:
        pressed = False
        while msvcrt.kbhit():
            pressed |= msvcrt.getwch() == "\r"
        return pressed
    # piped stdin holds the client's next commands, leave it alone
    if sys.stdin is None or not os.isatty(sys.stdin.fileno()):
        return False
    fd = sys.stdin.fileno()
    if not select.select([fd], [], [], 0)[0]:
        return False
    data = os.read(fd, 1024)
    return b"\n" in data or b"\r" in data


def wait_readable(sock):
    """Wait for data on sock. Raises StopServer on <Enter> in the client console."""
    while not select.select([sock], [], [], 0.2)[0]:
        if enter_pressed():
            raise StopServer()


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise WsClosed()
        buf += chunk
    return buf


def send_frame(conn, opcode, payload=b""):
    n = len(payload)
    if n < 126:
        hdr = struct.pack("!BB", 0x80 | opcode, n)
    elif n < 0x10000:
        hdr = struct.pack("!BBH", 0x80 | opcode, 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x80 | opcode, 127, n)
    conn.sendall(hdr + payload)


def send_json(conn, obj):
    send_frame(conn, 0x1, json.dumps(obj).encode())


def close(conn, code):
    try:
        send_frame(conn, 0x8, struct.pack("!H", code))
    except OSError:
        pass
    raise WsClosed()


def recv_message(conn):
    """Next text message, after answering pings. Raises WsClosed."""
    message = b""
    while True:
        b0, b1 = recv_exact(conn, 2)
        fin, opcode, n = b0 & 0x80, b0 & 0x0F, b1 & 0x7F
        if not b1 & 0x80:
            close(conn, 1002)   # clients must mask
        if n == 126:
            n = struct.unpack("!H", recv_exact(conn, 2))[0]
        elif n == 127:
            n = struct.unpack("!Q", recv_exact(conn, 8))[0]
        if n > MAX_MESSAGE or len(message) + n > MAX_MESSAGE:
            close(conn, 1009)
        mask = recv_exact(conn, 4)
        data = bytes(c ^ mask[i % 4] for i, c in enumerate(recv_exact(conn, n)))

        if opcode == 0x8:
            close(conn, 1000)
        if opcode == 0x9:
            send_frame(conn, 0xA, data)
            continue
        if opcode == 0xA:
            continue
        if opcode not in (0x0, 0x1):
            close(conn, 1003)   # text only
        message += data
        if fin:
            return message.decode("utf-8", errors="replace")


def read_request(conn):
    conn.settimeout(5)
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = conn.recv(4096)
        if not chunk or len(req) > 16384:
            return None, None, {}
        req += chunk
    conn.settimeout(None)
    lines = req.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        return None, None, {}
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    return parts[0], parts[1], headers


def http_reply(conn, status, body=b"", ctype="text/plain"):
    head = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
            "Connection: close\r\n\r\n")
    conn.sendall(head.encode() + body)


def run_session(conn, p, echo):
    """Serve one logged-in browser. Returns True when it asked to stop the server."""
    send_json(conn, {"type": "hello"})
    while True:
        wait_readable(conn)
        msg = json.loads(recv_message(conn))
        if msg.get("type") == "stop":
            send_json(conn, {"type": "bye"})
            return True

        cmd = str(msg.get("cmd", "")).strip()
        if cmd.lower() in BLOCKED or cmd.lower().startswith(BLOCKED[-1]):
            send_json(conn, {"type": "output", "cmd": cmd, "ret": -1, "ms": 0,
                             "text": "[!] not available over ws_console\n"})
            continue

        print(f"[ws] {cmd}", flush=True)
        t0 = time.monotonic()
        ret = p.console(cmd, capture=True, quiet=not echo)
        ms = int((time.monotonic() - t0) * 1000)
        send_json(conn, {"type": "output", "cmd": cmd, "ret": ret, "ms": ms,
                         "text": p.grabbed_output or ""})


def main():
    parser = argparse.ArgumentParser(description="Drive the pm3 client from a browser (prototype)")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="port to listen on (default 8080)")
    parser.add_argument("--echo", action="store_true", help="also print command output in this console")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost"):
        print(f"[!] listening on {args.host}: anyone who gets the token can run any client command", flush=True)

    token = secrets.token_urlsafe(16)
    origins = {f"http://{h}:{args.port}" for h in ("127.0.0.1", "localhost", args.host)}
    try:
        p = pm3.pm3()
    except OSError:
        print("[-] ws_console needs a connected Proxmark3", flush=True)
        return

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(4)
    print(f"[+] Open http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}/#t={token}", flush=True)
    print("[=] Press <Enter> here, or the page's \"Stop server\" button, to stop", flush=True)

    stop = False
    while not stop:
        try:
            wait_readable(srv)
        except StopServer:
            break
        conn, _ = srv.accept()
        try:
            method, path, headers = read_request(conn)
            if method != "GET":
                http_reply(conn, "400 Bad Request")
                continue

            url = urllib.parse.urlsplit(path)
            if url.path == "/" and "upgrade" not in headers:
                http_reply(conn, "200 OK", PAGE.encode(), "text/html; charset=utf-8")
                continue
            if url.path != "/ws" or headers.get("upgrade", "").lower() != "websocket":
                http_reply(conn, "404 Not Found")
                continue

            # browsers always send Origin; a page from elsewhere must not get in
            origin = headers.get("origin")
            given = urllib.parse.parse_qs(url.query).get("t", [""])[0]
            if origin is not None and origin not in origins:
                print(f"[!] refused WebSocket from origin {origin}", flush=True)
                http_reply(conn, "403 Forbidden")
                continue
            if not hmac.compare_digest(given.encode(), token.encode()):
                print("[!] refused WebSocket with a wrong token", flush=True)
                http_reply(conn, "403 Forbidden")
                continue

            key = headers.get("sec-websocket-key", "").encode()
            accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            print("[+] browser connected", flush=True)
            stop = run_session(conn, p, args.echo)
        except StopServer:
            try:
                send_frame(conn, 0x8, struct.pack("!H", 1001))   # going away
            except OSError:
                pass
            stop = True
        except (WsClosed, OSError, ValueError) as e:
            if not isinstance(e, WsClosed):
                print(f"[!] connection error: {e}", flush=True)
            print("[=] browser disconnected", flush=True)
        finally:
            conn.close()

    srv.close()
    print("[=] ws_console stopped", flush=True)


PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pm3 ws_console</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font: 14px ui-monospace, Menlo, Consolas, monospace; background: #111; color: #ddd;
         display: flex; flex-direction: column; height: 100vh; }
  header { display: flex; gap: 1em; align-items: center; padding: .4em .8em; background: #1c1c1c; }
  #state { flex: 1; }
  #out { flex: 1; overflow-y: auto; margin: 0; padding: .6em .8em; white-space: pre-wrap; }
  form { display: flex; gap: .5em; padding: .5em .8em; background: #1c1c1c; }
  #cmd { flex: 1; font: inherit; background: #000; color: #eee; border: 1px solid #444; padding: .4em; }
  button { font: inherit; }
  .cmd { color: #8cf; } .ok { color: #6d6; } .err { color: #f66; } .warn { color: #fc4; }
  .info { color: #bbb; } .dbg { color: #888; } .hint { color: #6cc; } .meta { color: #777; }
</style>
</head>
<body>
<header><span id="state">connecting...</span><button id="stop">Stop server</button></header>
<pre id="out"></pre>
<form id="f"><input id="cmd" autocomplete="off" autofocus placeholder="pm3 command, e.g. hw version" disabled>
<button id="send" disabled>Run</button></form>
<script>
"use strict";
const out = document.getElementById("out"), cmd = document.getElementById("cmd");
const send = document.getElementById("send"), state = document.getElementById("state");
const token = new URLSearchParams(location.hash.slice(1)).get("t") || "";
const history = []; let hpos = 0, busy = false;
const classes = [["[+]", "ok"], ["[-]", "err"], ["[!!]", "err"], ["[!]", "warn"],
                 ["[?]", "hint"], ["[#]", "dbg"], ["[=]", "info"]];

function add(text, cls) {
  const span = document.createElement("span");
  if (cls) span.className = cls;
  span.textContent = text;
  out.appendChild(span);
  out.scrollTop = out.scrollHeight;
}
function addOutput(text) {
  for (const line of text.split("\n")) {
    const t = line.trimStart();
    const c = classes.find(([p]) => t.startsWith(p));
    add(line + "\n", c ? c[1] : "");
  }
}
function setBusy(b) { busy = b; cmd.disabled = b; send.disabled = b; if (!b) cmd.focus(); }

const ws = new WebSocket(`ws://${location.host}/ws?t=${encodeURIComponent(token)}`);
ws.onopen = () => { state.textContent = "connected"; setBusy(false); };
ws.onclose = (e) => {
  state.textContent = `disconnected (${e.code})` + (token ? "" : " - open the URL with #t=<token> printed by the client");
  setBusy(true);
};
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.type === "output") {
    addOutput(m.text.replace(/\n$/, ""));
    add(`  ret ${m.ret}, ${m.ms} ms\n`, "meta");
    setBusy(false);
  } else if (m.type === "bye") {
    add("server stopped\n", "meta");
  }
};

document.getElementById("f").onsubmit = (e) => {
  e.preventDefault();
  const c = cmd.value.trim();
  if (!c || busy) return;
  history.push(c); hpos = history.length;
  add(`pm3 --> ${c}\n`, "cmd");
  cmd.value = "";
  setBusy(true);
  ws.send(JSON.stringify({ cmd: c }));
};
cmd.onkeydown = (e) => {
  if (e.key === "ArrowUp" && hpos > 0) { cmd.value = history[--hpos]; e.preventDefault(); }
  if (e.key === "ArrowDown") { hpos = Math.min(hpos + 1, history.length); cmd.value = history[hpos] || ""; e.preventDefault(); }
};
document.getElementById("stop").onclick = () => ws.send(JSON.stringify({ type: "stop" }));
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
