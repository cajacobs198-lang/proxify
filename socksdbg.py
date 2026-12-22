#!/usr/bin/env python3
"""socksdbg: a SOCKS5 server that logs and inspects the traffic it relays.

Point any SOCKS-capable client (or `proxify`) at it to see every connection:
target host, owning process, protocol guess (TLS SNI / HTTP request line),
bytes each way, duration, and optional hexdumps.

    ./socksdbg.py --port 1080 --hexdump
    curl --socks5-hostname 127.0.0.1:1080 https://example.com
"""
import argparse
import asyncio
import errno
import fnmatch
import ipaddress
import itertools
import json
import os
import re
import socket
import struct
import sys
import time
from urllib.parse import urlparse

# SOCKS5 reply codes (RFC 1928)
REP_OK, REP_FAIL, REP_RULE, REP_NET, REP_HOST, REP_REFUSED, REP_TTL, REP_CMD, REP_ATYP = range(9)

USE_COLOR = sys.stderr.isatty() and not os.environ.get("NO_COLOR")
COUNTER = itertools.count(1)
CFG = None
LOG_FH = None


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def log(msg):
    ts = time.strftime("%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}"
    line = f"{c(ts, '2')} {msg}"
    print(line, file=sys.stderr, flush=True)
    if LOG_FH:
        LOG_FH.write(re.sub(r"\033\[[0-9;]*m", "", line) + "\n")
        LOG_FH.flush()


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024


def hexdump(data, prefix, offset=0):
    out = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{prefix}{offset + i:08x}  {hx:<47}  {asc}")
    return "\n".join(out)


# ---------------------------------------------------------------- protocol sniffing

def parse_sni(d):
    """Pull the server_name out of a TLS ClientHello, if present in this chunk."""
    try:
        if d[5] != 1:  # handshake type: client_hello
            return None
        p = 9 + 2 + 32                     # record hdr + hs hdr, version, random
        p += 1 + d[p]                      # session id
        p += 2 + struct.unpack("!H", d[p:p + 2])[0]   # cipher suites
        p += 1 + d[p]                      # compression methods
        end = p + 2 + struct.unpack("!H", d[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", d[p:p + 4])
            p += 4
            if etype == 0:                 # server_name
                nlen = struct.unpack("!H", d[p + 3:p + 5])[0]
                return d[p + 5:p + 5 + nlen].decode("ascii", "replace")
            p += elen
    except (IndexError, struct.error):
        pass
    return None


def sniff(data):
    if len(data) > 5 and data[0] == 0x16 and data[1] == 0x03:
        sni = parse_sni(data)
        return f"TLS ClientHello sni={sni}" if sni else "TLS ClientHello"
    head = data[:4096].decode("latin-1")
    first = head.split("\r\n", 1)[0]
    if re.match(r"^[A-Z]+ \S+ HTTP/\d", first):
        host = re.search(r"\r\nHost:\s*([^\r\n]+)", head, re.I)
        return f"HTTP {first}" + (f"  (Host: {host.group(1)})" if host else "")
    if data.startswith(b"SSH-"):
        return first.strip()
    if data.startswith(b"PRI * HTTP/2"):
        return "HTTP/2 cleartext"
    return None


# ---------------------------------------------------------------- process lookup

def owner_of(peer, listen_port):
    """Find the local process that owns the client end of this connection (Linux)."""
    if not CFG.pids or not os.path.isdir("/proc/net"):
        return None
    try:
        cport = peer[1]
        inode = None
        for table in ("/proc/net/tcp", "/proc/net/tcp6"):
            with open(table) as f:
                next(f)
                for row in f:
                    cols = row.split()
                    lport = int(cols[1].rsplit(":", 1)[1], 16)
                    rport = int(cols[2].rsplit(":", 1)[1], 16)
                    if lport == cport and rport == listen_port:
                        inode = cols[9]
                        break
            if inode:
                break
        if not inode or inode == "0":
            return None
        target = f"socket:[{inode}]"
        for pid in filter(str.isdigit, os.listdir("/proc")):
            fd_dir = f"/proc/{pid}/fd"
            try:
                for fd in os.listdir(fd_dir):
                    if os.readlink(f"{fd_dir}/{fd}") == target:
                        with open(f"/proc/{pid}/comm") as f:
                            return f"{f.read().strip()}[{pid}]"
            except OSError:
                continue
    except (OSError, ValueError, IndexError):
        pass
    return None


# ---------------------------------------------------------------- SOCKS helpers

def encode_addr(host):
    try:
        ip = ipaddress.ip_address(host)
        return (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        raw = host.encode("idna")
        return b"\x03" + bytes([len(raw)]) + raw


async def socks5_client(reader, writer, host, port):
    """Do a no-auth SOCKS5 CONNECT on an already-open stream (for --upstream)."""
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    if await reader.readexactly(2) != b"\x05\x00":
        raise ConnectionRefusedError("upstream SOCKS5 rejected no-auth")
    writer.write(b"\x05\x01\x00" + encode_addr(host) + struct.pack("!H", port))
    await writer.drain()
    hdr = await reader.readexactly(4)
    if hdr[1] != REP_OK:
        raise ConnectionError(f"upstream SOCKS5 reply code {hdr[1]}")
    alen = {1: 4, 4: 16}.get(hdr[3]) or (await reader.readexactly(1))[0]
    await reader.readexactly(alen + 2)


async def open_target(host, port):
    host = CFG.resolve.get(host.lower(), host)
    if CFG.upstream:
        r, w = await asyncio.open_connection(CFG.upstream[0], CFG.upstream[1])
        try:
            await socks5_client(r, w, host, port)
        except BaseException:
            w.close()
            raise
        return r, w
    return await asyncio.open_connection(host, port)


def rep_for(exc):
    if isinstance(exc, ConnectionRefusedError):
        return REP_REFUSED
    if isinstance(exc, socket.gaierror):
        return REP_HOST
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return REP_TTL
    if isinstance(exc, OSError) and exc.errno == errno.ENETUNREACH:
        return REP_NET
    if isinstance(exc, OSError) and exc.errno == errno.EHOSTUNREACH:
        return REP_HOST
    return REP_FAIL


# ---------------------------------------------------------------- connection handling

class Conn:
    def __init__(self, cid, peer):
        self.id, self.peer = cid, peer
        self.target = "?"
        self.owner = None
        self.proto = None
        self.bytes = {"up": 0, "down": 0}
        self.dumped = {"up": 0, "down": 0}
        self.start = time.monotonic()
        self.result = "ok"

    @property
    def tag(self):
        return c(f"#{self.id}", "1;36")


async def pump(src, dst, conn, direction):
    first = True
    try:
        while True:
            data = await src.read(65536)
            if not data:
                break
            if first and direction == "up":
                conn.proto = sniff(data)
                if conn.proto:
                    log(f"{conn.tag}   {c(conn.proto, '35')}")
            first = False
            if CFG.hexdump and conn.dumped[direction] < CFG.max_dump:
                part = data[:CFG.max_dump - conn.dumped[direction]]
                arrow = c(">>", "32") if direction == "up" else c("<<", "33")
                log(f"{conn.tag} {arrow} {len(data)} bytes\n"
                    + hexdump(part, "      ", conn.dumped[direction]))
                conn.dumped[direction] += len(part)
            conn.bytes[direction] += len(data)
            dst.write(data)
            await dst.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except (OSError, RuntimeError):
            pass


def finish(conn):
    dur = time.monotonic() - conn.start
    if CFG.jsonl:
        with open(CFG.jsonl, "a") as f:
            f.write(json.dumps({
                "id": conn.id, "ts": time.time(), "client": f"{conn.peer[0]}:{conn.peer[1]}",
                "process": conn.owner, "target": conn.target, "protocol": conn.proto,
                "result": conn.result, "bytes_up": conn.bytes["up"],
                "bytes_down": conn.bytes["down"], "seconds": round(dur, 3),
            }) + "\n")
    status = c(conn.result, "32" if conn.result == "ok" else "31")
    log(f"{conn.tag} closed {conn.target}  {status}  "
        f"↑{human(conn.bytes['up'])} ↓{human(conn.bytes['down'])}  {dur:.2f}s")


async def handle(reader, writer):
    conn = Conn(next(COUNTER), writer.get_extra_info("peername"))
    listen_port = writer.get_extra_info("sockname")[1]
    up_w = None

    def reply(code):
        writer.write(b"\x05" + bytes([code]) + b"\x00\x01" + b"\x00" * 6)

    try:
        ver, nmethods = await reader.readexactly(2)
        if ver != 5:
            conn.result = f"not SOCKS5 (first byte 0x{ver:02x})"
            return
        if 0 not in await reader.readexactly(nmethods):
            writer.write(b"\x05\xff")
            conn.result = "client offered no no-auth method"
            return
        writer.write(b"\x05\x00")

        _, cmd, _, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
        elif atyp == 3:
            host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("idna")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            reply(REP_ATYP)
            conn.result = f"bad address type {atyp}"
            return
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        conn.target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        conn.owner = owner_of(conn.peer, listen_port)

        who = f" by {c(conn.owner, '34')}" if conn.owner else ""
        if cmd != 1:
            reply(REP_CMD)
            conn.result = f"unsupported command {cmd} (only CONNECT)"
            return
        if any(fnmatch.fnmatch(host, pat) or fnmatch.fnmatch(conn.target, pat) for pat in CFG.deny):
            reply(REP_RULE)
            conn.result = "denied by --deny"
            log(f"{conn.tag} {c('DENY', '1;31')} {conn.target}{who}")
            return

        mapped = CFG.resolve.get(host.lower())
        via = f" → {mapped} (--resolve)" if mapped else ""
        log(f"{conn.tag} {c('CONNECT', '1;32')} {conn.target}{via}{who}")
        if CFG.delay:
            await asyncio.sleep(CFG.delay / 1000)
        try:
            up_r, up_w = await asyncio.wait_for(open_target(host, port), CFG.timeout)
        except Exception as exc:  # noqa: BLE001 - report every failure to the client
            reply(rep_for(exc))
            conn.result = f"connect failed: {exc.__class__.__name__}: {exc}"
            return
        reply(REP_OK)
        await writer.drain()
        await asyncio.gather(pump(reader, up_w, conn, "up"), pump(up_r, writer, conn, "down"))
    except asyncio.IncompleteReadError:
        conn.result = "client hung up during handshake" if conn.target == "?" else conn.result
    except (ConnectionError, OSError) as exc:
        conn.result = f"error: {exc}"
    finally:
        for w in (up_w, writer):
            if w:
                try:
                    w.close()
                except OSError:
                    pass
        finish(conn)


def parse_hostport(value, default_port=1080):
    if "://" in value:
        u = urlparse(value)
        if u.scheme not in ("socks5", "socks5h"):
            raise argparse.ArgumentTypeError("upstream must be socks5://host:port")
        return u.hostname, u.port or default_port
    host, _, port = value.rpartition(":")
    return host.strip("[]") or "127.0.0.1", int(port or default_port)


def parse_resolve(value):
    name, sep, ip = value.partition("=")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise argparse.ArgumentTypeError(f"--resolve wants NAME=IP, got {value!r}") from None
    if not sep or not name:
        raise argparse.ArgumentTypeError(f"--resolve wants NAME=IP, got {value!r}")
    return name.lower().rstrip("."), ip


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def build_parser():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--host", default="127.0.0.1",
                    help="listen address (default 127.0.0.1; others need --allow-remote)")
    ap.add_argument("--allow-remote", action="store_true",
                    help="allow listening on a non-loopback address. There is no "
                         "authentication: anyone who can reach the port can use the proxy")
    ap.add_argument("--port", type=int, default=1080, help="listen port (default 1080, 0 = any)")
    ap.add_argument("--hexdump", action="store_true", help="hexdump relayed bytes")
    ap.add_argument("--max-dump", type=int, default=512, metavar="N",
                    help="hexdump at most N bytes per direction per connection (default 512)")
    ap.add_argument("--deny", action="append", default=[], metavar="GLOB",
                    help="refuse targets matching GLOB, e.g. '*.doubleclick.net' or '*:25'")
    ap.add_argument("--delay", type=int, default=0, metavar="MS", help="add latency before each connect")
    ap.add_argument("--timeout", type=float, default=15, help="upstream connect timeout, seconds")
    ap.add_argument("--upstream", type=parse_hostport, metavar="socks5://H:P",
                    help="chain through another SOCKS5 proxy instead of connecting directly")
    ap.add_argument("--resolve", type=parse_resolve, action="append", default=[], metavar="NAME=IP",
                    help="connect to IP whenever a client asks for NAME, e.g. "
                         "api.example.com=127.0.0.1 to point an app at a local mock")
    ap.add_argument("--jsonl", metavar="FILE", help="append one JSON record per connection")
    ap.add_argument("--log", metavar="FILE", help="also write the log to FILE")
    ap.add_argument("--no-pids", dest="pids", action="store_false",
                    help="skip looking up which local process opened each connection")
    ap.add_argument("--ready-fd", type=int, help=argparse.SUPPRESS)
    return ap


async def main(argv=None):
    global CFG, LOG_FH
    parser = build_parser()
    CFG = parser.parse_args(argv)
    CFG.resolve = dict(CFG.resolve)
    if not is_loopback(CFG.host) and not CFG.allow_remote:
        parser.error(f"refusing to listen on {CFG.host}: socksdbg has no authentication, so "
                     "that would be an open proxy. Pass --allow-remote if you really mean it.")
    if not is_loopback(CFG.host):
        log(c(f"WARNING: listening on {CFG.host} with no authentication; "
              "anyone who can reach this port can use it as a proxy", "1;31"))
    if CFG.log:
        LOG_FH = open(CFG.log, "a")
    server = await asyncio.start_server(handle, CFG.host, CFG.port)
    addr = server.sockets[0].getsockname()
    extra = f" → upstream {CFG.upstream[0]}:{CFG.upstream[1]}" if CFG.upstream else ""
    log(c(f"socksdbg listening on {addr[0]}:{addr[1]}{extra}", "1"))
    if CFG.ready_fd is not None:  # tell proxify which port we got
        os.write(CFG.ready_fd, f"{addr[1]}\n".encode())
        os.close(CFG.ready_fd)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
