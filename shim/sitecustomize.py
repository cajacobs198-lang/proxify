"""proxify shim: force a Python process's TCP connections through a SOCKS5 proxy.

Loaded automatically by Python when this folder is on PYTHONPATH (proxify sets
that up). Works below every pure-Python HTTP library (urllib, requests, httpx,
aiohttp, asyncio streams, websockets...) because it patches socket.connect.

  * Hostnames are resolved by the proxy, not locally: getaddrinfo() hands out a
    fake address from 198.18.0.0/15 and connect() swaps the real name back in.
  * Loopback destinations go direct unless PROXIFY_LOOPBACK=1.
  * UDP and Unix sockets are untouched.

Env: PROXIFY_SOCKS=host:port (required), PROXIFY_LOOPBACK=1, PROXIFY_VERBOSE=1
"""
import os

if os.environ.get("PROXIFY_SOCKS"):
    import errno
    import ipaddress
    import itertools
    import socket
    import struct
    import sys
    import threading

    _host, _, _port = os.environ["PROXIFY_SOCKS"].rpartition(":")
    _PROXY = (_host.strip("[]") or "127.0.0.1", int(_port))
    _LOOPBACK = os.environ.get("PROXIFY_LOOPBACK") == "1"
    _VERBOSE = os.environ.get("PROXIFY_VERBOSE") == "1"
    _FAKE_NET = ipaddress.ip_network("198.18.0.0/15")

    _orig_connect = socket.socket.connect
    _orig_getaddrinfo = socket.getaddrinfo
    _fake_to_name, _name_to_fake = {}, {}
    _fake_lock = threading.Lock()
    _fake_seq = itertools.count(1)

    def _ip(text):
        try:
            return ipaddress.ip_address(text.split("%", 1)[0])
        except ValueError:
            return None

    def _fake_ip(name):
        with _fake_lock:
            ip = _name_to_fake.get(name)
            if ip is None:
                ip = str(_FAKE_NET[next(_fake_seq)])
                _name_to_fake[name], _fake_to_name[ip] = ip, name
            return ip

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        name = host.decode() if isinstance(host, bytes) else host
        if (name and _ip(name) is None
                and name != "localhost" and not name.endswith(".localhost")
                and family in (0, socket.AF_INET)
                and type in (0, socket.SOCK_STREAM)
                and not flags & socket.AI_NUMERICHOST):
            if isinstance(port, (str, bytes)):
                port = port.decode() if isinstance(port, bytes) else port
                port = int(port) if port.isdigit() else socket.getservbyname(port, "tcp")
            fake = _fake_ip(name.lower().rstrip("."))
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (fake, port or 0))]
        return _orig_getaddrinfo(host, port, family, type, proto, flags)

    def _wants_proxy(sock, addr):
        if sock.family not in (socket.AF_INET, socket.AF_INET6) or sock.type != socket.SOCK_STREAM:
            return False
        if not isinstance(addr, tuple) or len(addr) < 2:
            return False
        if addr[0] in _fake_to_name:
            return True
        ip = _ip(addr[0])
        if ip is None:
            return True  # connect() given a hostname: let the proxy resolve it
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if (str(ip), addr[1]) == _PROXY or ip.is_unspecified:
            return False
        return _LOOPBACK or not ip.is_loopback

    def _recvn(sock, n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionResetError("SOCKS5 proxy closed the connection")
            buf += chunk
        return buf

    _REPLY_ERRNO = {2: errno.EACCES, 3: errno.ENETUNREACH, 4: errno.EHOSTUNREACH,
                    5: errno.ECONNREFUSED, 6: errno.ETIMEDOUT}

    def _handshake(sock, host, port):
        sock.sendall(b"\x05\x01\x00")
        if _recvn(sock, 2) != b"\x05\x00":
            raise ConnectionRefusedError(errno.ECONNREFUSED, "SOCKS5 proxy refused no-auth")
        ip = _ip(host)
        if ip:
            addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        else:
            raw = host.encode("idna")
            addr = b"\x03" + bytes([len(raw)]) + raw
        sock.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", port))
        hdr = _recvn(sock, 4)
        if hdr[1] != 0:
            code = _REPLY_ERRNO.get(hdr[1], errno.ECONNREFUSED)
            raise OSError(code, f"SOCKS5 proxy could not reach {host}:{port} "
                                f"(reply {hdr[1]}: {os.strerror(code)})")
        alen = {1: 4, 4: 16}.get(hdr[3]) or _recvn(sock, 1)[0]
        _recvn(sock, alen + 2)

    def connect(self, addr):
        if not _wants_proxy(self, addr):
            return _orig_connect(self, addr)
        host, port = _fake_to_name.get(addr[0], addr[0]), addr[1]
        if _VERBOSE:
            print(f"[proxify] {host}:{port} via socks5 {_PROXY[0]}:{_PROXY[1]}",
                  file=sys.stderr, flush=True)
        # The handshake is done blocking, even on non-blocking (asyncio) sockets;
        # a finished connect() is a valid answer for those too.
        timeout = self.gettimeout()
        self.settimeout(None if timeout == 0.0 else timeout)
        try:
            proxy_host = _PROXY[0]
            if self.family == socket.AF_INET6 and _ip(proxy_host) and _ip(proxy_host).version == 4:
                proxy_host = "::ffff:" + proxy_host
            _orig_connect(self, (proxy_host, _PROXY[1]))
            _handshake(self, host, port)
        finally:
            self.settimeout(timeout)

    def connect_ex(self, addr):
        try:
            connect(self, addr)
            return 0
        except OSError as exc:
            return exc.errno or errno.EAGAIN

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.getaddrinfo = getaddrinfo

    # This shim is the proxy for this process: stop libraries from also reading
    # the *_PROXY variables proxify sets for non-Python programs (requests would
    # otherwise demand PySocks and fail).
    import urllib.request
    urllib.request.getproxies = urllib.request.getproxies_environment = lambda: {}


def _chain_original_sitecustomize():
    """Run the sitecustomize.py this one shadows, if the system has one."""
    import importlib.util
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    for entry in sys.path:
        folder = os.path.abspath(entry or ".")
        candidate = os.path.join(folder, "sitecustomize.py")
        if folder != here and os.path.isfile(candidate):
            spec = importlib.util.spec_from_file_location("_proxify_shadowed_sitecustomize", candidate)
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
            return


_chain_original_sitecustomize()
