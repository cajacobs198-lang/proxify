"""End-to-end tests for socksdbg, the Python shim, libproxify and proxify.

    python3 -m unittest discover -s tests -v      (or: make test)

Everything runs locally: a throwaway HTTP server on 127.0.0.1, plus made-up
*.test hostnames that only socksdbg's --resolve table knows. A request that
reaches the server by one of those names must have gone through the proxy.
No internet access needed. Suites skip themselves when their tool (a C
compiler, curl, node, requests) is missing.
"""
import contextlib
import http.server
import importlib.util
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOCKSDBG = str(ROOT / "socksdbg.py")
PROXIFY = [sys.executable, str(ROOT / "proxify")]
LIB = ROOT / "libproxify.so"
NAMES = ("api.test", "a.test", "b.test", "c.test")
RESOLVE = [arg for name in NAMES for arg in ("--resolve", f"{name}=127.0.0.1")]
ENV = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
ENV["NO_COLOR"] = "1"

URLLIB = ("import sys, urllib.request; "
          "print(urllib.request.urlopen(sys.argv[1], timeout=10).read().decode())")


def load_socksdbg():
    spec = importlib.util.spec_from_file_location("socksdbg", SOCKSDBG)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sd = load_socksdbg()


# ------------------------------------------------------------------ fixtures

class Handler(http.server.BaseHTTPRequestHandler):
    """Answers every request with 'hello from <Host header>'."""

    def _reply(self, body):
        payload = f"hello from {self.headers.get('Host', '?')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if body:
            self.wfile.write(payload)

    def do_GET(self):
        self._reply(True)

    def do_HEAD(self):
        self._reply(False)

    def log_message(self, *args):
        pass


HTTPD = None
PORT = None


def setUpModule():
    global HTTPD, PORT
    HTTPD = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    PORT = HTTPD.server_address[1]
    threading.Thread(target=HTTPD.serve_forever, daemon=True).start()


def tearDownModule():
    HTTPD.shutdown()
    HTTPD.server_close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def socksdbg(*args):
    """Run socksdbg on a free port and yield (port, path of its log)."""
    read_fd, write_fd = os.pipe()
    fd, log_path = tempfile.mkstemp(suffix=".log")
    with os.fdopen(fd, "w") as log:
        proc = subprocess.Popen(
            [sys.executable, SOCKSDBG, "--port", "0", "--ready-fd", str(write_fd), *args],
            pass_fds=(write_fd,), stdout=log, stderr=log, env=ENV)
    os.close(write_fd)
    with os.fdopen(read_fd) as ready:
        port = ready.readline().strip()
    try:
        if not port:
            raise RuntimeError("socksdbg did not start:\n" + Path(log_path).read_text())
        yield int(port), log_path
    finally:
        proc.terminate()
        proc.wait(5)
        os.unlink(log_path)


def wait_for(path, text, timeout=5):
    """Poll a file until it contains text; return its contents."""
    deadline = time.monotonic() + timeout
    while True:
        content = Path(path).read_text()
        if text in content or time.monotonic() > deadline:
            return content
        time.sleep(0.05)


def recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"closed after {len(buf)} of {n} bytes")
        buf += chunk
    return buf


def ipv4(ip):
    return b"\x01" + socket.inet_aton(ip)


def domain(name):
    raw = name.encode()
    return b"\x03" + bytes([len(raw)]) + raw


def socks_request(proxy_port, addr, port, cmd=1):
    """Raw SOCKS5 handshake; returns (socket, reply code)."""
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    s.sendall(b"\x05\x01\x00")
    if recvn(s, 2) != b"\x05\x00":
        raise AssertionError("server rejected no-auth")
    s.sendall(bytes([5, cmd, 0]) + addr + struct.pack("!H", port))
    return s, recvn(s, 10)[1]


def socks_reply(proxy_port, addr, port, cmd=1):
    """Like socks_request, but only the reply code matters."""
    s, rep = socks_request(proxy_port, addr, port, cmd)
    s.close()
    return rep


def http_get(sock, host):
    sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    sock.close()
    return data.decode().split("\r\n\r\n", 1)[-1]


def proxify(*args, cmd, env=None, timeout=60):
    return subprocess.run([*PROXIFY, *args, "--", *cmd], capture_output=True, text=True,
                          timeout=timeout, env={**ENV, **(env or {})})


# ------------------------------------------------------------- unit tests

class SniffTests(unittest.TestCase):
    def client_hello(self, name):
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=name)
        with self.assertRaises(ssl.SSLWantReadError):
            tls.do_handshake()
        return outgoing.read()

    def test_tls_client_hello_sni(self):
        hello = self.client_hello("api.example.test")
        self.assertEqual(sd.parse_sni(hello), "api.example.test")
        self.assertEqual(sd.sniff(hello), "TLS ClientHello sni=api.example.test")

    def test_truncated_client_hello_does_not_raise(self):
        hello = self.client_hello("api.example.test")
        for cut in (6, 40, 80):
            self.assertIsNone(sd.parse_sni(hello[:cut]))

    def test_http_request_line(self):
        self.assertEqual(sd.sniff(b"GET /x HTTP/1.1\r\nHost: h.test\r\n\r\n"),
                         "HTTP GET /x HTTP/1.1  (Host: h.test)")

    def test_unknown_bytes(self):
        self.assertIsNone(sd.sniff(b"\x00\x01\x02binary"))

    def test_hexdump_layout(self):
        line = sd.hexdump(b"GET / HTTP/1.1\r\n", "")
        self.assertEqual(line, "00000000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..")

    def test_parse_resolve(self):
        self.assertEqual(sd.parse_resolve("API.Test.=127.0.0.1"), ("api.test", "127.0.0.1"))
        for bad in ("api.test", "api.test=not-an-ip", "=127.0.0.1"):
            with self.assertRaises(Exception):
                sd.parse_resolve(bad)


# ---------------------------------------------------------- socksdbg server

class ServerTests(unittest.TestCase):
    def test_connect_by_ip(self):
        with socksdbg() as (port, log):
            s, rep = socks_request(port, ipv4("127.0.0.1"), PORT)
            self.assertEqual(rep, 0)
            self.assertEqual(http_get(s, "by-ip.test"), "hello from by-ip.test")
            self.assertIn(f"CONNECT 127.0.0.1:{PORT}", wait_for(log, "closed"))

    def test_resolve_maps_name_to_ip(self):
        with socksdbg("--resolve", "api.test=127.0.0.1") as (port, log):
            s, rep = socks_request(port, domain("api.test"), PORT)
            self.assertEqual(rep, 0)
            self.assertEqual(http_get(s, "api.test"), "hello from api.test")
            self.assertIn(f"CONNECT api.test:{PORT} → 127.0.0.1 (--resolve)", wait_for(log, "closed"))

    @unittest.skipUnless(sys.platform.startswith("linux"), "process lookup reads /proc")
    def test_logs_owning_process(self):
        with socksdbg() as (port, log):
            s, _ = socks_request(port, ipv4("127.0.0.1"), PORT)
            http_get(s, "x")
            self.assertIn(f"[{os.getpid()}]", wait_for(log, "closed"))

    def test_sniffs_http_request(self):
        with socksdbg() as (port, log):
            s, _ = socks_request(port, ipv4("127.0.0.1"), PORT)
            http_get(s, "sniff.test")
            self.assertIn("HTTP GET / HTTP/1.0  (Host: sniff.test)", wait_for(log, "closed"))

    def test_deny_glob(self):
        with socksdbg("--deny", "*.blocked.test") as (port, log):
            rep = socks_reply(port, domain("ads.blocked.test"), 443)
            self.assertEqual(rep, sd.REP_RULE)
            self.assertIn("DENY ads.blocked.test:443", wait_for(log, "DENY"))

    def test_unresolvable_host(self):
        with socksdbg() as (port, _):
            rep = socks_reply(port, domain("no-such-host.invalid"), 443)
            self.assertEqual(rep, sd.REP_HOST)

    def test_connection_refused(self):
        with socksdbg() as (port, _):
            rep = socks_reply(port, ipv4("127.0.0.1"), free_port())
            self.assertEqual(rep, sd.REP_REFUSED)

    def test_unsupported_command(self):
        with socksdbg() as (port, _):
            rep = socks_reply(port, ipv4("127.0.0.1"), PORT, cmd=2)  # BIND
            self.assertEqual(rep, sd.REP_CMD)

    def test_not_socks5_is_closed(self):
        with socksdbg() as (port, log):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00")  # SOCKS4
                self.assertEqual(s.recv(10), b"")
            self.assertIn("not SOCKS5", wait_for(log, "not SOCKS5"))

    def test_jsonl_record(self):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        try:
            with socksdbg("--jsonl", path, "--resolve", "api.test=127.0.0.1") as (port, log):
                s, _ = socks_request(port, domain("api.test"), PORT)
                http_get(s, "api.test")
                wait_for(log, "closed")
            record = json.loads(Path(path).read_text().splitlines()[-1])
        finally:
            os.unlink(path)
        self.assertEqual(record["target"], f"api.test:{PORT}")
        self.assertEqual(record["result"], "ok")
        self.assertTrue(record["protocol"].startswith("HTTP GET"))
        self.assertGreater(record["bytes_down"], 0)

    def test_upstream_chaining(self):
        with socksdbg("--resolve", "api.test=127.0.0.1") as (up_port, up_log), \
                socksdbg("--upstream", f"socks5://127.0.0.1:{up_port}") as (port, log):
            s, rep = socks_request(port, domain("api.test"), PORT)
            self.assertEqual(rep, 0)
            self.assertEqual(http_get(s, "api.test"), "hello from api.test")
            self.assertIn(f"CONNECT api.test:{PORT}", wait_for(log, "closed"))
            self.assertIn(f"CONNECT api.test:{PORT}", wait_for(up_log, "closed"))

    def test_refuses_to_be_an_open_proxy(self):
        result = subprocess.run([sys.executable, SOCKSDBG, "--host", "0.0.0.0", "--port", "0"],
                                capture_output=True, text=True, timeout=10, env=ENV)
        self.assertEqual(result.returncode, 2)
        self.assertIn("open proxy", result.stderr)


# --------------------------------------------------------- proxify launcher

class LauncherTests(unittest.TestCase):
    def test_requires_double_dash(self):
        result = subprocess.run([*PROXIFY, "true"], capture_output=True, text=True, env=ENV)
        self.assertEqual(result.returncode, 2)

    def test_passes_through_exit_code(self):
        result = proxify("--mode", "env", cmd=[sys.executable, "-c", "raise SystemExit(3)"])
        self.assertEqual(result.returncode, 3)

    def test_missing_command(self):
        result = proxify("--mode", "env", cmd=["definitely-not-a-command-xyz"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("command not found", result.stderr)


# --------------------------------------------------------------- Python shim

class PythonShimTests(unittest.TestCase):
    MODE = ("--mode", "python", *RESOLVE)

    def test_urllib_by_hostname(self):
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", URLLIB, f"http://api.test:{PORT}/"])
        self.assertEqual(result.stdout.strip(), f"hello from api.test:{PORT}", result.stderr)
        self.assertIn(f"CONNECT api.test:{PORT}", result.stderr)

    def test_asyncio_streams(self):
        code = (
            "import asyncio, sys\n"
            "async def main():\n"
            "    r, w = await asyncio.open_connection('api.test', int(sys.argv[1]))\n"
            "    w.write(b'GET / HTTP/1.0\\r\\nHost: api.test\\r\\n\\r\\n'); await w.drain()\n"
            "    print((await r.read()).decode().split('\\r\\n\\r\\n')[-1]); w.close()\n"
            "asyncio.run(main())\n")
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", code, str(PORT)])
        self.assertEqual(result.stdout.strip(), "hello from api.test", result.stderr)

    @unittest.skipUnless(importlib.util.find_spec("requests"), "requests not installed")
    def test_requests_ignores_proxy_env_vars(self):
        # python mode also sets ALL_PROXY=socks5h://...; without the shim's fix,
        # requests would fail with "Missing dependencies for SOCKS support".
        code = "import requests, sys; print(requests.get(sys.argv[1], timeout=10).text)"
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", code, f"http://api.test:{PORT}/"])
        self.assertEqual(result.stdout.strip(), f"hello from api.test:{PORT}", result.stderr)

    def test_child_processes_inherit(self):
        code = ("import subprocess, sys; "
                "subprocess.run([sys.executable, '-c', sys.argv[1], sys.argv[2]], check=True)")
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", code, URLLIB, f"http://b.test:{PORT}/"])
        self.assertIn(f"hello from b.test:{PORT}", result.stdout, result.stderr)

    def test_loopback_goes_direct_by_default(self):
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", URLLIB, f"http://127.0.0.1:{PORT}/"])
        self.assertIn("hello from", result.stdout, result.stderr)
        self.assertNotIn("CONNECT", result.stderr)

    def test_loopback_flag(self):
        result = proxify(*self.MODE, "--loopback",
                         cmd=[sys.executable, "-c", URLLIB, f"http://127.0.0.1:{PORT}/"])
        self.assertIn(f"CONNECT 127.0.0.1:{PORT}", result.stderr)

    def test_deny_becomes_an_os_error(self):
        result = proxify(*self.MODE, "--deny", "api.test",
                         cmd=[sys.executable, "-c", URLLIB, f"http://api.test:{PORT}/"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SOCKS5 proxy could not reach api.test", result.stderr)


# ------------------------------------------------------- libproxify (C)

def lib_available():
    if LIB.exists():
        return True
    if not shutil.which(os.environ.get("CC", "cc")):
        return False
    return proxify("--mode", "preload", cmd=["true"]).returncode == 0  # builds it


@unittest.skipUnless(sys.platform.startswith("linux"), "LD_PRELOAD shim is Linux-only")
class PreloadTests(unittest.TestCase):
    MODE = ("--mode", "preload", *RESOLVE)

    @classmethod
    def setUpClass(cls):
        if not lib_available():
            raise unittest.SkipTest("libproxify.so not built and no C compiler")

    def test_python_without_the_python_shim(self):
        code = URLLIB + "; import os; print('shim:', 'PYTHONPATH' in os.environ)"
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", code, f"http://api.test:{PORT}/"])
        self.assertIn(f"hello from api.test:{PORT}", result.stdout, result.stderr)
        self.assertIn("shim: False", result.stdout)
        self.assertIn(f"CONNECT api.test:{PORT}", result.stderr)

    @unittest.skipUnless(shutil.which("curl"), "curl not installed")
    def test_curl(self):
        result = proxify(*self.MODE, cmd=["curl", "-sS", f"http://api.test:{PORT}/"])
        self.assertEqual(result.stdout, f"hello from api.test:{PORT}", result.stderr)
        self.assertIn("by curl[", result.stderr)

    @unittest.skipUnless(shutil.which("curl"), "curl not installed")
    def test_deny_fails_the_connect(self):
        result = proxify(*self.MODE, "--deny", "api.test",
                         cmd=["curl", "-sS", f"http://api.test:{PORT}/"])
        self.assertEqual(result.returncode, 7)  # curl: couldn't connect

    @unittest.skipUnless(shutil.which("curl"), "curl not installed")
    def test_proxy_down_fails_fast(self):
        start = time.monotonic()
        result = proxify("--mode", "preload", "--proxy", f"127.0.0.1:{free_port()}",
                         cmd=["curl", "-sS", "http://198.51.100.1/"])
        self.assertEqual(result.returncode, 7)
        self.assertLess(time.monotonic() - start, 5)

    def test_loopback_direct_then_flag(self):
        url = f"http://127.0.0.1:{PORT}/"
        direct = proxify(*self.MODE, cmd=[sys.executable, "-c", URLLIB, url])
        self.assertIn("hello from", direct.stdout, direct.stderr)
        self.assertNotIn("CONNECT", direct.stderr)
        proxied = proxify(*self.MODE, "--loopback", cmd=[sys.executable, "-c", URLLIB, url])
        self.assertIn(f"CONNECT 127.0.0.1:{PORT}", proxied.stderr)

    def test_fake_dns_under_threads(self):
        code = (
            "import socket, concurrent.futures as cf\n"
            "names = [f'h{i}.example.test' for i in range(200)] * 4\n"
            "look = lambda n: (n, socket.getaddrinfo(n, 80, type=socket.SOCK_STREAM)[0][4][0])\n"
            "with cf.ThreadPoolExecutor(32) as ex: pairs = list(ex.map(look, names))\n"
            "table = {}\n"
            "for n, ip in pairs: table.setdefault(n, set()).add(ip)\n"
            "ips = [min(v) for v in table.values()]\n"
            "assert all(len(v) == 1 for v in table.values()), 'name got two addresses'\n"
            "assert len(set(ips)) == len(ips), 'two names share an address'\n"
            "assert all(ip.startswith(('198.18.', '198.19.')) for ip in ips), ips[:3]\n"
            "assert socket.getaddrinfo('localhost', 80)[0][4][0] in ('127.0.0.1', '::1')\n"
            "print('ok', len(table))\n")
        result = proxify(*self.MODE, cmd=[sys.executable, "-c", code])
        self.assertEqual(result.stdout.strip(), "ok 200", result.stderr)


@unittest.skipUnless(sys.platform.startswith("linux"), "LD_PRELOAD shim is Linux-only")
@unittest.skipUnless(shutil.which("node"), "node not installed")
class NodeTests(unittest.TestCase):
    def test_fetch_http_net_dns(self):
        if not lib_available():
            self.skipTest("libproxify.so not built and no C compiler")
        result = proxify("--mode", "preload", *RESOLVE,
                         cmd=["node", str(ROOT / "tests" / "node_fetch_test.mjs")],
                         env={"TEST_PORT": str(PORT)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("ok "), 6, result.stdout)


if __name__ == "__main__":
    unittest.main()
