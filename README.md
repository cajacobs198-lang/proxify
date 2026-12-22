# proxify

[![CI](https://github.com/cajacobs198-lang/proxify/actions/workflows/ci.yml/badge.svg)](https://github.com/cajacobs198-lang/proxify/actions/workflows/ci.yml)

**See every network connection a program makes, without changing the program.**

`proxify` runs any command with its TCP traffic routed through `socksdbg`, a
small SOCKS5 server that logs each connection: where it goes, which process
opened it, what protocol it speaks, how much data moved and how long it took.
It can also block hosts, add latency, or point a hostname at a local mock.

```console
$ ./proxify -- node app.mjs
11:54:50.523 socksdbg listening on 127.0.0.1:45289
11:54:50.906 #1 CONNECT example.com:443 by node[332738]
11:54:51.026 #2 CONNECT www.example.org:443 by node[332738]
11:54:51.076 #1   TLS ClientHello sni=example.com
11:54:51.077 #2   TLS ClientHello sni=www.example.org
11:54:51.236 #3 CONNECT example.com:80 by node[332738]
11:54:51.259 #3   HTTP HEAD / HTTP/1.1  (Host: example.com)
11:54:51.301 #3 closed example.com:80  ok  ↑162B ↓313B  0.11s
11:54:51.335 #2 closed www.example.org:443  ok  ↑1.8KB ↓6.2KB  0.36s
11:54:51.342 #1 closed example.com:443  ok  ↑1.8KB ↓6.2KB  0.50s
```

Python 3.11+ with no dependencies. The `LD_PRELOAD` library needs a C
compiler and Linux.

## Why

"What is this thing actually talking to?" comes up constantly: an SDK that
phones home, a CLI that hangs on some unknown host, a data pipeline whose
enrichment calls fail only in production, a test suite that quietly hits the
network. Existing answers each fall short:

- **tcpdump/Wireshark** see packets but not which process sent them, and
  they need root.
- **Setting `HTTPS_PROXY`** only works for programs that read it. Node's
  built-in `fetch`, for one, ignores it.
- **mitmproxy** is excellent for HTTP payloads, but it's heavier, and it
  still depends on the app honoring proxy settings.

`proxify` intercepts at the socket layer, so the program doesn't need to
cooperate, and it attributes every connection to a process. Nothing needs
root.

## Quick start

```bash
git clone https://github.com/cajacobs198-lang/proxify && cd proxify
make                                  # builds libproxify.so (proxify also builds it on first run)

./proxify -- curl -s https://example.com
./proxify --hexdump --max-dump 256 -- python3 job.py              # raw bytes
./proxify --deny '*.segment.io' --deny '*:25' -- python3 job.py   # block hosts or ports
./proxify --delay 500 -- npm test                                 # add latency to each connect
./proxify --resolve api.stripe.com=127.0.0.1 -- python3 app.py    # point a host at a local mock
./proxify --jsonl conns.jsonl -- ./run-pipeline.sh                # machine-readable log
./proxify --upstream socks5://127.0.0.1:9050 -- python3 job.py    # log, then forward to another proxy
```

`socksdbg` also runs on its own, for clients that support SOCKS themselves:

```bash
./socksdbg.py --port 1080
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

## How it works

```mermaid
flowchart LR
    A["your program<br/>(and its child processes)"] -->|"connect() / getaddrinfo()"| B["libproxify.so<br/>or the Python shim"]
    B -->|"SOCKS5 CONNECT api.example.com:443"| C["socksdbg<br/>log · sniff · deny · delay · resolve"]
    C -->|"direct, or via --upstream"| D[("the internet<br/>or a local mock")]
```

| Piece | Role |
|---|---|
| [`proxify`](proxify) | Launcher. Starts `socksdbg` on a free port, sets up capture, runs the command, and shuts the server down when the command exits. |
| [`libproxify.c`](libproxify.c) | `LD_PRELOAD` library (~390 lines of C). Hooks `connect()` and `getaddrinfo()` in any dynamically linked program. |
| [`shim/sitecustomize.py`](shim/sitecustomize.py) | The same idea in Python, for when no compiler is available. Patches the `socket` module at interpreter startup. |
| [`socksdbg.py`](socksdbg.py) | asyncio SOCKS5 server that does the logging, sniffing and fault injection. |

### Capture modes

`--mode auto` (the default) uses `preload` if the library is built or can be
built, and falls back to `python` otherwise.

| Mode | Captures | Misses |
|---|---|---|
| `preload` | Every dynamically linked program and its children: curl, Python, Node (including `fetch`), Ruby, Java, git, most GUI apps | Static binaries (most Go programs), setuid programs, programs whose AppArmor profile blocks outside libraries |
| `python` | Python programs through the socket shim, plus anything that reads proxy env vars | Node's `fetch`, browsers, C extensions with their own sockets |
| `env` | Only programs that read `ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` (the right mode for static Go binaries) | Everything else |

## Design decisions

**Fake DNS so the proxy sees hostnames, not IPs.** Programs resolve a name
first and then connect to an IP, so a naive hook only ever sees addresses.
Both shims answer `getaddrinfo("api.example.com")` with a placeholder from
`198.18.0.0/15`, a range reserved for benchmarking that never appears on the
real internet. When `connect()` sees one of those placeholders, it sends the
original name to the proxy. The proxy then does the real lookup, which is why
`--resolve` and `--upstream` work, and why the log shows names. To leave the
result list to the program's `freeaddrinfo()`, the C hook asks the real
`getaddrinfo()` to build it from the numeric placeholder instead of allocating
it itself.

**The handshake blocks, on purpose.** Event loops (Node, asyncio, curl) use
non-blocking sockets and expect `connect()` to return `EINPROGRESS`. Faking
that would mean taking over the program's poll/epoll loop to finish the SOCKS
exchange in the background. Instead, the hook briefly switches the socket to
blocking, does the whole handshake, restores the flags and returns 0. POSIX
allows an immediate success on a non-blocking connect, and every runtime
tested handles it. The cost: against a local `socksdbg` this takes well under
a millisecond, but with `--delay` or a slow upstream, a single-threaded event
loop pauses for that long on every new connection.

**Two shims, because a compiler isn't always there.** The C library is the
real thing. The Python shim covers Python programs on machines without a
compiler, which is how this project started. It uses `sitecustomize.py` (which
Python imports automatically from `PYTHONPATH`), runs any `sitecustomize` it
shadows so system hooks still load, and empties `urllib`'s proxy lookup.
Without that last step, `requests` would see the `ALL_PROXY=socks5h://` set
for non-Python programs, demand the optional PySocks package, and fail.

**Loopback stays direct by default.** Local databases, dev servers and the
proxy itself shouldn't be proxied. `--loopback` turns them on, and the hooks
always skip the proxy's own address so a connection can't loop back into the
proxy.

**Safe by default.** `socksdbg` has no authentication, so it refuses to listen
on anything but loopback unless you pass `--allow-remote`, and then it prints
a warning. Otherwise one mistyped `--host 0.0.0.0` would make it an open proxy
for anyone on the network.

**Connections tied to processes.** For each connection from the local machine,
`socksdbg` finds the client socket's inode in `/proc/net/tcp*` and the process
holding it in `/proc/*/fd`. That's how the log can say `by node[330454]` when
a shell script starts several tools.

### Things learned along the way

- Ubuntu's AppArmor profile for `nc.openbsd` blocks it from mapping libraries
  from arbitrary paths, so `LD_PRELOAD` fails with "failed to map segment …
  ignored". That's a limit of the technique, not a bug, and the table above
  notes it.
- Debian's Node package reads some built-in modules from fixed paths under
  `/usr/share/nodejs`, so its files can't just be unpacked somewhere else to
  run it without installing.

## Testing

```bash
make test        # or: python3 -m unittest discover -s tests -v
```

35 end-to-end tests, no internet needed. The suite starts a throwaway HTTP
server on `127.0.0.1` and uses made-up hostnames (`api.test`, `a.test`, …)
that exist only in `socksdbg --resolve`. A response from one of those names
can only arrive through the proxy, so each test proves the traffic was
captured, not just that the request succeeded.

Covered: the SOCKS5 protocol and every error reply, TLS SNI and HTTP sniffing
(using a real `ssl` ClientHello), deny rules, chaining, the JSONL log, process
attribution, the open-proxy guard, the Python shim (urllib, asyncio, requests,
child processes), the C library (curl, Python, deny, proxy down, fake DNS
under 32 threads) and Node (`fetch` alone and in parallel, `http.get`,
`net.connect`, `dns.lookup`, a bad host). Suites skip themselves when their
tool is missing.

CI builds the library with `-Werror` and runs the suite with Node 22 on
Python 3.11 (Ubuntu 24.04) and Python 3.14 (latest Ubuntu).

## Limitations

- TCP only. UDP traffic (QUIC/HTTP3, DNS queries) isn't proxied.
- HTTPS stays encrypted: you see the server name, sizes and timing. To read
  the plaintext, chain to [mitmproxy](https://mitmproxy.org) with
  `--upstream socks5://…` (run it as `mitmproxy --mode socks5`) and trust its
  CA.
- No SOCKS authentication, and only the `CONNECT` command (no `BIND` or
  `UDP ASSOCIATE`).
- Process attribution and the `LD_PRELOAD` library are Linux-only. `socksdbg`
  and the Python shim are plain Python, but have only been tested on Linux.

## Responsible use

This is a debugging tool for software and traffic you're responsible for:
your own apps, your CI, tools running on your own machine. Routing traffic
through a proxy doesn't change what you're allowed to do with a service. Its
terms, rate limits and privacy law (GDPR, CCPA) apply the same either way.

## License

[MIT](LICENSE)
