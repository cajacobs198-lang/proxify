// Node networking under proxify. Run by tests/test_proxify.py, or by hand:
//   python3 -m http.server 8000 &   # anything answering HTTP on TEST_PORT
//   TEST_PORT=8000 ./proxify --resolve a.test=127.0.0.1 --resolve b.test=127.0.0.1 \
//     --resolve c.test=127.0.0.1 --resolve api.test=127.0.0.1 -- node tests/node_fetch_test.mjs
// The *.test names exist only in socksdbg's --resolve table, so every check
// passes only if the request really went through the proxy.
import dns from "node:dns/promises";
import http from "node:http";
import net from "node:net";

const port = Number(process.env.TEST_PORT);
if (!port) throw new Error("set TEST_PORT");

const results = [];
async function check(name, fn) {
  try {
    results.push([name, "ok", await fn()]);
  } catch (err) {
    results.push([name, "FAIL", `${err.name}: ${err.cause?.code ?? err.code ?? err.message}`]);
  }
}

// fetch (undici): non-blocking sockets, dns.lookup -> getaddrinfo
await check("fetch", async () => (await fetch(`http://api.test:${port}/`)).status);

await check("fetch x3 parallel", async () =>
  (await Promise.all(["a", "b", "c"].map((h) =>
    fetch(`http://${h}.test:${port}/`).then((r) => r.status)))).join(","));

await check("http.get", () => new Promise((resolve, reject) => {
  http.get(`http://api.test:${port}/`, (res) => { res.resume(); resolve(res.statusCode); })
    .on("error", reject);
}));

await check("net.connect", () => new Promise((resolve, reject) => {
  const s = net.connect(port, "api.test", () => s.write("HEAD / HTTP/1.0\r\nHost: api.test\r\n\r\n"));
  s.once("data", (d) => { resolve(d.toString().split("\r\n")[0]); s.destroy(); });
  s.on("error", reject);
}));

// libproxify answers lookups with a fake 198.18.0.0/15 address
await check("dns.lookup", async () => {
  const { address } = await dns.lookup("api.test", { family: 4 });
  if (!address.startsWith("198.1")) throw new Error(`expected a fake address, got ${address}`);
  return address;
});

await check("bad host rejects", async () => {
  try { await fetch("http://no-such-host.invalid/", { signal: AbortSignal.timeout(10000) }); }
  catch (err) { return `rejected (${err.cause?.code ?? err.name})`; }
  throw new Error("expected a rejection");
});

for (const [name, status, detail] of results) console.log(`${status.padEnd(4)} ${name.padEnd(18)} ${detail}`);
process.exitCode = results.some(([, s]) => s !== "ok") ? 1 : 0;
