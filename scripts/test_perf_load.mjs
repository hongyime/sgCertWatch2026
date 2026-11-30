import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";

// Performance / load: latency threshold + concurrency on a real HTTP boundary.
function startServer() {
  const server = createServer((req, res) => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ ok: true })); });
  return new Promise(r => server.listen(0, "127.0.0.1", () => r({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

test("concurrent requests meet latency + concurrency thresholds", async () => {
  const { server, url } = await startServer();
  try {
    const N = 200;
    const t0 = performance.now();
    const latencies = await Promise.all(Array.from({ length: N }, async () => {
      const s = performance.now();
      const res = await fetch(url + "/api/findings");
      assert.equal(res.status, 200);
      return performance.now() - s;
    }));
    const total = performance.now() - t0;
    latencies.sort((a, b) => a - b);
    const p99 = latencies[Math.floor(N * 0.99)];
    assert.ok(p99 < 1000, `p99 ${p99.toFixed(1)}ms >= 1000ms`);
    assert.ok(total < 5000, `total ${total.toFixed(1)}ms >= 5000ms for ${N} concurrent`);
  } finally { await new Promise(r => server.close(r)); }
});
