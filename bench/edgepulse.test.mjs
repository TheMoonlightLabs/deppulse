import test from "node:test";
import assert from "node:assert/strict";
import { runBenchmark, assertSafeTargetUrl } from "./edgepulse.js";

test("runBenchmark(self) returns valid p50/p95/avg telemetry", async () => {
  const res = await runBenchmark({ target: "self", iterations: 3 });
  assert.equal(res.ok, true);
  assert.equal(res.iterations, 3);
  assert.equal(res.samples_ms.length, 3);
  assert.ok(res.p50_ms >= 0);
  assert.ok(res.p95_ms >= res.p50_ms);
});

test("assertSafeTargetUrl blocks SSRF private, loopback, and metadata hosts", () => {
  for (const bad of [
    "http://127.0.0.1:8080/health",
    "http://localhost/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/",
    "http://192.168.1.1/",
    "http://172.16.0.5/",
    "http://[::1]/",
    "file:///etc/passwd",
  ]) {
    assert.throws(() => assertSafeTargetUrl(bad));
  }
  assert.ok(assertSafeTargetUrl("https://example.com/health"));
});

test("runBenchmark fails on HTTP >= 400 status", async () => {
  const failingFetch = async () => ({ status: 500 });
  await assert.rejects(
    () => runBenchmark({ target: "https://example.com/health", iterations: 1, fetchImpl: failingFetch }),
    /HTTP 500/
  );
});

test("runBenchmark enforces per-request AbortController timeout", async () => {
  const hangingFetch = (_url, { signal }) =>
    new Promise((_resolve, reject) => {
      signal.addEventListener("abort", () => reject(new Error("aborted")));
    });
  await assert.rejects(
    () => runBenchmark({ target: "https://example.com/health", iterations: 1, timeoutMs: 100, fetchImpl: hangingFetch }),
    /aborted/
  );
});
