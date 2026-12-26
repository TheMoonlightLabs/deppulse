// EdgePulse v1.1 — Hardened Edge Benchmark & Telemetry Harness (SSRF + timeout + status checks)

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /^0\.0\.0\.0$/,
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^\[?::1\]?$/i,
  /^\[?fe80:/i,
  /^\[?fc00:/i,
  /^\[?fd[0-9a-f]{2}:/i,
];

/**
 * Validate a benchmark target URL against SSRF (blocks non-HTTP(S), credentials, and private/loopback/metadata hosts).
 */
export function assertSafeTargetUrl(target) {
  const parsed = new URL(target);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only http/https targets allowed");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Credentials in target URL are not allowed");
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || PRIVATE_HOST_PATTERNS.some((re) => re.test(host))) {
    throw new Error(`Blocked private or loopback target host: ${host}`);
  }
  return parsed;
}

export async function runBenchmark({
  target = "self",
  iterations = 5,
  timeoutMs = 5000,
  fetchImpl = fetch,
} = {}) {
  const n = Math.min(Math.max(parseInt(iterations, 10) || 5, 1), 20);
  const timeout = Math.min(Math.max(parseInt(timeoutMs, 10) || 5000, 100), 30000);
  const samples = [];
  const statuses = [];

  if (target === "self") {
    for (let i = 0; i < n; i++) {
      const t0 = performance.now();
      let acc = 0;
      for (let j = 0; j < 1000; j++) acc += (j * 31) % 97;
      samples.push(Number((performance.now() - t0).toFixed(3)));
    }
  } else {
    const parsed = assertSafeTargetUrl(target);
    for (let i = 0; i < n; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeout);
      const t0 = performance.now();
      try {
        const res = await fetchImpl(parsed.toString(), {
          method: "HEAD",
          redirect: "manual",
          signal: controller.signal,
        });
        const elapsed = Number((performance.now() - t0).toFixed(3));
        statuses.push(res.status);
        if (res.status >= 400) {
          throw new Error(`Target returned HTTP ${res.status}`);
        }
        samples.push(elapsed);
      } finally {
        clearTimeout(timer);
      }
    }
  }

  const sorted = [...samples].sort((a, b) => a - b);
  const sum = samples.reduce((a, b) => a + b, 0);
  return {
    ok: true,
    target,
    iterations: n,
    statuses,
    p50_ms: sorted[Math.floor(sorted.length * 0.5)],
    p95_ms: sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))],
    avg_ms: Number((sum / samples.length).toFixed(3)),
    min_ms: sorted[0],
    max_ms: sorted[sorted.length - 1],
    samples_ms: samples,
  };
}
