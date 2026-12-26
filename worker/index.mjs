import { scanManifest, formatMarkdownReport, formatSarif } from "../src/index.mjs";
import { authorizePaidRequest } from "../src/paygate.mjs";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Rail",
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS, ...extraHeaders },
  });
}

export async function handleRequest(request, { fetchImpl = fetch, env = {} } = {}) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS });
  }

  const url = new URL(request.url);

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return json({
      service: "deppulse",
      version: "0.1.0",
      status: "ok",
      endpoints: ["GET /health", "POST /scan", "POST /v1/scan/batch (x402 / Stripe API key)"],
    });
  }

  if (request.method === "POST" && url.pathname === "/scan") {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid JSON body" }, 400);
    }

    if (!body || typeof body.content !== "string" || body.content.trim() === "") {
      return json({ error: "Expected { content: string, filename?: string, format?: 'json'|'markdown'|'sarif' }" }, 400);
    }

    const filename = typeof body.filename === "string" ? body.filename : "package.json";
    const format = typeof body.format === "string" ? body.format : "json";

    try {
      const report = await scanManifest(body.content, { filename, fetchImpl });

      if (format === "markdown") {
        return new Response(formatMarkdownReport(report), {
          status: 200,
          headers: { "Content-Type": "text/markdown; charset=utf-8", ...CORS },
        });
      }
      if (format === "sarif") {
        return json(formatSarif(report));
      }
      return json(report);
    } catch (err) {
      return json({ error: err.message || "Scan failed" }, 422);
    }
  }

  if (request.method === "POST" && url.pathname === "/v1/scan/batch") {
    const auth = await authorizePaidRequest(request, { X402_BATCH_PRICE_USD: 0.01, ...env }, fetchImpl);
    if (!auth.ok) {
      return json(auth.body, auth.status, auth.headers);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid JSON body" }, 400);
    }

    if (!body || !Array.isArray(body.manifests) || body.manifests.length === 0 || body.manifests.length > 25) {
      return json({ error: "Expected { manifests: [{ filename?, content }] } (1..25 manifests)" }, 400);
    }

    const reports = [];
    for (const item of body.manifests) {
      if (!item || typeof item.content !== "string" || !item.content.trim()) {
        return json({ error: "Each manifest must include non-empty string content" }, 400);
      }
      const filename = typeof item.filename === "string" ? item.filename : "package.json";
      const report = await scanManifest(item.content, { filename, fetchImpl });
      reports.push({ filename, report });
    }

    const extraHeaders = { "X-Payment-Rail": auth.rail };
    if (auth.rail === "x402" && auth.settle) {
      const settlement = await auth.settle();
      if (!settlement.ok) {
        return json({ error: "x402 settlement failed", details: settlement.raw }, 402);
      }
      extraHeaders["PAYMENT-RESPONSE"] = settlement.header;
    }

    return json(
      {
        ok: true,
        rail: auth.rail,
        payer: auth.payer,
        count: reports.length,
        reports,
      },
      200,
      extraHeaders
    );
  }

  return json({ error: "Not found" }, 404);
}

export default {
  fetch: (request, env = {}) => handleRequest(request, { env }),
};
