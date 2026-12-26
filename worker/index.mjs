import { scanManifest, formatMarkdownReport, formatSarif } from "../src/index.mjs";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS },
  });
}

export async function handleRequest(request, { fetchImpl = fetch } = {}) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS });
  }

  const url = new URL(request.url);

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return json({
      service: "deppulse",
      version: "0.1.0",
      status: "ok",
      endpoints: ["GET /health", "POST /scan"],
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

  return json({ error: "Not found" }, 404);
}

export default {
  fetch: (request) => handleRequest(request),
};
