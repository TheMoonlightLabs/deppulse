import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../worker/index.mjs";

test("GET /health returns service metadata", async () => {
  const res = await handleRequest(new Request("https://deppulse.test/health"));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.service, "deppulse");
  assert.equal(body.status, "ok");
});

test("POST /scan validates input and returns 400 on missing content", async () => {
  const res = await handleRequest(
    new Request("https://deppulse.test/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    })
  );
  assert.equal(res.status, 400);
});

test("POST /scan scans package.json with mocked fetchImpl", async () => {
  const mockFetch = async (url) => {
    if (String(url).includes("osv.dev")) {
      return new Response(JSON.stringify({ results: [{ vulns: [] }] }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        "dist-tags": { latest: "4.18.2" },
        time: { modified: new Date().toISOString() },
        versions: { "4.18.2": {} },
      }),
      { status: 200 }
    );
  };

  const res = await handleRequest(
    new Request("https://deppulse.test/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: "package.json",
        content: JSON.stringify({ dependencies: { express: "^4.18.0" } }),
      }),
    }),
    { fetchImpl: mockFetch }
  );

  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(Array.isArray(body.packages), true);
  assert.equal(body.packages.length, 1);
});
