import test from "node:test";
import assert from "node:assert/strict";
import {
  parsePackageJson,
  parseRequirementsTxt,
  detectAndParse,
  computePackageHealth,
  summarizeScan,
  formatTerminalTable,
  formatMarkdownReport,
  formatSarif,
  scanManifest,
} from "../src/index.mjs";

test("parsePackageJson extracts prod/dev deps and normalizes semver", () => {
  const pkg = JSON.stringify({
    name: "demo-app",
    dependencies: {
      lodash: "^4.17.20",
      express: "~4.18.2",
      "local-pkg": "workspace:*",
    },
    devDependencies: {
      vitest: ">=1.2.0",
    },
  });
  const res = parsePackageJson(pkg);
  assert.equal(res.ecosystem, "npm");
  assert.equal(res.projectName, "demo-app");
  assert.equal(res.packages.length, 4);
  const lodash = res.packages.find((p) => p.name === "lodash");
  assert.equal(lodash.version, "4.17.20");
  assert.equal(lodash.group, "prod");
  const local = res.packages.find((p) => p.name === "local-pkg");
  assert.equal(local.version, null);
  assert.ok(res.warnings.length >= 1);
});

test("parseRequirementsTxt handles comments, extras, markers, and pip flags", () => {
  const req = `
# Core deps
requests==2.31.0
uvicorn[standard]>=0.29.0 ; python_version >= "3.10"
-r other.txt
flask~=2.2.5  # inline comment
unpinned-pkg
`;
  const res = parseRequirementsTxt(req);
  assert.equal(res.ecosystem, "PyPI");
  assert.equal(res.packages.length, 4);
  assert.equal(res.packages[0].name, "requests");
  assert.equal(res.packages[0].version, "2.31.0");
  assert.equal(res.packages[1].name, "uvicorn");
  assert.equal(res.packages[1].version, "0.29.0");
  assert.equal(res.packages[2].name, "flask");
  assert.equal(res.packages[2].version, "2.2.5");
  assert.equal(res.packages[3].version, null);
  assert.ok(res.warnings.length >= 2);
});

test("detectAndParse auto-detects json vs requirements", () => {
  const npmRes = detectAndParse('{"dependencies":{"zod":"^3.22.0"}}');
  assert.equal(npmRes.ecosystem, "npm");
  const pyRes = detectAndParse("fastapi==0.110.0");
  assert.equal(pyRes.ecosystem, "PyPI");
  const cargoRes = detectAndParse('[package]\nname = "demo-rs"\n[dependencies]\nserde = "1.0.210"\ntokio = { version = "1.40.0", features = ["full"] }\n', "Cargo.toml");
  assert.equal(cargoRes.ecosystem, "crates.io");
  assert.equal(cargoRes.projectName, "demo-rs");
  assert.equal(cargoRes.packages.length, 2);
  assert.equal(cargoRes.packages[1].version, "1.40.0");
});

test("computePackageHealth scores vulns, deprecation, staleness, and version lag", () => {
  const now = Date.parse("2026-01-01T00:00:00Z");
  const pkg = { ecosystem: "npm", name: "lodash", version: "4.17.15", rawSpec: "4.17.15", group: "prod" };
  const vulns = [
    {
      id: "GHSA-35jh-r3h4-6jhm",
      summary: "Command Injection in lodash",
      database_specific: { severity: "HIGH" },
    },
  ];
  const meta = {
    latestVersion: "4.17.21",
    deprecated: false,
    license: "MIT",
    lastPublishedAt: "2021-02-20T15:42:16.891Z",
  };
  const scored = computePackageHealth(pkg, vulns, meta, now);
  assert.equal(scored.risk, "high");
  assert.ok(scored.score <= 60);
  assert.equal(scored.vulnerabilities.length, 1);
  assert.ok(scored.staleDays > 1000);
});

test("formatters produce valid table, markdown, and SARIF 2.1.0", () => {
  const pkg = computePackageHealth(
    { ecosystem: "npm", name: "axios", version: "0.21.1", rawSpec: "^0.21.1", group: "prod" },
    [{ id: "GHSA-cph5-m8f7-6c5x", summary: "SSRF in axios", database_specific: { severity: "CRITICAL" } }],
    { latestVersion: "1.7.9", deprecated: false, license: "MIT", lastPublishedAt: "2025-11-01T00:00:00Z" }
  );
  const report = summarizeScan([pkg], { ecosystem: "npm", projectName: "acme" });
  assert.equal(report.grade, "F");

  const table = formatTerminalTable(report);
  assert.match(table, /DepPulse Report/);
  assert.match(table, /axios/);

  const md = formatMarkdownReport(report);
  assert.match(md, /\| `axios` \|/);
  assert.match(md, /GHSA-cph5-m8f7-6c5x/);

  const sarif = formatSarif(report, "package.json");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].level, "error");
});

test("scanManifest works end-to-end with mocked fetchImpl", async () => {
  const mockFetch = async (url) => {
    if (String(url).includes("osv.dev/v1/querybatch")) {
      return {
        ok: true,
        json: async () => ({ results: [{ vulns: [] }] }),
      };
    }
    if (String(url).includes("registry.npmjs.org/zod")) {
      return {
        ok: true,
        json: async () => ({
          "dist-tags": { latest: "3.24.1" },
          versions: { "3.24.1": { license: "MIT" } },
          time: { "3.24.1": new Date().toISOString() },
        }),
      };
    }
    return { ok: false, json: async () => ({}) };
  };

  const report = await scanManifest('{"name":"clean-app","dependencies":{"zod":"^3.24.1"}}', {
    filename: "package.json",
    fetchImpl: mockFetch,
  });
  assert.equal(report.grade, "A");
  assert.equal(report.totalVulnerabilities, 0);
  assert.equal(report.packages[0].latestVersion, "3.24.1");
});
