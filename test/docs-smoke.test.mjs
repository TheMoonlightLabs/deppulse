import test from "node:test";
import assert from "node:assert/strict";
import {
  SAMPLES,
  detectEcosystem,
  parseManifest,
  buildSarifReport,
  buildMarkdownReport,
} from "../docs/app.js";

test("detectEcosystem identifies npm, PyPI, and crates.io", () => {
  assert.equal(detectEcosystem(SAMPLES.npm), "npm");
  assert.equal(detectEcosystem(SAMPLES.pypi), "PyPI");
  assert.equal(detectEcosystem(SAMPLES.cargo), "crates.io");
});

test("parseManifest extracts dependencies for all 3 ecosystems", () => {
  const npm = parseManifest(SAMPLES.npm);
  assert.equal(npm.ecosystem, "npm");
  assert.equal(npm.dependencies.length, 4);
  assert.equal(npm.dependencies[0].name, "lodash");

  const pypi = parseManifest(SAMPLES.pypi);
  assert.equal(pypi.ecosystem, "PyPI");
  assert.equal(pypi.dependencies.length, 4);
  assert.equal(pypi.dependencies[1].version, "1.26.15");

  const cargo = parseManifest(SAMPLES.cargo);
  assert.equal(cargo.ecosystem, "crates.io");
  assert.equal(cargo.dependencies.length, 3);
  assert.equal(cargo.dependencies[0].name, "serde");
});

test("buildSarifReport and buildMarkdownReport produce valid outputs", () => {
  const sampleScan = {
    healthScore: 65,
    dependencies: [
      {
        name: "lodash",
        version: "4.17.20",
        ecosystem: "npm",
        severity: "HIGH",
        advisories: [{ id: "GHSA-35jh-r3h4-6jhm", severity: "HIGH", summary: "Command Injection", fixed: "4.17.21" }],
      },
    ],
  };

  const sarif = buildSarifReport(sampleScan);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, "GHSA-35jh-r3h4-6jhm");

  const md = buildMarkdownReport(sampleScan);
  assert.match(md, /Health Score:\*\* 65\/100/);
  assert.match(md, /GHSA-35jh-r3h4-6jhm/);
});
