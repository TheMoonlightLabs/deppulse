#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { scanManifest, formatTerminalTable, formatMarkdownReport, formatSarif } from "../src/index.mjs";

const RISK_ORDER = { healthy: 0, low: 1, medium: 2, high: 3, critical: 4 };

function printHelp() {
  console.log(`DepPulse v0.1.0 — Live Dependency Health, OSV & Upgrade Radar

Usage:
  deppulse scan <manifest-file> [options]

Options:
  --format <table|json|markdown|sarif>  Output format (default: table)
  --fail-on <critical|high|medium|low>  Exit with code 1 if any package meets/exceeds risk
  --offline                             Skip live OSV/registry network calls
  -h, --help                            Show this help message
`);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printHelp();
    process.exit(0);
  }

  const cmd = args[0];
  if (cmd !== "scan" || !args[1]) {
    console.error("Error: expected `deppulse scan <manifest-file>`");
    process.exit(2);
  }

  const filePath = args[1];
  let format = "table";
  let failOn = null;
  let offline = false;

  const VALID_FORMATS = new Set(["table", "json", "markdown", "md", "sarif"]);
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--format" && args[i + 1]) {
      format = args[++i].toLowerCase();
      if (!VALID_FORMATS.has(format)) {
        console.error(`Error: invalid --format '${format}'. Expected: table, json, markdown, sarif`);
        process.exit(2);
      }
    } else if (args[i] === "--fail-on" && args[i + 1]) {
      failOn = args[++i].toLowerCase();
      if (RISK_ORDER[failOn] === undefined || failOn === "healthy") {
        console.error(`Error: invalid --fail-on '${failOn}'. Expected: critical, high, medium, low`);
        process.exit(2);
      }
    } else if (args[i] === "--offline") {
      offline = true;
    }
  }

  const content = await readFile(filePath, "utf8");
  const report = await scanManifest(content, { filename: basename(filePath), offline });

  if (format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === "markdown" || format === "md") {
    console.log(formatMarkdownReport(report));
  } else if (format === "sarif") {
    console.log(JSON.stringify(formatSarif(report, basename(filePath)), null, 2));
  } else {
    console.log(formatTerminalTable(report));
  }

  if (failOn && RISK_ORDER[failOn] !== undefined) {
    const threshold = RISK_ORDER[failOn];
    const breached = report.packages.some((p) => (RISK_ORDER[p.risk] ?? 0) >= threshold);
    if (breached) process.exit(1);
  }
}

main().catch((err) => {
  console.error(`DepPulse error: ${err.message}`);
  process.exit(2);
});
