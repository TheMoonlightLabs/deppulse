/**
 * Output formatters: Terminal Table, PR-ready Markdown, and SARIF 2.1.0.
 */

const RISK_BADGE = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
  healthy: "OK",
};

/**
 * Format scan results as a clean monospace terminal table.
 */
export function formatTerminalTable(report) {
  const lines = [];
  const title = report.projectName ? `DepPulse Report — ${report.projectName}` : "DepPulse Report";
  lines.push(`${title} (${report.ecosystem})`);
  lines.push(
    `Grade: ${report.grade} | Avg Score: ${report.averageScore}/100 | Packages: ${report.totalPackages} | Vulns: ${report.totalVulnerabilities}`
  );
  lines.push("");

  const header = ["PACKAGE", "CURRENT", "LATEST", "SCORE", "RISK", "VULNS", "FLAGS"];
  const rows = report.packages.map((p) => [
    p.name,
    p.version || p.rawSpec || "-",
    p.latestVersion || "-",
    String(p.score),
    RISK_BADGE[p.risk] || p.risk,
    String(p.vulnerabilities.length),
    p.flags.join("; ") || "-",
  ]);

  const widths = header.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => String(r[i]).length))
  );
  const padRow = (cols) => cols.map((c, i) => String(c).padEnd(widths[i])).join("  ");

  lines.push(padRow(header));
  lines.push(widths.map((w) => "-".repeat(w)).join("  "));
  for (const r of rows) lines.push(padRow(r));

  if (report.actionableUpgrades.length > 0) {
    lines.push("");
    lines.push("Actionable Upgrades:");
    for (const u of report.actionableUpgrades) {
      lines.push(`  - ${u.name}: ${u.from} -> ${u.to} (${u.reason})`);
    }
  }
  return lines.join("\n");
}

/**
 * Format scan results as a GitHub PR-ready Markdown report.
 */
export function formatMarkdownReport(report) {
  const lines = [];
  lines.push(`## DepPulse Dependency Health Report`);
  lines.push(
    `**Grade:** \`${report.grade}\` | **Score:** \`${report.averageScore}/100\` | **Packages:** ${report.totalPackages} | **Vulnerabilities:** ${report.totalVulnerabilities}`
  );
  lines.push("");
  lines.push("| Package | Current | Latest | Score | Risk | Vulnerabilities | Flags |");
  lines.push("| --- | --- | --- | ---: | --- | --- | --- |");

  for (const p of report.packages) {
    const vulnLinks =
      p.vulnerabilities.length > 0
        ? p.vulnerabilities.map((v) => (v.url ? `[${v.id}](${v.url})` : v.id)).join(", ")
        : "None";
    const flags = p.flags.length > 0 ? p.flags.join("; ") : "—";
    lines.push(
      `| \`${p.name}\` | \`${p.version || p.rawSpec}\` | \`${p.latestVersion || "—"}\` | ${p.score} | **${RISK_BADGE[p.risk] || p.risk}** | ${vulnLinks} | ${flags} |`
    );
  }

  if (report.actionableUpgrades.length > 0) {
    lines.push("");
    lines.push("### Recommended Upgrades");
    for (const u of report.actionableUpgrades) {
      lines.push(`- \`${u.name}\`: \`${u.from}\` → \`${u.to}\` _(${u.reason})_`);
    }
  }
  return lines.join("\n");
}

/**
 * Format scan results as SARIF 2.1.0 for GitHub Code Scanning.
 */
export function formatSarif(report, artifactUri = "package.json") {
  const rulesMap = new Map();
  const results = [];

  for (const p of report.packages) {
    for (const v of p.vulnerabilities) {
      if (!rulesMap.has(v.id)) {
        rulesMap.set(v.id, {
          id: v.id,
          name: v.id,
          shortDescription: { text: v.summary },
          helpUri: v.url || "https://osv.dev/",
          properties: {
            tags: ["security", "dependency", p.ecosystem.toLowerCase()],
            severity: v.severity,
          },
        });
      }
      const level =
        v.severity === "critical" || v.severity === "high"
          ? "error"
          : v.severity === "medium"
          ? "warning"
          : "note";
      results.push({
        ruleId: v.id,
        level,
        message: {
          text: `${p.name}@${p.version || p.rawSpec}: ${v.summary}${
            p.latestVersion ? ` (latest: ${p.latestVersion})` : ""
          }`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: artifactUri },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "DepPulse",
            version: "0.1.0",
            informationUri: "https://github.com/TheMoonlightLabs/deppulse",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
