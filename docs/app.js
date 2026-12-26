// DepPulse GitHub Pages UI — Client-side manifest parser, Worker API client, and SARIF/Markdown exporters

export const SAMPLES = {
  npm: JSON.stringify(
    {
      name: "demo-web-app",
      version: "1.0.0",
      dependencies: {
        lodash: "4.17.20",
        express: "4.18.2",
        "node-fetch": "2.6.7",
      },
      devDependencies: {
        vitest: "1.6.0",
      },
    },
    null,
    2
  ),
  pypi: `requests==2.31.0\nurllib3==1.26.15\nflask==2.2.5\npyyaml==6.0.1\n`,
  cargo: `[package]\nname = "demo-cli"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1.0.197"\ntokio = "1.36.0"\nopenssl = "0.10.55"\n`,
};

export function detectEcosystem(text) {
  const trimmed = text.trim();
  if (!trimmed) return "npm";
  if (trimmed.startsWith("{")) return "npm";
  if (/\[dependencies\]|\[package\]/m.test(trimmed)) return "crates.io";
  return "PyPI";
}

export function parseManifest(text, ecosystem = "auto") {
  const eco = ecosystem === "auto" ? detectEcosystem(text) : ecosystem;
  const deps = [];

  if (eco === "npm") {
    const pkg = JSON.parse(text);
    const sections = [pkg.dependencies || {}, pkg.devDependencies || {}];
    for (const sec of sections) {
      for (const [name, rawVer] of Object.entries(sec)) {
        deps.push({
          name,
          version: String(rawVer).replace(/^[\^~>=<=\s]+/, ""),
          ecosystem: "npm",
        });
      }
    }
  } else if (eco === "PyPI") {
    for (const line of text.split(/\r?\n/)) {
      const clean = line.split("#")[0].trim();
      if (!clean) continue;
      const m = clean.match(/^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)?\s*([A-Za-z0-9.*+-]+)?/);
      if (m) {
        deps.push({ name: m[1], version: m[2] || "latest", ecosystem: "PyPI" });
      }
    }
  } else if (eco === "crates.io") {
    let inDeps = false;
    for (const line of text.split(/\r?\n/)) {
      const clean = line.split("#")[0].trim();
      if (!clean) continue;
      if (clean.startsWith("[")) {
        inDeps = /^\[.*dependencies\]$/i.test(clean);
        continue;
      }
      if (!inDeps) continue;
      const m = clean.match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/);
      if (m) {
        deps.push({ name: m[1], version: m[2].replace(/^[\^~>=<\s]+/, ""), ecosystem: "crates.io" });
      }
    }
  }

  return { ecosystem: eco, dependencies: deps };
}

export function buildSarifReport(scanResult) {
  const results = [];
  for (const dep of scanResult.dependencies || []) {
    for (const adv of dep.advisories || []) {
      results.push({
        ruleId: adv.id || "DEPPULSE-OSV",
        level: adv.severity === "CRITICAL" || adv.severity === "HIGH" ? "error" : "warning",
        message: {
          text: `${dep.name}@${dep.version} (${dep.ecosystem}): ${adv.summary || adv.id}${adv.fixed ? ` — fix: ${adv.fixed}` : ""}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: dep.ecosystem === "npm" ? "package.json" : dep.ecosystem === "PyPI" ? "requirements.txt" : "Cargo.toml" },
            },
          },
        ],
      });
    }
  }
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "DepPulse",
            informationUri: "https://github.com/TheMoonlightLabs/deppulse",
          },
        },
        results,
      },
    ],
  };
}

export function buildMarkdownReport(scanResult) {
  const lines = [
    `# DepPulse Dependency Report`,
    ``,
    `- **Health Score:** ${scanResult.healthScore ?? "N/A"}/100`,
    `- **Total Dependencies:** ${(scanResult.dependencies || []).length}`,
    ``,
    `| Package | Version | Ecosystem | Severity | Advisories | Fix |`,
    `| --- | --- | --- | --- | --- | --- |`,
  ];
  for (const dep of scanResult.dependencies || []) {
    const advs = (dep.advisories || []).map((a) => a.id).join(", ") || "None";
    const fix = (dep.advisories || []).find((a) => a.fixed)?.fixed || "—";
    lines.push(`| ${dep.name} | ${dep.version} | ${dep.ecosystem} | ${dep.severity || "CLEAN"} | ${advs} | ${fix} |`);
  }
  return lines.join("\n");
}

function localPreviewScan(parsed) {
  const dependencies = parsed.dependencies.map((d) => ({
    ...d,
    severity: "CLEAN",
    advisories: [],
  }));
  return {
    mode: "local-preview",
    healthScore: 100,
    dependencies,
  };
}

// Browser wiring (only runs when document is present)
if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  let lastResult = null;

  const showError = (msg) => {
    const el = $("errorBanner");
    el.textContent = msg;
    el.hidden = !msg;
  };

  const renderResults = (data) => {
    lastResult = data;
    $("resultsSection").hidden = false;
    $("kpiScore").textContent = `${data.healthScore ?? 100}/100`;
    $("kpiTotal").textContent = String((data.dependencies || []).length);

    let critHigh = 0;
    let medLow = 0;
    for (const d of data.dependencies || []) {
      if (d.severity === "CRITICAL" || d.severity === "HIGH") critHigh++;
      else if (d.severity === "MEDIUM" || d.severity === "LOW") medLow++;
    }
    $("kpiCritHigh").textContent = String(critHigh);
    $("kpiMedLow").textContent = String(medLow);
    filterAndRenderTable();
  };

  const filterAndRenderTable = () => {
    if (!lastResult) return;
    const q = $("searchInput").value.trim().toLowerCase();
    const sev = $("severityFilter").value;
    const tbody = $("resultsBody");
    tbody.innerHTML = "";

    for (const dep of lastResult.dependencies || []) {
      if (sev !== "ALL" && (dep.severity || "CLEAN") !== sev) continue;
      const advIds = (dep.advisories || []).map((a) => a.id).join(", ");
      if (q && !dep.name.toLowerCase().includes(q) && !advIds.toLowerCase().includes(q)) continue;

      const tr = document.createElement("tr");
      const fix = (dep.advisories || []).find((a) => a.fixed)?.fixed;
      tr.innerHTML = `
        <td><code>${dep.name}</code></td>
        <td><code>${dep.version}</code></td>
        <td>${dep.ecosystem}</td>
        <td><span class="badge badge-${dep.severity || "CLEAN"}">${dep.severity || "CLEAN"}</span></td>
        <td>${advIds || "—"}</td>
        <td>${fix ? `Upgrade to <code>${fix}</code>` : "Up to date"}</td>
      `;
      tbody.appendChild(tr);
    }
  };

  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-sample");
      $("manifestInput").value = SAMPLES[key] || "";
      $("ecosystemSelect").value = "auto";
      showError("");
    });
  });

  $("fileInput").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $("manifestInput").value = await file.text();
    showError("");
  });

  $("clearBtn").addEventListener("click", () => {
    $("manifestInput").value = "";
    $("resultsSection").hidden = true;
    showError("");
  });

  $("scanBtn").addEventListener("click", async () => {
    showError("");
    const raw = $("manifestInput").value;
    if (!raw.trim()) {
      showError("Please paste or upload a dependency manifest first.");
      return;
    }
    let parsed;
    try {
      parsed = parseManifest(raw, $("ecosystemSelect").value);
    } catch (err) {
      showError(`Invalid manifest: ${err.message}`);
      return;
    }

    const workerUrl = $("workerUrl").value.trim().replace(/\/$/, "");
    if (!workerUrl) {
      $("modeBadge").textContent = "Local Preview";
      renderResults(localPreviewScan(parsed));
      return;
    }

    try {
      $("modeBadge").textContent = "Scanning...";
      const eco = parsed.ecosystem;
      const filename = eco === "npm" ? "package.json" : eco === "PyPI" ? "requirements.txt" : "Cargo.toml";
      const res = await fetch(`${workerUrl}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: raw, filename }),
      });
      if (!res.ok) throw new Error(`Worker returned HTTP ${res.status}`);
      const data = await res.json();
      const normalized = data.packages
        ? {
            healthScore: data.summary?.averageScore ?? 100,
            dependencies: data.packages.map((p) => ({
              name: p.name,
              version: p.version,
              ecosystem: p.ecosystem || eco,
              severity: (p.risk === "healthy" ? "clean" : p.risk || "clean").toUpperCase(),
              advisories: p.advisories || [],
            })),
          }
        : data;
      $("modeBadge").textContent = "Live Worker";
      renderResults(normalized);
    } catch (err) {
      $("modeBadge").textContent = "Worker Error";
      showError(`Worker scan failed (${err.message}). Showing local parse preview.`);
      renderResults(localPreviewScan(parsed));
    }
  });

  $("searchInput").addEventListener("input", filterAndRenderTable);
  $("severityFilter").addEventListener("change", filterAndRenderTable);

  const downloadFile = (filename, content, type) => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  $("exportJsonBtn").addEventListener("click", () => {
    if (lastResult) downloadFile("deppulse-report.json", JSON.stringify(lastResult, null, 2), "application/json");
  });

  $("exportSarifBtn").addEventListener("click", () => {
    if (lastResult) downloadFile("deppulse-report.sarif", JSON.stringify(buildSarifReport(lastResult), null, 2), "application/sarif+json");
  });

  $("copyMdBtn").addEventListener("click", async () => {
    if (lastResult) await navigator.clipboard.writeText(buildMarkdownReport(lastResult));
  });
}
