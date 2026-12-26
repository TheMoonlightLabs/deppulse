/**
 * Dependency health & risk scoring engine.
 * Combines OSV vulnerability severity, deprecation, staleness, version lag, and license signals.
 */

const COPYLEFT_PATTERNS = [/\bGPL\b/i, /\bAGPL\b/i, /\bLGPL\b/i, /\bSSPL\b/i];

/**
 * Parse a loose semver string into [major, minor, patch] integers.
 */
export function parseSemverTuple(ver) {
  if (typeof ver !== "string") return null;
  const m = ver.trim().match(/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)];
}

/**
 * Compare current vs latest version and classify lag.
 */
export function classifyVersionLag(current, latest) {
  const c = parseSemverTuple(current);
  const l = parseSemverTuple(latest);
  if (!c || !l) return "unknown";
  if (l[0] > c[0]) return "major";
  if (l[0] === c[0] && l[1] > c[1]) return "minor";
  if (l[0] === c[0] && l[1] === c[1] && l[2] > c[2]) return "patch";
  return "current";
}

/**
 * Extract normalized severity ('critical'|'high'|'medium'|'low') from an OSV vulnerability object.
 */
export function extractOsvSeverity(vuln) {
  if (!vuln || typeof vuln !== "object") return "medium";
  const dbSev = vuln.database_specific?.severity;
  if (typeof dbSev === "string") {
    const u = dbSev.toUpperCase();
    if (u === "CRITICAL") return "critical";
    if (u === "HIGH") return "high";
    if (u === "MODERATE" || u === "MEDIUM") return "medium";
    if (u === "LOW") return "low";
  }
  if (Array.isArray(vuln.severity)) {
    for (const s of vuln.severity) {
      const score = parseFloat(s.score);
      if (!Number.isNaN(score)) {
        if (score >= 9.0) return "critical";
        if (score >= 7.0) return "high";
        if (score >= 4.0) return "medium";
        return "low";
      }
    }
  }
  return "medium";
}

/**
 * Compute health score (0-100) and risk tier for a single dependency.
 */
export function computePackageHealth(pkg, osvVulns = [], registryMeta = null, nowMs = Date.now()) {
  let score = 100;
  const flags = [];

  const normalizedVulns = (Array.isArray(osvVulns) ? osvVulns : []).map((v) => ({
    id: v.id || "UNKNOWN",
    summary: v.summary || v.details?.slice(0, 140) || "Vulnerability reported in OSV",
    severity: extractOsvSeverity(v),
    aliases: Array.isArray(v.aliases) ? v.aliases : [],
    url: v.id ? `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}` : null,
  }));

  let maxSev = null;
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
  for (const v of normalizedVulns) {
    if (!maxSev || sevRank[v.severity] > sevRank[maxSev]) maxSev = v.severity;
    if (v.severity === "critical") score -= 45;
    else if (v.severity === "high") score -= 30;
    else if (v.severity === "medium") score -= 15;
    else score -= 8;
  }
  if (normalizedVulns.length > 0) {
    flags.push(`${normalizedVulns.length} OSV vuln(s) (max: ${maxSev})`);
  }

  const latestVersion = registryMeta?.latestVersion || null;
  const deprecated = Boolean(registryMeta?.deprecated);
  const license = registryMeta?.license || null;
  const lastPublishedAt = registryMeta?.lastPublishedAt || null;

  if (deprecated) {
    score -= 35;
    flags.push("deprecated");
  }

  const versionLag = classifyVersionLag(pkg.version, latestVersion);
  if (versionLag === "major") {
    score -= 15;
    flags.push(`major lag (${pkg.version} -> ${latestVersion})`);
  } else if (versionLag === "minor") {
    score -= 5;
  }

  let staleDays = null;
  if (lastPublishedAt) {
    const ts = Date.parse(lastPublishedAt);
    if (!Number.isNaN(ts)) {
      staleDays = Math.max(0, Math.floor((nowMs - ts) / 86_400_000));
      if (staleDays > 730) {
        score -= 15;
        flags.push(`stale (${Math.floor(staleDays / 365)}y+ since release)`);
      } else if (staleDays > 365) {
        score -= 5;
      }
    }
  }

  if (!license) {
    score -= 5;
    flags.push("unknown license");
  } else if (COPYLEFT_PATTERNS.some((re) => re.test(license))) {
    flags.push(`copyleft license (${license})`);
  }

  score = Math.max(0, Math.min(100, score));

  let risk = "healthy";
  if (maxSev === "critical" || score < 40) risk = "critical";
  else if (maxSev === "high" || deprecated || score < 60) risk = "high";
  else if (maxSev === "medium" || score < 80) risk = "medium";
  else if (maxSev === "low" || score < 95) risk = "low";

  return {
    ecosystem: pkg.ecosystem,
    name: pkg.name,
    group: pkg.group,
    rawSpec: pkg.rawSpec,
    version: pkg.version,
    latestVersion,
    versionLag,
    deprecated,
    license,
    lastPublishedAt,
    staleDays,
    vulnerabilities: normalizedVulns,
    score,
    risk,
    flags,
  };
}

/**
 * Aggregate package results into an overall scan summary.
 */
export function summarizeScan(packages, meta = {}) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, healthy: 0 };
  let totalVulns = 0;
  let scoreSum = 0;

  for (const p of packages) {
    counts[p.risk] = (counts[p.risk] || 0) + 1;
    totalVulns += p.vulnerabilities.length;
    scoreSum += p.score;
  }

  const avgScore = packages.length > 0 ? Math.round(scoreSum / packages.length) : 100;
  let grade = "A";
  if (counts.critical > 0 || avgScore < 50) grade = "F";
  else if (counts.high > 0 || avgScore < 65) grade = "D";
  else if (avgScore < 78) grade = "C";
  else if (avgScore < 90) grade = "B";

  const actionableUpgrades = packages
    .filter((p) => p.latestVersion && p.version && p.versionLag !== "current" && (p.vulnerabilities.length > 0 || p.versionLag === "major"))
    .map((p) => ({
      name: p.name,
      ecosystem: p.ecosystem,
      from: p.version,
      to: p.latestVersion,
      reason: p.vulnerabilities.length > 0 ? `${p.vulnerabilities.length} vuln(s)` : "major version lag",
    }));

  return {
    scannedAt: new Date().toISOString(),
    ecosystem: meta.ecosystem || (packages[0]?.ecosystem ?? "unknown"),
    projectName: meta.projectName || null,
    totalPackages: packages.length,
    totalVulnerabilities: totalVulns,
    averageScore: avgScore,
    grade,
    riskCounts: counts,
    actionableUpgrades,
    warnings: meta.warnings || [],
    packages,
  };
}
