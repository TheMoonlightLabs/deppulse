/**
 * Live registry & OSV.dev API clients with concurrency limits and timeouts.
 */

import { detectAndParse } from "./parsers.mjs";
import { computePackageHealth, summarizeScan } from "./scoring.mjs";

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000, fetchImpl = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Query OSV.dev in batches of 100 packages.
 * Returns a Map keyed by `${ecosystem}:${name}:${version}` -> array of vuln objects.
 */
export async function queryOsvBatch(packages, { fetchImpl = fetch, hydrateDetails = true } = {}) {
  const map = new Map();
  const queryable = packages.filter((p) => p.version);
  if (queryable.length === 0) return map;

  const chunkSize = 100;
  const vulnIdsToHydrate = new Set();

  for (let i = 0; i < queryable.length; i += chunkSize) {
    const chunk = queryable.slice(i, i + chunkSize);
    const body = {
      queries: chunk.map((p) => ({
        version: p.version,
        package: { name: p.name, ecosystem: p.ecosystem },
      })),
    };

    try {
      const res = await fetchWithTimeout(
        OSV_BATCH_URL,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
        10000,
        fetchImpl
      );
      if (!res.ok) continue;
      const data = await res.json();
      const results = Array.isArray(data.results) ? data.results : [];
      for (let j = 0; j < chunk.length; j++) {
        const p = chunk[j];
        const key = `${p.ecosystem}:${p.name}:${p.version}`;
        const vulns = Array.isArray(results[j]?.vulns) ? results[j].vulns : [];
        map.set(key, vulns);
        for (const v of vulns) {
          if (v.id) vulnIdsToHydrate.add(v.id);
        }
      }
    } catch {
      // Graceful degradation on network timeout
    }
  }

  // OSV querybatch returns only { id, modified }; hydrate up to 25 unique vulns for severity/summary
  if (hydrateDetails && vulnIdsToHydrate.size > 0) {
    const detailsMap = new Map();
    const ids = Array.from(vulnIdsToHydrate).slice(0, 25);
    await runWithConcurrency(ids, 6, async (id) => {
      try {
        const res = await fetchWithTimeout(
          `${OSV_VULN_URL}/${encodeURIComponent(id)}`,
          { headers: { Accept: "application/json" } },
          6000,
          fetchImpl
        );
        if (res.ok) {
          detailsMap.set(id, await res.json());
        }
      } catch {
        // Ignore individual hydration errors
      }
    });

    for (const [key, vulns] of map.entries()) {
      map.set(
        key,
        vulns.map((v) => detailsMap.get(v.id) || v)
      );
    }
  }

  return map;
}

/**
 * Fetch package metadata from npm registry.
 */
export async function fetchNpmMeta(name, { fetchImpl = fetch } = {}) {
  const encoded = encodeURIComponent(name).replace("%40", "@");
  try {
    const res = await fetchWithTimeout(
      `https://registry.npmjs.org/${encoded}`,
      { headers: { Accept: "application/json" } },
      8000,
      fetchImpl
    );
    if (!res.ok) return null;
    const data = await res.json();
    const latestVersion = data["dist-tags"]?.latest || null;
    const latestObj = latestVersion ? data.versions?.[latestVersion] : null;
    const rawLicense = latestObj?.license ?? data.license ?? null;
    const license =
      typeof rawLicense === "string"
        ? rawLicense
        : typeof rawLicense?.type === "string"
        ? rawLicense.type
        : null;
    const lastPublishedAt =
      (latestVersion && data.time?.[latestVersion]) || data.time?.modified || null;
    const deprecated = Boolean(latestObj?.deprecated);
    return { latestVersion, license, lastPublishedAt, deprecated };
  } catch {
    return null;
  }
}

/**
 * Fetch package metadata from PyPI JSON API.
 */
export async function fetchPypiMeta(name, { fetchImpl = fetch } = {}) {
  try {
    const res = await fetchWithTimeout(
      `https://pypi.org/pypi/${encodeURIComponent(name)}/json`,
      { headers: { Accept: "application/json" } },
      8000,
      fetchImpl
    );
    if (!res.ok) return null;
    const data = await res.json();
    const info = data.info || {};
    const latestVersion = info.version || null;
    const latestFiles = latestVersion ? data.releases?.[latestVersion] : null;
    const lastPublishedAt =
      Array.isArray(latestFiles) && latestFiles.length > 0
        ? latestFiles[0].upload_time_iso_8601 || latestFiles[0].upload_time || null
        : null;
    const license =
      (info.license_expression && info.license_expression.trim()) ||
      (info.license && info.license.length < 60 ? info.license.trim() : null) ||
      null;
    const deprecated = Boolean(info.yanked);
    return { latestVersion, license, lastPublishedAt, deprecated };
  } catch {
    return null;
  }
}

/**
 * Fetch crate metadata from crates.io API.
 */
export async function fetchCratesMeta(name, { fetchImpl = fetch } = {}) {
  try {
    const res = await fetchWithTimeout(
      `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`,
      { headers: { Accept: "application/json", "User-Agent": "DepPulse/0.2.0 (+https://github.com/TheMoonlightLabs/deppulse)" } },
      8000,
      fetchImpl
    );
    if (!res.ok) return null;
    const data = await res.json();
    const crate = data.crate || {};
    const latestVersion = crate.max_stable_version || crate.max_version || crate.newest_version || null;
    const latestObj = Array.isArray(data.versions)
      ? data.versions.find((v) => v.num === latestVersion) || data.versions[0]
      : null;
    return {
      latestVersion,
      license: latestObj?.license || null,
      lastPublishedAt: latestObj?.created_at || crate.updated_at || null,
      deprecated: Boolean(latestObj?.yanked),
    };
  } catch {
    return null;
  }
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  async function next() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current], current);
    }
  }
  const runners = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(runners);
  return results;
}

/**
 * End-to-end manifest scan: parse -> OSV batch + registry metadata -> health scoring -> summary.
 */
export async function scanManifest(
  text,
  { filename = "", offline = false, fetchImpl = fetch, concurrency = 6 } = {}
) {
  const parsed = detectAndParse(text, filename);

  if (offline) {
    const scored = parsed.packages.map((p) => computePackageHealth(p, [], null));
    return summarizeScan(scored, parsed);
  }

  const [osvMap, registryMetas] = await Promise.all([
    queryOsvBatch(parsed.packages, { fetchImpl }),
    runWithConcurrency(parsed.packages, concurrency, (p) =>
      p.ecosystem === "npm"
        ? fetchNpmMeta(p.name, { fetchImpl })
        : p.ecosystem === "crates.io"
        ? fetchCratesMeta(p.name, { fetchImpl })
        : fetchPypiMeta(p.name, { fetchImpl })
    ),
  ]);

  const scored = parsed.packages.map((p, i) => {
    const key = `${p.ecosystem}:${p.name}:${p.version}`;
    const vulns = osvMap.get(key) || [];
    return computePackageHealth(p, vulns, registryMetas[i]);
  });

  return summarizeScan(scored, parsed);
}
