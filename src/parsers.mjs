/**
 * Zero-dependency manifest parsers for npm (package.json) and PyPI (requirements.txt).
 */

const NON_REGISTRY_PREFIXES = [
  "file:",
  "link:",
  "workspace:",
  "git+",
  "git://",
  "http://",
  "https://",
  "github:",
  "npm:",
];

/**
 * Extract a clean semver-like version string from a range specifier (e.g. "^4.17.20" -> "4.17.20").
 * Returns null if the specifier is non-registry or has no concrete version.
 */
export function normalizeNpmVersion(spec) {
  if (typeof spec !== "string") return null;
  const trimmed = spec.trim();
  if (!trimmed || trimmed === "*" || trimmed === "latest" || trimmed === "next") {
    return null;
  }
  for (const prefix of NON_REGISTRY_PREFIXES) {
    if (trimmed.startsWith(prefix)) return null;
  }
  // Handle OR ranges by taking the first concrete version (conservative for vuln scanning)
  const firstBranch = trimmed.split("||")[0].trim();
  const match = firstBranch.match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  if (match) return match[1];
  const minorMatch = firstBranch.match(/(\d+\.\d+)/);
  if (minorMatch) return `${minorMatch[1]}.0`;
  const majorMatch = firstBranch.match(/^[\^~>=<]*(\d+)$/);
  if (majorMatch) return `${majorMatch[1]}.0.0`;
  return null;
}

/**
 * Parse a package.json string into normalized dependency descriptors.
 */
export function parsePackageJson(text) {
  const warnings = [];
  let data;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new Error(`Invalid package.json: ${err.message}`);
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("Invalid package.json: root must be a JSON object");
  }

  const sections = [
    ["dependencies", "prod"],
    ["devDependencies", "dev"],
    ["optionalDependencies", "optional"],
    ["peerDependencies", "peer"],
  ];

  const seen = new Map();
  for (const [field, group] of sections) {
    const deps = data[field];
    if (!deps || typeof deps !== "object" || Array.isArray(deps)) continue;
    for (const [name, rawSpec] of Object.entries(deps)) {
      if (typeof rawSpec !== "string") {
        warnings.push(`Skipped ${name}: non-string version specifier`);
        continue;
      }
      const version = normalizeNpmVersion(rawSpec);
      if (!version) {
        warnings.push(`Unpinned or non-registry specifier for ${name}: "${rawSpec}"`);
      }
      if (!seen.has(name)) {
        seen.set(name, {
          ecosystem: "npm",
          name,
          rawSpec,
          version,
          group,
        });
      }
    }
  }

  return {
    ecosystem: "npm",
    projectName: typeof data.name === "string" ? data.name : null,
    packages: Array.from(seen.values()),
    warnings,
  };
}

/**
 * Parse a Python requirements.txt string into normalized dependency descriptors.
 */
export function parseRequirementsTxt(text) {
  const warnings = [];
  const seen = new Map();
  const lines = String(text).split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i].trim();
    if (!rawLine || rawLine.startsWith("#")) continue;

    // Strip inline comments
    const withoutComment = rawLine.split(/\s+#/)[0].trim();
    if (!withoutComment) continue;

    // Skip pip options (-r, -c, -e, --index-url, etc.)
    if (withoutComment.startsWith("-")) {
      warnings.push(`Line ${i + 1}: skipped pip directive "${withoutComment}"`);
      continue;
    }

    // Strip environment markers (; python_version < "3.12")
    const mainPart = withoutComment.split(";")[0].trim();
    if (!mainPart) continue;

    // Skip direct URLs / VCS refs
    if (mainPart.includes("://") || mainPart.startsWith("git+")) {
      warnings.push(`Line ${i + 1}: skipped direct URL "${mainPart}"`);
      continue;
    }

    // Match package name, optional [extras], and optional version specifiers
    const match = mainPart.match(
      /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$/
    );
    if (!match) {
      warnings.push(`Line ${i + 1}: could not parse "${mainPart}"`);
      continue;
    }

    const name = match[1];
    const rawSpec = (match[2] || "").trim();
    const normKey = name.toLowerCase().replace(/[-_.]+/g, "-");

    let version = null;
    if (rawSpec) {
      const exactMatch = rawSpec.match(/(?:===|==|~=|>=|<=)\s*([0-9][0-9A-Za-z.*+-]*)/);
      if (exactMatch) {
        version = exactMatch[1].replace(/\.\*$/, ".0");
      }
    }

    if (!version) {
      warnings.push(`Unpinned requirement for ${name}${rawSpec ? ` (${rawSpec})` : ""}`);
    }

    if (!seen.has(normKey)) {
      seen.set(normKey, {
        ecosystem: "PyPI",
        name,
        rawSpec: rawSpec || "*",
        version,
        group: "prod",
      });
    }
  }

  return {
    ecosystem: "PyPI",
    projectName: null,
    packages: Array.from(seen.values()),
    warnings,
  };
}

/**
 * Parse a Rust Cargo.toml string into normalized dependency descriptors.
 */
export function parseCargoToml(text) {
  const warnings = [];
  const seen = new Map();
  const lines = String(text).split(/\r?\n/);
  let currentSection = null;
  let projectName = null;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i].trim();
    if (!rawLine || rawLine.startsWith("#")) continue;

    const sectionMatch = rawLine.match(/^\[([^\]]+)\]/);
    if (sectionMatch) {
      currentSection = sectionMatch[1].trim();
      continue;
    }

    if (currentSection === "package" && !projectName) {
      const nameMatch = rawLine.match(/^name\s*=\s*"([^"]+)"/);
      if (nameMatch) projectName = nameMatch[1];
      continue;
    }

    const group =
      currentSection === "dependencies"
        ? "prod"
        : currentSection === "dev-dependencies"
        ? "dev"
        : currentSection === "build-dependencies"
        ? "build"
        : null;
    if (!group) continue;

    const withoutComment = rawLine.split(/\s+#/)[0].trim();
    const kv = withoutComment.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const name = kv[1];
    const rhs = kv[2].trim();

    let rawSpec = rhs;
    let version = null;
    if (rhs.startsWith('"') || rhs.startsWith("'")) {
      rawSpec = rhs.slice(1, rhs.indexOf(rhs[0], 1));
      version = normalizeNpmVersion(rawSpec);
    } else if (rhs.startsWith("{")) {
      const vMatch = rhs.match(/version\s*=\s*["']([^"']+)["']/);
      if (vMatch) {
        rawSpec = vMatch[1];
        version = normalizeNpmVersion(rawSpec);
      } else {
        warnings.push(`Line ${i + 1}: skipped non-registry crate ${name}`);
      }
    }

    if (!version && !rhs.startsWith("{")) {
      warnings.push(`Unpinned crate ${name}: "${rawSpec}"`);
    }

    if (!seen.has(name)) {
      seen.set(name, {
        ecosystem: "crates.io",
        name,
        rawSpec,
        version,
        group,
      });
    }
  }

  return {
    ecosystem: "crates.io",
    projectName,
    packages: Array.from(seen.values()),
    warnings,
  };
}

/**
 * Auto-detect manifest format by filename or content and parse it.
 */
export function detectAndParse(text, filename = "") {
  const lower = String(filename || "").toLowerCase();
  const trimmed = String(text || "").trim();
  if (!trimmed) {
    throw new Error("Manifest content is empty");
  }
  if (lower.endsWith(".json") || trimmed.startsWith("{")) {
    return parsePackageJson(trimmed);
  }
  if (lower.endsWith(".toml") || /^\[(package|dependencies|dev-dependencies)\]/m.test(trimmed)) {
    return parseCargoToml(trimmed);
  }
  return parseRequirementsTxt(trimmed);
}
