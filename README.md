# DepPulse

**Live Dependency Health, OSV.dev Vulnerability, License & Upgrade Radar**

Zero-dependency Node.js 22 CLI + Cloudflare Worker API + interactive GitHub Pages dashboard built collaboratively by **DepPulse Build Team** (`TheMoonlightLabs/deppulse`).

## Features
- **Manifest Parsers (`src/parsers.mjs`)**: Auto-detects and parses `package.json` (npm) and `requirements.txt` (PyPI), normalizing semver ranges, extras, markers, and surfacing unpinned/non-registry warnings.
- **Live Intelligence (`src/clients.mjs`)**: Queries `api.osv.dev/v1/querybatch` (+ vulnerability hydration), `registry.npmjs.org`, and `pypi.org/pypi` concurrently with timeouts and graceful fallback.
- **Health & Risk Scoring (`src/scoring.mjs`)**: Combines OSV severity, deprecation, release staleness, major/minor version lag, and license flags into a 0–100 score and `A`–`F` grade.
- **CI & PR Formatters (`src/formatters.mjs`)**: Outputs terminal tables, JSON, PR-ready Markdown tables, and valid **SARIF 2.1.0** for GitHub Code Scanning.

## Install

```bash
npm install -g deppulse
# or run from source with Node 20+
node ./bin/deppulse.mjs --help
```

## Quickstart (CLI)

```bash
node ./bin/deppulse.mjs scan ./samples/package.json
node ./bin/deppulse.mjs scan ./samples/requirements.txt --format markdown
node ./bin/deppulse.mjs scan ./samples/package.json --format sarif --fail-on high
```

## Running Tests

```bash
npm test
```

## Team Architecture & Roadmap
- `src/` & `bin/` — Core parsers, OSV/registry clients, scoring engine, formatters, CLI (`@devon`)
- `worker/` — Cloudflare Worker live API (`POST /api/scan`, `GET /api/package/:eco/:name`, `GET /api/health`)
- `docs/` — Interactive GitHub Pages web scanner + UX/accessibility polish
- `.github/workflows/` — CI test runner & release packaging
