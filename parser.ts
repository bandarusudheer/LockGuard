import * as fs from "fs";
import * as path from "path";
import { Package } from "./types";

interface LockfileV3Package {
  version: string;
  resolved?: string;
  dev?: boolean;
  devOptional?: boolean;
  optional?: boolean;
  dependencies?: Record<string, string>;
}

interface PackageLock {
  name?: string;
  lockfileVersion: number;
  packages?: Record<string, LockfileV3Package>;
  // v1 format
  dependencies?: Record<string, { version: string; dev?: boolean; dependencies?: Record<string, unknown> }>;
}

export interface ParseResult {
  packages: Package[];
  lockfileVersion: number;
}

export function parsePackageLock(projectPath: string, lockfilePath?: string): ParseResult {
  const resolvedPath = lockfilePath ?? path.join(projectPath, "package-lock.json");

  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`No lockfile found at ${resolvedPath}. Run 'npm install' first.`);
  }

  const raw = fs.readFileSync(resolvedPath, "utf-8");
  const lockfile: PackageLock = JSON.parse(raw);

  if (lockfile.lockfileVersion >= 2 && lockfile.packages) {
    return parseV2V3(lockfile, projectPath);
  }

  if (lockfile.lockfileVersion === 1 && lockfile.dependencies) {
    return parseV1(lockfile);
  }

  throw new Error(`Unsupported lockfile version: ${lockfile.lockfileVersion}`);
}

// Parse lockfileVersion 2 and 3 (npm 7+)
// The "packages" map uses keys like "" (root), "node_modules/lodash",
// "node_modules/express/node_modules/qs" etc.
function parseV2V3(lockfile: PackageLock, projectPath: string): ParseResult {
  const packages: Package[] = [];
  const packageJson = readPackageJson(projectPath);
  const directDeps = new Set([
    ...Object.keys(packageJson.dependencies || {}),
    ...Object.keys(packageJson.devDependencies || {}),
  ]);
  const directDevDeps = new Set(Object.keys(packageJson.devDependencies || {}));

  for (const [key, entry] of Object.entries(lockfile.packages!)) {
    if (key === "") continue; // skip root package
    if (!key.startsWith("node_modules/")) continue;

    // Extract the package name from the key
    // e.g. "node_modules/lodash" → "lodash"
    // e.g. "node_modules/@types/node" → "@types/node"
    // e.g. "node_modules/express/node_modules/qs" → "qs" (nested)
    const name = extractPackageName(key);
    if (!name || !entry.version) continue;

    packages.push({
      name,
      version: entry.version,
      ecosystem: "npm",
      isDev: entry.dev === true || entry.devOptional === true,
      isDirect: directDeps.has(name),
    });
  }

  return { packages, lockfileVersion: lockfile.lockfileVersion };
}

// Parse lockfileVersion 1 (npm 6)
function parseV1(lockfile: PackageLock): ParseResult {
  const packages: Package[] = [];

  function walk(
    deps: Record<string, { version: string; dev?: boolean; dependencies?: Record<string, unknown> }>,
    isDirect: boolean
  ) {
    for (const [name, entry] of Object.entries(deps)) {
      packages.push({
        name,
        version: entry.version,
        ecosystem: "npm",
        isDev: entry.dev === true,
        isDirect,
      });
      if (entry.dependencies) {
        walk(
          entry.dependencies as Record<string, { version: string; dev?: boolean; dependencies?: Record<string, unknown> }>,
          false
        );
      }
    }
  }

  walk(lockfile.dependencies!, true);
  return { packages, lockfileVersion: 1 };
}

function extractPackageName(key: string): string {
  // Strip the "node_modules/" prefix chain and get the last package name
  // "node_modules/lodash" → "lodash"
  // "node_modules/@babel/core" → "@babel/core"
  // "node_modules/express/node_modules/qs" → "qs"
  const parts = key.split("node_modules/");
  const last = parts[parts.length - 1];
  return last.replace(/\/$/, ""); // strip trailing slash if any
}

function readPackageJson(projectPath: string): {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
} {
  const p = path.join(projectPath, "package.json");
  if (!fs.existsSync(p)) return {};
  try {
    return JSON.parse(fs.readFileSync(p, "utf-8"));
  } catch {
    return {};
  }
}

// ── Python parsers ────────────────────────────────────────────────────────────

/**
 * Parse requirements.txt — lines like:
 *   flask==2.3.2
 *   requests==2.31.0
 *   # comments and blank lines are skipped
 *   -r other.txt  (ignored)
 *   package>=1.0  (ignored — no pinned version)
 */
export function parseRequirementsTxt(filePath: string): ParseResult {
  const raw = fs.readFileSync(filePath, "utf-8");
  const packages: Package[] = [];

  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("-")) continue;

    // Match "name==version" (exact pin only — ranges are not scannable)
    const match = trimmed.match(/^([A-Za-z0-9_][A-Za-z0-9._-]*)\s*==\s*([\d.]+(?:[.a-zA-Z0-9_-]*))/);
    if (!match) continue;

    packages.push({
      name: normalizePyPIName(match[1]),
      version: match[2],
      ecosystem: "PyPI",
      isDev: false, // requirements.txt has no dev/prod distinction
      isDirect: true,
    });
  }

  return { packages, lockfileVersion: 0 };
}

/**
 * Parse Pipfile.lock — JSON with structure:
 * {
 *   "default": { "flask": { "version": "==2.3.2" }, ... },
 *   "develop": { "pytest": { "version": "==7.4.0" }, ... }
 * }
 */
export function parsePipfileLock(filePath: string): ParseResult {
  const raw = fs.readFileSync(filePath, "utf-8");
  const lockfile = JSON.parse(raw);
  const packages: Package[] = [];

  for (const [section, isDev] of [["default", false], ["develop", true]] as const) {
    const deps = lockfile[section];
    if (!deps || typeof deps !== "object") continue;

    for (const [name, entry] of Object.entries(deps)) {
      const e = entry as { version?: string };
      if (!e.version) continue;

      // Pipfile.lock versions are prefixed with "==" — strip it
      const version = e.version.replace(/^==/, "");

      packages.push({
        name: normalizePyPIName(name),
        version,
        ecosystem: "PyPI",
        isDev,
        isDirect: true, // Pipfile.lock includes transitive deps but doesn't distinguish
      });
    }
  }

  return { packages, lockfileVersion: 0 };
}

/**
 * Parse poetry.lock — TOML-like format with repeated [[package]] blocks:
 * [[package]]
 * name = "flask"
 * version = "2.3.2"
 * description = "..."
 * category = "main"   (poetry <1.2)  or  groups = ["dev"]  (poetry >=1.5)
 */
export function parsePoetryLock(filePath: string): ParseResult {
  const raw = fs.readFileSync(filePath, "utf-8");
  const packages: Package[] = [];

  // Split into [[package]] blocks
  const blocks = raw.split(/^\[\[package\]\]\s*$/m);

  for (const block of blocks) {
    const name = extractTomlValue(block, "name");
    const version = extractTomlValue(block, "version");
    if (!name || !version) continue;

    // Detect dev dependency:
    // poetry <1.2: category = "dev"
    // poetry >=1.5: check if "dev" appears in optional-groups or groups
    const category = extractTomlValue(block, "category");
    const isDev = category === "dev" || /groups\s*=\s*\[.*"dev".*\]/m.test(block);

    packages.push({
      name: normalizePyPIName(name),
      version,
      ecosystem: "PyPI",
      isDev,
      isDirect: true, // poetry.lock doesn't distinguish direct vs transitive
    });
  }

  return { packages, lockfileVersion: 0 };
}

/** Extract a simple string value from a TOML block: key = "value" */
function extractTomlValue(block: string, key: string): string | null {
  const regex = new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m");
  const match = block.match(regex);
  return match ? match[1] : null;
}

/**
 * Normalize PyPI package names — PEP 503:
 * all comparisons should be case-insensitive and treat hyphens,
 * underscores, and periods as equivalent.
 * OSV uses lowercase hyphenated names.
 */
function normalizePyPIName(name: string): string {
  return name.toLowerCase().replace(/[_.]/g, "-");
}
