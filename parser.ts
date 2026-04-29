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
