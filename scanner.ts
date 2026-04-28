import { parsePackageLock } from "./parser";
import { queryOSV } from "./osv";
import { ScanReport, ScanResult } from "./types";

export interface ScanOptions {
  includeDev?: boolean;       // scan devDependencies (default: false)
  onlyDirect?: boolean;       // skip transitive deps (default: false)
  minSeverity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"; // filter results
}

export async function scan(
  projectPath: string,
  options: ScanOptions = {}
): Promise<ScanReport> {
  const { includeDev = false, onlyDirect = false, minSeverity } = options;

  // Step 1: Parse lockfile
  const { packages } = parsePackageLock(projectPath);

  // Step 2: Filter packages based on options
  const filtered = packages.filter((pkg) => {
    if (!includeDev && pkg.isDev) return false;
    if (onlyDirect && !pkg.isDirect) return false;
    return true;
  });

  // Step 3: Query OSV for all packages concurrently
  const osvResults = await queryOSV(filtered);

  // Step 4: Build results — only packages that have vulnerabilities
  const results: ScanResult[] = [];

  for (const pkg of filtered) {
    const key = `${pkg.name}@${pkg.version}`;
    let vulns = osvResults.get(key) || [];

    // Apply severity filter if specified
    if (minSeverity) {
      vulns = vulns.filter((v) => severityRank(v.severity) >= severityRank(minSeverity));
    }

    if (vulns.length > 0) {
      results.push({ package: pkg, vulnerabilities: vulns });
    }
  }

  // Sort by highest severity first
  results.sort((a, b) => {
    const aMax = maxSeverityRank(a.vulnerabilities.map((v) => v.severity));
    const bMax = maxSeverityRank(b.vulnerabilities.map((v) => v.severity));
    return bMax - aMax;
  });

  return {
    scannedAt: new Date(),
    projectPath,
    totalPackages: filtered.length,
    vulnerablePackages: results.length,
    results,
  };
}

function severityRank(severity: string): number {
  switch (severity) {
    case "CRITICAL": return 4;
    case "HIGH":     return 3;
    case "MEDIUM":   return 2;
    case "LOW":      return 1;
    default:         return 0;
  }
}

function maxSeverityRank(severities: string[]): number {
  return Math.max(0, ...severities.map(severityRank));
}
