import * as path from "path";
import { scan } from "./scanner";
import { ScanReport, Vulnerability, Severity } from "./types";

const SEVERITY_COLOR = {
  CRITICAL: "\x1b[41m\x1b[97m CRITICAL \x1b[0m",
  HIGH:     "\x1b[31m HIGH     \x1b[0m",
  MEDIUM:   "\x1b[33m MEDIUM   \x1b[0m",
  LOW:      "\x1b[36m LOW      \x1b[0m",
  UNKNOWN:  "\x1b[90m UNKNOWN  \x1b[0m",
};

const SEVERITY_ICON = {
  CRITICAL: "🔴",
  HIGH:     "🟠",
  MEDIUM:   "🟡",
  LOW:      "🔵",
  UNKNOWN:  "⚪",
};

async function main() {
  const projectPath = path.resolve(process.argv[2] || ".");

  console.log(`\n🔍 Scanning: ${projectPath}\n`);

  try {
    const report = await scan(projectPath, {
      includeDev: false,
      onlyDirect: false,
    });

    printReport(report);
  } catch (err) {
    console.error(`\n❌ Error: ${(err as Error).message}\n`);
    process.exit(1);
  }
}

function printReport(report: ScanReport) {
  const duration = Date.now() - report.scannedAt.getTime();

  console.log("─".repeat(60));
  console.log(`  Packages scanned : ${report.totalPackages}`);
  console.log(`  Vulnerable       : ${report.vulnerablePackages}`);
  console.log(`  Scan time        : ${Math.abs(duration)}ms`);
  console.log("─".repeat(60));

  if (report.results.length === 0) {
    console.log("\n✅  No vulnerabilities found in production dependencies.\n");
    return;
  }

  for (const result of report.results) {
    const { package: pkg, vulnerabilities } = result;
    const label = pkg.isDirect ? "direct" : "transitive";
    console.log(`\n📦 ${pkg.name}@${pkg.version}  (${label})`);

    for (const vuln of vulnerabilities) {
      printVuln(vuln);
    }
  }

  printSummary(report);
}

function printVuln(vuln: Vulnerability) {
  const icon = SEVERITY_ICON[vuln.severity] ?? "⚪";
  const badge = SEVERITY_COLOR[vuln.severity] ?? vuln.severity;

  console.log(`\n  ${icon} ${badge} ${vuln.id}`);
  console.log(`     ${vuln.summary}`);

  if (vuln.cvssScore !== null) {
    console.log(`     CVSS score  : ${vuln.cvssScore}`);
  }
  if (vuln.fixedVersion) {
    console.log(`     \x1b[32mFixed in    : ${vuln.fixedVersion}\x1b[0m`);
  } else {
    console.log(`     \x1b[31mNo fix available yet\x1b[0m`);
  }
  if (vuln.aliases.length > 0) {
    console.log(`     Aliases     : ${vuln.aliases.join(", ")}`);
  }
  console.log(`     Reference   : ${vuln.referenceUrl}`);
}

function printSummary(report: ScanReport) {
  const counts: Record<Severity, number> = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0,
  };

  for (const result of report.results) {
    for (const v of result.vulnerabilities) {
      counts[v.severity]++;
    }
  }

  console.log("\n" + "─".repeat(60));
  console.log("  Summary");
  console.log("─".repeat(60));
  if (counts.CRITICAL > 0) console.log(`  🔴 Critical : ${counts.CRITICAL}`);
  if (counts.HIGH > 0)     console.log(`  🟠 High     : ${counts.HIGH}`);
  if (counts.MEDIUM > 0)   console.log(`  🟡 Medium   : ${counts.MEDIUM}`);
  if (counts.LOW > 0)      console.log(`  🔵 Low      : ${counts.LOW}`);
  console.log("─".repeat(60) + "\n");
}

main();
