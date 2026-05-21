import {
  Diagnostic,
  DiagnosticSeverity,
  Range,
} from "vscode-languageserver/node";
import { ScanResult } from "./types";

// Converts scan results into LSP Diagnostic objects for server.ts to publish.
// Each diagnostic carries a `data` payload so quickfix.ts can act without
// re-parsing — fixedVersion, packageName, cvssScore, isDirect.
export function buildDiagnostics(
  results: ScanResult[],
  manifestText: string,
  ecosystem: "npm" | "PyPI" = "npm"
): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];

  for (const result of results) {
    for (const vuln of result.vulnerabilities) {
      const fixNote = vuln.fixedVersion ? ` — fix: ${vuln.fixedVersion}` : "";
      const cvssNote = vuln.cvssScore !== null ? ` (CVSS ${vuln.cvssScore})` : "";

      diagnostics.push({
        severity: toDiagnosticSeverity(vuln.severity),
        range: ecosystem === "PyPI"
          ? findPythonPackageRange(manifestText, result.package.name)
          : findPackageRange(manifestText, result.package.name),
        message: `[${vuln.id}]${cvssNote} ${vuln.summary}${fixNote}`,
        source: "lockguard",
        code: vuln.id,
        codeDescription: { href: vuln.referenceUrl },
        data: {
          packageName: result.package.name,
          fixedVersion: vuln.fixedVersion,
          cvssScore: vuln.cvssScore,
          isDirect: result.package.isDirect,
        },
      });
    }
  }

  return diagnostics;
}

// Find the line in package.json where a dependency is declared.
// Matches `"pkg-name": "version"` in any section (dependencies, devDependencies, etc.)
// Falls back to line 0 for transitive deps that don't appear in package.json directly.
export function findPackageRange(pkgJsonText: string, pkgName: string): Range {
  const lines = pkgJsonText.split("\n");
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`"${escaped}"\\s*:`);

  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      const col = lines[i].indexOf(`"${pkgName}"`);
      return {
        start: { line: i, character: col },
        end:   { line: i, character: col + pkgName.length + 2 },
      };
    }
  }

  return { start: { line: 0, character: 0 }, end: { line: 0, character: 1 } };
}

// Find the line in a Python manifest where a package is declared.
// Handles three formats:
//   requirements.txt:  flask==2.2.0
//   Pipfile:           flask = "==2.2.0"
//   pyproject.toml:    flask = "^2.2"
// The returned range covers only the package name characters (no quotes/operators),
// so document.getText(range) === pkgName in the quick-fix provider.
export function findPythonPackageRange(text: string, pkgName: string): Range {
  const lines = text.split("\n");
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Match name followed by == (requirements.txt) or = (TOML Pipfile/pyproject)
  const pattern = new RegExp(`^\\s*${escaped}\\s*(==|=)`, "i");

  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      const col = lines[i].toLowerCase().indexOf(pkgName.toLowerCase());
      return {
        start: { line: i, character: col },
        end:   { line: i, character: col + pkgName.length },
      };
    }
  }

  return { start: { line: 0, character: 0 }, end: { line: 0, character: 1 } };
}

function toDiagnosticSeverity(severity: string): DiagnosticSeverity {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":   return DiagnosticSeverity.Error;
    case "MEDIUM": return DiagnosticSeverity.Warning;
    case "LOW":    return DiagnosticSeverity.Information;
    default:       return DiagnosticSeverity.Hint;
  }
}
