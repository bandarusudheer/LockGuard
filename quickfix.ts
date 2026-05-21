import * as vscode from "vscode";
import * as path from "path";

// Only accept well-formed semver strings (e.g. "4.17.21", "1.0.0-beta.1").
// Rejects anything with quotes, newlines, or shell metacharacters that could
// corrupt the manifest when injected via WorkspaceEdit.
const SEMVER_RE = /^\d+\.\d+\.\d+([-+][\w.+]+)?$/;

// Extract fix version from diagnostic message format:
// "[CVE-xxx] (CVSS x.x) summary — fix: 1.2.3"
const FIX_RE = /— fix: ([\d.]+(?:-[\w.+]+)?)\s*$/;

// Extract package name from the quoted string at a package.json diagnostic range:
// "package-name": "^1.2.3"  →  captures  package-name
const PKG_NAME_RE = /^"([^"]+)"/;

// Compare two semver strings — returns true if `a` is strictly greater than `b`.
function isHigher(a: string, b: string): boolean {
  const pa = a.split(/[.-]/).map(Number);
  const pb = b.split(/[.-]/).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff > 0;
  }
  return false;
}

export class VulnFixProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    // Collect the highest fix version and CVE count per package — one action per package.
    const bestFix  = new Map<string, string>(); // packageName → highest fixedVersion
    const vulnCount = new Map<string, number>(); // packageName → total CVE count

    for (const diag of context.diagnostics) {
      if (diag.source !== "lockguard") continue;

      const fixMatch = diag.message.match(FIX_RE);
      if (!fixMatch) continue;
      const fixedVersion = fixMatch[1];
      if (!SEMVER_RE.test(fixedVersion)) continue;

      const rangeText = document.getText(diag.range);
      let packageName: string;
      if (rangeText.startsWith('"')) {
        const nameMatch = rangeText.match(PKG_NAME_RE);
        if (!nameMatch) continue;
        packageName = nameMatch[1];
      } else {
        packageName = rangeText.trim();
        if (!packageName) continue;
      }

      const current = bestFix.get(packageName);
      if (!current || isHigher(fixedVersion, current)) {
        bestFix.set(packageName, fixedVersion);
      }
      vulnCount.set(packageName, (vulnCount.get(packageName) ?? 0) + 1);
    }

    return Array.from(bestFix.entries()).map(([packageName, fixedVersion]) => {
      const count = vulnCount.get(packageName) ?? 1;
      const label = `Update ${packageName} to ${fixedVersion} (fixes ${count} ${count === 1 ? "vulnerability" : "vulnerabilities"})`;
      const action = new vscode.CodeAction(label, vscode.CodeActionKind.QuickFix);
      action.isPreferred = true;
      action.edit = buildVersionBumpEdit(document, packageName, fixedVersion);
      return action;
    });
  }
}

// Routes to the correct edit builder based on the manifest file name.
function buildVersionBumpEdit(
  document: vscode.TextDocument,
  pkgName: string,
  fixedVersion: string
): vscode.WorkspaceEdit {
  const fileName = path.basename(document.uri.fsPath);
  if (fileName === "requirements.txt") {
    return buildRequirementsTxtEdit(document, pkgName, fixedVersion);
  }
  if (fileName === "Pipfile" || fileName === "pyproject.toml") {
    return buildTomlEdit(document, pkgName, fixedVersion);
  }
  return buildPackageJsonEdit(document, pkgName, fixedVersion);
}

// package.json: `"flask": "^2.2.0"` → preserves range prefix (^, ~, >=, …)
function buildPackageJsonEdit(
  document: vscode.TextDocument,
  pkgName: string,
  fixedVersion: string
): vscode.WorkspaceEdit {
  const edit = new vscode.WorkspaceEdit();
  const lines = document.getText().split("\n");
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`"${escaped}"\\s*:\\s*"([^"]+)"`);

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(pattern);
    if (!match) continue;

    const currentVersion = match[1];
    const prefix = currentVersion.match(/^[^0-9]*/)?.[0] ?? "";
    const replacement = `"${prefix}${fixedVersion}"`;
    const valueStart = lines[i].indexOf(`"${currentVersion}"`);
    if (valueStart === -1) continue;

    edit.replace(
      document.uri,
      new vscode.Range(
        new vscode.Position(i, valueStart),
        new vscode.Position(i, valueStart + currentVersion.length + 2)
      ),
      replacement
    );
    break;
  }

  return edit;
}

// requirements.txt: `flask==2.2.0` → replaces the bare version after `==`
function buildRequirementsTxtEdit(
  document: vscode.TextDocument,
  pkgName: string,
  fixedVersion: string
): vscode.WorkspaceEdit {
  const edit = new vscode.WorkspaceEdit();
  const lines = document.getText().split("\n");
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Capture everything up to and including `==`, then the old version
  const pattern = new RegExp(`^(\\s*${escaped}\\s*==\\s*)([\\d][^\\s]*)`, "i");

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(pattern);
    if (!match) continue;

    const prefixLen = match[1].length;
    const oldVersionLen = match[2].length;

    edit.replace(
      document.uri,
      new vscode.Range(
        new vscode.Position(i, prefixLen),
        new vscode.Position(i, prefixLen + oldVersionLen)
      ),
      fixedVersion
    );
    break;
  }

  return edit;
}

// Pipfile / pyproject.toml: `flask = "==2.2.0"` or `flask = "^2.2"`
// Rewrites the version inside the quotes, preserving any leading operator (==, ^, ~=, >=…).
function buildTomlEdit(
  document: vscode.TextDocument,
  pkgName: string,
  fixedVersion: string
): vscode.WorkspaceEdit {
  const edit = new vscode.WorkspaceEdit();
  const lines = document.getText().split("\n");
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Match:  flask = "==2.2.0"  or  flask = "^2.2"  or  flask = "*"
  const pattern = new RegExp(`^\\s*${escaped}\\s*=\\s*"([^"]+)"`, "i");

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(pattern);
    if (!match) continue;

    const currentSpec = match[1]; // e.g. "==2.2.0" or "^2.2"
    const prefix = currentSpec.match(/^[^0-9]*/)?.[0] ?? "";
    const replacement = `"${prefix}${fixedVersion}"`;

    const quoteStart = lines[i].indexOf(`"${currentSpec}"`);
    if (quoteStart === -1) continue;

    edit.replace(
      document.uri,
      new vscode.Range(
        new vscode.Position(i, quoteStart),
        new vscode.Position(i, quoteStart + currentSpec.length + 2)
      ),
      replacement
    );
    break;
  }

  return edit;
}
