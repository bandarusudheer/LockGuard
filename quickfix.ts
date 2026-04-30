import * as vscode from "vscode";

// Only accept well-formed semver strings (e.g. "4.17.21", "1.0.0-beta.1").
// Rejects anything with quotes, newlines, or shell metacharacters that could
// corrupt package.json when injected via WorkspaceEdit.
const SEMVER_RE = /^\d+\.\d+\.\d+([-+][\w.+]+)?$/;

// Extract fix version from diagnostic message format:
// "[CVE-xxx] (CVSS x.x) summary — fix: 1.2.3"
const FIX_RE = /— fix: ([\d.]+(?:-[\w.+]+)?)\s*$/;

// Extract package name from the quoted string at the diagnostic range:
// "package-name": "^1.2.3"
const PKG_NAME_RE = /^"([^"]+)"/;

export class VulnFixProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];

    for (const diag of context.diagnostics) {
      if (diag.source !== "lockguard") continue;

      // Extract fix version from the message text
      const fixMatch = diag.message.match(FIX_RE);
      if (!fixMatch) continue;
      const fixedVersion = fixMatch[1];

      // Extract package name from the document at the diagnostic range
      const rangeText = document.getText(diag.range);
      const nameMatch = rangeText.match(PKG_NAME_RE);
      if (!nameMatch) continue;
      const packageName = nameMatch[1];

      // Reject malformed or malicious version strings before touching the file
      if (!SEMVER_RE.test(fixedVersion)) continue;

      const action = new vscode.CodeAction(
        `Update ${packageName} to ${fixedVersion}`,
        vscode.CodeActionKind.QuickFix
      );
      action.diagnostics = [diag];
      action.isPreferred = true;
      action.edit = buildVersionBumpEdit(
        document,
        packageName,
        fixedVersion
      );

      actions.push(action);
    }

    return actions;
  }
}

// Builds a WorkspaceEdit that rewrites the version string for `pkgName` in
// package.json, preserving the existing range prefix (^, ~, >=, etc.).
function buildVersionBumpEdit(
  document: vscode.TextDocument,
  pkgName: string,
  fixedVersion: string
): vscode.WorkspaceEdit {
  const edit = new vscode.WorkspaceEdit();
  const lines = document.getText().split("\n");

  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Matches:  "package-name": "^1.2.3"  or  "1.2.3"  or  ">=1.2.3 <2"
  const pattern = new RegExp(`"${escaped}"\\s*:\\s*"([^"]+)"`);

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(pattern);
    if (!match) continue;

    const currentVersion = match[1];
    // Preserve leading range prefix so "^1.2.3" becomes "^4.0.0", not "4.0.0"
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
