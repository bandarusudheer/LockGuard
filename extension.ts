import * as vscode from "vscode";
import * as path from "path";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
  TransportKind,
} from "vscode-languageclient/node";
import { VulnFixProvider } from "./quickfix";

let client: LanguageClient;
let statusBarItem: vscode.StatusBarItem;
let mediumVulnProvider: MediumVulnProvider;
let lowVulnProvider: LowVulnProvider;

export function activate(context: vscode.ExtensionContext) {
  // Status bar item for MEDIUM severity vulns
  statusBarItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    100
  );
  context.subscriptions.push(statusBarItem);

  // Tree view panel for MEDIUM severity vulns (scrollable alternative to tooltip)
  mediumVulnProvider = new MediumVulnProvider();
  const mediumView = vscode.window.createTreeView("lockGuard.mediumVulns", {
    treeDataProvider: mediumVulnProvider,
    showCollapseAll: false,
  });
  context.subscriptions.push(mediumView);

  // Command to reveal the medium vulns panel (triggered by clicking the status bar badge)
  context.subscriptions.push(
    vscode.commands.registerCommand("lockguard.showMediumVulns", () => {
      vscode.commands.executeCommand("lockGuard.mediumVulns.focus");
    })
  );

  // Tree view panel for LOW severity vulns
  lowVulnProvider = new LowVulnProvider();
  context.subscriptions.push(
    vscode.window.createTreeView("lockGuard.lowVulns", {
      treeDataProvider: lowVulnProvider,
      showCollapseAll: false,
    })
  );

  // Point to compiled server.js next to this file (ts-node in dev, tsc output in prod)
  const serverModule = context.asAbsolutePath(path.join("dist", "server.js"));

  const serverOptions: ServerOptions = {
    run:   { module: serverModule, transport: TransportKind.ipc },
    debug: { module: serverModule, transport: TransportKind.ipc,
             options: { execArgv: ["--inspect=6009"] } },
  };

  const clientOptions: LanguageClientOptions = {
    // Activate when any supported manifest or lockfile is open
    documentSelector: [
      { scheme: "file", pattern: "**/package.json" },
      { scheme: "file", pattern: "**/package-lock.json" },
      { scheme: "file", pattern: "**/requirements.txt" },
      { scheme: "file", pattern: "**/Pipfile" },
      { scheme: "file", pattern: "**/Pipfile.lock" },
      { scheme: "file", pattern: "**/pyproject.toml" },
      { scheme: "file", pattern: "**/poetry.lock" },
    ],
    synchronize: {
      // Tell VS Code which files to watch and relay to the server
      fileEvents: [
        // npm
        vscode.workspace.createFileSystemWatcher("**/package-lock.json"),
        vscode.workspace.createFileSystemWatcher("**/package.json"),
        vscode.workspace.createFileSystemWatcher("**/node_modules/.package-lock.json"),
        // Python
        vscode.workspace.createFileSystemWatcher("**/requirements.txt"),
        vscode.workspace.createFileSystemWatcher("**/Pipfile.lock"),
        vscode.workspace.createFileSystemWatcher("**/poetry.lock"),
      ],
    },
    middleware: {
      // Intercept diagnostics before VS Code renders them so we can apply
      // the severity tiering: CRITICAL/HIGH inline, MEDIUM status bar, LOW panel.
      handleDiagnostics(uri, diagnostics, next) {
        // CRITICAL / HIGH → Error severity → red squiggle inline in package.json
        next(
          uri,
          diagnostics.filter(
            (d) => d.severity === vscode.DiagnosticSeverity.Error
          )
        );

        // MEDIUM → Warning → status bar only, never a squiggle
        updateStatusBar(
          diagnostics.filter(
            (d) => d.severity === vscode.DiagnosticSeverity.Warning
          )
        );

        // LOW / UNKNOWN → Information or Hint → dedicated panel only
        lowVulnProvider.update(
          diagnostics.filter(
            (d) =>
              d.severity === vscode.DiagnosticSeverity.Information ||
              d.severity === vscode.DiagnosticSeverity.Hint
          )
        );
      },
    },
  };

  client = new LanguageClient(
    "lockguard",
    "LockGuard",
    serverOptions,
    clientOptions
  );

  client.start();
  context.subscriptions.push(client);

  // ── Scan progress notifications ──────────────────────────────────────────
  client.onNotification(
    "lockguard/scanStart",
    ({ total }: { total: number }) => {
      showScanningStatus(0, total);
    }
  );

  client.onNotification(
    "lockguard/progress",
    ({ scanned, total }: { scanned: number; total: number }) => {
      showScanningStatus(scanned, total);
    }
  );

  client.onNotification(
    "lockguard/done",
    ({ hadVulns, error }: { hadVulns: boolean; error?: boolean }) => {
      if (error) {
        statusBarItem.hide();
        return;
      }
      if (!hadVulns) {
        statusBarItem.text = "$(check) LockGuard: all clear";
        statusBarItem.backgroundColor = undefined;
        statusBarItem.command = undefined;
        statusBarItem.tooltip = new vscode.MarkdownString("No vulnerabilities found");
        statusBarItem.show();
        setTimeout(() => statusBarItem.hide(), 3000);
      }
    }
  );

  // Register quick-fix provider for all supported manifest files
  const vulnFix = new VulnFixProvider();
  const fixKinds = { providedCodeActionKinds: VulnFixProvider.providedCodeActionKinds };
  for (const selector of [
    { scheme: "file", language: "json",    pattern: "**/package.json" },
    { scheme: "file",                      pattern: "**/requirements.txt" },
    { scheme: "file",                      pattern: "**/Pipfile" },
    { scheme: "file",                      pattern: "**/pyproject.toml" },
  ] as vscode.DocumentSelector[]) {
    context.subscriptions.push(
      vscode.languages.registerCodeActionsProvider(selector, vulnFix, fixKinds)
    );
  }
}

function showScanningStatus(scanned: number, total: number) {
  statusBarItem.text = `$(sync~spin) LockGuard: scanning (${scanned} / ${total})`;
  statusBarItem.backgroundColor = undefined;
  statusBarItem.command = undefined;
  statusBarItem.tooltip = new vscode.MarkdownString("Querying OSV vulnerability database…");
  statusBarItem.show();
}

function updateStatusBar(mediumDiags: vscode.Diagnostic[]) {
  mediumVulnProvider.update(mediumDiags);

  if (mediumDiags.length === 0) {
    statusBarItem.hide();
    return;
  }

  const count = mediumDiags.length;
  statusBarItem.text = `⚠ ${count} medium vuln${count === 1 ? "" : "s"}`;

  // Keep the tooltip short — full list lives in the scrollable tree view panel.
  // Escape markdown metacharacters in advisory text so a crafted summary
  // cannot embed [label](command:...) URIs. isTrusted stays false (default).
  const escapeMd = (s: string) => s.replace(/[[\]()\\`*_{}#+\-.!]/g, "\\$&");
  const preview = mediumDiags.slice(0, 3)
    .map((d) => `- ${escapeMd(d.message)}`).join("\n");
  const more = count > 3 ? `\n\n_…and ${count - 3} more — click to see all_` : "";
  statusBarItem.tooltip = new vscode.MarkdownString(`${preview}${more}`);
  statusBarItem.command = "lockguard.showMediumVulns";

  statusBarItem.backgroundColor = new vscode.ThemeColor(
    "statusBarItem.warningBackground"
  );
  statusBarItem.show();
}

// Tree item carrying one vulnerability diagnostic (shared by Medium and Low panels)
class VulnItem extends vscode.TreeItem {
  constructor(diag: vscode.Diagnostic) {
    // Label is the vuln ID (stored as code), description is the short summary
    const id = typeof diag.code === "object" ? String(diag.code.value) : String(diag.code ?? "");
    super(id, vscode.TreeItemCollapsibleState.None);
    this.description = diag.message;
    this.tooltip = diag.message;
    this.iconPath = new vscode.ThemeIcon("info");

    if (typeof diag.code === "object" && diag.code.target) {
      this.command = {
        title: "Open advisory",
        command: "vscode.open",
        arguments: [diag.code.target],
      };
    }
  }
}

class MediumVulnProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private items: vscode.TreeItem[] = [];

  private readonly _onDidChangeTreeData =
    new vscode.EventEmitter<vscode.TreeItem | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  update(diags: vscode.Diagnostic[]) {
    this.items = diags.map((d) => new VulnItem(d));
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: vscode.TreeItem) {
    return element;
  }

  getChildren(element?: vscode.TreeItem): vscode.TreeItem[] {
    return element ? [] : this.items;
  }
}

class LowVulnProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private items: vscode.TreeItem[] = [];

  private readonly _onDidChangeTreeData =
    new vscode.EventEmitter<vscode.TreeItem | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  update(diags: vscode.Diagnostic[]) {
    this.items = diags.map((d) => new VulnItem(d));
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: vscode.TreeItem) {
    return element;
  }

  getChildren(element?: vscode.TreeItem): vscode.TreeItem[] {
    return element ? [] : this.items;
  }
}

export async function deactivate(): Promise<void> {
  if (client) await client.stop();
}
