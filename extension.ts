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
let lowVulnProvider: LowVulnProvider;

export function activate(context: vscode.ExtensionContext) {
  // Status bar item for MEDIUM severity vulns
  statusBarItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    100
  );
  context.subscriptions.push(statusBarItem);

  // Tree view panel for LOW severity vulns
  // Requires "contributes.views.explorer" entry in the extension package.json:
  //   { "id": "depGuard.lowVulns", "name": "Low Severity Vulnerabilities" }
  lowVulnProvider = new LowVulnProvider();
  context.subscriptions.push(
    vscode.window.createTreeView("depGuard.lowVulns", {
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
    // Activate when package.json or package-lock.json is open
    documentSelector: [
      { scheme: "file", pattern: "**/package.json" },
      { scheme: "file", pattern: "**/package-lock.json" },
    ],
    synchronize: {
      // Tell VS Code which files to watch and relay to the server
      fileEvents: [
        vscode.workspace.createFileSystemWatcher("**/package-lock.json"),
        vscode.workspace.createFileSystemWatcher("**/package.json"),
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
    "depguard",
    "DepGuard",
    serverOptions,
    clientOptions
  );

  client.start();
  context.subscriptions.push(client);

  // Register quick-fix provider for package.json
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      { scheme: "file", language: "json", pattern: "**/package.json" },
      new VulnFixProvider(),
      { providedCodeActionKinds: VulnFixProvider.providedCodeActionKinds }
    )
  );
}

function updateStatusBar(mediumDiags: vscode.Diagnostic[]) {
  if (mediumDiags.length === 0) {
    statusBarItem.hide();
    return;
  }

  const count = mediumDiags.length;
  statusBarItem.text = `⚠ ${count} medium vuln${count === 1 ? "" : "s"}`;
  statusBarItem.tooltip = new vscode.MarkdownString(
    mediumDiags.map((d) => `- ${d.message}`).join("\n")
  );
  statusBarItem.backgroundColor = new vscode.ThemeColor(
    "statusBarItem.warningBackground"
  );
  statusBarItem.show();
}

// Tree item carrying one low-severity vulnerability diagnostic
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
