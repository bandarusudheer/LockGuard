import {
  createConnection,
  TextDocuments,
  ProposedFeatures,
  InitializeParams,
  InitializeResult,
  TextDocumentSyncKind,
  DidChangeWatchedFilesParams,
} from "vscode-languageserver/node";
import { TextDocument } from "vscode-languageserver-textdocument";
import { fileURLToPath, pathToFileURL } from "url";
import * as path from "path";
import * as fs from "fs";
import { parsePackageLock } from "./parser";
import { queryOSV } from "./osv";
import { Package, Vulnerability, ScanResult } from "./types";
import { buildDiagnostics } from "./diagnostics";

const connection = createConnection(ProposedFeatures.all);
const documents = new TextDocuments(TextDocument);

let projectRoot: string | null = null;
let debounceTimer: ReturnType<typeof setTimeout> | null = null;
let installPromptShown = false;

// Incremental scan state: avoid re-querying OSV for packages that haven't changed
let vulnCache = new Map<string, Vulnerability[]>();   // "name@ver" → vulns
let packageCache = new Map<string, Package>();        // "name@ver" → package

connection.onInitialize((params: InitializeParams): InitializeResult => {
  projectRoot = params.rootUri
    ? fileURLToPath(params.rootUri)
    : (params.rootPath ?? null);

  return {
    capabilities: {
      textDocumentSync: TextDocumentSyncKind.None,
    },
  };
});

connection.onInitialized(() => {
  triggerScan();
});

connection.onDidChangeWatchedFiles((_change: DidChangeWatchedFilesParams) => {
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(triggerScan, 500);
});

function resolveLockfile(root: string): string | null {
  const top    = path.join(root, "package-lock.json");
  const hidden = path.join(root, "node_modules", ".package-lock.json");

  if (fs.existsSync(top))    return top;
  if (fs.existsSync(hidden)) return hidden;
  return null;
}

async function triggerScan() {
  if (!projectRoot) return;

  const lockfile = resolveLockfile(projectRoot);

  if (!lockfile) {
    if (!installPromptShown) {
      installPromptShown = true;
      connection.window.showInformationMessage(
        "DepGuard: No package-lock.json found. Run 'npm install' to enable vulnerability scanning."
      );
    }
    return;
  }

  // Reset so the prompt re-appears if the lockfile is deleted later
  installPromptShown = false;

  try {
    const { packages } = parsePackageLock(projectRoot, lockfile);

    // Build current package map
    const currentMap = new Map<string, Package>();
    for (const pkg of packages) {
      currentMap.set(`${pkg.name}@${pkg.version}`, pkg);
    }

    // Evict stale cache entries (packages removed from lockfile)
    for (const key of vulnCache.keys()) {
      if (!currentMap.has(key)) vulnCache.delete(key);
    }

    // Only query OSV for packages not already in cache
    const toQuery = packages.filter((pkg) => !vulnCache.has(`${pkg.name}@${pkg.version}`));

    if (toQuery.length > 0) {
      const fresh = await queryOSV(toQuery);
      for (const [key, vulns] of fresh) {
        vulnCache.set(key, vulns);
      }
    }

    packageCache = currentMap;

    // Assemble scan results from cache
    const results: ScanResult[] = [];
    for (const [key, vulns] of vulnCache) {
      if (vulns.length === 0) continue;
      const pkg = packageCache.get(key);
      if (pkg) results.push({ package: pkg, vulnerabilities: vulns });
    }

    publishDiagnostics(projectRoot, results);
  } catch (err) {
    connection.console.error(`Scan error: ${(err as Error).message}`);
  }
}

function publishDiagnostics(root: string, results: ScanResult[]) {
  const pkgJsonPath = path.join(root, "package.json");
  const pkgJsonUri = pathToFileURL(pkgJsonPath).toString();

  let pkgJsonText = "";
  try {
    pkgJsonText = fs.readFileSync(pkgJsonPath, "utf8");
  } catch {
    // diagnostics will fall back to line 0
  }

  const diagnostics = buildDiagnostics(results, pkgJsonText);
  connection.sendDiagnostics({ uri: pkgJsonUri, diagnostics });
}

documents.listen(connection);
connection.listen();
