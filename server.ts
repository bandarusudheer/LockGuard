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
import * as os from "os";
import * as dns from "dns";
import { parsePackageLock } from "./parser";
import { queryOSV } from "./osv";
import { Package, Vulnerability, ScanResult } from "./types";
import { buildDiagnostics } from "./diagnostics";

const connection = createConnection(ProposedFeatures.all);
const documents = new TextDocuments(TextDocument);

// ── TTL constants ─────────────────────────────────────────────────────────────
// Vulnerable packages: re-query after 7 days (pick up advisory updates / new fix versions)
// Clean packages: re-query after 12 hours (catch newly published CVEs quickly)
const TTL_VULNERABLE_MS = 7 * 24 * 60 * 60 * 1000;
const TTL_CLEAN_MS      = 12 * 60 * 60 * 1000;

// ── Disk cache location ───────────────────────────────────────────────────────
const CACHE_DIR  = path.join(os.homedir(), ".lockguard");
const CACHE_FILE = path.join(CACHE_DIR, "cache.json");

// ── Cache types ───────────────────────────────────────────────────────────────
interface CacheEntry {
  vulns: Vulnerability[];
  fetchedAt: number; // Date.now() — absolute timestamp, works across restarts
}

// ── Runtime state ─────────────────────────────────────────────────────────────
let projectRoot: string | null = null;
let debounceTimer: ReturnType<typeof setTimeout> | null = null;
let installPromptShown = false;

let vulnCache    = new Map<string, CacheEntry>(); // "name@ver" → { vulns, fetchedAt }
let packageCache = new Map<string, Package>();    // "name@ver" → package metadata
let networkPollTimer: ReturnType<typeof setInterval> | null = null;

// ── Cache helpers ─────────────────────────────────────────────────────────────
function isCacheStale(entry: CacheEntry): boolean {
  const ttl = entry.vulns.length > 0 ? TTL_VULNERABLE_MS : TTL_CLEAN_MS;
  return Date.now() - entry.fetchedAt > ttl;
}

function loadCache(): void {
  try {
    if (!fs.existsSync(CACHE_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(CACHE_FILE, "utf-8")) as Record<string, CacheEntry>;
    vulnCache = new Map(Object.entries(raw));
    connection.console.log(`[lockguard] Loaded ${vulnCache.size} cache entries from disk`);
  } catch {
    vulnCache = new Map();
  }
}

function saveCache(): void {
  try {
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    fs.writeFileSync(CACHE_FILE, JSON.stringify(Object.fromEntries(vulnCache)), "utf-8");
  } catch {
    // non-fatal — next scan re-queries from OSV
  }
}

// ── Network polling ───────────────────────────────────────────────────────────
const NETWORK_POLL_INTERVAL_MS = 5_000;

function startNetworkPolling(): void {
  if (networkPollTimer) return;
  networkPollTimer = setInterval(() => {
    dns.lookup("api.osv.dev", (err) => {
      if (!err) {
        stopNetworkPolling();
        triggerScan();
      }
    });
  }, NETWORK_POLL_INTERVAL_MS);
}

function stopNetworkPolling(): void {
  if (networkPollTimer) {
    clearInterval(networkPollTimer);
    networkPollTimer = null;
  }
}

// ── LSP lifecycle ─────────────────────────────────────────────────────────────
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
  loadCache();
  triggerScan();
});

connection.onDidChangeWatchedFiles((_change: DidChangeWatchedFilesParams) => {
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(triggerScan, 500);
});

// ── Lockfile resolution ───────────────────────────────────────────────────────
function resolveLockfile(root: string): string | null {
  const top    = path.join(root, "package-lock.json");
  const hidden = path.join(root, "node_modules", ".package-lock.json");

  if (fs.existsSync(top))    return top;
  if (fs.existsSync(hidden)) return hidden;
  return null;
}

// ── Scan ──────────────────────────────────────────────────────────────────────
async function triggerScan() {
  if (!projectRoot) return;
  stopNetworkPolling();

  const lockfile = resolveLockfile(projectRoot);

  if (!lockfile) {
    if (!installPromptShown) {
      installPromptShown = true;
      connection.window.showInformationMessage(
        "LockGuard: No package-lock.json found. Run 'npm install' to enable vulnerability scanning."
      );
    }
    return;
  }

  installPromptShown = false;

  try {
    const { packages } = parsePackageLock(projectRoot, lockfile);

    // Build current package map from lockfile
    const currentMap = new Map<string, Package>();
    for (const pkg of packages) {
      currentMap.set(`${pkg.name}@${pkg.version}`, pkg);
    }

    // Evict entries for packages no longer in the lockfile
    for (const key of vulnCache.keys()) {
      if (!currentMap.has(key)) vulnCache.delete(key);
    }

    // Query OSV only for packages with no cache entry or a stale one.
    // Deduplicate by name@version — the lockfile lists nested installs
    // separately so the same name@version can appear multiple times.
    const seen = new Set<string>();
    const toQuery = packages.filter((pkg) => {
      const key = `${pkg.name}@${pkg.version}`;
      const entry = vulnCache.get(key);
      if ((!entry || isCacheStale(entry)) && !seen.has(key)) {
        seen.add(key);
        return true;
      }
      return false;
    });

    if (toQuery.length > 0) {
      connection.sendNotification("lockguard/scanStart", { total: toQuery.length });
      const now = Date.now();
      const fresh = await queryOSV(toQuery, (scanned, total) => {
        connection.sendNotification("lockguard/progress", { scanned, total });
      });
      for (const [key, vulns] of fresh) {
        vulnCache.set(key, { vulns, fetchedAt: now });
      }
    }

    packageCache = currentMap;

    // Assemble results from cache — only packages that have vulnerabilities
    const results: ScanResult[] = [];
    for (const [key, entry] of vulnCache) {
      if (entry.vulns.length === 0) continue;
      const pkg = packageCache.get(key);
      if (pkg) results.push({ package: pkg, vulnerabilities: entry.vulns });
    }

    publishDiagnostics(projectRoot, results);
    connection.sendNotification("lockguard/done", { hadVulns: results.length > 0 });
    saveCache();
  } catch (err) {
    connection.console.error(`Scan error: ${(err as Error).message}`);
    const isNetworkError = err instanceof Error &&
      (err.name === "AbortError" || err.message.toLowerCase().includes("fetch"));
    if (isNetworkError) {
      connection.window.showWarningMessage(
        "LockGuard: Could not reach OSV database. Will retry when network is available."
      );
      startNetworkPolling();
    }
    connection.sendNotification("lockguard/done", { hadVulns: false, error: true });
  }
}

// ── Diagnostics ───────────────────────────────────────────────────────────────
function publishDiagnostics(root: string, results: ScanResult[]) {
  const pkgJsonPath = path.join(root, "package.json");
  const pkgJsonUri  = pathToFileURL(pkgJsonPath).toString();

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
