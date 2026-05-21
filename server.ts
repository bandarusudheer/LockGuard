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
import { parsePackageLock, parseRequirementsTxt, parsePipfileLock, parsePoetryLock } from "./parser";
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
interface DetectedLockfile {
  path: string;
  type: "npm" | "requirements" | "pipfile" | "poetry";
}

function detectLockfiles(root: string): DetectedLockfile[] {
  const found: DetectedLockfile[] = [];

  // npm
  const npmTop    = path.join(root, "package-lock.json");
  const npmHidden = path.join(root, "node_modules", ".package-lock.json");
  if (fs.existsSync(npmTop))         found.push({ path: npmTop, type: "npm" });
  else if (fs.existsSync(npmHidden)) found.push({ path: npmHidden, type: "npm" });

  // Python — requirements.txt
  const reqTxt = path.join(root, "requirements.txt");
  if (fs.existsSync(reqTxt)) found.push({ path: reqTxt, type: "requirements" });

  // Python — Pipfile.lock
  const pipLock = path.join(root, "Pipfile.lock");
  if (fs.existsSync(pipLock)) found.push({ path: pipLock, type: "pipfile" });

  // Python — poetry.lock
  const poetryLock = path.join(root, "poetry.lock");
  if (fs.existsSync(poetryLock)) found.push({ path: poetryLock, type: "poetry" });

  return found;
}

// ── Parse packages from detected lockfiles ───────────────────────────────────
function parseDetectedLockfiles(root: string, lockfiles: DetectedLockfile[]): Package[] {
  const allPackages: Package[] = [];

  for (const lf of lockfiles) {
    try {
      let result;
      switch (lf.type) {
        case "npm":
          result = parsePackageLock(root, lf.path);
          break;
        case "requirements":
          result = parseRequirementsTxt(lf.path);
          break;
        case "pipfile":
          result = parsePipfileLock(lf.path);
          break;
        case "poetry":
          result = parsePoetryLock(lf.path);
          break;
      }
      allPackages.push(...result.packages);
      connection.console.log(`[lockguard] Parsed ${result.packages.length} packages from ${path.basename(lf.path)}`);
    } catch (err) {
      connection.console.error(`[lockguard] Failed to parse ${lf.path}: ${(err as Error).message}`);
    }
  }

  return allPackages;
}

// ── Scan ──────────────────────────────────────────────────────────────────────
async function triggerScan() {
  if (!projectRoot) return;
  stopNetworkPolling();

  const lockfiles = detectLockfiles(projectRoot);

  if (lockfiles.length === 0) {
    if (!installPromptShown) {
      installPromptShown = true;
      connection.window.showInformationMessage(
        "LockGuard: No lockfile found. Supports package-lock.json, requirements.txt, Pipfile.lock, and poetry.lock."
      );
    }
    return;
  }

  installPromptShown = false;

  try {
    const packages = parseDetectedLockfiles(projectRoot, lockfiles);

    // Build current package map from lockfiles
    const currentMap = new Map<string, Package>();
    for (const pkg of packages) {
      currentMap.set(`${pkg.name}@${pkg.version}`, pkg);
    }

    // Evict entries for packages no longer in any lockfile
    for (const key of vulnCache.keys()) {
      if (!currentMap.has(key)) vulnCache.delete(key);
    }

    // Query OSV only for packages with no cache entry or a stale one.
    // Deduplicate by name@version — lockfiles can list the same package multiple times.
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

    publishAllDiagnostics(projectRoot, results, lockfiles);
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

/** Resolve the manifest file where diagnostics (squiggles) should appear */
function resolveManifestPath(root: string, lockfiles: DetectedLockfile[]): Map<string, string> {
  const manifests = new Map<string, string>(); // ecosystem → manifest file path

  const hasPython = lockfiles.some((lf) => lf.type !== "npm");
  const hasNpm    = lockfiles.some((lf) => lf.type === "npm");

  if (hasNpm) {
    manifests.set("npm", path.join(root, "package.json"));
  }

  if (hasPython) {
    // Prefer pyproject.toml > Pipfile > requirements.txt for showing squiggles
    const pyproject = path.join(root, "pyproject.toml");
    const pipfile   = path.join(root, "Pipfile");
    const reqTxt    = path.join(root, "requirements.txt");

    if (fs.existsSync(pyproject))     manifests.set("PyPI", pyproject);
    else if (fs.existsSync(pipfile))  manifests.set("PyPI", pipfile);
    else if (fs.existsSync(reqTxt))   manifests.set("PyPI", reqTxt);
  }

  return manifests;
}

function publishAllDiagnostics(root: string, results: ScanResult[], lockfiles: DetectedLockfile[]) {
  const manifests = resolveManifestPath(root, lockfiles);

  // Split results by ecosystem
  const npmResults  = results.filter((r) => r.package.ecosystem === "npm");
  const pypiResults = results.filter((r) => r.package.ecosystem === "PyPI");

  // Publish npm diagnostics to package.json
  const npmManifest = manifests.get("npm");
  if (npmManifest) {
    let text = "";
    try { text = fs.readFileSync(npmManifest, "utf8"); } catch {}
    const diagnostics = buildDiagnostics(npmResults, text, "npm");
    connection.sendDiagnostics({ uri: pathToFileURL(npmManifest).toString(), diagnostics });
  }

  // Publish Python diagnostics to the best manifest file
  const pyManifest = manifests.get("PyPI");
  if (pyManifest) {
    let text = "";
    try { text = fs.readFileSync(pyManifest, "utf8"); } catch {}
    const diagnostics = buildDiagnostics(pypiResults, text, "PyPI");
    connection.sendDiagnostics({ uri: pathToFileURL(pyManifest).toString(), diagnostics });
  }
}

documents.listen(connection);
connection.listen();
