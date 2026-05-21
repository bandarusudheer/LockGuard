import { Package, Vulnerability, Severity } from "./types";

const OSV_BATCH_URL      = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL       = "https://api.osv.dev/v1/vulns";
const BATCH_SIZE         = 1000; // OSV supports up to 1000 per batch
const FETCH_CONCURRENCY  = 100;  // max simultaneous /vulns/{id} requests (OSV has no rate limit)
const FETCH_TIMEOUT_MS   = 10_000;
const RETRY_DELAYS_MS    = [1_000, 3_000, 5_000]; // backoff for 429 responses

interface OsvQuery {
  version: string;
  package: {
    name: string;
    ecosystem: string;
  };
}

// Use a permissive type — OSV response shape varies across ecosystems
// and advisory sources (GHSA, NVD, OSS-Fuzz etc.)
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type OsvVulnerability = Record<string, any>;

interface OsvBatchResponse {
  results: { vulns?: { id: string }[] }[];
}

export async function queryOSV(
  packages: Package[],
  onProgress?: (scanned: number, total: number) => void
): Promise<Map<string, Vulnerability[]>> {
  if (packages.length === 0) return new Map();

  // Deduplicate by name@version — no point querying the same thing twice
  const unique = deduplicatePackages(packages);
  const total  = unique.length;

  // Step 1: querybatch now returns only ID stubs — collect IDs per package
  const batches = chunk(unique, BATCH_SIZE);
  const batchIdResults = await Promise.all(batches.map(runBatchIds));

  // Step 2: Collect all unique vuln IDs across all packages
  const allIds = new Set<string>();
  for (const batchIds of batchIdResults) {
    for (const ids of batchIds) {
      for (const id of ids) allIds.add(id);
    }
  }

  // Step 3: Fetch full vuln records, firing progress after each ID batch.
  // Map ID-fetch progress → approximate package count for the status bar.
  const vulnDetails = await fetchVulnDetails([...allIds], (fetchedIds, totalIds) => {
    if (!onProgress) return;
    const approx = totalIds === 0
      ? total
      : Math.min(Math.round((fetchedIds / totalIds) * total), total);
    onProgress(approx, total);
  });

  // Step 4: Build result map keyed by "name@version"
  const resultMap = new Map<string, Vulnerability[]>();
  let i = 0;
  for (const batchIds of batchIdResults) {
    for (const ids of batchIds) {
      const pkg = unique[i++];
      const key = `${pkg.name}@${pkg.version}`;
      const vulns = ids
        .map((id) => vulnDetails.get(id))
        .filter((v): v is Vulnerability => v !== undefined);
      resultMap.set(key, vulns);
    }
  }

  return resultMap;
}

// Wraps fetch with a hard timeout so a stalled OSV API never blocks the scan.
function fetchWithTimeout(url: string, init?: RequestInit): Promise<Response> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  return fetch(url, { ...init, signal: ac.signal }).finally(() => clearTimeout(timer));
}

// Phase 1: querybatch → returns one array of IDs per package
async function runBatchIds(packages: Package[]): Promise<string[][]> {
  const queries: OsvQuery[] = packages.map((pkg) => ({
    version: pkg.version,
    package: { name: pkg.name, ecosystem: pkg.ecosystem },
  }));

  const response = await fetchWithTimeout(OSV_BATCH_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ queries }),
  });

  if (!response.ok) {
    throw new Error(`OSV API error: ${response.status} ${response.statusText}`);
  }

  const data = (await response.json()) as OsvBatchResponse;
  return data.results.map((result) => (result.vulns || []).map((v) => v.id));
}

// Phase 2: fetch full vuln records in parallel, capped at FETCH_CONCURRENCY.
// onProgress fires after each batch with (fetchedIds, totalIds).
// 429 responses are retried with exponential backoff before being skipped.
async function fetchVulnDetails(
  ids: string[],
  onProgress?: (fetchedIds: number, totalIds: number) => void
): Promise<Map<string, Vulnerability>> {
  const map = new Map<string, Vulnerability>();
  let fetchedIds = 0;

  for (const batch of chunk(ids, FETCH_CONCURRENCY)) {
    const entries = await Promise.all(
      batch.map(async (id) => {
        const response = await fetchWithRetry(`${OSV_VULN_URL}/${id}`);
        if (!response.ok) {
          console.warn(`[lockguard] Failed to fetch vuln ${id}: ${response.status} ${response.statusText}`);
          return null;
        }
        const raw = (await response.json()) as OsvVulnerability;
        return [id, normalizeVuln(raw)] as const;
      })
    );
    for (const entry of entries) {
      if (entry) map.set(entry[0], entry[1]);
    }
    fetchedIds += batch.length;
    onProgress?.(fetchedIds, ids.length);
  }

  return map;
}

// Retries on 429 with fixed backoff delays before giving up.
async function fetchWithRetry(url: string, init?: RequestInit): Promise<Response> {
  for (const delay of RETRY_DELAYS_MS) {
    const response = await fetchWithTimeout(url, init);
    if (response.status !== 429) return response;
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  return fetchWithTimeout(url, init);
}

function normalizeVuln(raw: OsvVulnerability): Vulnerability {
  const severity = extractSeverity(raw);
  const cvssScore = extractCvssScore(raw);
  const fixedVersion = extractFixedVersion(raw);
  const referenceUrl = extractReferenceUrl(raw);
  const aliases: string[] = raw.aliases || [];

  // Prefer CVE ID as the display ID if available in aliases
  // OSV uses GHSA-xxx as the primary id, CVEs are in aliases
  const cveId = aliases.find((a: string) => a.startsWith("CVE-"));
  const displayId = cveId || raw.id;

  // OSV has both `summary` (short) and `details` (full description)
  // Many entries only populate one of them — try both
  const description =
    raw.summary ||
    (raw.details ? raw.details.split("\n")[0].slice(0, 200) : null) ||
    "No description available";

  return {
    id: displayId,
    summary: description,
    severity,
    cvssScore,
    fixedVersion,
    aliases: [raw.id, ...aliases.filter((a: string) => a !== displayId)],
    referenceUrl,
  };
}

function extractSeverity(raw: OsvVulnerability): Severity {
  // Path 1: database_specific.severity (GHSA entries — most npm vulns)
  const dbSeverity = raw.database_specific?.severity?.toUpperCase();
  if (dbSeverity && isValidSeverity(dbSeverity)) return dbSeverity as Severity;

  // Path 2: severity[].score is a CVSS vector — derive severity from AV/AC/PR/UI/S/C/I/A
  // OSV returns the full vector string WITHOUT a numeric score appended
  // e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
  const score = extractCvssScore(raw);
  if (score !== null) {
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    return "LOW";
  }

  // Path 3: some entries put severity in affected[*].database_specific
  for (const affected of raw.affected || []) {
    const affSeverity = affected.database_specific?.severity?.toUpperCase();
    if (affSeverity && isValidSeverity(affSeverity)) return affSeverity as Severity;
  }

  return "UNKNOWN";
}

function extractCvssScore(raw: OsvVulnerability): number | null {
  // OSV severity field is the full CVSS vector string, NOT "vector/score"
  // Parse the numeric score from CVSS v3 vector components

  // Path 1: top-level severity[] (most common)
  for (const s of raw.severity || []) {
    if (s.type === "CVSS_V3" && s.score) {
      const parsed = parseCvssV3Score(s.score);
      if (parsed !== null) return parsed;
    }
  }

  // Path 2: affected[].severity[] — some OSV entries store CVSS here instead
  for (const affected of raw.affected || []) {
    for (const s of affected.severity || []) {
      if (s.type === "CVSS_V3" && s.score) {
        const parsed = parseCvssV3Score(s.score);
        if (parsed !== null) return parsed;
      }
    }
  }

  return null;
}

// Approximate CVSS v3 base score from vector string
// e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
function parseCvssV3Score(vector: string): number | null {
  // If someone included the numeric score at the end (non-standard), grab it
  const trailingScore = vector.match(/\/(\d+\.\d+)$/);
  if (trailingScore) return parseFloat(trailingScore[1]);

  // Parse individual metric values to compute approximate base score
  const vals: Record<string, number> = {
    // Attack Vector
    "AV:N": 0.85, "AV:A": 0.62, "AV:L": 0.55, "AV:P": 0.2,
    // Attack Complexity
    "AC:L": 0.77, "AC:H": 0.44,
    // Privileges Required (scope unchanged)
    "PR:N": 0.85, "PR:L": 0.62, "PR:H": 0.27,
    // User Interaction
    "UI:N": 0.85, "UI:R": 0.62,
    // CIA Impact
    "C:N": 0, "C:L": 0.22, "C:H": 0.56,
    "I:N": 0, "I:L": 0.22, "I:H": 0.56,
    "A:N": 0, "A:L": 0.22, "A:H": 0.56,
  };

  try {
    const scope = vector.includes("S:C");

    const av  = vals[vector.match(/AV:[NALP]/)?.[0] ?? ""] ?? 0;
    const ac  = vals[vector.match(/AC:[LH]/)?.[0] ?? ""] ?? 0;
    const ui  = vals[vector.match(/UI:[NR]/)?.[0] ?? ""] ?? 0;
    const ci  = vals[vector.match(/C:[NLH]/)?.[0] ?? ""] ?? 0;
    const ii  = vals[vector.match(/I:[NLH]/)?.[0] ?? ""] ?? 0;
    const ai  = vals[vector.match(/A:[NLH]/)?.[0] ?? ""] ?? 0;

    // CVSS 3.1 spec: PR weights differ when Scope is Changed
    const prKey = vector.match(/PR:[NLH]/)?.[0] ?? "";
    const pr = scope
      ? ({ "PR:N": 0.85, "PR:L": 0.68, "PR:H": 0.50 }[prKey] ?? 0)
      : (vals[prKey] ?? 0);

    const iss = 1 - (1 - ci) * (1 - ii) * (1 - ai);
    const impact = scope
      ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
      : 6.42 * iss;

    if (impact <= 0) return 0.0;

    const exploitability = 8.22 * av * ac * pr * ui;
    const raw = scope
      ? Math.min(1.08 * (impact + exploitability), 10)
      : Math.min(impact + exploitability, 10);

    return Math.round(raw * 10) / 10;
  } catch {
    return null;
  }
}

function extractFixedVersion(raw: OsvVulnerability): string | null {
  for (const affected of raw.affected || []) {
    // Path 1: ranges[].events[].fixed — only SEMVER/ECOSYSTEM ranges have version strings
    // GIT ranges use commit hashes as fixed values, which are not usable version numbers
    for (const range of affected.ranges || []) {
      if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
      for (const event of range.events || []) {
        if (event.fixed) return event.fixed;
      }
    }

    // Path 2: database_specific.last_known_affected_version_range
    // e.g. "< 4.17.21" — extract the version number
    const lastKnown: string | undefined =
      affected.database_specific?.last_known_affected_version_range;
    if (lastKnown) {
      const match = lastKnown.match(/[<>=!]+\s*([\d.]+(?:-[\w.]+)?)/);
      if (match) return match[1];
    }
  }

  
  // Path 3: top-level database_specific fixed version (less common)
  const topFixed = raw.database_specific?.fixed_version;
  if (topFixed) return topFixed;

  return null;
}


function extractReferenceUrl(raw: OsvVulnerability): string {
  if (!raw.references || raw.references.length === 0) {
    return `https://osv.dev/vulnerability/${raw.id}`;
  }
  // Prefer ADVISORY or WEB references
  const preferred = raw.references.find(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (r: any) => r.type === "ADVISORY" || r.type === "WEB"
  );
  return preferred?.url ?? raw.references[0].url;
}

function isValidSeverity(s: string): boolean {
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(s);
}

function deduplicatePackages(packages: Package[]): Package[] {
  const seen = new Set<string>();
  return packages.filter((pkg) => {
    const key = `${pkg.name}@${pkg.version}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function chunk<T>(arr: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < arr.length; i += size) {
    chunks.push(arr.slice(i, i + size));
  }
  return chunks;
}
