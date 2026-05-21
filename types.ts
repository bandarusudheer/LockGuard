export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export interface Package {
  name: string;
  version: string;
  ecosystem: "npm" | "PyPI";
  isDev: boolean;
  isDirect: boolean;
}

export interface Vulnerability {
  id: string;           // e.g. CVE-2021-23337
  summary: string;
  severity: Severity;
  cvssScore: number | null;
  fixedVersion: string | null;
  aliases: string[];
  referenceUrl: string;
}

export interface ScanResult {
  package: Package;
  vulnerabilities: Vulnerability[];
}

export interface ScanReport {
  scannedAt: Date;
  projectPath: string;
  totalPackages: number;
  vulnerablePackages: number;
  results: ScanResult[];
}
