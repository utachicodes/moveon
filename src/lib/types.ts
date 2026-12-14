// moveon-scan-ignore: type unions name algorithms
export type Severity = "high" | "moderate" | "info" | "positive";
export type Sensitivity = "public" | "internal" | "confidential";
export type Retention = "short" | "long" | "permanent";

export interface ScanContext {
  sensitivity: Sensitivity;
  retention: Retention;
  publicFacing: boolean;
}
export type Confidence = "high" | "medium" | "low";
export type Usage = "confirmed" | "suspected" | "unknown";
export type Exposure = "internet" | "internal" | "local" | "unknown";
export type Complexity = "low" | "medium" | "high";
export type Algorithm = "RSA" | "ECDSA" | "ECDH" | "Ed25519" | "DSA" | "TLS" | "JWT" | "Unknown";
export type Category = "source" | "dependency" | "configuration" | "infrastructure";

export interface Evidence {
  file: string;
  line: number | null;
  snippet: string;
  ruleId: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  algorithm: Algorithm;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  usage: Usage;
  exposure: Exposure;
  complexity: Complexity;
  detail: string;
  recommendation: string;
  replacement: string;
  references: string[];
  evidence: Evidence[];
  tags: string[];
}

export interface InventoryItem {
  name: string;
  type: string;
  exposure: Exposure;
  algorithm?: Algorithm;
  detail?: string;
}

export interface ScanFile {
  path: string;
  content: string;
}

export type ScanInput =
  | { kind: "upload" | "manual"; name: string; files: ScanFile[]; inventory: InventoryItem[]; stack: string[]; context: ScanContext }
  | { kind: "github"; name: string; repo: string; files: ScanFile[]; inventory: InventoryItem[]; stack: string[]; limits: string[]; context: ScanContext };

export interface ProjectSummary {
  total: number;
  high: number;
  moderate: number;
  info: number;
  positive: number;
  confirmed: number;
  suspected: number;
  internetFacing: number;
  posture: "needs-work" | "in-progress" | "no-findings";
}

export interface Project {
  id: string;
  name: string;
  source: { kind: ScanInput["kind"] | "website"; ref: string };
  stack: string[];
  createdAt: string;
  filesScanned: number;
  findings: Finding[];
  summary: ProjectSummary;
  limits: string[];
  context: ScanContext;
}
