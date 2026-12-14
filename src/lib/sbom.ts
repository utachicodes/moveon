// moveon-scan-ignore: SBOM checker names the algorithms it looks for
// Parses CycloneDX, SPDX, or a simple package list and queries OSV for
// version-specific vulnerability evidence. Crypto package detection stays
// deterministic; OSV results are added as separate findings.

import { REPLACEMENTS } from "./standards";
import { summarize } from "./scanner";
import { DEFAULT_CONTEXT } from "./score";
import { randomUUID } from "node:crypto";
import type { Algorithm, Finding, Project, Severity } from "./types";

const ORDER: Record<Severity, number> = { high: 0, moderate: 1, info: 2, positive: 3 };

const CRYPTO: { pattern: RegExp; algorithm: Algorithm; label: string }[] = [
  { pattern: /^(?:jsonwebtoken|jose|pyjwt|authlib)$/i, algorithm: "JWT", label: "JWT library" },
  { pattern: /^(?:node-forge|jsrsasign|pkijs|openssl|pyopenssl|bouncycastle|org\.bouncycastle.*)$/i, algorithm: "RSA", label: "General crypto library" },
  { pattern: /^(?:pycryptodome|cryptography|crypto-js|webcrypto)$/i, algorithm: "RSA", label: "General crypto library" },
  { pattern: /^(?:ecdsa|pynacl|libsodium|secp256k1)$/i, algorithm: "ECDSA", label: "Elliptic curve library" },
  { pattern: /^(?:liboqs|oqs-provider|pqcrypto|mlkem|mldsa|kyber|dilithium)$/i, algorithm: "Unknown", label: "Post-quantum library" },
];

export interface SbomPackage {
  name: string;
  version: string | null;
  ecosystem: string | null;
}

interface OsvVuln {
  id: string;
  summary?: string;
  severity?: { type?: string; score?: string }[];
}

function ecosystemOf(purl: string | null): string | null {
  if (!purl) return null;
  if (/^pkg:npm\//i.test(purl)) return "npm";
  if (/^pkg:pypi\//i.test(purl)) return "PyPI";
  if (/^pkg:maven\//i.test(purl)) return "Maven";
  if (/^pkg:golang\//i.test(purl)) return "Go";
  if (/^pkg:cargo\//i.test(purl)) return "crates.io";
  if (/^pkg:nuget\//i.test(purl)) return "NuGet";
  if (/^pkg:gem\//i.test(purl)) return "RubyGems";
  return null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : null;
}

function usableName(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

export function parseSbom(text: string): SbomPackage[] {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("The SBOM is not valid JSON.");
  }

  const packages: SbomPackage[] = [];
  const seen = new Set<string>();
  const add = (pkg: SbomPackage) => {
    // SbomPackage drops the purl itself, so name+version+ecosystem is the identity left.
    const key = `${pkg.ecosystem ?? ""}\0${pkg.name}\0${pkg.version ?? ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    packages.push(pkg);
  };
  if (Array.isArray(data)) {
    for (const item of data) {
      const entry = asRecord(item);
      const name = entry ? usableName(entry.name) : null;
      if (!entry || !name) continue;
      add({ name, version: typeof entry.version === "string" ? entry.version : null, ecosystem: ecosystemOf(typeof entry.purl === "string" ? entry.purl : null) });
    }
  } else if (data && typeof data === "object") {
    const root = data as Record<string, unknown>;
    if (root.bomFormat === "CycloneDX" && Array.isArray(root.components)) {
      for (const item of root.components) {
        const component = asRecord(item);
        const name = component ? usableName(component.name) : null;
        if (!component || !name) continue;
        add({
          name,
          version: typeof component.version === "string" ? component.version : null,
          ecosystem: ecosystemOf(typeof component.purl === "string" ? component.purl : null),
        });
      }
    } else if (typeof root.spdxVersion === "string" && Array.isArray(root.packages)) {
      for (const item of root.packages) {
        const entry = asRecord(item);
        const name = entry ? usableName(entry.name) : null;
        if (!entry || !name) continue;
        let purl: unknown;
        if (Array.isArray(entry.externalRefs)) {
          for (const rawRef of entry.externalRefs) {
            const locator = asRecord(rawRef)?.referenceLocator;
            if (typeof locator === "string" && /^pkg:/i.test(locator)) {
              purl = locator;
              break;
            }
          }
        }
        add({
          name,
          version: typeof entry.versionInfo === "string" ? entry.versionInfo : null,
          ecosystem: ecosystemOf(typeof purl === "string" ? purl : null),
        });
      }
    }
  }

  if (!packages.length) throw new Error("No packages were found in this SBOM. Use CycloneDX, SPDX JSON, or a JSON package array.");
  return packages.slice(0, 500);
}

function cryptoFinding(pkg: SbomPackage, label: string, algorithm: Algorithm): Finding {
  return {
    id: `sbom-${pkg.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
    ruleId: "sbom-crypto-package",
    title: `${label}: ${pkg.name}${pkg.version ? ` ${pkg.version}` : ""}`,
    algorithm,
    category: "dependency",
    severity: "moderate",
    confidence: "high",
    usage: "suspected",
    exposure: "unknown",
    complexity: "medium",
    detail: `An SBOM lists ${pkg.name}${pkg.version ? ` version ${pkg.version}` : ""}. A package entry does not prove the crypto code path runs. Confirm the call site before assigning work.`,
    recommendation: `Verify actual usage, then map the confirmed algorithm to ${REPLACEMENTS[algorithm].primary}.`,
    replacement: REPLACEMENTS[algorithm].primary,
    references: REPLACEMENTS[algorithm].references,
    evidence: [{ file: "SBOM", line: null, snippet: `${pkg.name}${pkg.version ? `@${pkg.version}` : ""} (${pkg.ecosystem ?? "unknown ecosystem"})`, ruleId: "sbom-crypto-package" }],
    tags: ["sbom", "dependency", "human-review"],
  };
}

async function queryOsv(packages: SbomPackage[]): Promise<Map<string, OsvVuln[]>> {
  const map = new Map<string, OsvVuln[]>();
  const queries = packages
    .filter((pkg) => pkg.version && pkg.ecosystem)
    .slice(0, 100)
    .map((pkg) => ({ package: { name: pkg.name, ecosystem: pkg.ecosystem }, version: pkg.version }));
  if (!queries.length) return map;

  const res = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ queries }),
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`OSV returned HTTP ${res.status}`);
  const data = (await res.json()) as { results?: { vulns?: OsvVuln[] }[] };
  queries.forEach((query, i) => {
    const vulns = data.results?.[i]?.vulns ?? [];
    if (vulns.length) map.set(query.package.name, vulns.slice(0, 5));
  });
  return map;
}

export async function checkSbom(text: string, label?: string): Promise<Project> {
  const packages = parseSbom(text);
  const findings: Finding[] = [];
  const limits: string[] = [];

  for (const pkg of packages) {
    for (const entry of CRYPTO) {
      if (entry.pattern.test(pkg.name)) {
        findings.push(cryptoFinding(pkg, entry.label, entry.algorithm));
        break;
      }
    }
  }

  try {
    const vulns = await queryOsv(packages);
    for (const [name, list] of vulns) {
      for (const vuln of list) {
        findings.push({
          id: `osv-${vuln.id.toLowerCase().replace(/[^a-z0-9-]/g, "-")}-${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
          ruleId: "osv-vulnerability",
          title: `${vuln.id} in ${name}`,
          algorithm: "Unknown",
          category: "dependency",
          severity: "high",
          confidence: "high",
          usage: "suspected",
          exposure: "unknown",
          complexity: "medium",
          detail: vuln.summary?.trim() || "OSV reports a known vulnerability for this package version. Confirm reachability before prioritizing.",
          recommendation: "Upgrade to a fixed version and re-run the scan.",
          replacement: REPLACEMENTS.Unknown.primary,
          references: [`https://osv.dev/vulnerability/${vuln.id}`],
          evidence: [{ file: "OSV", line: null, snippet: `${name}: ${vuln.id}`, ruleId: "osv-vulnerability" }],
          tags: ["osv", "dependency", "human-review"],
        });
      }
    }
  } catch (error) {
    limits.push(`OSV lookup failed: ${error instanceof Error ? error.message : "unknown error"}. Package findings are still reported.`);
  }

  limits.push("An SBOM describes declared packages, not executed code paths. Every dependency finding needs call-site confirmation.");
  findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);

  return {
    id: randomUUID(),
    name: label?.trim() || "SBOM assessment",
    source: { kind: "upload", ref: "SBOM" },
    stack: [],
    createdAt: new Date().toISOString(),
    filesScanned: 1,
    findings,
    summary: summarize(findings),
    limits,
    context: DEFAULT_CONTEXT,
  };
}
