// Public website checks: DNSSEC keys through Google Public DNS and HTTPS
// response headers. Adapted from matinzd/amiquantumready (MIT license).
// Nothing is stored and no authenticated or private data is requested.

import { randomUUID } from "node:crypto";
import { summarize } from "./scanner";
import { REPLACEMENTS } from "./standards";
import type { Algorithm, Finding, Project, Severity } from "./types";

const DOH = "https://dns.google/resolve";
const ORDER: Severity[] = ["high", "moderate", "info"];

type Kind = "rsa" | "dsa" | "ecdsa" | "eddsa" | "gost" | "sm2" | "pq";
const ALGORITHMS: Record<number, { name: string; kind: Kind; mustNotSign?: boolean }> = {
  1: { name: "RSA/MD5", kind: "rsa", mustNotSign: true },
  3: { name: "DSA/SHA-1", kind: "dsa", mustNotSign: true },
  5: { name: "RSA/SHA-1", kind: "rsa", mustNotSign: true },
  6: { name: "DSA-NSEC3-SHA1", kind: "dsa", mustNotSign: true },
  7: { name: "RSASHA1-NSEC3-SHA1", kind: "rsa", mustNotSign: true },
  8: { name: "RSA/SHA-256", kind: "rsa" },
  10: { name: "RSA/SHA-512", kind: "rsa" },
  12: { name: "GOST R 34.10-2001", kind: "gost", mustNotSign: true },
  13: { name: "ECDSA P-256/SHA-256", kind: "ecdsa" },
  14: { name: "ECDSA P-384/SHA-384", kind: "ecdsa" },
  15: { name: "Ed25519", kind: "eddsa" },
  16: { name: "Ed448", kind: "eddsa" },
  17: { name: "SM2/SM3", kind: "sm2" },
  18: { name: "ML-DSA-44", kind: "pq" },
  23: { name: "GOST R 34.10-2012", kind: "gost" },
};

export function normalizeDomain(input: string): string | null {
  try {
    const text = input.trim();
    const host = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : `http://${text}`).hostname.toLowerCase().replace(/\.$/, "");
    if (!host || host.length > 253) return null;
    if (host.split(".").some((l) => !/^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(l))) return null;
    if (/^\d+$/.test(host.split(".").at(-1) ?? "")) return null;
    return host;
  } catch {
    return null;
  }
}

export interface Dnskey {
  algorithm: number;
  bits: number | null;
  role: "KSK" | "ZSK";
  keyTag: number;
}

export function parseDnskey(data: string): Dnskey {
  const [flagsText, protocolText, algText, ...keyParts] = data.trim().split(/\s+/);
  const flags = Number(flagsText);
  const protocol = Number(protocolText);
  const algorithm = Number(algText);
  if (!Number.isInteger(flags) || !Number.isInteger(algorithm) || !keyParts.length) throw new Error("Not a DNSKEY record");
  const key = Uint8Array.from(atob(keyParts.join("")), (c) => c.charCodeAt(0));

  let bits: number | null = null;
  if (ALGORITHMS[algorithm]?.kind === "rsa") {
    let offset = 1;
    let expLen = key[0];
    if (expLen === 0) {
      expLen = (key[1] << 8) | key[2];
      offset = 3;
    }
    let i = offset + expLen;
    while (i < key.length && key[i] === 0) i++;
    bits = i < key.length ? (key.length - i - 1) * 8 + (32 - Math.clz32(key[i])) : 0;
  }

  const rdata = [flags >> 8, flags & 255, protocol, algorithm, ...key];
  let acc = 0;
  rdata.forEach((b, i) => (acc += i & 1 ? b : b << 8));
  acc += (acc >> 16) & 0xffff;
  return { algorithm, bits, role: flags & 1 ? "KSK" : "ZSK", keyTag: acc & 0xffff };
}

interface DohResponse {
  Status: number;
  AD?: boolean;
  Answer?: { name: string; type: number; data: string }[];
  Comment?: string;
  extended_dns_errors?: { extra_text?: string }[];
}

async function doh(name: string, type: 6 | 48, cd = false): Promise<DohResponse> {
  const res = await fetch(`${DOH}?name=${encodeURIComponent(name)}&type=${type}${cd ? "&cd=1" : ""}`, {
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`DNS lookup failed (HTTP ${res.status})`);
  return (await res.json()) as DohResponse;
}

const recordsOf = (r: DohResponse, name: string, type: 6 | 48) =>
  (r.Answer ?? []).filter((a) => a.type === type && a.name.replace(/\.$/, "").toLowerCase() === name);

export async function lookupDomain(domain: string) {
  let name = domain;
  for (;;) {
    let response = await doh(name, 48);
    if (response.Status === 3 && name === domain) throw new Error("This domain does not exist in DNS.");
    let validationError: string | undefined;
    if (response.Status === 2) {
      validationError = response.extended_dns_errors?.map((e) => e.extra_text).find(Boolean) ?? response.Comment ?? "DNSSEC validation failed";
      response = await doh(name, 48, true);
    }
    const keys = recordsOf(response, name, 48).map((k) => parseDnskey(k.data));
    const apex = keys.length > 0 || validationError || recordsOf(await doh(name, 6), name, 6).length > 0;
    if (apex) return { zone: name, keys, validated: response.AD === true && !validationError, validationError };
    const dot = name.indexOf(".");
    if (dot < 0) throw new Error("Could not find the DNS zone for this domain.");
    name = name.slice(dot + 1);
  }
}

function keyFinding(key: Dnskey, zone: string): Finding {
  const info = ALGORITHMS[key.algorithm];
  const title = info ? `${info.name} DNSSEC key` : `Unrecognized DNSSEC algorithm ${key.algorithm}`;
  const label = info?.name ?? `algorithm ${key.algorithm}`;
  let severity: Severity = "moderate";
  if (!info) severity = "info";
  else if (info.mustNotSign || (info.kind === "rsa" && (key.bits ?? 0) < 2048)) severity = "high";
  else if (info.kind === "pq") severity = "info";

  let algorithm: Algorithm = "Unknown";
  if (info?.kind === "rsa") algorithm = "RSA";
  else if (info?.kind === "dsa") algorithm = "DSA";
  else if (info?.kind === "ecdsa") algorithm = "ECDSA";
  else if (info?.kind === "eddsa") algorithm = "Ed25519";

  const detail = !info
    ? "IANA does not list this algorithm, so it could not be assessed. Check with your DNS provider."
    : info.mustNotSign
      ? "IANA says this algorithm must not be used for signing. Validators may stop trusting it."
      : info.kind === "pq"
        ? "IANA lists this post-quantum key from an informational draft. Most validating resolvers do not support it yet."
        : info.kind === "rsa" && (key.bits ?? 0) < 2048
          ? "RSA below 2048 bits is deprecated. NIST no longer approves it for new signatures."
          : "Not broken today. A large future quantum computer could forge DNS answers signed with this key.";

  return {
    id: `dnskey-${key.keyTag}`,
    ruleId: `dnskey-${key.algorithm}`,
    title,
    algorithm,
    category: "configuration",
    severity,
    confidence: "high",
    usage: "confirmed",
    exposure: "internet",
    complexity: "medium",
    detail,
    recommendation: severity === "high"
      ? "Ask your DNS provider to move to ECDSA P-256 (algorithm 13), or RSA of at least 2048 bits."
      : `Plan the move to ${REPLACEMENTS[algorithm].primary}. Coordinate key rollover with your DNS provider.`,
    replacement: REPLACEMENTS[algorithm].primary,
    references: REPLACEMENTS[algorithm].references,
    evidence: [{
      file: `DNSKEY ${zone} (Google Public DNS)`,
      line: null,
      snippet: `${label}, ${key.bits ? `${key.bits}-bit, ` : ""}${key.role}, key tag ${key.keyTag}`,
      ruleId: `dnskey-${key.algorithm}`,
    }],
    tags: ["dnssec", key.role.toLowerCase()],
  };
}

export async function checkWebsite(input: string, label?: string): Promise<Project> {
  const domain = normalizeDomain(input);
  if (!domain) throw new Error("Enter a valid domain name, for example example.com.");

  const findings: Finding[] = [];
  let dns: Awaited<ReturnType<typeof lookupDomain>> | null = null;
  let dnsError = "";
  try {
    dns = await lookupDomain(domain);
  } catch (error) {
    dnsError = error instanceof Error ? error.message : "The DNS lookup failed.";
  }

  if (dns) {
    if (dns.validationError) findings.push({
      id: "dnssec-failing", ruleId: "dnssec-failing", title: "Google Public DNS could not validate this domain",
      algorithm: "Unknown", category: "configuration", severity: "info", confidence: "high", usage: "confirmed",
      exposure: "internet", complexity: "medium",
      detail: `The resolver reported: ${dns.validationError}. Some validating resolvers may refuse to answer for this domain. This is a configuration problem, not a quantum weakness.`,
      recommendation: "Ask your DNS provider to fix the DNSSEC chain. DNSViz shows what is wrong.",
      replacement: REPLACEMENTS.Unknown.primary, references: REPLACEMENTS.Unknown.references,
      evidence: [{ file: `DNSKEY ${dns.zone}`, line: null, snippet: dns.validationError.slice(0, 200), ruleId: "dnssec-failing" }],
      tags: ["dnssec"],
    });

    if (!dns.keys.length && !dns.validationError) findings.push({
      id: "dnssec-off", ruleId: "dnssec-off", title: "DNSSEC is not enabled",
      algorithm: "Unknown", category: "configuration", severity: "info", confidence: "high", usage: "confirmed",
      exposure: "internet", complexity: "low",
      detail: "This domain's DNS answers are not signed, so there are no DNSSEC keys to assess. Unsigned answers can be forged today by an attacker who can intercept DNS traffic.",
      recommendation: "Consider enabling DNSSEC with your DNS provider. IANA lists ECDSA P-256 (algorithm 13) as recommended.",
      replacement: REPLACEMENTS.Unknown.primary, references: REPLACEMENTS.Unknown.references,
      evidence: [{ file: `DNSKEY ${dns.zone}`, line: null, snippet: "No DNSKEY records found", ruleId: "dnssec-off" }],
      tags: ["dnssec"],
    });

    findings.push(...dns.keys.map((k) => keyFinding(k, dns!.zone)));
  }

  let httpsNote = "";
  try {
    const res = await fetch(`https://${domain}`, {
      redirect: "follow",
      signal: AbortSignal.timeout(8_000),
      headers: { "User-Agent": "move-on-readiness-check" },
    });
    httpsNote = `HTTP ${res.status}, final URL ${res.url}`;
    if (!res.headers.has("strict-transport-security")) findings.push({
      id: "hsts-missing", ruleId: "hsts-missing", title: "No HSTS header observed",
      algorithm: "TLS", category: "configuration", severity: "info", confidence: "medium", usage: "suspected",
      exposure: "internet", complexity: "low",
      detail: "The response did not include a Strict-Transport-Security header. This is not a quantum issue. HSTS tells browsers to use HTTPS only, which also prevents protocol downgrade.",
      recommendation: "Set a Strict-Transport-Security header at the origin or edge if it is not already set elsewhere.",
      replacement: REPLACEMENTS.TLS.primary, references: REPLACEMENTS.TLS.references,
      evidence: [{ file: `https://${domain}`, line: null, snippet: httpsNote, ruleId: "hsts-missing" }],
      tags: ["tls", "headers"],
    });
  } catch {
    findings.push({
      id: "https-unreachable", ruleId: "https-unreachable", title: "Website could not be reached over HTTPS",
      algorithm: "TLS", category: "configuration", severity: "info", confidence: "medium", usage: "unknown",
      exposure: "internet", complexity: "medium",
      detail: "Move On could not complete an HTTPS request to this host. It may be down, block automated requests, or use a nonstandard port. Nothing about its cryptography can be concluded.",
      recommendation: "Check the endpoint manually and add it to your inventory for separate verification.",
      replacement: REPLACEMENTS.TLS.primary, references: REPLACEMENTS.TLS.references,
      evidence: [{ file: `https://${domain}`, line: null, snippet: "request failed or timed out", ruleId: "https-unreachable" }],
      tags: ["tls"],
    });
  }

  findings.push({
    id: "pq-kex-unverified", ruleId: "pq-kex-unverified", title: "Post-quantum key exchange not verified",
    algorithm: "TLS", category: "configuration", severity: "info", confidence: "low", usage: "unknown",
    exposure: "internet", complexity: "medium",
    detail: "This check reads public DNS records and HTTP response headers. It cannot see which TLS key exchange the server negotiated. A TLS handshake inspection is needed to confirm hybrid post-quantum key exchange.",
    recommendation: "Test the endpoint with a TLS scanner that reports the negotiated key share, for example X25519MLKEM768.",
    replacement: REPLACEMENTS.TLS.primary, references: REPLACEMENTS.TLS.references,
    evidence: [{ file: domain, line: null, snippet: "no TLS handshake data available", ruleId: "pq-kex-unverified" }],
    tags: ["tls", "human-review"],
  });

  findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

  return {
    id: randomUUID(),
    name: label?.trim() || domain,
    source: { kind: "website", ref: `https://${domain}` },
    stack: [],
    createdAt: new Date().toISOString(),
    filesScanned: 0,
    findings,
    summary: summarize(findings),
    limits: [
      ...(dnsError ? [`DNSSEC lookup failed: ${dnsError}`] : []),
      "Only public DNS records and HTTP response headers are read. TLS certificates, ciphers, and negotiated key exchange need a separate TLS scan.",
      "DNSKEY records for the whole zone are shown. Some may be published temporarily during a key rollover and not be in active use.",
    ],
  };
}
