// moveon-scan-ignore: website checks name the protocols and algorithms they inspect
// Public website checks: DNSSEC keys through Google Public DNS and HTTPS
// response headers. Adapted from matinzd/amiquantumready (MIT license).
// Nothing is stored and no authenticated or private data is requested.

import { randomUUID } from "node:crypto";
import { summarize } from "./scanner";
import { DEFAULT_CONTEXT } from "./score";
import { assessTls, inspectTls } from "./tls";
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
  // Flags are a 16-bit field and protocol/algorithm are single octets in the
  // wire format; anything else cannot produce a valid RFC 4034 key tag.
  if (
    !Number.isInteger(flags) || flags < 0 || flags > 0xffff ||
    !Number.isInteger(protocol) || protocol < 0 || protocol > 255 ||
    !Number.isInteger(algorithm) || algorithm < 0 || algorithm > 255 ||
    !keyParts.length
  ) throw new Error("Not a DNSKEY record");
  let key: Uint8Array;
  try {
    key = Uint8Array.from(atob(keyParts.join("")), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("Not a DNSKEY record");
  }
  if (!key.length) throw new Error("Not a DNSKEY record");

  let bits: number | null = null;
  if (ALGORITHMS[algorithm]?.kind === "rsa") {
    let offset = 1;
    let expLen = key[0];
    if (expLen === 0) {
      if (key.length < 3) throw new Error("Not a DNSKEY record");
      expLen = (key[1] << 8) | key[2];
      offset = 3;
    }
    if (!expLen || offset + expLen > key.length) throw new Error("Not a DNSKEY record");
    let i = offset + expLen;
    while (i < key.length && key[i] === 0) i++;
    if (i >= key.length) throw new Error("Not a DNSKEY record");
    bits = (key.length - i - 1) * 8 + (32 - Math.clz32(key[i]));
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

  // Run DNS, TLS and HTTP header inspection at the same time. Each check is
  // independent and evidence is kept with the finding it supports.
  const [dnsResult, tlsResult] = await Promise.allSettled([
    lookupDomain(domain),
    inspectTls(domain),
  ]);

  const findings: Finding[] = [];
  const limits: string[] = [];

  let dnsError = "";
  if (dnsResult.status === "fulfilled") {
    const dns = dnsResult.value;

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

    findings.push(...dns.keys.map((key) => keyFinding(key, dns.zone)));
  } else {
    dnsError = dnsResult.reason instanceof Error ? dnsResult.reason.message : "The DNS lookup failed.";
    limits.push(`DNSSEC lookup failed: ${dnsError}`);
  }

  if (tlsResult.status === "fulfilled") {
    findings.push(...assessTls(tlsResult.value));
  } else {
    const message = tlsResult.reason instanceof Error ? tlsResult.reason.message : "The TLS lookup failed.";
    limits.push(`TLS inspection failed: ${message}`);
  }

  findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  limits.push("DNSKEY records for the whole zone are shown. Some may be published temporarily during a key rollover and not be in active use.");
  limits.push("The TLS check opens a fresh connection from this server. A CDN or load balancer may present a different certificate than the origin.");

  return {
    id: randomUUID(),
    name: label?.trim() || domain,
    source: { kind: "website", ref: `https://${domain}` },
    stack: [],
    createdAt: new Date().toISOString(),
    filesScanned: 0,
    findings,
    summary: summarize(findings),
    limits,
    context: DEFAULT_CONTEXT,
  };
}
