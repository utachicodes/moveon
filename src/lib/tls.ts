// moveon-scan-ignore: TLS probe names the legacy protocols and algorithms it checks for
// Deterministic TLS inspection using Node's HTTPS client. No AI and no
// third-party scanner: connect, read the negotiated protocol, cipher and
// certificate, then assess them against known deprecations and NIST guidance.

import https from "node:https";
import type { TLSSocket } from "node:tls";
import { resolvePublicAddresses } from "./net-guard";
import { REPLACEMENTS } from "./standards";
import type { Algorithm, Finding, Severity } from "./types";

const SIGNATURE_OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.4": "md5WithRSA",
  "1.2.840.113549.1.1.5": "sha1WithRSA",
  "1.2.840.113549.1.1.11": "sha256WithRSA",
  "1.2.840.113549.1.1.12": "sha384WithRSA",
  "1.2.840.113549.1.1.13": "sha512WithRSA",
  "1.2.840.113549.1.1.10": "rsassaPss",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
};

// SubjectPublicKeyInfo algorithm OIDs -> certificate key type. Node's
// PeerCertificate exposes no key-type field for Ed25519/Ed448 keys (no
// `bits`, `modulus`, `asn1Curve` or `nistCurve`), so without parsing the
// SPKI OID from the raw certificate those keys are invisible. The
// signatureAlgorithm OID must not be used for this: it names the *issuer's*
// key, which for a CA-signed leaf differs from the subject's key.
const SUBJECT_KEY_OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.10": "RSA",
  "1.2.840.10045.2.1": "ECDSA",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
};

interface Tlv {
  tag: number;
  start: number;
  end: number;
}

function tlv(bytes: Uint8Array, offset: number): Tlv {
  // Throw on anything truncated or out of bounds so callers fall back to
  // "unknown" instead of decoding garbage (e.g. "OID NaN.NaN" for an
  // empty buffer, where unchecked indexing yields undefined length math).
  if (!Number.isInteger(offset) || offset < 0 || offset + 1 >= bytes.length) {
    throw new Error("truncated DER");
  }
  const tag = bytes[offset];
  let i = offset + 1;
  let length = bytes[i++];
  if (length & 0x80) {
    const n = length & 0x7f;
    // 0x80 is the indefinite-length form, illegal in DER; >4 length bytes
    // cannot describe a certificate-sized value.
    if (n === 0 || n > 4 || i + n > bytes.length) throw new Error("truncated DER length");
    length = 0;
    for (let j = 0; j < n; j++) length = (length << 8) | bytes[i++];
  }
  const end = i + length;
  if (end > bytes.length) throw new Error("truncated DER value");
  return { tag, start: i, end };
}

function decodeOid(bytes: Uint8Array): string {
  if (!bytes.length || bytes[bytes.length - 1] & 0x80) throw new Error("truncated OID");
  // The first subidentifier is itself base-128 and can span several bytes
  // (arc 2 with a large second arc); treating byte 0 as the whole value
  // mis-decodes those OIDs.
  let value = 0;
  let i = 0;
  for (; i < bytes.length; i++) {
    value = value * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      i++;
      break;
    }
  }
  const a = Math.min(Math.floor(value / 40), 2);
  const parts = [String(a), String(value - 40 * a)];
  value = 0;
  for (; i < bytes.length; i++) {
    value = value * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      parts.push(String(value));
      value = 0;
    }
  }
  return parts.join(".");
}

/** Reads the certificate's signatureAlgorithm OID from its DER encoding. */
export function certificateSignatureAlgorithm(raw: Uint8Array): string {
  try {
    const outer = tlv(raw, 0);
    const tbs = tlv(raw, outer.start);
    const algorithm = tlv(raw, tbs.end);
    const oid = tlv(raw, algorithm.start);
    if (outer.tag !== 0x30 || tbs.tag !== 0x30 || algorithm.tag !== 0x30 || oid.tag !== 0x06) {
      throw new Error("not a certificate signatureAlgorithm");
    }
    const id = decodeOid(raw.subarray(oid.start, oid.end));
    return SIGNATURE_OIDS[id] ?? `OID ${id}`;
  } catch {
    return "unknown";
  }
}

/**
 * Reads the certificate subject's key type from the SubjectPublicKeyInfo
 * algorithm OID inside TBSCertificate: optional [0] version, serialNumber,
 * signature, issuer, validity, subject, then SPKI. Returns "unknown" for
 * malformed input or an unmapped SPKI algorithm.
 */
export function certificateSubjectKeyAlgorithm(raw: Uint8Array): string {
  try {
    const outer = tlv(raw, 0);
    const tbs = tlv(raw, outer.start);
    if (outer.tag !== 0x30 || tbs.tag !== 0x30) throw new Error("not a certificate");
    let pos = tbs.start;
    let child = tlv(raw, pos);
    if (child.tag === 0xa0) pos = child.end;
    for (let skip = 0; skip < 5; skip++) {
      child = tlv(raw, pos);
      pos = child.end;
    }
    const spki = tlv(raw, pos);
    const algorithm = tlv(raw, spki.start);
    const oid = tlv(raw, algorithm.start);
    if (spki.tag !== 0x30 || algorithm.tag !== 0x30 || oid.tag !== 0x06) {
      throw new Error("not a certificate SPKI");
    }
    const id = decodeOid(raw.subarray(oid.start, oid.end));
    return SUBJECT_KEY_OIDS[id] ?? "unknown";
  } catch {
    return "unknown";
  }
}

export interface CertificateFacts {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
  signatureAlgorithm: string;
  keyAlgorithm: string;
  bits: number | null;
  curve: string | null;
  san: string | null;
}

export interface TlsFacts {
  host: string;
  protocol: string | null;
  cipher: string | null;
  certificate: CertificateFacts | null;
  trusted: boolean;
  trustError: string | null;
  httpStatus: number | null;
  hsts: string | null;
  error: string | null;
}

interface Handshake {
  protocol: string | null;
  cipher: string | null;
  certificate: CertificateFacts | null;
  headers: Record<string, string | string[] | undefined>;
  status: number | null;
  error: string | null;
}

function describe(value: unknown): string {
  if (!value || typeof value !== "object") return "";
  return Object.entries(value as Record<string, unknown>)
    .filter(([key]) => key !== "CN" || true)
    .map(([key, val]) => `${key}=${String(val)}`)
    .join(", ");
}

function handshake(host: string, connectHost: string, rejectUnauthorized: boolean): Promise<Handshake> {
  return new Promise((resolve) => {
    const request = https.request(
      {
        host: connectHost,
        port: 443,
        method: "HEAD",
        path: "/",
        servername: host,
        rejectUnauthorized,
        timeout: 9_000,
        headers: { "User-Agent": "move-on-readiness-check" },
      },
      (response) => {
        const socket = response.socket as TLSSocket;
        const peer = socket.getPeerCertificate(false);
        const raw = peer?.raw ? Buffer.from(peer.raw) : null;
        const hasCert = !!peer && Object.keys(peer).length > 0;
        const cipher = socket.getCipher();
        const cert: CertificateFacts | null = hasCert
          ? {
              subject: describe(peer.subject),
              issuer: describe(peer.issuer),
              validFrom: String(peer.valid_from ?? ""),
              validTo: String(peer.valid_to ?? ""),
              fingerprint256: String(peer.fingerprint256 ?? peer.fingerprint ?? ""),
              signatureAlgorithm: raw ? certificateSignatureAlgorithm(raw) : "unknown",
              // Prefer the SPKI OID from the raw cert: PeerCertificate has
              // no key fields at all for Ed25519/Ed448 subject keys, which
              // would otherwise be reported as "unknown" and never assessed.
              keyAlgorithm: (() => {
                const subjectKey = raw ? certificateSubjectKeyAlgorithm(raw) : "unknown";
                return subjectKey !== "unknown"
                  ? subjectKey
                  : peer.asn1Curve || peer.nistCurve ? "ECDSA" : peer.modulus ? "RSA" : "unknown";
              })(),
              bits: peer.bits ?? null,
              curve: peer.asn1Curve || peer.nistCurve || null,
              san: String(peer.subjectaltname ?? ""),
            }
          : null;
        resolve({
          protocol: socket.getProtocol() || null,
          cipher: cipher?.standardName || cipher?.name || null,
          certificate: cert,
          headers: response.headers as Record<string, string | string[] | undefined>,
          status: response.statusCode ?? null,
          error: null,
        });
        response.resume();
      },
    );
    request.on("timeout", () => request.destroy(new Error("timeout")));
    request.on("error", (error) => {
      resolve({
        protocol: null,
        cipher: null,
        certificate: null,
        headers: {},
        status: null,
        error: (error as NodeJS.ErrnoException).code || error.message,
      });
    });
    request.end();
  });
}

export async function inspectTls(host: string): Promise<TlsFacts> {
  const addresses = await resolvePublicAddresses(host);
  const connectHost = addresses[0];
  const [insecure, strict] = await Promise.all([
    handshake(host, connectHost, false),
    handshake(host, connectHost, true),
  ]);
  const main = insecure.error ? strict : insecure;
  const hsts = main.headers["strict-transport-security"];
  return {
    host,
    protocol: main.protocol,
    cipher: main.cipher,
    certificate: main.certificate,
    trusted: !strict.error,
    trustError: strict.error,
    httpStatus: main.status,
    hsts: Array.isArray(hsts) ? hsts[0] ?? null : hsts ?? null,
    error: main.error,
  };
}

function finding(
  id: string,
  title: string,
  algorithm: Algorithm,
  severity: Severity,
  detail: string,
  recommendation: string,
  snippet: string,
  tags: string[],
  complexity: Finding["complexity"] = "low",
): Finding {
  return {
    id,
    ruleId: id,
    title,
    algorithm,
    category: "configuration",
    severity,
    confidence: "high",
    usage: "confirmed",
    exposure: "internet",
    complexity,
    detail,
    recommendation,
    replacement: REPLACEMENTS[algorithm].primary,
    references: REPLACEMENTS[algorithm].references,
    evidence: [{ file: `${id} / TLS handshake`, line: null, snippet, ruleId: id }],
    tags,
  };
}

function normalizeDnsName(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "");
}

/** Exact match, or a `*.suffix` wildcard covering exactly one leftmost label. */
function dnsNameMatches(pattern: string, host: string): boolean {
  const wanted = normalizeDnsName(pattern);
  const actual = normalizeDnsName(host);
  if (!actual) return false;
  if (wanted === actual) return true;
  if (!wanted.startsWith("*.")) return false;
  const suffix = wanted.slice(2);
  if (!suffix || !actual.endsWith(`.${suffix}`)) return false;
  const label = actual.slice(0, actual.length - suffix.length - 1);
  return label.length > 0 && !label.includes(".");
}

/**
 * Whether the presented certificate names a host other than `facts.host`.
 * The SAN is authoritative when it carries DNS/IP entries (a matching CN
 * does not rescue a mismatching SAN); the CN is only a fallback when there
 * is no DNS/IP SAN. Strict-handshake trust failure already covers this in
 * the live flow, but the collected SAN was previously never assessed, so a
 * trusted-but-mismatched fact set (or a future caller) slipped through.
 */
function certificateNameMismatch(facts: TlsFacts, cert: CertificateFacts): string | null {
  if (!facts.host.trim()) return null;
  const entries = (cert.san ?? "").split(",").map((entry) => entry.trim()).filter(Boolean);
  const dnsNames = entries
    .filter((entry) => /^DNS:/i.test(entry))
    .map((entry) => entry.slice(entry.indexOf(":") + 1));
  const ipNames = entries
    .filter((entry) => /^IP Address:/i.test(entry))
    .map((entry) => entry.slice(entry.indexOf(":") + 1));
  const names = [...dnsNames, ...ipNames];
  if (names.length > 0) {
    return names.some((name) => dnsNameMatches(name, facts.host)) ? null : cert.san;
  }
  const cn = cert.subject.match(/(?:^|,)\s*CN=([^,]*)/i)?.[1]?.trim();
  if (cn) return dnsNameMatches(cn, facts.host) ? null : cn;
  return null;
}

/** Pure assessment of TLS handshake facts. */
export function assessTls(facts: TlsFacts): Finding[] {
  const findings: Finding[] = [];
  const cert = facts.certificate;

  if (facts.error) {
    findings.push(finding(
      "tls-unreachable",
      "TLS handshake could not be completed",
      "TLS",
      "info",
      `Move On could not complete a TLS handshake with ${facts.host} (${facts.error}). Nothing about its cryptography can be concluded from this check.`,
      "Check the endpoint manually and add it to your inventory for separate verification.",
      facts.error,
      ["tls", "human-review"],
    ));
    return findings;
  }

  const protocol = facts.protocol ?? "unknown";
  const cipher = facts.cipher ?? "unknown";
  if (/TLSv1(\.0|\.1|$)|\bSSL/i.test(protocol)) {
    findings.push(finding(
      "tls-legacy-protocol",
      "Legacy TLS protocol negotiated",
      "TLS",
      "high",
      `The endpoint negotiated ${protocol}. TLS 1.0 and 1.1 are deprecated and offer no post-quantum key exchange.`,
      "Require TLS 1.3, and disable TLS 1.0 and 1.1 at the edge.",
      `protocol: ${protocol}`,
      ["tls", "deprecated"],
    ));
  } else if (/TLSv1\.2/i.test(protocol)) {
    findings.push(finding(
      "tls-1-2",
      "TLS 1.2 negotiated",
      "TLS",
      "info",
      "TLS 1.2 is not broken, but classic TLS 1.2 key exchange does not provide post-quantum confidentiality. Recorded sessions could be decrypted later if a large quantum computer is built.",
      "Enable TLS 1.3 with a hybrid post-quantum key share such as X25519MLKEM768.",
      `protocol: ${protocol}, cipher: ${cipher}`,
      ["tls"],
      "medium",
    ));
  }

  if (/RC4|3DES|DES|NULL|EXPORT|MD5|anon|PSK/i.test(cipher)) {
    findings.push(finding(
      "tls-weak-cipher",
      "Weak TLS cipher suite",
      "TLS",
      "high",
      `The negotiated cipher suite ${cipher} uses a deprecated or unauthenticated algorithm. This is a problem today, not just a quantum concern.`,
      "Remove weak cipher suites and prefer AES-GCM or ChaCha20-Poly1305 with TLS 1.3.",
      `cipher: ${cipher}`,
      ["tls", "cipher", "deprecated"],
    ));
  }

  if (cert) {
    const signature = cert.signatureAlgorithm.toLowerCase();
    // Also match the numeric OIDs behind the "OID x.y" fallback form, so a
    // deprecated hash cannot bypass the check if it arrives unmapped:
    // MD5/RSA 1.2.840.113549.1.1.4, SHA1/RSA ...1.1.5, ECDSA-with-SHA1
    // 1.2.840.10045.4.1. The (?!\d) guards keep ...1.1.14 (SHA224/RSA) out.
    if (/(?:md5|sha1|sha-1|113549\.1\.1\.(?:4|5)(?!\d)|10045\.4\.1(?!\d))/.test(signature) && !/sha1[0-9]/.test(signature)) {
      findings.push(finding(
        "cert-weak-signature",
        "Certificate signed with a deprecated hash",
        "TLS",
        "high",
        `The server certificate is signed with ${cert.signatureAlgorithm}. SHA-1 and MD5 signatures are deprecated because collisions are practical.`,
        "Ask your certificate authority to reissue the certificate with a SHA-256 or stronger signature.",
        `signatureAlgorithm: ${cert.signatureAlgorithm}`,
        ["certificate", "deprecated"],
      ));
    }

    const bits = cert.bits ?? 0;
    if (cert.keyAlgorithm === "RSA" && bits > 0 && bits < 2048) {
      findings.push(finding(
        "cert-short-rsa",
        "Certificate RSA key below 2048 bits",
        "RSA",
        "high",
        `The certificate uses a ${bits}-bit RSA key. NIST no longer approves RSA below 2048 bits for new signatures.`,
        "Reissue the certificate with an RSA key of at least 2048 bits, then plan the move to ML-DSA.",
        `key: RSA ${bits}-bit`,
        ["certificate", "deprecated"],
      ));
    } else if (cert.keyAlgorithm === "RSA" && bits >= 2048) {
      findings.push(finding(
        "cert-rsa",
        "Certificate uses an RSA key",
        "RSA",
        "moderate",
        `The certificate uses a ${bits}-bit RSA key. It is not broken today, but a large future quantum computer could forge signatures made with this key.`,
        "Track certificate authority support for ML-DSA (FIPS 204) and plan a hybrid transition.",
        `key: RSA ${bits}-bit, signature: ${cert.signatureAlgorithm}`,
        ["certificate", "quantum-vulnerable"],
        "medium",
      ));
    } else if (cert.keyAlgorithm === "ECDSA" && bits > 0 && bits < 224) {
      findings.push(finding(
        "cert-weak-ec-curve",
        "Certificate elliptic curve below 224 bits",
        "ECDSA",
        "high",
        `The certificate uses ECDSA on ${cert.curve ?? "an unknown curve"} (${bits} bits, under 112-bit security strength). Curves below 224 bits are deprecated for new signatures, like RSA keys below 2048 bits.`,
        "Reissue the certificate on P-256 or stronger, then plan the move to ML-DSA.",
        `key: ECDSA ${cert.curve ?? "unknown"} ${bits}-bit, signature: ${cert.signatureAlgorithm}`,
        ["certificate", "deprecated"],
      ));
    } else if (cert.keyAlgorithm === "ECDSA") {
      findings.push(finding(
        "cert-ecdsa",
        "Certificate uses an elliptic curve key",
        "ECDSA",
        "moderate",
        `The certificate uses ECDSA on ${cert.curve ?? "an unknown curve"}. It is not broken today, but a large future quantum computer could derive the private key from the public key.`,
        "Track certificate authority support for ML-DSA (FIPS 204) and plan a hybrid transition.",
        `key: ECDSA ${cert.curve ?? "unknown"}, signature: ${cert.signatureAlgorithm}`,
        ["certificate", "quantum-vulnerable"],
        "medium",
      ));
    } else if (cert.keyAlgorithm === "Ed25519" || cert.keyAlgorithm === "Ed448") {
      findings.push(finding(
        "cert-ed25519",
        `Certificate uses an ${cert.keyAlgorithm} key`,
        "Ed25519",
        "moderate",
        `The certificate uses an ${cert.keyAlgorithm} key. It is not broken today, but a large future quantum computer could forge signatures made with this key.`,
        "Track certificate authority support for ML-DSA (FIPS 204) and plan a hybrid transition.",
        `key: ${cert.keyAlgorithm}, signature: ${cert.signatureAlgorithm}`,
        ["certificate", "quantum-vulnerable"],
        "medium",
      ));
    }

    const from = Date.parse(cert.validFrom);
    const to = Date.parse(cert.validTo);
    const now = Date.now();
    if (Number.isFinite(to) && to < now) {
      findings.push(finding(
        "cert-expired",
        "Certificate has expired",
        "TLS",
        "high",
        `The certificate expired on ${cert.validTo}. Browsers will warn or refuse to connect. This is a configuration problem, not a quantum issue.`,
        "Renew the certificate and remove any expired certificate from the chain.",
        `validTo: ${cert.validTo}`,
        ["certificate", "deprecated"],
      ));
    } else if (Number.isFinite(from) && from > now) {
      findings.push(finding(
        "cert-not-yet-valid",
        "Certificate is not valid yet",
        "TLS",
        "high",
        `The certificate is only valid from ${cert.validFrom}. Check the server clock and certificate chain.`,
        "Install the correct certificate or fix clock skew on the server.",
        `validFrom: ${cert.validFrom}`,
        ["certificate"],
      ));
    } else if (Number.isFinite(to) && to - now < 30 * 24 * 60 * 60 * 1000) {
      findings.push(finding(
        "cert-expiring",
        "Certificate expires within 30 days",
        "TLS",
        "info",
        `The certificate expires on ${cert.validTo}. Renew it before then to avoid an outage.`,
        "Renew the certificate and confirm the new chain is served.",
        `validTo: ${cert.validTo}`,
        ["certificate"],
      ));
    }

    const mismatchedName = certificateNameMismatch(facts, cert);
    if (mismatchedName !== null) {
      findings.push(finding(
        "cert-name-mismatch",
        "Certificate does not name this host",
        "TLS",
        "high",
        `The certificate names ${mismatchedName}, not ${facts.host}. Browsers and TLS clients that check the name will refuse this certificate for ${facts.host}, even if the chain itself is otherwise sound.`,
        "Install a certificate whose subjectAltName (or CN fallback) covers the host name being served.",
        `host: ${facts.host}, certificate names: ${mismatchedName}`,
        ["certificate", "human-review"],
        "medium",
      ));
    }

    if (!facts.trusted) {
      findings.push(finding(
        "cert-untrusted",
        "Certificate chain could not be verified",
        "TLS",
        "high",
        `A strict TLS connection failed with ${facts.trustError ?? "an unknown verification error"}. This can mean a self-signed certificate, a missing intermediate, or a hostname mismatch. Check it before assuming an attack.`,
        "Install the full certificate chain and confirm the name matches the host.",
        `verification: ${facts.trustError ?? "failed"}`,
        ["certificate", "human-review"],
        "medium",
      ));
    }

    findings.push(finding(
      "cert-inventory",
      "Certificate details",
      "TLS",
      "info",
      `Subject: ${cert.subject || "not provided"}. Issuer: ${cert.issuer || "not provided"}. SHA-256 fingerprint: ${cert.fingerprint256}. These details identify the deployed certificate; they are not a risk by themselves.`,
      "Keep an inventory of certificate fingerprints so unexpected replacements are noticed.",
      `subject: ${cert.subject}; issuer: ${cert.issuer}`,
      ["certificate", "inventory"],
    ));
  }

  if (!facts.hsts) {
    findings.push(finding(
      "hsts-missing",
      "No HSTS header observed",
      "TLS",
      "info",
      "The response did not include a Strict-Transport-Security header. This is not a quantum issue. HSTS tells browsers to use HTTPS only, which also prevents protocol downgrade.",
      "Set a Strict-Transport-Security header at the origin or edge if it is not already set elsewhere.",
      `httpStatus: ${facts.httpStatus ?? "unknown"}`,
      ["tls", "headers"],
    ));
  }

  findings.push(finding(
    "tls-kex-unobserved",
    "Post-quantum key exchange not observed",
    "TLS",
    "info",
    `The handshake used ${protocol} with ${cipher}. This TLS client does not expose the negotiated key exchange group, so Move On cannot confirm whether a hybrid post-quantum exchange took place. This is an observation limit, not a finding that the server is vulnerable.`,
    "Confirm the negotiated key share with a TLS client that reports supported groups, for example X25519MLKEM768.",
    `protocol: ${protocol}, cipher: ${cipher}`,
    ["tls", "human-review"],
    "medium",
  ));

  const order: Record<Severity, number> = { high: 0, moderate: 1, info: 2, positive: 3 };
  return findings.sort((a, b) => order[a.severity] - order[b.severity]);
}
