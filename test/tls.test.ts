import { readFile } from "node:fs/promises";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { assessTls, certificateSignatureAlgorithm, certificateSubjectKeyAlgorithm, type TlsFacts } from "../src/lib/tls";

// Fixture regeneration (public certificates only; private keys were never
// committed). Generated with OpenSSL 4.1 (`openssl` >= 3 accepts the same
// commands; `-not_before`/`-not_after` need OpenSSL 3+):
//
//   # RSA 2048 / 1024, EC P-256 / P-384 / P-192, Ed25519, Ed448 keys:
//   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2048.key
//   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec256.key
//   openssl genpkey -algorithm ED25519 -out ed25519.key            # likewise ED448, RSA-PSS
//   # Self-signed certs (one digest / SAN variant per signing key):
//   openssl req -new -x509 -key rsa2048.key -sha256 -days 3650 -subj "/CN=example.com" \
//     -addext "subjectAltName=DNS:example.com,DNS:www.example.com" -out cert-rsa2048-sha256.pem
//   openssl req -new -x509 -key rsa2048.key -md5 -days 365 -subj "/CN=example.com" -out cert-rsa-md5.pem
//   openssl req -new -x509 -key rsa2048.key -days 365 -subj "/CN=example.com" \
//     -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -out cert-rsa2048-pss-sig.pem
//   # Validity-window variants (dates are fixed in the cert; signature/key
//   # parsing tests are date-independent, expiry assessment uses fake timers):
//   openssl req -new -x509 -key ec256.key -sha256 -subj "/CN=example.com" \
//     -not_before 20200101000000Z -not_after 20210101000000Z -out cert-expired-ec256.pem
//   openssl req -new -x509 -key rsa2048.key -sha256 -subj "/CN=example.com" \
//     -not_before 20300101000000Z -not_after 20310101000000Z -out cert-notyet-rsa2048.pem
//   # Cross-signed leaves: subject key type differs from the CA signature type,
//   # proving subject-key parsing is not confused by the signature algorithm.
//   openssl req -new -x509 -key ed25519.key -days 3650 -subj "/CN=Ed Test CA" \
//     -addext "basicConstraints=critical,CA:TRUE" -out edca.pem
//   openssl req -new -key rsa2048.key -subj "/CN=example.com" -out leaf.csr
//   openssl x509 -req -in leaf.csr -CA edca.pem -CAkey ed25519.key -CAcreateserial \
//     -days 825 -out cert-rsa-leaf-by-ed25519-ca.pem   # and the mirror image with an RSA CA

const base: TlsFacts = {
  host: "example.com",
  protocol: "TLSv1.3",
  cipher: "TLS_AES_256_GCM_SHA384",
  certificate: {
    subject: "CN=example.com",
    issuer: "CN=Example CA",
    validFrom: "Jan 1 00:00:00 2026 GMT",
    validTo: "Jan 1 00:00:00 2030 GMT",
    fingerprint256: "AA:BB",
    signatureAlgorithm: "ecdsa-with-SHA256",
    keyAlgorithm: "ECDSA",
    bits: 256,
    curve: "prime256v1",
    san: "DNS:example.com",
  },
  trusted: true,
  trustError: null,
  httpStatus: 200,
  hsts: "max-age=31536000",
  error: null,
};

async function pemDer(file: string): Promise<Uint8Array> {
  const pem = await readFile(path.join(process.cwd(), "test/fixtures", file), "utf8");
  const b64 = pem.replace(/-----BEGIN CERTIFICATE-----/, "").replace(/-----END CERTIFICATE-----/, "").replace(/\s+/g, "");
  return Buffer.from(b64, "base64");
}

function ids(facts: TlsFacts): string[] {
  return assessTls(facts).map((f) => f.id);
}

describe("TLS inspection", () => {
  it("reads the signature algorithm from a real DER certificate", async () => {
    const der = await readFile(path.join(process.cwd(), "test/fixtures/cert.der"));
    expect(certificateSignatureAlgorithm(der)).toBe("ecdsa-with-SHA256");
  });

  it("flags a deprecated hash and short RSA key", () => {
    const findings = assessTls({
      ...base,
      certificate: { ...base.certificate!, signatureAlgorithm: "sha1WithRSA", keyAlgorithm: "RSA", bits: 1024 },
    });
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(["cert-weak-signature", "cert-short-rsa"]));
    expect(findings.filter((f) => f.severity === "high").length).toBeGreaterThan(1);
  });

  it("labels modern certificates as quantum-vulnerable, not broken", () => {
    const findings = assessTls(base);
    const cert = findings.find((f) => f.id === "cert-ecdsa");
    expect(cert?.severity).toBe("moderate");
    expect(cert?.detail).toContain("not broken today");
    expect(findings.some((f) => f.id === "cert-weak-signature")).toBe(false);
  });

  it("flags legacy protocols and weak ciphers", () => {
    const findings = assessTls({ ...base, protocol: "TLSv1.1", cipher: "DES-CBC3-SHA" });
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(["tls-legacy-protocol", "tls-weak-cipher"]));
  });

  it("never claims post-quantum key exchange was confirmed", () => {
    const findings = assessTls(base);
    const kex = findings.find((f) => f.id === "tls-kex-unobserved");
    expect(kex?.confidence).toBe("high");
    expect(kex?.detail).toContain("cannot confirm");
  });

  it("returns only an observation when the handshake fails", () => {
    const findings = assessTls({ ...base, error: "ECONNREFUSED", certificate: null });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("tls-unreachable");
  });
});

describe("certificateSignatureAlgorithm: real certificates", () => {
  // [fixture, signatureAlgorithm (issuer key), subjectKeyAlgorithm (cert key)]
  const cases: Array<[string, string, string]> = [
    ["cert-rsa2048-sha256.pem", "sha256WithRSA", "RSA"],
    ["cert-rsa1024-sha1.pem", "sha1WithRSA", "RSA"],
    ["cert-rsa-md5.pem", "md5WithRSA", "RSA"],
    ["cert-rsa2048-pss-sig.pem", "rsassaPss", "RSA"],
    ["cert-rsa-pss-key.pem", "rsassaPss", "RSA"],
    ["cert-ec256-sha256.pem", "ecdsa-with-SHA256", "ECDSA"],
    ["cert-ec384-sha384.pem", "ecdsa-with-SHA384", "ECDSA"],
    ["cert-ec256-sha1.pem", "ecdsa-with-SHA1", "ECDSA"],
    ["cert-ec192-sha256.pem", "ecdsa-with-SHA256", "ECDSA"],
    ["cert-ed25519.pem", "Ed25519", "Ed25519"],
    ["cert-ed448.pem", "Ed448", "Ed448"],
    ["cert-expired-ec256.pem", "ecdsa-with-SHA256", "ECDSA"],
    ["cert-notyet-rsa2048.pem", "sha256WithRSA", "RSA"],
    // Cross-signed: signature type (CA key) must not be confused with the
    // subject key type. An RSA leaf signed by an Ed25519 CA is still RSA.
    ["cert-rsa-leaf-by-ed25519-ca.pem", "Ed25519", "RSA"],
    ["cert-ed25519-leaf-by-rsa-ca.pem", "sha256WithRSA", "Ed25519"],
  ];

  for (const [file, signature, subjectKey] of cases) {
    it(`parses ${file} as ${signature} / ${subjectKey}`, async () => {
      const der = await pemDer(file);
      expect(certificateSignatureAlgorithm(der)).toBe(signature);
      expect(certificateSubjectKeyAlgorithm(der)).toBe(subjectKey);
    });
  }

  it("parses the subject key of the pre-existing DER fixture", async () => {
    const der = await readFile(path.join(process.cwd(), "test/fixtures/cert.der"));
    expect(certificateSubjectKeyAlgorithm(der)).toBe("ECDSA");
  });

  it("handles a v1-style TBS with no explicit [0] version field", () => {
    // Hand-built minimal DER: SEQ{ SEQ{ INTEGER 1, SEQ{}, SEQ{} x3, SEQ{SEQ{OID Ed25519}} }, SEQ{}, BITSTRING }
    // Parser only walks lengths, so empty Name/validity sequences are enough.
    const bytes = new Uint8Array([
      0x30, 0x1a, // outer SEQUENCE, 26 bytes
      0x30, 0x14, // tbsCertificate SEQUENCE, 20 bytes
      0x02, 0x01, 0x01, // serialNumber INTEGER 1
      0x30, 0x00, // signature (empty)
      0x30, 0x00, // issuer (empty)
      0x30, 0x00, // validity (empty)
      0x30, 0x00, // subject (empty)
      0x30, 0x07, // subjectPublicKeyInfo SEQUENCE, 7 bytes
      0x30, 0x05, // AlgorithmIdentifier SEQUENCE, 5 bytes
      0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112 (Ed25519)
      0x03, 0x02, 0x00, 0x00, // outer signature BIT STRING
    ]);
    expect(certificateSubjectKeyAlgorithm(bytes)).toBe("Ed25519");
  });
});

describe("certificateSignatureAlgorithm: malformed inputs never claim an OID", () => {
  const malformed: Array<[string, Uint8Array]> = [
    ["empty", new Uint8Array([])],
    ["single SEQUENCE tag, no length", new Uint8Array([0x30])],
    ["zero bytes", new Uint8Array([0, 0, 0, 0])],
    ["truncated long-form length", new Uint8Array([0x30, 0x82, 0x01])],
    ["length claiming more than the buffer", new Uint8Array([0x30, 0x05, 0x30, 0x03, 0x06])],
    ["empty SEQUENCE", new Uint8Array([0x30, 0x00])],
    ["indefinite-length form (illegal in DER)", new Uint8Array([0x30, 0x80, 0x30, 0x80, 0x06, 0x80, 0x00, 0x00])],
    // SEQ{SEQ{}, SEQ{INTEGER}}: signature AlgorithmIdentifier is not an OID.
    ["AlgorithmIdentifier OID slot holds an INTEGER", new Uint8Array([0x30, 0x07, 0x30, 0x00, 0x30, 0x03, 0x02, 0x01, 0x05])],
    // OID value ends on a continuation byte: unterminated varint.
    ["unterminated OID varint", new Uint8Array([0x30, 0x06, 0x30, 0x00, 0x30, 0x02, 0x06, 0x86])],
  ];

  for (const [label, bytes] of malformed) {
    it(`returns "unknown" for ${label}`, () => {
      expect(certificateSignatureAlgorithm(bytes)).toBe("unknown");
      expect(certificateSubjectKeyAlgorithm(bytes)).toBe("unknown");
    });
  }

  it("returns \"unknown\" for a truncated real certificate", async () => {
    const der = await readFile(path.join(process.cwd(), "test/fixtures/cert.der"));
    expect(certificateSignatureAlgorithm(der.subarray(0, 20))).toBe("unknown");
    expect(certificateSignatureAlgorithm(der.subarray(0, 1))).toBe("unknown");
    expect(certificateSubjectKeyAlgorithm(der.subarray(0, 20))).toBe("unknown");
  });

  it("decodes multi-byte first-subidentifier OIDs (arc 2 with a large arc)", () => {
    // OID 2.919: first subidentifier 999 = 80 + 919, base-128 encoded 0x87 0x67.
    const bytes = new Uint8Array([0x30, 0x08, 0x30, 0x00, 0x30, 0x04, 0x06, 0x02, 0x87, 0x67]);
    expect(certificateSignatureAlgorithm(bytes)).toBe("OID 2.919");
  });

  it("falls back to the raw OID string for unmapped algorithms", () => {
    // OID 1.3.3 (first byte 0x2b = 1*40 + 3, then arc 3) inside SEQ{SEQ{}, SEQ{OID}}.
    const bytes = new Uint8Array([0x30, 0x08, 0x30, 0x00, 0x30, 0x04, 0x06, 0x02, 0x2b, 0x03]);
    expect(certificateSignatureAlgorithm(bytes)).toBe("OID 1.3.3");
  });
});

describe("assessTls: certificate validity window", () => {
  afterEach(() => vi.useRealTimers());

  function atFixedNow() {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-13T00:00:00Z"));
  }

  function withCert(cert: Partial<NonNullable<TlsFacts["certificate"]>>): TlsFacts {
    return { ...base, certificate: { ...base.certificate!, ...cert } };
  }

  it("flags an expired certificate as high", () => {
    atFixedNow();
    const findings = assessTls(withCert({ validFrom: "Jan 1 00:00:00 2020 GMT", validTo: "Jan 1 00:00:00 2021 GMT" }));
    const expired = findings.find((f) => f.id === "cert-expired");
    expect(expired?.severity).toBe("high");
    expect(expired?.evidence[0].snippet).toContain("2021");
    expect(findings.some((f) => f.id === "cert-expiring" || f.id === "cert-not-yet-valid")).toBe(false);
  });

  it("flags a not-yet-valid certificate as high", () => {
    atFixedNow();
    const findings = assessTls(withCert({ validFrom: "Jan 1 00:00:00 2030 GMT", validTo: "Jan 1 00:00:00 2031 GMT" }));
    expect(findings.find((f) => f.id === "cert-not-yet-valid")?.severity).toBe("high");
    expect(findings.some((f) => f.id === "cert-expired")).toBe(false);
  });

  it("flags expiry within 30 days (29 days left) as info, not expired", () => {
    atFixedNow();
    // Dec 13 2026 + 29 days = Jan 11 2027.
    const findings = assessTls(withCert({ validTo: "Jan 11 00:00:00 2027 GMT" }));
    expect(findings.find((f) => f.id === "cert-expiring")?.severity).toBe("info");
    expect(findings.some((f) => f.id === "cert-expired")).toBe(false);
  });

  it("does not flag expiry exactly 30 days out (strict < 30d window)", () => {
    atFixedNow();
    // Dec 13 2026 + 30 days = Jan 12 2027 exactly.
    expect(ids(withCert({ validTo: "Jan 12 00:00:00 2027 GMT" }))).not.toContain("cert-expiring");
  });

  it("flags expiry one second inside the 30-day window", () => {
    atFixedNow();
    expect(ids(withCert({ validTo: "Jan 11 23:59:59 2027 GMT" }))).toContain("cert-expiring");
  });

  it("prioritises expired over not-yet-valid for an inverted window", () => {
    atFixedNow();
    const found = ids(withCert({ validFrom: "Jan 1 00:00:00 2030 GMT", validTo: "Jan 1 00:00:00 2021 GMT" }));
    expect(found).toContain("cert-expired");
    expect(found).not.toContain("cert-not-yet-valid");
  });

  it("treats unparseable dates as not assessable instead of crashing", () => {
    const found = ids(withCert({ validFrom: "", validTo: "not-a-date" }));
    expect(found).not.toEqual(expect.arrayContaining(["cert-expired", "cert-not-yet-valid", "cert-expiring"]));
    expect(found).toContain("cert-inventory");
  });
});

describe("assessTls: SAN / CN name matching", () => {
  function withCert(cert: Partial<NonNullable<TlsFacts["certificate"]>>, facts: Partial<TlsFacts> = {}): TlsFacts {
    return { ...base, ...facts, certificate: { ...base.certificate!, ...cert } };
  }

  it("flags a SAN that does not cover the host, even when the chain is trusted", () => {
    const findings = assessTls(withCert({ san: "DNS:other.example" }));
    const mismatch = findings.find((f) => f.id === "cert-name-mismatch");
    expect(mismatch?.severity).toBe("high");
    expect(mismatch?.detail).toContain("example.com");
    expect(mismatch?.detail).toContain("other.example");
  });

  it("accepts a SAN match among several entries", () => {
    expect(ids(withCert({ san: "DNS:www.example.com, DNS:example.com" }))).not.toContain("cert-name-mismatch");
  });

  it("matches hostnames case-insensitively and ignores a trailing dot", () => {
    expect(ids(withCert({ san: "DNS:EXAMPLE.COM." }))).not.toContain("cert-name-mismatch");
    expect(ids(withCert({ san: "DNS:example.com" }, { host: "Example.COM." }))).not.toContain("cert-name-mismatch");
  });

  it("accepts a single-label wildcard match", () => {
    expect(ids(withCert({ san: "DNS:*.example.com" }, { host: "api.example.com" }))).not.toContain("cert-name-mismatch");
  });

  it("rejects a wildcard for the apex and for multi-label names", () => {
    expect(ids(withCert({ san: "DNS:*.example.com" }))).toContain("cert-name-mismatch");
    expect(ids(withCert({ san: "DNS:*.example.com" }, { host: "a.b.example.com" }))).toContain("cert-name-mismatch");
  });

  it("matches IP Address SAN entries for IP hosts", () => {
    expect(ids(withCert({ san: "IP Address:127.0.0.1" }, { host: "127.0.0.1" }))).not.toContain("cert-name-mismatch");
    expect(ids(withCert({ san: "IP Address:127.0.0.1" }, { host: "10.0.0.1" }))).toContain("cert-name-mismatch");
  });

  it("prefers SAN over CN: a CN match does not rescue a SAN mismatch", () => {
    expect(ids(withCert({ san: "DNS:other.example", subject: "CN=example.com" }))).toContain("cert-name-mismatch");
  });

  it("falls back to the CN when the certificate has no DNS/IP SAN", () => {
    expect(ids(withCert({ san: "", subject: "CN=other.example" }))).toContain("cert-name-mismatch");
    expect(ids(withCert({ san: "", subject: "CN=example.com" }))).not.toContain("cert-name-mismatch");
    expect(ids(withCert({ san: "email:admin@example.com", subject: "CN=other.example" }))).toContain("cert-name-mismatch");
  });

  it("does not invent a mismatch when neither SAN nor CN names a host", () => {
    const found = ids(withCert({ san: "", subject: "O=Example Inc" }));
    expect(found).not.toContain("cert-name-mismatch");
  });
});

describe("assessTls: trust, self-signed and chain handling", () => {
  function withCert(cert: Partial<NonNullable<TlsFacts["certificate"]>>, facts: Partial<TlsFacts> = {}): TlsFacts {
    return { ...base, ...facts, certificate: { ...base.certificate!, ...cert } };
  }

  it("flags an untrusted (e.g. self-signed) certificate and surfaces the trust error", () => {
    const findings = assessTls(withCert(
      { subject: "CN=example.com", issuer: "CN=example.com" },
      { trusted: false, trustError: "self-signed certificate" },
    ));
    const untrusted = findings.find((f) => f.id === "cert-untrusted");
    expect(untrusted?.severity).toBe("high");
    expect(untrusted?.detail).toContain("self-signed certificate");
    expect(untrusted?.detail).toContain("self-signed");
  });

  it("still flags a hostname mismatch that strict verification rejected", () => {
    const findings = assessTls(withCert(
      { san: "DNS:other.example" },
      { trusted: false, trustError: "ERR_TLS_CERT_ALTNAME_INVALID" },
    ));
    expect(ids(withCert({ san: "DNS:other.example" }, { trusted: false, trustError: "ERR_TLS_CERT_ALTNAME_INVALID" })))
      .toEqual(expect.arrayContaining(["cert-untrusted", "cert-name-mismatch"]));
    expect(findings.find((f) => f.id === "cert-untrusted")?.detail).toContain("ERR_TLS_CERT_ALTNAME_INVALID");
  });

  it("does not flag a CA-signed trusted certificate", () => {
    expect(ids(withCert({ subject: "CN=example.com", issuer: "CN=Example CA" }))).not.toContain("cert-untrusted");
  });

  it("uses a generic message when strict verification failed without a reason", () => {
    const findings = assessTls(withCert({}, { trusted: false, trustError: null }));
    expect(findings.find((f) => f.id === "cert-untrusted")?.detail).toContain("unknown verification error");
  });

  it("does not emit cert-untrusted when no certificate was presented", () => {
    expect(ids({ ...base, certificate: null, trusted: false, trustError: "x" })).not.toContain("cert-untrusted");
  });
});

describe("assessTls: weak signatures, including OID fallbacks", () => {
  function withSig(signatureAlgorithm: string): TlsFacts {
    return { ...base, certificate: { ...base.certificate!, signatureAlgorithm } };
  }

  for (const sig of ["md5WithRSA", "sha1WithRSA", "ecdsa-with-SHA1", "SHA1WithRSA", "OID 1.2.840.113549.1.1.4", "OID 1.2.840.113549.1.1.5", "OID 1.2.840.10045.4.1"]) {
    it(`flags ${sig} as a deprecated signature`, () => {
      const finding = assessTls(withSig(sig)).find((f) => f.id === "cert-weak-signature");
      expect(finding?.severity).toBe("high");
    });
  }

  for (const sig of ["sha256WithRSA", "ecdsa-with-SHA256", "ecdsa-with-SHA224", "ecdsa-with-SHA384", "rsassaPss", "Ed25519", "Ed448", "unknown", "OID 1.2.840.113549.1.1.11", "OID 1.2.840.113549.1.1.14"]) {
    it(`does not flag ${sig} (sha256 OID ...11 and sha224 OID ...14 included)`, () => {
      expect(ids(withSig(sig))).not.toContain("cert-weak-signature");
    });
  }
});

describe("assessTls: key parameters", () => {
  function withKey(key: Partial<NonNullable<TlsFacts["certificate"]>>): TlsFacts {
    return { ...base, certificate: { ...base.certificate!, ...key } };
  }

  it("flags RSA below 2048 bits as high and at/above 2048 as moderate", () => {
    for (const bits of [512, 1024, 2047]) {
      const findings = assessTls(withKey({ keyAlgorithm: "RSA", bits, signatureAlgorithm: "sha256WithRSA" }));
      expect(findings.find((f) => f.id === "cert-short-rsa")?.severity).toBe("high");
      expect(findings.some((f) => f.id === "cert-rsa")).toBe(false);
    }
    for (const bits of [2048, 3072, 4096]) {
      const findings = assessTls(withKey({ keyAlgorithm: "RSA", bits, signatureAlgorithm: "sha256WithRSA" }));
      expect(findings.find((f) => f.id === "cert-rsa")?.severity).toBe("moderate");
      expect(findings.some((f) => f.id === "cert-short-rsa")).toBe(false);
    }
  });

  it("emits no RSA size finding when Node reported no RSA bit length", () => {
    // Node always reports `bits` for RSA/RSA-PSS certs; an unknown size must
    // not be silently upgraded to either the short-key or the ok-size claim.
    for (const bits of [null, 0]) {
      const found = ids(withKey({ keyAlgorithm: "RSA", bits, signatureAlgorithm: "sha256WithRSA" }));
      expect(found).not.toContain("cert-short-rsa");
      expect(found).not.toContain("cert-rsa");
      expect(found).toContain("cert-inventory");
    }
  });

  it("flags sub-224-bit ECDSA curves as deprecated, like short RSA", () => {
    for (const [curve, bits] of [["prime192v1", 192], ["secp160r1", 160]] as Array<[string, number]>) {
      const findings = assessTls(withKey({ keyAlgorithm: "ECDSA", curve, bits }));
      const weak = findings.find((f) => f.id === "cert-weak-ec-curve");
      expect(weak?.severity).toBe("high");
      expect(weak?.detail).toContain(curve);
      expect(findings.some((f) => f.id === "cert-ecdsa")).toBe(false);
    }
  });

  it("keeps P-224 and stronger ECDSA at moderate, quantum-vulnerable (not broken)", () => {
    for (const [curve, bits] of [["secp224r1", 224], ["prime256v1", 256], ["secp384r1", 384], ["secp521r1", 521]] as Array<[string, number]>) {
      const finding = assessTls(withKey({ keyAlgorithm: "ECDSA", curve, bits })).find((f) => f.id === "cert-ecdsa");
      expect(finding?.severity).toBe("moderate");
      expect(finding?.detail).toContain(curve);
    }
  });

  it("labels an ECDSA cert with an unknown curve by its unknown curve", () => {
    const finding = assessTls(withKey({ keyAlgorithm: "ECDSA", curve: null, bits: null })).find((f) => f.id === "cert-ecdsa");
    expect(finding?.severity).toBe("moderate");
    expect(finding?.detail).toContain("unknown curve");
  });

  it("flags Ed25519 and Ed448 subject keys as quantum-vulnerable, not broken", () => {
    for (const keyAlgorithm of ["Ed25519", "Ed448"]) {
      const findings = assessTls(withKey({ keyAlgorithm, bits: null, curve: null, signatureAlgorithm: keyAlgorithm }));
      const finding = findings.find((f) => f.id === "cert-ed25519");
      expect(finding?.severity).toBe("moderate");
      expect(finding?.algorithm).toBe("Ed25519");
      expect(finding?.detail).toContain(keyAlgorithm);
      expect(finding?.detail).toContain("not broken today");
      expect(findings.some((f) => f.id === "cert-ecdsa" || f.id === "cert-rsa")).toBe(false);
    }
  });

  it("judges the subject key, not the signature: an RSA leaf signed by Ed25519 is RSA", () => {
    const found = ids(withKey({ keyAlgorithm: "RSA", bits: 2048, signatureAlgorithm: "Ed25519" }));
    expect(found).toContain("cert-rsa");
    expect(found).not.toContain("cert-ed25519");
  });

  it("judges the subject key, not the signature: an Ed25519 leaf signed by RSA is Ed25519", () => {
    const found = ids(withKey({ keyAlgorithm: "Ed25519", bits: null, curve: null, signatureAlgorithm: "sha256WithRSA" }));
    expect(found).toContain("cert-ed25519");
    expect(found).not.toContain("cert-rsa");
  });

  it("emits no key finding for a wholly unknown key type", () => {
    const found = ids(withKey({ keyAlgorithm: "unknown", bits: null, curve: null, signatureAlgorithm: "unknown" }));
    expect(found).toEqual(expect.not.arrayContaining(["cert-rsa", "cert-short-rsa", "cert-ecdsa", "cert-weak-ec-curve", "cert-ed25519"]));
  });
});

describe("assessTls: protocol, cipher and headers", () => {
  for (const protocol of ["TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"]) {
    it(`flags legacy protocol ${protocol} as high`, () => {
      const finding = assessTls({ ...base, protocol }).find((f) => f.id === "tls-legacy-protocol");
      expect(finding?.severity).toBe("high");
      expect(ids({ ...base, protocol })).not.toContain("tls-1-2");
    });
  }

  it("flags TLS 1.2 as info only, never as legacy", () => {
    const findings = assessTls({ ...base, protocol: "TLSv1.2" });
    expect(findings.find((f) => f.id === "tls-1-2")?.severity).toBe("info");
    expect(findings.some((f) => f.id === "tls-legacy-protocol")).toBe(false);
  });

  it("emits no protocol finding for TLS 1.3 or an unknown protocol", () => {
    for (const protocol of ["TLSv1.3", null]) {
      const found = ids({ ...base, protocol });
      expect(found).not.toContain("tls-legacy-protocol");
      expect(found).not.toContain("tls-1-2");
    }
  });

  for (const cipher of ["DES-CBC3-SHA", "ECDHE-RSA-DES-CBC3-SHA", "TLS_RSA_WITH_RC4_128_SHA", "EXP-RC4-MD5", "TLS_RSA_WITH_NULL_SHA", "TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_PSK_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_MD5"]) {
    it(`flags weak cipher ${cipher} as high`, () => {
      expect(assessTls({ ...base, cipher }).find((f) => f.id === "tls-weak-cipher")?.severity).toBe("high");
    });
  }

  for (const cipher of ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"]) {
    it(`does not flag modern cipher ${cipher}`, () => {
      expect(ids({ ...base, cipher })).not.toContain("tls-weak-cipher");
    });
  }

  it("flags a missing HSTS header and accepts a present one", () => {
    expect(assessTls({ ...base, hsts: null }).find((f) => f.id === "hsts-missing")?.severity).toBe("info");
    expect(ids(base)).not.toContain("hsts-missing");
  });

  it("reports unknown protocol/cipher inline instead of guessing", () => {
    const kex = assessTls({ ...base, protocol: null, cipher: null }).find((f) => f.id === "tls-kex-unobserved");
    expect(kex?.evidence[0].snippet).toContain("unknown");
  });
});

describe("assessTls: precedence, inventory and ordering", () => {
  it("lets a handshake error override every other observation", () => {
    const findings = assessTls({
      ...base,
      error: "ECONNRESET",
      protocol: "TLSv1.1",
      cipher: "DES-CBC3-SHA",
      trusted: false,
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("tls-unreachable");
    expect(findings[0].severity).toBe("info");
  });

  it("records subject, issuer and fingerprint in the inventory finding", () => {
    const inventory = assessTls(base).find((f) => f.id === "cert-inventory");
    expect(inventory?.detail).toContain("CN=example.com");
    expect(inventory?.detail).toContain("CN=Example CA");
    expect(inventory?.detail).toContain("AA:BB");
    expect(inventory?.severity).toBe("info");
  });

  it("falls back to \"not provided\" for empty subject/issuer", () => {
    const inventory = assessTls({
      ...base,
      certificate: { ...base.certificate!, subject: "", issuer: "" },
    }).find((f) => f.id === "cert-inventory");
    expect(inventory?.detail).toContain("not provided");
  });

  it("emits only the KEX observation when a handshake succeeds with no certificate", () => {
    expect(ids({ ...base, certificate: null })).toEqual(["tls-kex-unobserved"]);
  });

  it("sorts findings high, then moderate, then info", () => {
    const findings = assessTls({
      ...base,
      hsts: null,
      certificate: {
        ...base.certificate!,
        signatureAlgorithm: "sha1WithRSA",
        keyAlgorithm: "RSA",
        bits: 1024,
        validFrom: "Jan 1 00:00:00 2020 GMT",
        validTo: "Jan 1 00:00:00 2021 GMT",
      },
    });
    const rank = { high: 0, moderate: 1, info: 2, positive: 3 } as const;
    const ranks = findings.map((f) => rank[f.severity]);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
    expect(findings[0].severity).toBe("high");
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(["cert-weak-signature", "cert-short-rsa", "cert-expired"]));
  });
});
