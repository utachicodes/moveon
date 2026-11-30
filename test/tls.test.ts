import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { assessTls, certificateSignatureAlgorithm, type TlsFacts } from "../src/lib/tls";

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
