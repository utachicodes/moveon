import { describe, expect, it } from "vitest";
import { detectFindings, summarize } from "../src/lib/scanner";
import type { ScanFile } from "../src/lib/types";

const files: ScanFile[] = [
  {
    path: "src/auth/sign.ts",
    content: [
      'import crypto from "node:crypto";',
      'const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });',
      'const signer = crypto.createSign("RSA-SHA256");',
      "jwt.sign(payload, key, { algorithm: 'RS256' });",
      "const password = 'super-secret-value-123';",
      "-----BEGIN PRIVATE KEY-----",
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ].join("\n"),
  },
  {
    path: "package.json",
    content: '{"dependencies":{"jsonwebtoken":"^9.0.0","node-forge":"1.3.1"}}',
  },
  {
    path: "deploy/nginx.conf",
    content: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
  },
  {
    path: "node_modules/ignored/index.js",
    content: "RSA.generate(1024);",
  },
];

describe("deterministic scanner", () => {
  const findings = detectFindings(files, [
    { name: "legacy payment gateway", type: "SaaS", exposure: "internet", detail: "vendor uses RSA certificates" },
  ]);

  it("detects source, manifest, config and inventory findings", () => {
    expect(findings.map((f) => f.ruleId)).toEqual(
      expect.arrayContaining([
        "private-key-material",
        "rsa-key-generation",
        "rsa-signature",
        "jwt-rsa",
        "dep-jwt",
        "dep-rsa-lib",
        "tls-legacy",
        "inventory-legacy-payment-gateway",
      ]),
    );
  });

  it("labels confirmed source usage and suspected dependencies differently", () => {
    expect(findings.find((f) => f.ruleId === "rsa-signature")?.usage).toBe("confirmed");
    expect(findings.find((f) => f.ruleId === "dep-jwt")?.usage).toBe("suspected");
  });

  it("redacts secrets and key material from evidence", () => {
    const evidence = findings.flatMap((f) => f.evidence.map((e) => e.snippet)).join("\n");
    expect(evidence).not.toContain("super-secret-value-123");
    expect(evidence).not.toContain("AAAAAAAA");
    expect(evidence).toContain("[private key material redacted]");
  });

  it("ignores dependency directories", () => {
    const paths = findings.flatMap((f) => f.evidence.map((e) => e.file));
    expect(paths).not.toContain("node_modules/ignored/index.js");
  });

  it("prioritizes high severity findings and summarizes", () => {
    const summary = summarize(findings);
    expect(summary.high).toBeGreaterThan(0);
    expect(summary.posture).toBe("needs-work");
    expect(findings[0].severity).toBe("high");
  });

  it("does not report findings for clean files", () => {
    expect(detectFindings([{ path: "src/config.ts", content: "export const port = 3000;" }], [])).toEqual([]);
  });
});
