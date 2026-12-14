import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { detectFindings, isScanSuppressed, summarize } from "../src/lib/scanner";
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

  it("does not flag crypto words in a package.json description (issue #7)", async () => {
    const content = await readFile(path.join(process.cwd(), "test/fixtures/package-description-only.json"), "utf8");
    const found = detectFindings([{ path: "package.json", content }], []);
    expect(found.filter((f) => f.category === "dependency")).toEqual([]);
    expect(found.map((f) => f.ruleId)).not.toContain("dep-rsa-lib");
  });

  it("still flags a declared crypto dependency (true-positive fixture)", async () => {
    const content = await readFile(path.join(process.cwd(), "test/fixtures/package-rsa-true-positive.json"), "utf8");
    const found = detectFindings([{ path: "package.json", content }], []);
    const finding = found.find((f) => f.ruleId === "dep-rsa-lib");
    expect(finding).toBeDefined();
    expect(finding?.evidence[0]?.snippet).toContain("node-forge");
    expect(finding?.evidence[0]?.snippet).not.toContain("Mentions cryptography");
  });

  it("requires identifier declarations in non-JSON manifests, not description prose", () => {
    const proseOnly = detectFindings(
      [
        {
          path: "pyproject.toml",
          content: '[project]\nname = "x"\ndescription = "Tools for cryptography, node-forge and jsonwebtoken users"\ndependencies = ["requests>=2"]',
        },
      ],
      [],
    );
    expect(proseOnly.filter((f) => f.category === "dependency")).toEqual([]);

    const declared = detectFindings(
      [{ path: "requirements.txt", content: "# cryptography mentioned in a comment\ncryptography>=44.0\n" }],
      [],
    );
    const finding = declared.find((f) => f.ruleId === "dep-rsa-lib");
    expect(finding).toBeDefined();
    expect(finding?.evidence[0]?.line).toBe(2);
  });

  it("skips files carrying a moveon-scan-ignore marker with a reason", () => {
    const content = [
      "// moveon-scan-ignore: detector data names algorithms by design",
      'const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });',
    ].join("\n");
    expect(isScanSuppressed(content)).toBe(true);
    expect(detectFindings([{ path: "src/lib/engine.ts", content }], [])).toEqual([]);
  });

  it("does not suppress on a bare marker, a missing reason, or a late marker", () => {
    expect(isScanSuppressed("// moveon-scan-ignore:\nconst x = 1;")).toBe(false);
    expect(isScanSuppressed("// moveon-scan-ignore\nconst x = 1;")).toBe(false);
    const late = [...Array(10).fill("// filler"), "// moveon-scan-ignore: too late", "const x = 1;"].join("\n");
    expect(isScanSuppressed(late)).toBe(false);
  });
});
