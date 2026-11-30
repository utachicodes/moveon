import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { assessKey, buildKeyReport, algorithmName, explainKey } from "../src/lib/keys/assess";
import { GITHUB, GITLAB } from "../src/lib/keys/platforms";
import { fingerprint, parseSshPublicKey } from "../src/lib/keys/parse";

const fixture = (name: string) => readFile(path.join(process.cwd(), "test/fixtures", name), "utf8");

describe("public key assessment (ported from amiquantumready)", () => {
  it("rates RSA below 2048 bits as high", async () => {
    const key = parseSshPublicKey(await fixture("rsa-1024.pub"));
    const assessment = assessKey(key, GITHUB);
    expect(assessment.severity).toBe("high");
    expect(algorithmName(key)).toContain("RSA 1024-bit");
  });

  it("rates RSA 2048 as moderate and quantum-vulnerable, not broken", async () => {
    const key = parseSshPublicKey(await fixture("rsa-2048.pub"));
    const assessment = assessKey(key, GITLAB);
    expect(assessment.severity).toBe("moderate");
    expect(assessment.summary).toContain("Not broken today");
  });

  it("rates ECDSA and Ed25519 as moderate", async () => {
    for (const name of ["ecdsa-256.pub", "ed25519-256.pub"]) {
      const key = parseSshPublicKey(await fixture(name));
      expect(assessKey(key, GITHUB).severity).toBe("moderate");
    }
  });

  it("explains why a public key is not a leak and how it could be abused", async () => {
    const key = parseSshPublicKey(await fixture("ed25519-256.pub"));
    const explanation = explainKey(key);
    expect(explanation.reason).toContain("Shor's algorithm");
    expect(explanation.attackPath.length).toBeGreaterThan(2);
    expect(explanation.meaning).toContain("not a leaked secret");
  });

  it("produces a stable fingerprint without exposing key material", async () => {
    const key = parseSshPublicKey(await fixture("rsa-2048.pub"));
    const first = await fingerprint(key.blob);
    const second = await fingerprint(key.blob);
    expect(first).toBe(second);
    expect(first).toMatch(/^SHA256:/);
  });

  it("does not call an account quantum-safe when no keys exist", () => {
    const report = buildKeyReport([], GITHUB);
    expect(report.overall).toBe("none");
    expect(report.findings[0].detail).toContain("does not make the account quantum-safe");
  });
});
