import { describe, expect, it } from "vitest";
import { parseSbom } from "../src/lib/sbom";
import { assessSshServer, parseKexinit, type SshServerFacts } from "../src/lib/ssh-server";

const kexPayload = (() => {
  const parts: Buffer[] = [Buffer.alloc(16)];
  const list = (s: string) => {
    const body = Buffer.from(s);
    const head = Buffer.alloc(4);
    head.writeUInt32BE(body.length, 0);
    return Buffer.concat([head, body]);
  };
  parts.push(
    list("mlkem768x25519-sha256,curve25519-sha256"),
    list("ssh-ed25519,rsa-sha2-512"),
    list("chacha20-poly1305@openssh.com"),
    list("aes256-gcm@openssh.com"),
    list("hmac-sha2-256"),
    ...Array.from({ length: 5 }, () => list("none")),
  );
  return Buffer.concat(parts);
})();

const facts: SshServerFacts = {
  host: "ssh.example.com",
  port: 22,
  banner: "SSH-2.0-OpenSSH_9.9",
  kex: ["mlkem768x25519-sha256", "curve25519-sha256"],
  hostKeys: ["ssh-ed25519", "rsa-sha2-512"],
  ciphers: ["chacha20-poly1305@openssh.com"],
  macs: ["hmac-sha2-256"],
  error: null,
};

describe("SSH handshake parsing", () => {
  it("reads the algorithm lists from KEXINIT", () => {
    const parsed = parseKexinit(kexPayload);
    expect(parsed.kex).toContain("mlkem768x25519-sha256");
    expect(parsed.hostKeys).toContain("ssh-ed25519");
    expect(parsed.ciphers).toContain("chacha20-poly1305@openssh.com");
  });

  it("recognizes post-quantum key exchange without calling the host safe", () => {
    const findings = assessSshServer(facts);
    expect(findings.some((f) => f.id === "ssh-pq-kex")).toBe(true);
    expect(findings.some((f) => f.severity === "moderate")).toBe(true);
  });

  it("flags legacy host keys", () => {
    const findings = assessSshServer({ ...facts, hostKeys: ["ssh-rsa", "ssh-dss"], kex: ["diffie-hellman-group14-sha1"] });
    expect(findings.some((f) => f.id === "ssh-legacy-host-key")).toBe(true);
  });
});

describe("SBOM parsing", () => {
  it("reads CycloneDX components with purl ecosystems", () => {
    const packages = parseSbom(JSON.stringify({
      bomFormat: "CycloneDX",
      components: [{ name: "jsonwebtoken", version: "9.0.0", purl: "pkg:npm/jsonwebtoken@9.0.0" }],
    }));
    expect(packages).toEqual([{ name: "jsonwebtoken", version: "9.0.0", ecosystem: "npm" }]);
  });

  it("reads SPDX packages", () => {
    const packages = parseSbom(JSON.stringify({
      spdxVersion: "SPDX-2.3",
      packages: [{ name: "pyjwt", versionInfo: "2.8.0" }],
    }));
    expect(packages[0]).toMatchObject({ name: "pyjwt", version: "2.8.0" });
  });

  it("rejects invalid and empty SBOMs", () => {
    expect(() => parseSbom("not json")).toThrow();
    expect(() => parseSbom("{}")).toThrow();
  });
});
