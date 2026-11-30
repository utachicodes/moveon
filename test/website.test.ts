import { describe, expect, it } from "vitest";
import { normalizeDomain, parseDnskey } from "../src/lib/website";
import { buildAgentPrompt } from "../src/lib/agent-prompt";
import { buildProject } from "../src/lib/scanner";
import type { ScanInput } from "../src/lib/types";

describe("website normalization", () => {
  it("accepts domains and URLs", () => {
    expect(normalizeDomain("example.com")).toBe("example.com");
    expect(normalizeDomain("https://www.example.com/path")).toBe("www.example.com");
  });

  it("rejects invalid hosts and IP addresses", () => {
    expect(normalizeDomain("not a domain")).toBeNull();
    expect(normalizeDomain("192.168.1.1")).toBeNull();
  });
});

describe("DNSKEY parsing", () => {
  it("reads the algorithm and key tag from presentation format", () => {
    const key = parseDnskey("257 3 13 AwEAAa+9m+ikWg==");
    expect(key.algorithm).toBe(13);
    expect(key.role).toBe("KSK");
    expect(key.keyTag).toBeGreaterThan(0);
  });
});

describe("coding agent handoff prompt", () => {
  const project = buildProject({
    kind: "manual",
    name: "auth service",
    files: [{ path: "src/auth.ts", content: 'crypto.createSign("RSA-SHA256")' }],
    inventory: [],
    stack: ["TypeScript"],
  } as ScanInput, "22222222-2222-2222-2222-222222222222");

  it("tells a model to implement and test the migration", () => {
    const prompt = buildAgentPrompt(project);
    expect(prompt).toContain("implement");
    expect(prompt).toContain("ML-DSA");
    expect(prompt).toContain("ML-KEM");
    expect(prompt).toContain("Add or update tests");
    expect(prompt).toContain("human review");
    expect(prompt).not.toContain("ML-KEM is a digital signature");
  });
});
