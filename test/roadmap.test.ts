import { describe, expect, it } from "vitest";
import { toMarkdown } from "../src/lib/export";
import { buildRoadmap } from "../src/lib/roadmap";
import { buildProject } from "../src/lib/scanner";
import type { ScanInput } from "../src/lib/types";

const input: ScanInput = {
  kind: "manual",
  name: "demo",
  files: [
    { path: "src/server.ts", content: 'crypto.createSign("RSA-SHA256"); jwt.sign(x, k, { algorithm: "RS256" });' },
    { path: "nginx.conf", content: "ssl_protocols TLSv1 TLSv1.1;" },
  ],
  inventory: [],
  stack: ["TypeScript"],
  context: { sensitivity: "internal", retention: "long", publicFacing: true },
};

describe("roadmap and export", () => {
  const project = buildProject(input, "11111111-1111-1111-1111-111111111111");
  const roadmap = buildRoadmap(project);

  it("puts classical problems first", () => {
    expect(roadmap[0].priority).toBe("now");
    expect(roadmap[0].findingIds.length).toBeGreaterThan(0);
  });

  it("keeps migration and ongoing tracking steps", () => {
    const ids = roadmap.map((s) => s.id);
    expect(ids).toContain("crypto-agility");
    expect(ids).toContain("track");
    const track = roadmap.find((s) => s.id === "track");
    expect(track?.references).toContain("https://cirg.org/");
    expect(track?.references).toContain("https://cirg.org/statements/1/");
    expect(roadmap.find((s) => s.id === "crypto-agility")?.references).toContain("https://cirg.org/statements/1/");
  });

  it("exports a full technical assessment", () => {
    const md = toMarkdown(project);
    for (const heading of [
      "Executive summary",
      "Identified dependencies",
      "Risk and confidence assessment",
      "Migration roadmap",
      "Testing and verification strategy",
      "Remaining uncertainties",
    ]) {
      expect(md).toContain(heading);
    }
    expect(md).toContain("Quantum-vulnerable means a sufficiently large future quantum computer");
    expect(md).not.toContain("—");
  });
});
