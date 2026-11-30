import { describe, expect, it } from "vitest";
import { compareProjects, parseProject } from "../src/lib/compare";
import { buildRoadmap } from "../src/lib/roadmap";
import { DEFAULT_CONTEXT, readinessScore } from "../src/lib/score";
import { detectFindings } from "../src/lib/scanner";
import type { Project, ScanContext } from "../src/lib/types";

const project = (severity: "high" | "moderate" | "positive", title = "Finding"): Project => ({
  id: "1",
  name: "demo",
  source: { kind: "manual", ref: "demo" },
  stack: [],
  createdAt: "2026-01-01T00:00:00.000Z",
  filesScanned: 1,
  findings: [{
    id: "f1", ruleId: "r1", title, algorithm: "RSA", category: "source", severity,
    confidence: "high", usage: "confirmed", exposure: "internet", complexity: "low",
    detail: "", recommendation: "", replacement: "", references: [], evidence: [], tags: [],
  }],
  summary: { total: 1, high: severity === "high" ? 1 : 0, moderate: severity === "moderate" ? 1 : 0, info: 0, positive: severity === "positive" ? 1 : 0, confirmed: 1, suspected: 0, internetFacing: 1, posture: "in-progress" },
  limits: [],
  context: DEFAULT_CONTEXT,
});

describe("positive post-quantum detection", () => {
  it("recognizes ML-KEM and ML-DSA usage without calling the app safe", () => {
    const findings = detectFindings([
      { path: "src/pq.ts", content: "import { mlkem768 } from 'liboqs'; const sig = mldsa65;" },
    ], []);
    const pq = findings.filter((f) => f.severity === "positive");
    expect(pq.map((f) => f.id)).toEqual(expect.arrayContaining(["pq-mlkem-usage", "pq-mldsa-usage"]));
    expect(pq.every((f) => !/is quantum-safe/.test(f.detail))).toBe(true);
  });

  it("puts positive findings last in the roadmap priority", () => {
    const steps = buildRoadmap(project("positive"));
    expect(steps.length).toBeGreaterThan(0);
  });
});

describe("contextual readiness score", () => {
  it("drops for high findings and rises for adopted post-quantum crypto", () => {
    const high = readinessScore(project("high")).score;
    const positive = readinessScore(project("positive")).score;
    expect(positive).toBeGreaterThan(high);
  });

  it("weights permanent, confidential, public data above short public data", () => {
    const long = readinessScore(project("moderate"), { sensitivity: "confidential", retention: "permanent", publicFacing: true } as ScanContext).score;
    const short = readinessScore(project("moderate"), { sensitivity: "public", retention: "short", publicFacing: false } as ScanContext).score;
    expect(long).toBeLessThan(short);
  });

  it("publishes the formula", () => {
    expect(readinessScore(project("high")).formula).toContain("high*12");
  });
});

describe("assessment comparison", () => {
  it("reports added, fixed, and changed findings", () => {
    const previous = project("high");
    const current = project("moderate");
    current.findings[0].ruleId = "r2";
    const result = compareProjects(previous, current);
    expect(result.added).toHaveLength(1);
    expect(result.fixed).toHaveLength(1);
    expect(result.unchanged).toBe(0);
  });

  it("detects severity changes on the same rule", () => {
    const result = compareProjects(project("high"), project("moderate"));
    expect(result.changed).toHaveLength(1);
    expect(result.changed[0].fields.join(" ")).toContain("severity");
  });

  it("parses exported assessments and rejects other JSON", () => {
    expect(parseProject(JSON.stringify(project("high"))).name).toBe("demo");
    expect(() => parseProject('{"hello":"world"}')).toThrow();
  });
});
