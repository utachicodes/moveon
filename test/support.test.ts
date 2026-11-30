import { describe, expect, it } from "vitest";
import { SUPPORT_FACTS } from "../src/lib/support";

describe("vendor support matrix", () => {
  it("gives every fact a date, area and source link", () => {
    for (const fact of SUPPORT_FACTS) {
      expect(fact.checked).toMatch(/^\w+ \d{4}$/);
      expect(fact.area).toBeTruthy();
      expect(fact.source).toMatch(/^https:\/\//);
      expect(fact.sourceLabel).toBeTruthy();
    }
  });

  it("keeps algorithm roles distinct", () => {
    const standards = SUPPORT_FACTS.find((f) => f.id === "nist-standards");
    expect(standards?.statement).toContain("ML-KEM for key establishment");
    expect(standards?.statement).toContain("ML-DSA for signatures");
  });

  it("does not imply CIRG endorsement", () => {
    const cirg = SUPPORT_FACTS.find((f) => f.id === "cirg");
    expect(cirg?.statement).not.toMatch(/endorses|partners|certifies/i);
  });
});
