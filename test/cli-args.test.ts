import { describe, expect, it } from "vitest";
import { UsageError, parseThreshold } from "@/lib/cli-args";

describe("parseThreshold", () => {
  it("defaults to none when the flag is absent", () => {
    expect(parseThreshold(["report.json"])).toBe("none");
  });
  it.each(["high", "moderate", "none"])("accepts %s", (v) => {
    expect(parseThreshold(["--json", "--fail-on", v])).toBe(v);
  });
  it("rejects a typo", () => {
    expect(() => parseThreshold(["--fail-on", "hgih"])).toThrow(UsageError);
  });
  it("rejects values outside the documented set", () => {
    expect(() => parseThreshold(["--fail-on", "critical"])).toThrow(UsageError);
    expect(() => parseThreshold(["--fail-on", "HIGH"])).toThrow(UsageError);
  });
  it("rejects a missing value", () => {
    expect(() => parseThreshold(["--fail-on"])).toThrow(UsageError);
  });
  it("rejects a following flag as the value", () => {
    expect(() => parseThreshold(["--fail-on", "--json"])).toThrow(UsageError);
  });
});
