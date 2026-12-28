import { describe, expect, it } from "vitest";
import { isExcluded } from "../src/lib/exclude";

describe("isExcluded", () => {
  it("excludes a directory and everything under it", () => {
    expect(isExcluded("test", ["test/"])).toBe(true);
    expect(isExcluded("test/a.ts", ["test/"])).toBe(true);
    expect(isExcluded("test/deep/a.ts", ["test"])).toBe(true);
  });

  it("does not match a directory name that merely contains the exclude", () => {
    expect(isExcluded("src/latest/a.ts", ["test/"])).toBe(false);
    expect(isExcluded("contest/a.ts", ["test/"])).toBe(false);
    expect(isExcluded("tests/a.ts", ["test"])).toBe(false);
  });

  it("anchors at the scan root", () => {
    expect(isExcluded("src/test/a.ts", ["test/"])).toBe(false);
    expect(isExcluded("src/test/a.ts", ["src/test"])).toBe(true);
  });

  it("matches an exact file path", () => {
    expect(isExcluded("src/app/api/scan/route.ts", ["src/app/api/scan/route.ts"])).toBe(true);
    expect(isExcluded("src/app/api/scan/route.tsx", ["src/app/api/scan/route.ts"])).toBe(false);
  });

  it("normalises Windows separators and leading ./", () => {
    expect(isExcluded("test\\a.ts", ["test/"])).toBe(true);
    expect(isExcluded("src\\latest\\a.ts", ["test/"])).toBe(false);
    expect(isExcluded("test/a.ts", ["./test/"])).toBe(true);
    expect(isExcluded("scripts\\scan-cli.ts", ["scripts\\"])).toBe(true);
  });

  it("ignores empty excludes", () => {
    expect(isExcluded("a.ts", ["", "/"])).toBe(false);
    expect(isExcluded("a.ts", [])).toBe(false);
  });
});
