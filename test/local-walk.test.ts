import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MAX_BYTES, walk } from "../src/lib/local-walk";

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), "moveon-walk-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("local walk limits", () => {
  it("reports files skipped past the cap (more than 500 files)", async () => {
    await mkdir(path.join(dir, "src"));
    for (let i = 0; i < 520; i++) await writeFile(path.join(dir, "src", `f${i}.ts`), "export {};\n");
    const result = await walk(dir, []);
    expect(result.files).toHaveLength(500);
    expect(result.skippedForCap).toBe(20);
    expect(result.limits.join(" ")).toMatch(/first 500 matching files.*20 more were skipped/);
  });

  it("honours a custom cap and is deterministic", async () => {
    for (const n of ["b", "a", "c"]) await writeFile(path.join(dir, `${n}.ts`), "x");
    const result = await walk(dir, [], 2);
    expect(result.files.map((f) => f.path)).toEqual(["a.ts", "b.ts"]);
    expect(result.skippedForCap).toBe(1);
  });

  it("reports oversized files and stays silent when nothing is skipped", async () => {
    await writeFile(path.join(dir, "big.ts"), "a".repeat(MAX_BYTES + 1));
    await writeFile(path.join(dir, "ok.ts"), "x");
    const result = await walk(dir, []);
    expect(result.skippedForSize).toBe(1);
    expect(result.limits[0]).toMatch(/1 file\(s\) larger than/);
    await rm(path.join(dir, "big.ts"));
    expect((await walk(dir, [])).limits).toEqual([]);
  });
});
