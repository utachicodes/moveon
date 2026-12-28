import { readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";
import type { ScanFile } from "./types";

const ALLOWED = /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|cs|php|rs|json|ya?ml|toml|ini|conf|properties|gradle)$/i;
const SKIP = /(?:^|\/)(?:node_modules|\.git|\.next|dist|build|vendor|coverage|\.data)(?:\/|$)/i;

export const DEFAULT_MAX_FILES = 500;
export const MAX_BYTES = 180_000;

export interface WalkResult {
  files: ScanFile[];
  skippedForCap: number;
  skippedForSize: number;
  limits: string[];
}

export async function walk(root: string, excludes: string[], maxFiles = DEFAULT_MAX_FILES): Promise<WalkResult> {
  const files: ScanFile[] = [];
  let skippedForCap = 0;
  let skippedForSize = 0;

  async function visit(dir: string): Promise<void> {
    let entries: { name: string; isDirectory(): boolean; isFile(): boolean }[] = [];
    try {
      entries = await readdir(dir, { withFileTypes: true, encoding: "utf8" });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const relative = path.relative(root, full).split(path.sep).join("/");
      if (SKIP.test(relative) || excludes.some((item) => relative.includes(item))) continue;
      if (entry.isDirectory()) {
        await visit(full);
      } else if (entry.isFile() && ALLOWED.test(entry.name)) {
        if (files.length >= maxFiles) {
          skippedForCap++;
          continue;
        }
        const info = await stat(full);
        if (info.size > MAX_BYTES) {
          skippedForSize++;
          continue;
        }
        files.push({ path: relative, content: (await readFile(full, "utf8")).slice(0, MAX_BYTES) });
      }
    }
  }
  await visit(root);

  const limits: string[] = [];
  if (skippedForCap) limits.push(`Only the first ${maxFiles} matching files were scanned; ${skippedForCap} more were skipped. Raise --max-files or use --exclude to narrow the scan.`);
  if (skippedForSize) limits.push(`${skippedForSize} file(s) larger than ${MAX_BYTES} bytes were skipped.`);
  return { files, skippedForCap, skippedForSize, limits };
}
