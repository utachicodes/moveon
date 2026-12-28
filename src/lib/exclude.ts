// Path exclusion for the CLI scanner. Pure so it can be tested without the filesystem.

function normalize(value: string): string {
  return value
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/\/+$/, "");
}

/**
 * True when `relativePath` is the excluded path itself or lies beneath it.
 * Matching is by whole path segment from the scan root, so `test/` hides
 * `test/a.ts` but not `src/latest/a.ts` or `contest/a.ts`. Backslashes
 * (Windows) are treated as separators on both sides.
 */
export function isExcluded(relativePath: string, excludes: readonly string[]): boolean {
  const target = normalize(relativePath);
  return excludes.some((item) => {
    const prefix = normalize(item);
    return prefix !== "" && (target === prefix || target.startsWith(`${prefix}/`));
  });
}
