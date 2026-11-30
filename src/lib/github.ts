// Read-only, unauthenticated-by-default GitHub repository reader.
// Only public source and configuration files are fetched. No write access,
// no OAuth, and no private keys or secrets are collected.

import type { ScanFile } from "./types";

export class ScanError extends Error {
  constructor(
    readonly kind: "invalid" | "not-found" | "rate-limit" | "network" | "api",
    message: string,
  ) {
    super(message);
  }
}

const API = "https://api.github.com";
const ALLOWED = /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|cs|php|rs|json|ya?ml|toml|ini|conf|properties|gradle)$/i;
const SKIP = /(?:^|\/)(?:node_modules|\.git|dist|build|vendor|coverage|\.next)(?:\/|$)/i;
const SKIP_FILE = /(?:package-lock|yarn\.lock|pnpm-lock|\.min\.js|webpack|babel\.config)/i;
const MAX_FILES = 60;
const MAX_BYTES = 180_000;

export const isValidRepo = (repo: string) => /^[a-z\d](?:[a-z\d._-]*[a-z\d._-])?\/[a-z\d._-]+$/i.test(repo.trim());

function headers(): HeadersInit {
  const h: Record<string, string> = { Accept: "application/vnd.github+json", "User-Agent": "move-on-readiness-scan" };
  if (process.env.GITHUB_TOKEN) h.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return h;
}

async function getJson<T>(url: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { headers: headers(), signal: AbortSignal.timeout(12_000) });
  } catch {
    throw new ScanError("network", "Could not reach GitHub. Check your connection and try again.");
  }
  if (res.ok) return (await res.json()) as T;
  if (res.status === 404) throw new ScanError("not-found", "That public repository was not found.");
  if (res.status === 403 || res.status === 429) {
    const reset = Number(res.headers.get("x-ratelimit-reset"));
    const when = reset ? ` Try again after ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
    throw new ScanError("rate-limit", `GitHub is limiting requests from this network.${when}`);
  }
  throw new ScanError("api", `GitHub returned an error (HTTP ${res.status}). Try again later.`);
}

interface RepoInfo {
  default_branch: string;
  language: string | null;
  private: boolean;
}

interface TreeItem {
  path: string;
  type: string;
  size?: number;
}

interface TreeResponse {
  tree: TreeItem[];
  truncated?: boolean;
}

export async function scanGitHubRepository(repo: string): Promise<{
  files: ScanFile[];
  stack: string[];
  limits: string[];
}> {
  const value = repo.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/\/$/, "");
  if (!isValidRepo(value)) throw new ScanError("invalid", "Enter a public repository as owner/name.");
  const [owner, name] = value.split("/");
  const base = `${API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
  const info = await getJson<RepoInfo>(base);
  if (info.private) throw new ScanError("not-found", "Move On can only read public repositories.");
  const branch = info.default_branch || "main";
  const tree = await getJson<TreeResponse>(`${base}/git/trees/${encodeURIComponent(branch)}?recursive=1`);

  const candidates = tree.tree
    .filter((item) => item.type === "blob" && ALLOWED.test(item.path))
    .filter((item) => !SKIP.test(item.path) && !SKIP_FILE.test(item.path))
    .filter((item) => (item.size ?? 0) <= MAX_BYTES)
    .sort((a, b) => Number(/package\.json|requirements|go\.mod|pom\.xml|Cargo\.toml/i.test(b.path)) - Number(/package\.json|requirements|go\.mod|pom\.xml|Cargo\.toml/i.test(a.path)))
    .slice(0, MAX_FILES);

  const files: ScanFile[] = [];
  const failed: string[] = [];
  for (let i = 0; i < candidates.length; i += 8) {
    const batch = candidates.slice(i, i + 8);
    const results = await Promise.all(
      batch.map(async (item) => {
        const rawPath = item.path.split("/").map(encodeURIComponent).join("/");
        const url = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/${encodeURIComponent(branch)}/${rawPath}`;
        try {
          const res = await fetch(url, { signal: AbortSignal.timeout(12_000) });
          if (!res.ok) return null;
          return { path: item.path, content: (await res.text()).slice(0, MAX_BYTES) } satisfies ScanFile;
        } catch {
          return null;
        }
      }),
    );
    results.forEach((result, j) => {
      if (result) files.push(result);
      else failed.push(batch[j].path);
    });
  }

  const limits: string[] = [];
  if (tree.truncated) limits.push("GitHub truncated the repository tree, so some files were not available to scan.");
  if (candidates.length >= MAX_FILES) limits.push(`Only the first ${MAX_FILES} matching files were scanned.`);
  if (failed.length) limits.push(`${failed.length} file(s) could not be fetched and were skipped.`);
  limits.push("Only public source and configuration files were read. Runtime configuration and deployed endpoints need separate checks.");

  return { files, stack: info.language ? [info.language] : [], limits };
}
