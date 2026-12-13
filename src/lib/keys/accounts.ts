// Adapted from matinzd/amiquantumready (MIT license).
// Reads only public SSH and GPG keys. No OAuth and no private data.

import { buildKeyReport, assessKey, algorithmName, explainKey, type KeyExplanation, type KeyReport, type KeySeverity } from "./assess";
import { PLATFORMS, type Platform } from "./platforms";
import { fingerprint, parseSshPublicKey, type ParsedKey } from "./parse";

export const PAGE_SIZE = 100;
export type KeyUse = "Authentication" | "Signing";

export interface AccountKey {
  key: string;
  use: KeyUse;
  expired?: boolean;
}

export interface GpgKeyEntry {
  armored: string | null;
  inactive?: boolean;
}

export interface AccountScan {
  user: { login: string; name: string | null; avatarUrl: string | null; profileUrl: string };
  keys: AccountKey[];
  gpgKeys: GpgKeyEntry[];
  truncated: boolean;
}

export class ScanError extends Error {
  constructor(readonly kind: "invalid" | "not-found" | "rate-limit" | "network" | "api", message: string) {
    super(message);
  }
}

async function fetchJson<T>(url: string, service: string, token?: string): Promise<T> {
  let res: Response;
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "User-Agent": "move-on-key-check" };
  if (token) headers.Authorization = `Bearer ${token}`;
  try {
    res = await fetch(url, { headers, signal: AbortSignal.timeout(12_000) });
  } catch {
    throw new ScanError("network", `Could not reach ${service}. Check your connection and try again.`);
  }
  if (res.ok) {
    try {
      return (await res.json()) as T;
    } catch {
      throw new ScanError("api", `${service} returned an invalid response. Try again later.`);
    }
  }
  if (res.status === 404) throw new ScanError("not-found", `No ${service} user exists with that username.`);
  if ((res.status === 403 || res.status === 429) && res.headers.get("x-ratelimit-remaining") === "0") {
    const reset = Number(res.headers.get("x-ratelimit-reset"));
    const when = reset ? ` Try again after ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
    throw new ScanError("rate-limit", `${service} is limiting requests from this network.${when}`);
  }
  throw new ScanError("api", `${service} returned an error (HTTP ${res.status}). Try again later.`);
}

function asArray<T>(value: unknown, service: string): T[] {
  if (!Array.isArray(value)) {
    throw new ScanError("api", `${service} returned an unexpected response. Try again later.`);
  }
  return value as T[];
}

const USERNAME = /^[a-z\d](?:[a-z\d]|-(?=[a-z\d])){0,38}$/i;
// typeof guards: RegExp.test coerces, so null/undefined/123 would otherwise
// be tested (and pass) as the strings "null"/"undefined"/"123".
export const isValidUsername = (name: string) => typeof name === "string" && USERNAME.test(name);
export const isValidGitLabUsername = (name: string) =>
  typeof name === "string" && /^[a-z\d_][a-z\d_.-]{0,254}$/i.test(name) && !/(\.|\.git|\.atom)$/i.test(name);

interface GitHubUser { login: string; name: string | null; avatar_url: string; html_url: string }
interface GitHubKey { id: number; key: string }
interface GitHubGpgKey { raw_key: string | null; expires_at: string | null; revoked: boolean }

export async function scanGitHubUser(username: string, now = new Date()): Promise<AccountScan> {
  if (!isValidUsername(username)) throw new ScanError("invalid", "That is not a valid GitHub username.");
  const u = encodeURIComponent(username);
  const api = "https://api.github.com";
  const get = <T>(path: string) => fetchJson<T>(api + path, "GitHub", process.env.GITHUB_TOKEN);
  const [rawUser, rawAuthKeys, rawSigningKeys, rawGpgKeys] = await Promise.all([
    get<GitHubUser>(`/users/${u}`),
    get<GitHubKey[]>(`/users/${u}/keys?per_page=${PAGE_SIZE}`),
    get<GitHubKey[]>(`/users/${u}/ssh_signing_keys?per_page=${PAGE_SIZE}`),
    get<GitHubGpgKey[]>(`/users/${u}/gpg_keys?per_page=${PAGE_SIZE}`),
  ]);
  if (!rawUser || typeof rawUser !== "object") {
    throw new ScanError("api", "GitHub returned an unexpected response. Try again later.");
  }
  const user = rawUser;
  const authKeys = asArray<GitHubKey>(rawAuthKeys, "GitHub");
  const signingKeys = asArray<GitHubKey>(rawSigningKeys, "GitHub");
  const gpgKeys = asArray<GitHubGpgKey>(rawGpgKeys, "GitHub");
  let avatarUrl: string | null = null;
  try {
    const avatar = new URL(user.avatar_url);
    avatar.searchParams.set("s", "160");
    avatarUrl = avatar.href;
  } catch {
    avatarUrl = null;
  }
  return {
    user: { login: user.login, name: user.name, avatarUrl, profileUrl: user.html_url },
    keys: [
      ...authKeys.map((k) => ({ key: k?.key ?? "", use: "Authentication" as const })),
      ...signingKeys.map((k) => ({ key: k?.key ?? "", use: "Signing" as const })),
    ],
    gpgKeys: gpgKeys.map((k) => ({
      armored: k?.raw_key ?? null,
      ...((k?.revoked || (k?.expires_at != null && new Date(k.expires_at) <= now)) && { inactive: true }),
    })),
    truncated: [authKeys, signingKeys, gpgKeys].some((l) => l.length >= PAGE_SIZE),
  };
}

interface GitLabUser { id: number; username: string; name: string | null; avatar_url: string | null; web_url: string }
interface GitLabKey { key: string; usage_type?: "auth" | "signing" | "auth_and_signing"; expires_at: string | null }

export async function scanGitLabUser(username: string, now = new Date()): Promise<AccountScan> {
  if (!isValidGitLabUsername(username)) throw new ScanError("invalid", "That is not a valid GitLab username.");
  const u = encodeURIComponent(username);
  const api = "https://gitlab.com/api/v4";
  const get = <T>(path: string) => fetchJson<T>(api + path, "GitLab");
  const users = asArray<GitLabUser>(await get<GitLabUser[]>(`/users?username=${u}`), "GitLab");
  const user = users[0];
  if (!user) throw new ScanError("not-found", "No GitLab user exists with that username.");
  const [rawKeys, rawGpgKeys] = await Promise.all([
    get<GitLabKey[]>(`/users/${u}/keys?per_page=${PAGE_SIZE}`),
    get<{ key: string }[]>(`/users/${user.id}/gpg_keys?per_page=${PAGE_SIZE}`),
  ]);
  const keys = asArray<GitLabKey>(rawKeys, "GitLab");
  const gpgKeys = asArray<{ key: string }>(rawGpgKeys, "GitLab");
  return {
    user: { login: user.username, name: user.name, avatarUrl: user.avatar_url, profileUrl: user.web_url },
    keys: keys.flatMap((k) => {
      const expiresAt = k?.expires_at;
      const expired = expiresAt != null && new Date(expiresAt) <= now;
      const uses: KeyUse[] = k?.usage_type === "signing" ? ["Signing"] : k?.usage_type === "auth_and_signing" ? ["Authentication", "Signing"] : ["Authentication"];
      return uses.map((use) => ({ key: k?.key ?? "", use, ...(expired && { expired }) }));
    }),
    gpgKeys: gpgKeys.map((k) => ({ armored: k?.key ?? null })),
    truncated: keys.length >= PAGE_SIZE || gpgKeys.length >= PAGE_SIZE,
  };
}

export interface CheckedKey {
  algorithm: string;
  use: KeyUse;
  severity: KeySeverity;
  summary: string;
  fingerprint: string;
  explanation: KeyExplanation;
}

export interface AccountReport {
  service: string;
  user: AccountScan["user"];
  report: KeyReport;
  keys: CheckedKey[];
  unreadable: number;
  expired: number;
  truncated: boolean;
  platform: Platform;
}

export async function runAccountCheck(service: "github" | "gitlab", username: string): Promise<AccountReport> {
  if (service !== "github" && service !== "gitlab") {
    throw new ScanError("invalid", "Choose GitHub or GitLab.");
  }
  const platform = PLATFORMS[service];
  const scan = service === "github" ? await scanGitHubUser(username) : await scanGitLabUser(username);
  const parsed: ParsedKey[] = [];
  const checked: CheckedKey[] = [];
  let unreadable = 0;
  const expired = scan.keys.filter((k) => k.expired).length;

  for (const entry of scan.keys) {
    if (entry.expired) continue;
    try {
      const key = parseSshPublicKey(entry.key);
      const assessment = assessKey(key, platform);
      parsed.push(key);
      checked.push({
        algorithm: algorithmName(key),
        use: entry.use,
        severity: assessment.severity,
        summary: assessment.summary,
        fingerprint: await fingerprint(key.blob),
        explanation: explainKey(key),
      });
    } catch {
      unreadable += 1;
    }
  }

  return {
    service,
    user: scan.user,
    report: buildKeyReport(parsed, platform, { unreadable, expired }),
    keys: checked,
    unreadable,
    expired,
    truncated: scan.truncated,
    platform,
  };
}
