import { readFile } from "node:fs/promises";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ScanError,
  isValidGitLabUsername,
  isValidUsername,
  runAccountCheck,
  scanGitHubUser,
  scanGitLabUser,
} from "../src/lib/keys/accounts";

const ed25519 = readFile(path.join(process.cwd(), "test/fixtures/ed25519-256.pub"), "utf8").then((s) => s.trim());

type FetchHandler = (url: string) => Promise<Response> | Response;

function stubFetch(handler: FetchHandler) {
  const calls: string[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
    const url = String(input);
    calls.push(url);
    return handler(url);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const rejectsKind = async (promise: Promise<unknown>, kind: ScanError["kind"]) => {
  const err = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(ScanError);
  expect((err as ScanError).kind).toBe(kind);
  expect((err as ScanError).message.length).toBeGreaterThan(0);
  return err as ScanError;
};

const ghUserBody = {
  login: "octo",
  name: "Octo Cat",
  avatar_url: "https://avatars.githubusercontent.com/u/1?v=4",
  html_url: "https://github.com/octo",
};

function stubGitHub(over: { user?: unknown; auth?: unknown; signing?: unknown; gpg?: unknown } = {}) {
  // `"key" in over` (not ??) so intentional null overrides reach the scanner.
  return stubFetch((url) => {
    if (url.includes("/gpg_keys?")) return json("gpg" in over ? over.gpg : []);
    if (url.includes("/ssh_signing_keys?")) return json("signing" in over ? over.signing : []);
    if (url.includes("/keys?")) return json("auth" in over ? over.auth : []);
    return json("user" in over ? over.user : ghUserBody);
  });
}

const glUserBody = [{ id: 7, username: "octo", name: "Octo Cat", avatar_url: null, web_url: "https://gitlab.com/octo" }];

function stubGitLab(over: { users?: unknown; keys?: unknown; gpg?: unknown } = {}) {
  return stubFetch((url) => {
    if (url.includes("/users?username=")) return json("users" in over ? over.users : glUserBody);
    if (url.includes("/gpg_keys?")) return json("gpg" in over ? over.gpg : []);
    return json("keys" in over ? over.keys : []);
  });
}

describe("GitHub username validation", () => {
  it("accepts valid usernames at the length boundaries", () => {
    for (const name of ["a", "0", "a".repeat(39), "a-b", "Octo-Cat9", "a-1-b"]) {
      expect(isValidUsername(name), name).toBe(true);
    }
  });

  it("rejects hyphens at the edges, consecutive hyphens and other separators", () => {
    for (const name of ["", "-a", "a-", "a--b", "a_b", "a b", "a/b", "a.b", "é", "a\nb", "a".repeat(40)]) {
      expect(isValidUsername(name), JSON.stringify(name)).toBe(false);
    }
  });

  it("rejects non-string runtime input instead of coercing it to a valid name", () => {
    for (const value of [null, undefined, 123, 0, true, {}, []]) {
      expect(isValidUsername(value as unknown as string), String(value)).toBe(false);
    }
  });
});

describe("GitLab username validation", () => {
  it("accepts valid usernames at the length boundaries", () => {
    for (const name of ["a", "_a", "9lives", "a".repeat(255), "a.b-c_d", "a_", "A.B"]) {
      expect(isValidGitLabUsername(name), name).toBe(true);
    }
  });

  it("rejects bad starts, separators and reserved endings", () => {
    for (const name of ["", "-a", ".a", "a b", "a/b", "a:", "a.", "a.git", "a.GIT", "a.atom", "a.Atom", "a".repeat(256)]) {
      expect(isValidGitLabUsername(name), JSON.stringify(name)).toBe(false);
    }
    // Suffixes that are not at the end are fine.
    expect(isValidGitLabUsername("agit")).toBe(true);
    expect(isValidGitLabUsername("a.gitx")).toBe(true);
    expect(isValidGitLabUsername("a.atomy")).toBe(true);
  });

  it("rejects non-string runtime input instead of coercing it to a valid name", () => {
    for (const value of [null, undefined, 123, 0, false, {}, []]) {
      expect(isValidGitLabUsername(value as unknown as string), String(value)).toBe(false);
    }
  });
});

describe("upstream error mapping", () => {
  it("maps 404 to not-found, other statuses to api, and fetch failures to network", async () => {
    stubFetch(() => json({}, 404));
    await rejectsKind(scanGitHubUser("octo"), "not-found");

    stubFetch(() => json({}, 500));
    await rejectsKind(scanGitHubUser("octo"), "api");

    stubFetch(() => {
      throw new Error("socket hang up");
    });
    const err = await rejectsKind(scanGitHubUser("octo"), "network");
    expect(err.message).toContain("Could not reach GitHub");
  });

  it("maps an exhausted rate limit (403/429 with remaining 0) to rate-limit", async () => {
    stubFetch(() => json({}, 403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1893456000" }));
    const limited = await rejectsKind(scanGitHubUser("octo"), "rate-limit");
    expect(limited.message).toContain("Try again after");

    stubFetch(() => json({}, 429, { "x-ratelimit-remaining": "0" }));
    const noReset = await rejectsKind(scanGitHubUser("octo"), "rate-limit");
    expect(noReset.message).not.toContain("Try again after");

    stubFetch(() => json({}, 403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "not-a-number" }));
    const badReset = await rejectsKind(scanGitHubUser("octo"), "rate-limit");
    expect(badReset.message).not.toContain("Try again after");
  });

  it("treats 403/429 without an exhausted rate limit as a plain api error", async () => {
    stubFetch(() => json({}, 403));
    await rejectsKind(scanGitHubUser("octo"), "api");

    stubFetch(() => json({}, 429, { "x-ratelimit-remaining": "12" }));
    await rejectsKind(scanGitHubUser("octo"), "api");
  });

  it("turns an invalid JSON body on HTTP 200 into a structured api error, not a SyntaxError", async () => {
    stubFetch(() => new Response("not json", { status: 200, headers: { "content-type": "application/json" } }));
    const err = await rejectsKind(scanGitHubUser("octo"), "api");
    expect(err.message).toContain("GitHub");
  });

  it("exposes ScanError kind and message as an Error", () => {
    const err = new ScanError("invalid", "nope");
    expect(err).toBeInstanceOf(Error);
    expect(err.kind).toBe("invalid");
    expect(err.message).toBe("nope");
  });
});

describe("scanGitHubUser", () => {
  it("maps auth/signing/GPG keys, user fields and the avatar size parameter", async () => {
    const { calls } = stubGitHub({
      auth: [{ id: 1, key: "ssh-ed25519 AUTH" }],
      signing: [{ id: 2, key: "ssh-ed25519 SIGN" }],
      gpg: [
        { raw_key: "active", expires_at: null, revoked: false },
        { raw_key: "expired", expires_at: "2020-01-01T00:00:00.000Z", revoked: false },
        { raw_key: null, expires_at: null, revoked: true },
      ],
    });
    const scan = await scanGitHubUser("octo", new Date("2024-01-01T00:00:00.000Z"));
    expect(scan.user).toEqual({
      login: "octo",
      name: "Octo Cat",
      avatarUrl: "https://avatars.githubusercontent.com/u/1?v=4&s=160",
      profileUrl: "https://github.com/octo",
    });
    expect(scan.keys).toEqual([
      { key: "ssh-ed25519 AUTH", use: "Authentication" },
      { key: "ssh-ed25519 SIGN", use: "Signing" },
    ]);
    expect(scan.gpgKeys).toEqual([
      { armored: "active" },
      { armored: "expired", inactive: true },
      { armored: null, inactive: true },
    ]);
    expect(scan.truncated).toBe(false);
    expect(calls).toEqual([
      "https://api.github.com/users/octo",
      "https://api.github.com/users/octo/keys?per_page=100",
      "https://api.github.com/users/octo/ssh_signing_keys?per_page=100",
      "https://api.github.com/users/octo/gpg_keys?per_page=100",
    ]);
  });

  it("marks a GPG key expiring exactly at now as inactive, and one expiring after as active", async () => {
    stubGitHub({
      gpg: [
        { raw_key: "at", expires_at: "2024-01-01T00:00:00.000Z", revoked: false },
        { raw_key: "after", expires_at: "2024-01-01T00:00:01.000Z", revoked: false },
      ],
    });
    const scan = await scanGitHubUser("octo", new Date("2024-01-01T00:00:00.000Z"));
    expect(scan.gpgKeys).toEqual([{ armored: "at", inactive: true }, { armored: "after" }]);
  });

  it("reports truncation only at a full page of 100 keys", async () => {
    const page = (n: number) => Array.from({ length: n }, (_, i) => ({ id: i, key: `k${i}` }));
    stubGitHub({ auth: page(99) });
    expect((await scanGitHubUser("octo")).truncated).toBe(false);

    stubGitHub({ auth: page(100) });
    expect((await scanGitHubUser("octo")).truncated).toBe(true);

    stubGitHub({ auth: [], signing: page(100) });
    expect((await scanGitHubUser("octo")).truncated).toBe(true);
  });

  it("rejects an invalid username without calling the API", async () => {
    const { calls } = stubGitHub();
    await rejectsKind(scanGitHubUser("bad name"), "invalid");
    await rejectsKind(scanGitHubUser(null as unknown as string), "invalid");
    expect(calls).toEqual([]);
  });

  it("falls back to a null avatar instead of crashing on a malformed avatar_url", async () => {
    for (const avatar_url of [null, "not a url", "", 42]) {
      stubGitHub({ user: { ...ghUserBody, avatar_url } });
      const scan = await scanGitHubUser("octo");
      expect(scan.user.avatarUrl, JSON.stringify(avatar_url)).toBeNull();
      expect(scan.user.login).toBe("octo");
    }
    stubGitHub({ user: { login: "octo", name: null, html_url: "https://github.com/octo" } });
    expect((await scanGitHubUser("octo")).user.avatarUrl).toBeNull();
  });

  it("turns non-array or null upstream payloads into a structured api error", async () => {
    stubGitHub({ auth: { message: "Bad credentials" } });
    await rejectsKind(scanGitHubUser("octo"), "api");

    stubGitHub({ signing: null });
    await rejectsKind(scanGitHubUser("octo"), "api");

    stubGitHub({ gpg: "nope" });
    await rejectsKind(scanGitHubUser("octo"), "api");

    stubGitHub({ user: null });
    await rejectsKind(scanGitHubUser("octo"), "api");

    stubGitHub({ user: "octo" });
    await rejectsKind(scanGitHubUser("octo"), "api");
  });

  it("does not crash on null entries inside otherwise valid key lists", async () => {
    stubGitHub({
      auth: [null, { id: 1, key: "ssh-ed25519 AUTH" }],
      gpg: [null],
    });
    const scan = await scanGitHubUser("octo");
    expect(scan.keys).toHaveLength(2);
    expect(scan.keys[1]).toEqual({ key: "ssh-ed25519 AUTH", use: "Authentication" });
    expect(scan.gpgKeys).toEqual([{ armored: null }]);
  });
});

describe("scanGitLabUser", () => {
  it("maps usage types, expiry at exactly now, and user fields", async () => {
    const { calls } = stubGitLab({
      keys: [
        { key: "auth", usage_type: "auth", expires_at: null },
        { key: "signing", usage_type: "signing", expires_at: null },
        { key: "both", usage_type: "auth_and_signing", expires_at: "2024-01-01T00:00:00.000Z" },
        { key: "unknown-use", usage_type: "weird", expires_at: "2999-01-01T00:00:00.000Z" },
        { key: "no-use", expires_at: null },
      ],
      gpg: [{ key: "gpg-1" }],
    });
    const scan = await scanGitLabUser("octo", new Date("2024-01-01T00:00:00.000Z"));
    expect(scan.user).toEqual({ login: "octo", name: "Octo Cat", avatarUrl: null, profileUrl: "https://gitlab.com/octo" });
    expect(scan.keys).toEqual([
      { key: "auth", use: "Authentication" },
      { key: "signing", use: "Signing" },
      { key: "both", use: "Authentication", expired: true },
      { key: "both", use: "Signing", expired: true },
      { key: "unknown-use", use: "Authentication" },
      { key: "no-use", use: "Authentication" },
    ]);
    expect(scan.gpgKeys).toEqual([{ armored: "gpg-1" }]);
    expect(scan.truncated).toBe(false);
    // GPG keys are fetched by numeric user id, SSH keys by username.
    expect(calls).toContain("https://gitlab.com/api/v4/users/octo/keys?per_page=100");
    expect(calls).toContain("https://gitlab.com/api/v4/users/7/gpg_keys?per_page=100");
  });

  it("reports not-found for an empty or null-only user lookup", async () => {
    stubGitLab({ users: [] });
    await rejectsKind(scanGitLabUser("octo"), "not-found");

    stubGitLab({ users: [null] });
    await rejectsKind(scanGitLabUser("octo"), "not-found");
  });

  it("rejects an invalid username without calling the API", async () => {
    const { calls } = stubGitLab();
    await rejectsKind(scanGitLabUser("bad name"), "invalid");
    await rejectsKind(scanGitLabUser(undefined as unknown as string), "invalid");
    expect(calls).toEqual([]);
  });

  it("reports truncation only at a full page of 100", async () => {
    const page = (n: number) => Array.from({ length: n }, (_, i) => ({ key: `k${i}`, expires_at: null }));
    stubGitLab({ keys: page(99), gpg: page(99).map((k) => ({ key: k.key })) });
    expect((await scanGitLabUser("octo")).truncated).toBe(false);

    stubGitLab({ keys: page(100) });
    expect((await scanGitLabUser("octo")).truncated).toBe(true);

    stubGitLab({ keys: [], gpg: Array.from({ length: 100 }, () => ({ key: "g" })) });
    expect((await scanGitLabUser("octo")).truncated).toBe(true);
  });

  it("turns non-array or null upstream payloads into a structured api error", async () => {
    stubGitLab({ users: null });
    await rejectsKind(scanGitLabUser("octo"), "api");

    stubGitLab({ users: { message: "oops" } });
    await rejectsKind(scanGitLabUser("octo"), "api");

    stubGitLab({ keys: { message: "oops" } });
    await rejectsKind(scanGitLabUser("octo"), "api");

    stubGitLab({ gpg: null });
    await rejectsKind(scanGitLabUser("octo"), "api");

    stubFetch(() => new Response("<html>nope</html>", { status: 200 }));
    await rejectsKind(scanGitLabUser("octo"), "api");
  });

  it("does not crash on null entries inside otherwise valid key lists", async () => {
    stubGitLab({
      keys: [null, { key: "auth", usage_type: "auth", expires_at: null }],
      gpg: [null],
    });
    const scan = await scanGitLabUser("octo");
    expect(scan.keys).toHaveLength(2);
    expect(scan.keys[1]).toEqual({ key: "auth", use: "Authentication" });
    expect(scan.gpgKeys).toEqual([{ armored: null }]);
  });
});

describe("runAccountCheck", () => {
  it("assesses readable keys and counts unreadable ones (GitHub)", async () => {
    stubGitHub({ auth: [{ id: 1, key: await ed25519 }, { id: 2, key: "garbage not-a-key" }], signing: [], gpg: [] });
    const report = await runAccountCheck("github", "octo");
    expect(report.service).toBe("github");
    expect(report.platform.id).toBe("github");
    expect(report.keys).toHaveLength(1);
    expect(report.keys[0]).toMatchObject({ algorithm: "Ed25519", use: "Authentication", severity: "moderate" });
    expect(report.keys[0].fingerprint).toMatch(/^SHA256:/);
    expect(report.unreadable).toBe(1);
    expect(report.expired).toBe(0);
    expect(report.truncated).toBe(false);
    expect(report.report.keyCount).toBe(1);
  });

  it("skips expired keys without counting them as unreadable (GitLab)", async () => {
    stubGitLab({
      keys: [
        { key: await ed25519, usage_type: "auth", expires_at: "2020-01-01T00:00:00.000Z" },
        { key: "garbage", usage_type: "auth", expires_at: null },
      ],
    });
    const report = await runAccountCheck("gitlab", "octo");
    expect(report.keys).toEqual([]);
    expect(report.expired).toBe(1);
    expect(report.unreadable).toBe(1);
    expect(report.report.keyCount).toBe(0);
  });

  it("handles an account with no keys", async () => {
    stubGitHub({ auth: [], signing: [], gpg: [] });
    const report = await runAccountCheck("github", "octo");
    expect(report.keys).toEqual([]);
    expect(report.unreadable).toBe(0);
    expect(report.expired).toBe(0);
    expect(report.report.overall).toBe("none");
  });

  it("rejects an unknown service at runtime instead of crashing inside the report builder", async () => {
    const { calls } = stubGitHub();
    await rejectsKind(runAccountCheck("bitbucket" as unknown as "github", "octo"), "invalid");
    expect(calls).toEqual([]);
  });

  it("rejects a non-string username at runtime without calling the API", async () => {
    const { calls } = stubGitHub();
    await rejectsKind(runAccountCheck("github", null as unknown as string), "invalid");
    expect(calls).toEqual([]);
  });

  it("propagates upstream not-found as a structured ScanError", async () => {
    stubFetch(() => json({}, 404));
    await rejectsKind(runAccountCheck("github", "octo"), "not-found");
  });
});
