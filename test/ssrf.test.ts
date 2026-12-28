import { EventEmitter } from "node:events";
import https from "node:https";
import net from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { POST } from "../src/app/api/scan/route";
import { inspectSshServer } from "../src/lib/ssh-server";
import { inspectTls } from "../src/lib/tls";
import { checkWebsite } from "../src/lib/website";

vi.mock("node:dns/promises", () => ({ lookup: vi.fn() }));
const dns = await import("node:dns/promises");
const dnsLookup = vi.mocked(dns.lookup);

function resolveTo(...addresses: string[]) {
  dnsLookup.mockImplementation((async (_hostname: string, _options?: unknown) =>
    addresses.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }))) as typeof dns.lookup);
}

function fakeSocket(): EventEmitter & { setTimeout: ReturnType<typeof vi.fn>; destroy: ReturnType<typeof vi.fn>; write: ReturnType<typeof vi.fn> } {
  const socket = new EventEmitter() as EventEmitter & {
    setTimeout: ReturnType<typeof vi.fn>;
    destroy: ReturnType<typeof vi.fn>;
    write: ReturnType<typeof vi.fn>;
  };
  socket.setTimeout = vi.fn();
  socket.destroy = vi.fn();
  socket.write = vi.fn();
  return socket;
}

function fakeResponse() {
  return {
    statusCode: 200,
    headers: {},
    resume: vi.fn(),
    socket: {
      getPeerCertificate: () => ({}),
      getCipher: () => ({ name: "TLS_AES_256_GCM_SHA384", standardName: "TLS_AES_256_GCM_SHA384" }),
      getProtocol: () => "TLSv1.3",
    },
  };
}

let connectSpy: ReturnType<typeof vi.spyOn>;
let requestSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  dnsLookup.mockReset();
  connectSpy = vi.spyOn(net, "createConnection").mockImplementation((() => {
    const socket = fakeSocket();
    queueMicrotask(() => socket.emit("error", Object.assign(new Error("refused"), { code: "ECONNREFUSED" })));
    return socket;
  }) as unknown as typeof net.createConnection);
  requestSpy = vi.spyOn(https, "request").mockImplementation(((_options: unknown, callback: (res: unknown) => void) => {
    const request = new EventEmitter() as EventEmitter & { end: ReturnType<typeof vi.fn>; destroy: ReturnType<typeof vi.fn> };
    request.end = vi.fn(() => {
      queueMicrotask(() => callback(fakeResponse()));
    });
    request.destroy = vi.fn();
    return request;
  }) as unknown as typeof https.request);
});

afterEach(() => {
  vi.restoreAllMocks();
});

const BLOCKED = /private|loopback|reserved/i;

describe("SSH SSRF guard", () => {
  for (const host of [
    "127.0.0.1", "localhost", "10.0.0.5", "169.254.169.254", "192.168.1.1",
    "172.16.0.1", "100.64.0.1", "[::1]", "[::ffff:127.0.0.1]", "[fe80::1]",
    "0177.0.0.1", "2130706433", "0x7f000001", "127.1",
  ]) {
    it(`blocks ${host} without opening a socket`, async () => {
      const facts = await inspectSshServer(host);
      expect(facts.error).toMatch(BLOCKED);
      expect(connectSpy).not.toHaveBeenCalled();
    });
  }

  it("blocks a hostname resolving to a private address", async () => {
    resolveTo("127.0.0.1");
    const facts = await inspectSshServer("localtest.me");
    expect(facts.error).toMatch(BLOCKED);
    expect(connectSpy).not.toHaveBeenCalled();
  });

  it("blocks a hostname with mixed public and private answers", async () => {
    resolveTo("93.184.216.34", "10.0.0.5");
    const facts = await inspectSshServer("rebind.example");
    expect(facts.error).toMatch(BLOCKED);
    expect(connectSpy).not.toHaveBeenCalled();
  });

  it("connects to the validated IP, not the hostname, for a public SSH server", async () => {
    resolveTo("93.184.216.34");
    const facts = await inspectSshServer("ssh.example.com");
    expect(facts.error).toBe("ECONNREFUSED");
    expect(connectSpy).toHaveBeenCalledTimes(1);
    expect(connectSpy.mock.calls[0][0]).toMatchObject({ host: "93.184.216.34", port: 22 });
  });
});

describe("TLS SSRF guard", () => {
  for (const host of ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fe80::1"]) {
    it(`blocks ${host} without an HTTPS request`, async () => {
      await expect(inspectTls(host)).rejects.toThrow(BLOCKED);
      expect(requestSpy).not.toHaveBeenCalled();
    });
  }

  it("blocks a domain resolving to loopback or metadata", async () => {
    resolveTo("169.254.169.254");
    await expect(inspectTls("localtest.me")).rejects.toThrow(BLOCKED);
    expect(requestSpy).not.toHaveBeenCalled();
  });

  it("blocks a domain with mixed public and private DNS answers", async () => {
    resolveTo("93.184.216.34", "10.0.0.5");
    await expect(inspectTls("rebind.example")).rejects.toThrow(BLOCKED);
    expect(requestSpy).not.toHaveBeenCalled();
  });

  it("pins the validated IP while sending SNI for the public hostname", async () => {
    resolveTo("93.184.216.34");
    const facts = await inspectTls("example.com");
    expect(facts.error).toBeNull();
    expect(requestSpy).toHaveBeenCalledTimes(2);
    for (const [options] of requestSpy.mock.calls) {
      expect(options).toMatchObject({ host: "93.184.216.34", port: 443, servername: "example.com" });
    }
  });
});

describe("website and API route SSRF guard", () => {
  it("checkWebsite reports a blocked TLS target without connecting", async () => {
    resolveTo("127.0.0.1");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ Status: 0, Answer: [] }), {
      status: 200,
      headers: { "content-type": "application/dns-json" },
    })));
    const project = await checkWebsite("localtest.me");
    expect(project.limits.some((l) => BLOCKED.test(l))).toBe(true);
    expect(requestSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("/api/scan ssh mode rejects a loopback host without connecting", async () => {
    const response = await POST(new Request("http://localhost/api/scan", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mode: "ssh", name: "probe", domain: "127.0.0.1" }),
    }));
    expect(response.status).toBe(400);
    const body = await response.json() as { error: string };
    expect(body.error).toMatch(BLOCKED);
    expect(connectSpy).not.toHaveBeenCalled();
  });

  it("/api/scan website mode rejects a domain resolving to a private IP without connecting", async () => {
    resolveTo("10.0.0.5");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ Status: 0, Answer: [] }), {
      status: 200,
      headers: { "content-type": "application/dns-json" },
    })));
    const response = await POST(new Request("http://localhost/api/scan", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mode: "website", name: "probe", domain: "localtest.me" }),
    }));
    expect(response.status).toBe(200);
    const body = await response.json() as { project: { limits: string[] } };
    expect(body.project.limits.some((l) => BLOCKED.test(l))).toBe(true);
    expect(requestSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});
