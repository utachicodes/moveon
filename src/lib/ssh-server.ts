// moveon-scan-ignore: SSH probe names the host-key algorithms it checks for
// Reads the public SSH handshake offered by a server. No login, no keys, no
// credentials. The client sends a minimal KEXINIT and parses the server's
// algorithms from the SSH binary packet.

import net from "node:net";
import { resolvePublicAddresses } from "./net-guard";
import { REPLACEMENTS } from "./standards";
import type { Finding, Severity } from "./types";

const ORDER: Record<Severity, number> = { high: 0, moderate: 1, info: 2, positive: 3 };

export interface SshServerFacts {
  host: string;
  port: number;
  banner: string | null;
  kex: string[];
  hostKeys: string[];
  ciphers: string[];
  macs: string[];
  error: string | null;
}

function readString(bytes: Buffer, offset: number): { value: string; next: number } {
  const length = bytes.readUInt32BE(offset);
  const value = bytes.subarray(offset + 4, offset + 4 + length).toString("utf8");
  return { value, next: offset + 4 + length };
}

function writeString(value: string): Buffer {
  const body = Buffer.from(value, "utf8");
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length, 0);
  return Buffer.concat([head, body]);
}

/** Parses SSH_MSG_KEXINIT payload (after the 1-byte message type). */
export function parseKexinit(payload: Buffer): Pick<SshServerFacts, "kex" | "hostKeys" | "ciphers" | "macs"> {
  let offset = 16; // cookie
  const lists: string[] = [];
  for (let i = 0; i < 10; i++) {
    const item = readString(payload, offset);
    lists.push(item.value);
    offset = item.next;
  }
  const names = (index: number) => lists[index].split(",").filter(Boolean);
  return { kex: names(0), hostKeys: names(1), ciphers: names(2), macs: names(4) };
}

function kexinitPacket(): Buffer {
  const empty = writeString("");
  const parts: Buffer[] = [
    Buffer.from([20]),
    Buffer.alloc(16),
    writeString("mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,diffie-hellman-group14-sha256"),
    writeString("ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"),
    empty, empty, empty, empty, empty, empty, empty, empty,
    Buffer.from([0]),
    Buffer.alloc(4),
  ];
  const payload = Buffer.concat(parts);
  const paddingLength = Math.max(4, 8 - ((payload.length + 5) % 8));
  const padding = Buffer.alloc(paddingLength);
  const total = 1 + payload.length + padding.length;
  const head = Buffer.alloc(4);
  head.writeUInt32BE(total, 0);
  return Buffer.concat([head, Buffer.from([paddingLength]), payload, padding]);
}

export async function inspectSshServer(input: string, port = 22): Promise<SshServerFacts> {
  const host = input.trim().replace(/^ssh:\/\//, "").replace(/:\d+$/, "");
  const facts: SshServerFacts = {
    host,
    port,
    banner: null,
    kex: [],
    hostKeys: [],
    ciphers: [],
    macs: [],
    error: null,
  };
  if (!host) {
    return { ...facts, error: "Enter a valid hostname." };
  }

  let addresses: string[];
  try {
    addresses = await resolvePublicAddresses(host);
  } catch (error) {
    return { ...facts, error: error instanceof Error ? error.message : "Enter a valid hostname." };
  }
  const connectHost = addresses[0];

  return new Promise((resolve) => {
    const socket = net.createConnection({ host: connectHost, port });
    let bannerDone = false;
    let buffer = Buffer.alloc(0);
    let finished = false;
    const hardTimer = setTimeout(() => finish("Connection timed out."), 9_000);
    const finish = (error: string | null) => {
      if (finished) return;
      finished = true;
      clearTimeout(hardTimer);
      socket.destroy();
      resolve({ ...facts, error });
    };
    socket.setTimeout(9_000);
    socket.on("timeout", () => finish("Connection timed out."));
    socket.on("error", (error) => finish((error as NodeJS.ErrnoException).code || error.message));
    socket.on("connect", () => socket.write("SSH-2.0-MoveOn_1.0\r\n"));
    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!bannerDone) {
        const end = buffer.indexOf("\r\n");
        if (end < 0) return;
        facts.banner = buffer.subarray(0, end).toString("utf8");
        buffer = buffer.subarray(end + 2);
        bannerDone = true;
        socket.write(kexinitPacket());
      }
      while (buffer.length >= 4) {
        const length = buffer.readUInt32BE(0);
        if (length < 1 || length > 256_000 || buffer.length < 4 + length) break;
        const packet = buffer.subarray(4, 4 + length);
        buffer = buffer.subarray(4 + length);
        // SSH binary packet: uint32 length, byte padding_length, payload,
        // padding. The first payload byte is the message type.
        const paddingLength = packet[0] ?? 0;
        const messageType = packet[1];
        if (messageType === 20) {
          try {
            const parsed = parseKexinit(packet.subarray(2, length - paddingLength));
            Object.assign(facts, parsed);
            finish(null);
            return;
          } catch {
            finish("Could not parse the server's algorithm list.");
            return;
          }
        }
        if (messageType === 1 || messageType === 21) {
          finish("The server closed the algorithm exchange early.");
          return;
        }
      }
    });
  });
}

function add(findings: Finding[], id: string, title: string, algorithm: Finding["algorithm"], severity: Severity, detail: string, recommendation: string, snippet: string): void {
  findings.push({
    id,
    ruleId: id,
    title,
    algorithm,
    category: "configuration",
    severity,
    confidence: "high",
    usage: "confirmed",
    exposure: "internet",
    complexity: "medium",
    detail,
    recommendation,
    replacement: REPLACEMENTS[algorithm].primary,
    references: REPLACEMENTS[algorithm].references,
    evidence: [{ file: `SSH ${id}`, line: null, snippet: snippet.slice(0, 240), ruleId: id }],
    tags: ["ssh", "handshake"],
  });
}

export function assessSshServer(facts: SshServerFacts): Finding[] {
  const findings: Finding[] = [];
  if (facts.error) {
    add(findings, "ssh-unreachable", "SSH server could not be reached", "TLS", "info",
      `Move On could not complete an SSH handshake with ${facts.host}:${facts.port} (${facts.error}). Nothing about its cryptography can be concluded.`,
      "Check the host manually and add it to your inventory for separate verification.", facts.error);
    return findings;
  }

  const kex = facts.kex.join(",");
  const keys = facts.hostKeys.join(",");
  const ciphers = facts.ciphers.join(",");

  if (/mlkem|sntrup|kyber|pq/i.test(kex)) {
    add(findings, "ssh-pq-kex", "Post-quantum key exchange offered", "TLS", "positive",
      `The server offers ${facts.kex.filter((k) => /mlkem|sntrup|kyber|pq/i.test(k)).join(", ")}. This protects the session from later decryption by a quantum computer. It does not change the host key algorithm.`,
      "Keep OpenSSH and client software updated so the hybrid group is selected.", kex);
  } else {
    add(findings, "ssh-no-pq-kex", "No post-quantum key exchange observed", "TLS", "moderate",
      "The offered key exchange methods are classical. Recorded SSH sessions could be decrypted later if a large quantum computer is built. Nothing is broken today.",
      "Upgrade the server to an OpenSSH version that offers sntrup761x25519-sha512 or mlkem768x25519-sha256.", kex);
  }

  if (/ssh-dss|ssh-rsa\b/.test(keys)) {
    add(findings, "ssh-legacy-host-key", "Legacy SSH host key algorithm offered", "DSA", "high",
      "The server offers ssh-dss or plain ssh-rsa host keys. These are deprecated and, for RSA with SHA-1, no longer accepted by recent OpenSSH clients.",
      "Use rsa-sha2-512, rsa-sha2-256, ssh-ed25519, or ECDSA host keys and remove the legacy ones.", keys);
  } else if (/ecdsa|ed25519|rsa-sha2/.test(keys)) {
    add(findings, "ssh-classical-host-key", "Classical host key algorithms", "ECDSA", "moderate",
      "The server's host keys use classical algorithms. A large future quantum computer could impersonate the host by deriving a private key from its public host key. No such computer exists today.",
      "Track host key algorithm support for ML-DSA and keep a verified host key inventory.", keys);
  }

  if (/3des-cbc|blowfish-cbc|arcfour|cast128-cbc|aes\d+-cbc|none/i.test(ciphers)) {
    add(findings, "ssh-weak-cipher", "Deprecated SSH cipher offered", "TLS", "moderate",
      "The server offers CBC, 3DES, RC4, or similarly dated symmetric ciphers. This is a classical weakness and offers no quantum benefit.",
      "Prefer AES-GCM and ChaCha20-Poly1305 ciphers.", ciphers);
  }

  add(findings, "ssh-facts", "SSH server algorithm inventory", "Unknown", "info",
    `Banner: ${facts.banner ?? "unknown"}. Key exchange: ${facts.kex.join(", ") || "none"}. Host keys: ${facts.hostKeys.join(", ") || "none"}. These values identify the configuration; they are not a risk by themselves.`,
    "Keep this inventory for comparison after upgrades.", facts.banner ?? "");

  return findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
}
