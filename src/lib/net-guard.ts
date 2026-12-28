import { lookup as dnsLookup } from "node:dns/promises";
import net from "node:net";

export type DnsLookup = (hostname: string, options: { all: true; verbatim: true }) => Promise<Array<{ address: string; family: number }>>;

const BLOCKED_REASON = "Target resolves to a private, loopback, or reserved address.";

function blocked(): Error {
  return new Error(BLOCKED_REASON);
}

function isCanonicalIpv4(address: string): boolean {
  const parts = address.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    const value = Number(part);
    if (value < 0 || value > 255) return false;
  }
  return true;
}

function ipv4Bytes(address: string): [number, number, number, number] | null {
  if (!isCanonicalIpv4(address)) return null;
  const parts = address.split(".").map((part) => Number(part)) as [number, number, number, number];
  return parts;
}

function inRange(value: number, start: number, end: number): boolean {
  return value >= start && value <= end;
}

function isPublicIpv4(address: string): boolean {
  const bytes = ipv4Bytes(address);
  if (!bytes) return false;
  const [a, b] = bytes;

  if (a === 0) return false; // 0.0.0.0/8 "this host"
  if (a === 10) return false; // RFC1918
  if (a === 100 && inRange(b, 64, 127)) return false; // CGNAT 100.64.0.0/10
  if (a === 127) return false; // loopback
  if (a === 169 && b === 254) return false; // link-local
  if (a === 172 && inRange(b, 16, 31)) return false; // RFC1918
  if (a === 192 && b === 0 && bytes[2] === 0) return false; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && bytes[2] === 2) return false; // TEST-NET-1
  if (a === 192 && b === 88 && bytes[2] === 99) return false; // 6to4 relay anycast (deprecated)
  if (a === 192 && b === 168) return false; // RFC1918
  if (a === 198 && inRange(b, 18, 19)) return false; // benchmarking
  if (a === 198 && b === 51 && bytes[2] === 100) return false; // TEST-NET-2
  if (a === 203 && b === 0 && bytes[2] === 113) return false; // TEST-NET-3
  if (a >= 224) return false; // multicast + reserved/broadcast

  return true;
}

function stripZone(address: string): string {
  const index = address.indexOf("%");
  return index === -1 ? address : address.slice(0, index);
}

function parseIpv6(address: string): Uint8Array | null {
  const raw = stripZone(address.trim().toLowerCase());
  if (!raw) return null;
  // net.isIP is permissive for some forms; we do our own parse for safety.
  if (net.isIP(raw) !== 6) return null;

  const halves = raw.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] => {
    if (!side) return [];
    const parts = side.split(":");
    const words: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (part === "") return [];
      // Embedded IPv4 in last position
      if (part.includes(".")) {
        if (i !== parts.length - 1) return [];
        const v4 = ipv4Bytes(part);
        if (!v4) return [];
        words.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(part)) return [];
      words.push(parseInt(part, 16));
    }
    return words;
  };

  const head = parseSide(halves[0] ?? "");
  const tail = halves.length === 2 ? parseSide(halves[1] ?? "") : [];
  if (head.some((n) => n < 0 || n > 0xffff) || tail.some((n) => n < 0 || n > 0xffff)) return null;

  let words: number[];
  if (halves.length === 2) {
    const missing = 8 - (head.length + tail.length);
    if (missing < 0) return null;
    words = [...head, ...Array(missing).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    words = head;
  }
  if (words.length !== 8) return null;

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (words[i] >> 8) & 0xff;
    bytes[i * 2 + 1] = words[i] & 0xff;
  }
  return bytes;
}

function ipv6Words(bytes: Uint8Array): number[] {
  const words: number[] = [];
  for (let i = 0; i < 16; i += 2) words.push((bytes[i] << 8) | bytes[i + 1]);
  return words;
}

function isAllZero(bytes: Uint8Array): boolean {
  for (const b of bytes) if (b !== 0) return false;
  return true;
}

function isLoopbackIpv6(bytes: Uint8Array): boolean {
  for (let i = 0; i < 15; i++) if (bytes[i] !== 0) return false;
  return bytes[15] === 1;
}

function isMappedIpv4(bytes: Uint8Array): boolean {
  // ::ffff:w.x.y.z
  for (let i = 0; i < 10; i++) if (bytes[i] !== 0) return false;
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

function isIpv4CompatibleDeprecated(bytes: Uint8Array): boolean {
  // ::w.x.y.z (deprecated) - first 12 bytes zero, last 4 not all-zero and not ::1
  for (let i = 0; i < 12; i++) if (bytes[i] !== 0) return false;
  const tailAllZero = bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 0;
  const isLoopback = bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 1;
  return !tailAllZero && !isLoopback;
}

function embeddedIpv4(bytes: Uint8Array, offset = 12): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function isPublicIpv6(address: string): boolean {
  const raw = stripZone(address.trim().toLowerCase());
  if (raw !== address.trim().toLowerCase()) {
    // Zone identifiers are scoped/link-local-ish; never allow.
    return false;
  }
  const bytes = parseIpv6(raw);
  if (!bytes) return false;
  const words = ipv6Words(bytes);

  if (isAllZero(bytes)) return false; // ::
  if (isLoopbackIpv6(bytes)) return false; // ::1
  if (isMappedIpv4(bytes)) return isPublicIpv4(embeddedIpv4(bytes, 12)); // ::ffff:w.x.y.z
  if (isIpv4CompatibleDeprecated(bytes)) return isPublicIpv4(embeddedIpv4(bytes, 12)); // ::w.x.y.z

  const first = words[0];
  if ((first & 0xfe00) === 0xfc00) return false; // fc00::/7 ULA
  if ((first & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((first & 0xffc0) === 0xfec0) return false; // fec0::/10 site-local (deprecated)
  if ((first & 0xff00) === 0xff00) return false; // ff00::/8 multicast

  // 64:ff9b::/96 NAT64 well-known prefix
  if (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) {
    return isPublicIpv4(embeddedIpv4(bytes, 12));
  }
  // 64:ff9b:1::/48 local-use NAT64
  if (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0x0001) {
    return false;
  }
  // 100::/64 discard-only
  if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) {
    return false;
  }
  // 2001:db8::/32 documentation
  if (words[0] === 0x2001 && words[1] === 0x0db8) {
    return false;
  }
  // 2001::/32 TEREDO (carries embedded addresses; treat as non-public for scanning target)
  if (words[0] === 0x2001 && words[1] === 0x0000) {
    return false;
  }
  // 2002::/16 6to4 (embeds IPv4 in bits 16-47)
  if ((first & 0xffff) === 0x2002) {
    const v4 = `${bytes[2]}.${bytes[3]}.${bytes[4]}.${bytes[5]}`;
    return isPublicIpv4(v4);
  }

  return true;
}

function isAmbiguousNumericHost(host: string): boolean {
  const lower = host.trim().toLowerCase();
  if (!lower) return true;
  // Decimal integer (including 0)
  if (/^\d+$/.test(lower)) return true;
  // Hex integer
  if (/^0x[0-9a-f]+$/i.test(lower)) return true;
  // Dotted/partial numeric forms like 127.1, 127.0.1, 0177.0.0.1, 127.000.000.001
  if (/^[0-9.]+$/.test(lower)) return true;
  // Anything that looks like it contains IPv4-mapped notation but didn't parse as IP
  if (lower.includes(":") && /[0-9a-f]/.test(lower) && !lower.includes(".")) {
    // pure ipv6-like string that net.isIP didn't accept as v6 (e.g. malformed) - reject
    // but only if it has colons (ipv6-ish)
    return net.isIP(stripZone(lower)) === 0;
  }
  return false;
}

function normalizeHost(input: string): string {
  let host = input.trim().toLowerCase();
  // strip brackets around IPv6 literals
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  return host;
}

export function isPublicIp(address: string): boolean {
  const host = normalizeHost(address);
  if (!host) return false;

  const zoneStripped = stripZone(host);
  const hasZone = zoneStripped !== host;

  // If it contains a zone, treat as non-public (link-local scoped).
  if (hasZone) return false;

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) return isPublicIpv4(host);
  if (ipVersion === 6) return isPublicIpv6(host);

  // Not a canonical IP. Reject ambiguous numeric forms.
  if (isAmbiguousNumericHost(host)) return false;

  return false;
}

export async function resolvePublicAddresses(hostname: string, lookup: DnsLookup = dnsLookup as unknown as DnsLookup): Promise<string[]> {
  const host = normalizeHost(hostname);
  if (!host) throw blocked();

  // Block localhost names explicitly.
  if (host === "localhost" || host.endsWith(".localhost")) throw blocked();

  // Literal IP?
  const ipVersion = net.isIP(host);
  if (ipVersion === 4 || ipVersion === 6) {
    if (!isPublicIp(host)) throw blocked();
    return [host];
  }

  // Ambiguous numeric / non-hostname forms (0177.0.0.1, 2130706433, 0x7f..., 127.1 etc.)
  if (isAmbiguousNumericHost(host)) throw blocked();

  // Basic hostname sanity check
  if (!/^[a-z0-9.-]+$/.test(host) || host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
    throw blocked();
  }

  const results = await lookup(host, { all: true, verbatim: true });
  if (!results || results.length === 0) {
    throw new Error(`Could not resolve hostname: ${hostname}`);
  }

  const addresses: string[] = [];
  for (const result of results) {
    const address = String(result.address ?? "").trim().toLowerCase();
    if (!address || !isPublicIp(address)) throw blocked();
    addresses.push(address);
  }

  return addresses;
}
