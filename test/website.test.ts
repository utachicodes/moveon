import { describe, expect, it } from "vitest";
import { normalizeDomain, parseDnskey } from "../src/lib/website";

const b64 = (bytes: number[]) => Buffer.from(bytes).toString("base64");
// RSA DNSKEY public key (RFC 3110): exponent-length, exponent, modulus.
const rsaKey = (exponent: number[], modulus: number[]) => b64([exponent.length, ...exponent, ...modulus]);

describe("website normalization", () => {
  it("accepts domains and URLs", () => {
    expect(normalizeDomain("example.com")).toBe("example.com");
    expect(normalizeDomain("https://www.example.com/path")).toBe("www.example.com");
  });

  it("rejects invalid hosts and IP addresses", () => {
    expect(normalizeDomain("not a domain")).toBeNull();
    expect(normalizeDomain("192.168.1.1")).toBeNull();
  });

  it("canonicalizes case, trailing dot, port, path and query", () => {
    expect(normalizeDomain("EXAMPLE.COM.")).toBe("example.com");
    expect(normalizeDomain("https://Example.com.:8443/path?q=1#frag")).toBe("example.com");
    expect(normalizeDomain("example.com:8080")).toBe("example.com");
    expect(normalizeDomain("  example.com  ")).toBe("example.com");
  });

  it("rejects empty and whitespace-only input", () => {
    expect(normalizeDomain("")).toBeNull();
    expect(normalizeDomain("   ")).toBeNull();
    expect(normalizeDomain("http://")).toBeNull();
  });

  it("enforces the 63-character label limit", () => {
    expect(normalizeDomain(`${"a".repeat(63)}.com`)).toBe(`${"a".repeat(63)}.com`);
    expect(normalizeDomain(`${"a".repeat(64)}.com`)).toBeNull();
  });

  it("enforces the 253-character total length limit", () => {
    const atLimit = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
    const overLimit = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62)].join(".");
    expect(atLimit).toHaveLength(253);
    expect(normalizeDomain(atLimit)).toBe(atLimit);
    expect(normalizeDomain(overLimit)).toBeNull();
  });

  it("rejects malformed labels", () => {
    for (const host of ["-bad.com", "bad-.com", "exa_mple.com", "example..com", ".example.com", "example.com.."]) {
      expect(normalizeDomain(host), host).toBeNull();
    }
  });

  it("rejects IP literals, numeric TLDs and out-of-range ports", () => {
    expect(normalizeDomain("[::1]")).toBeNull();
    expect(normalizeDomain("::1")).toBeNull();
    expect(normalizeDomain("example.123")).toBeNull();
    expect(normalizeDomain("example.com:99999")).toBeNull();
  });

  it("punycodes internationalized names", () => {
    expect(normalizeDomain("münchen.de")).toBe("xn--mnchen-3ya.de");
  });
});

describe("DNSKEY parsing", () => {
  it("reads the algorithm and key tag from presentation format", () => {
    const key = parseDnskey("257 3 13 AwEAAa+9m+ikWg==");
    expect(key.algorithm).toBe(13);
    expect(key.role).toBe("KSK");
    expect(key.keyTag).toBeGreaterThan(0);
  });

  it("marks flag bit 0 clear as ZSK and reports no bit size for non-RSA keys", () => {
    // Key tag cross-checked against an independent RFC 4034 calculation.
    expect(parseDnskey("256 3 13 AwEAAa+9m+ikWg==")).toEqual({ algorithm: 13, bits: null, role: "ZSK", keyTag: 63247 });
    expect(parseDnskey("257 3 13 AwEAAa+9m+ikWg==").keyTag).toBe(63248);
  });

  it("accepts tab- and newline-wrapped presentation format", () => {
    const wrapped = "257\t3\n13  AwEA\nAa+9m+ikWg==";
    expect(parseDnskey(wrapped)).toEqual(parseDnskey("257 3 13 AwEAAa+9m+ikWg=="));
  });

  it("reads RSA bits and key tag for a 2048-bit key (short exponent length)", () => {
    const key = parseDnskey(`257 3 8 ${rsaKey([3], Array(256).fill(0xff))}`);
    expect(key).toEqual({ algorithm: 8, bits: 2048, role: "KSK", keyTag: 1292 });
  });

  it("reads RSA bits for a 1024-bit key", () => {
    const modulus = [0xc0, ...Array(127).fill(0x11)];
    const key = parseDnskey(`256 3 8 ${rsaKey([1, 0, 1], modulus)}`);
    expect(key.bits).toBe(1024);
    expect(key.keyTag).toBe(64078);
  });

  it("ignores leading zero bytes in the RSA modulus when counting bits", () => {
    const modulus = [0x00, 0x80, ...Array(255).fill(0x11)];
    expect(parseDnskey(`257 3 8 ${rsaKey([3], modulus)}`).bits).toBe(2048);
  });

  it("reads the two-byte exponent length when the first length byte is zero", () => {
    const keyBytes = b64([0, 0, 3, 1, 0, 1, ...Array(256).fill(0xff)]);
    expect(parseDnskey(`257 3 10 ${keyBytes}`)).toEqual({ algorithm: 10, bits: 2048, role: "KSK", keyTag: 1805 });
  });

  it("preserves unrecognized algorithms with no bit size instead of failing", () => {
    expect(parseDnskey(`256 3 99 ${b64([1, 2, 3, 4])}`)).toEqual({ algorithm: 99, bits: null, role: "ZSK", keyTag: 2153 });
  });
});

describe("DNSKEY parsing: malformed records", () => {
  it("rejects empty input and missing fields", () => {
    for (const record of ["", "   ", "257", "257 3", "257 3 13"]) {
      expect(() => parseDnskey(record), JSON.stringify(record)).toThrowError("Not a DNSKEY record");
    }
  });

  it("rejects non-integer and out-of-range header fields instead of computing a wrong key tag", () => {
    const key = "AwEAAa+9m+ikWg==";
    for (const record of [
      `257 X 13 ${key}`,
      `257 3.5 13 ${key}`,
      `257 -1 13 ${key}`,
      `257 256 13 ${key}`,
      `-1 3 13 ${key}`,
      `65536 3 13 ${key}`,
      `257.5 3 13 ${key}`,
      `257 3 x ${key}`,
      `257 3 13.5 ${key}`,
      `257 3 256 ${key}`,
      `257 3 -1 ${key}`,
    ]) {
      expect(() => parseDnskey(record), record).toThrowError("Not a DNSKEY record");
    }
  });

  it("rejects invalid base64 with the DNSKEY error, not a DOMException", () => {
    expect(() => parseDnskey("257 3 13 !!!not-base64!!!")).toThrowError("Not a DNSKEY record");
  });

  it("rejects truncated RSA keys instead of reporting 0 bits", () => {
    for (const [label, keyBytes] of [
      ["exponent length beyond the key", b64([10, 1, 2, 3])],
      ["two-byte exponent length truncated", b64([0, 1])],
      ["exponent only, no modulus", b64([1, 3])],
      ["all-zero modulus", b64([1, 3, 0, 0])],
      ["two-byte exponent length of zero", b64([0, 0, 0, 0xff])],
    ] as const) {
      expect(() => parseDnskey(`257 3 8 ${keyBytes}`), label).toThrowError("Not a DNSKEY record");
    }
  });
});
