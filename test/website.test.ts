import { describe, expect, it } from "vitest";
import { normalizeDomain, parseDnskey } from "../src/lib/website";

describe("website normalization", () => {
  it("accepts domains and URLs", () => {
    expect(normalizeDomain("example.com")).toBe("example.com");
    expect(normalizeDomain("https://www.example.com/path")).toBe("www.example.com");
  });

  it("rejects invalid hosts and IP addresses", () => {
    expect(normalizeDomain("not a domain")).toBeNull();
    expect(normalizeDomain("192.168.1.1")).toBeNull();
  });
});

describe("DNSKEY parsing", () => {
  it("reads the algorithm and key tag from presentation format", () => {
    const key = parseDnskey("257 3 13 AwEAAa+9m+ikWg==");
    expect(key.algorithm).toBe(13);
    expect(key.role).toBe("KSK");
    expect(key.keyTag).toBeGreaterThan(0);
  });
});
