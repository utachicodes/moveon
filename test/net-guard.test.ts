import { describe, expect, it } from "vitest";
import { isPublicIp, resolvePublicAddresses, type DnsLookup } from "../src/lib/net-guard";

const lookup = (...addresses: string[]): DnsLookup => async () =>
  addresses.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));

describe("isPublicIp", () => {
  it("blocks IPv4 loopback, private, link-local, CGNAT and reserved ranges", () => {
    const blocked = [
      "0.0.0.0", "0.1.2.3",
      "10.0.0.1", "10.255.255.254",
      "100.64.0.1", "100.127.255.254",
      "127.0.0.1", "127.0.0.2", "127.255.255.254",
      "169.254.1.1", "169.254.169.254",
      "172.16.0.1", "172.31.255.254",
      "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
      "198.18.0.1", "198.19.255.254", "198.51.100.1", "203.0.113.1",
      "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
    ];
    for (const address of blocked) expect(isPublicIp(address), address).toBe(false);
  });

  it("allows ordinary public IPv4 addresses", () => {
    for (const address of ["1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.255", "100.128.0.1", "172.15.255.255", "172.32.0.1"]) {
      expect(isPublicIp(address), address).toBe(true);
    }
  });

  it("blocks IPv6 loopback, unspecified, ULA, link-local, multicast and tunnels", () => {
    const blocked = [
      "::", "::1",
      "fc00::1", "fd12:3456:789a::1",
      "fe80::1", "fec0::1", "ff02::1",
      "::ffff:127.0.0.1", "::ffff:10.0.0.5", "::ffff:169.254.169.254",
      "::127.0.0.1",
      "64:ff9b::127.0.0.1", "64:ff9b::10.0.0.1", "64:ff9b:1::1",
      "100::1", "2001:db8::1", "2001::1", "2002:7f00:1::1",
      "fe80::1%eth0",
    ];
    for (const address of blocked) expect(isPublicIp(address), address).toBe(false);
  });

  it("allows public IPv6 and public IPv4-mapped IPv6", () => {
    for (const address of ["2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"]) {
      expect(isPublicIp(address), address).toBe(true);
    }
  });

  it("rejects octal, decimal, hex and shorthand IPv4 forms", () => {
    for (const address of ["0177.0.0.1", "2130706433", "0x7f000001", "127.1", "127.0.1", "0", "127.000.000.001", "not-an-ip"]) {
      expect(isPublicIp(address), address).toBe(false);
    }
  });
});

describe("resolvePublicAddresses", () => {
  it("rejects IPv4-mapped private literals", async () => {
    await expect(resolvePublicAddresses("::ffff:127.0.0.1", lookup("::ffff:127.0.0.1"))).rejects.toThrow(/private|loopback|reserved/i);
  });

  it("rejects private IPv4 literals without calling DNS", async () => {
    const dns = lookup("93.184.216.34");
    await expect(resolvePublicAddresses("169.254.169.254", dns)).rejects.toThrow(/private|loopback|reserved/i);
    await expect(resolvePublicAddresses("127.0.0.1", dns)).rejects.toThrow(/private|loopback|reserved/i);
    await expect(resolvePublicAddresses("10.0.0.5", dns)).rejects.toThrow(/private|loopback|reserved/i);
    await expect(resolvePublicAddresses("[::1]", dns)).rejects.toThrow(/private|loopback|reserved/i);
  });

  it("rejects alternate numeric representations of loopback", async () => {
    const dns = lookup("127.0.0.1");
    for (const host of ["0177.0.0.1", "2130706433", "0x7f000001", "127.1"]) {
      await expect(resolvePublicAddresses(host, dns), host).rejects.toThrow(/private|loopback|reserved/i);
    }
  });

  it("rejects a domain whose DNS answers contain any private address", async () => {
    await expect(resolvePublicAddresses("rebind.example", lookup("93.184.216.34", "10.0.0.5")))
      .rejects.toThrow(/private|loopback|reserved/i);
    await expect(resolvePublicAddresses("localtest.me", lookup("127.0.0.1")))
      .rejects.toThrow(/private|loopback|reserved/i);
    await expect(resolvePublicAddresses("metadata.example", lookup("::ffff:169.254.169.254")))
      .rejects.toThrow(/private|loopback|reserved/i);
  });

  it("returns validated public addresses for legitimate domains", async () => {
    await expect(resolvePublicAddresses("example.com", lookup("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")))
      .resolves.toEqual(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]);
  });

  it("rejects empty or unresolvable names", async () => {
    await expect(resolvePublicAddresses("  ", lookup("93.184.216.34"))).rejects.toThrow();
    await expect(resolvePublicAddresses("missing.example", lookup())).rejects.toThrow(/resolve/i);
  });
});
