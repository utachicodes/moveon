// moveon-scan-ignore: key assessment engine names the algorithms it grades
// Adapted from matinzd/amiquantumready (MIT license).
// Ratings are deliberately careful: quantum-vulnerable is never called broken.

import type { Platform } from "./platforms";
import type { ParsedKey } from "./parse";

export type KeySeverity = "high" | "moderate" | "info" | "none";
export const KEY_SEVERITY_ORDER: KeySeverity[] = ["high", "moderate", "info", "none"];

export interface KeyFinding {
  severity: KeySeverity;
  title: string;
  detail: string;
  count: number;
}

export interface KeyReport {
  overall: KeySeverity;
  keyCount: number;
  algorithms: Record<string, number>;
  findings: KeyFinding[];
  recommendations: string[];
}

export function algorithmName(key: ParsedKey): string {
  const hw = key.hardwareBacked ? " (security key)" : "";
  switch (key.family) {
    case "rsa": return `RSA ${key.bits}-bit`;
    case "dsa": return `DSA ${key.bits}-bit`;
    case "ecdsa": return `ECDSA ${key.curve ?? "unknown curve"}${hw}`;
    case "ed25519": return `Ed25519${hw}`;
    default: return `Unknown (${key.type})`;
  }
}

export interface KeyExplanation {
  reason: string;
  attackPath: string[];
  meaning: string;
}

export function explainKey(key: ParsedKey): KeyExplanation {
  const general = "This is not a leaked secret. The private key was never published, and Move On never asks for it. The fingerprint is a SHA-256 hash of the public key, used only to identify it.";
  switch (key.family) {
    case "rsa":
      return {
        reason: "RSA security rests on factoring a large product of two primes. Shor's algorithm would factor that number efficiently on a sufficiently large, fault-tolerant quantum computer.",
        attackPath: [
          "GitHub publishes this public key. Anyone can copy it today.",
          "A large quantum computer could factor the modulus and recover the private key.",
          "If the key is still accepted for login then, an attacker could authenticate as you.",
          "No such computer exists today. This key is not broken now.",
        ],
        meaning: general,
      };
    case "ecdsa":
    case "ed25519":
      return {
        reason: `${key.family === "ed25519" ? "Ed25519" : "ECDSA"} relies on the elliptic curve discrete logarithm problem. Shor's algorithm solves that problem on a sufficiently large, fault-tolerant quantum computer.`,
        attackPath: [
          "GitHub publishes this public key. Anyone can copy it today.",
          "A large quantum computer could derive the private key from the public point.",
          "If the key is still accepted for login then, an attacker could sign a login challenge as you.",
          "No such computer exists today. This key is not broken now.",
        ],
        meaning: general,
      };
    case "dsa":
      return {
        reason: "DSA is deprecated today and also relies on the discrete logarithm problem, which Shor's algorithm would solve on a large quantum computer.",
        attackPath: [
          "The public key is visible on GitHub and can be copied.",
          "Modern OpenSSH no longer supports DSA, so this key may already be unusable.",
          "A future quantum computer could derive the private key if the key were still accepted.",
        ],
        meaning: general,
      };
    default:
      return {
        reason: "This key type was not recognized, so no algorithm-specific reason can be given.",
        attackPath: ["Check it manually with ssh-keygen -lf before drawing conclusions."],
        meaning: general,
      };
  }
}

export function assessKey(key: ParsedKey, platform: Platform): { severity: KeySeverity; algorithm: string; summary: string } {
  const algorithm = algorithmName(key);
  const bits = key.bits ?? 0;
  if (key.family === "dsa") {
    return { severity: "high", algorithm, summary: "DSA is deprecated and no longer supported by recent OpenSSH versions." };
  }
  if (key.family === "rsa" && bits < 2048) {
    return { severity: "high", algorithm, summary: "RSA below 2048 bits is deprecated. NIST no longer approves it for new signatures." };
  }
  const min = platform.rsaMinimum?.bits;
  if (key.family === "rsa" && min && bits < min) {
    return {
      severity: "moderate",
      algorithm,
      summary: `Quantum-vulnerable. Also below ${platform.name}'s ${min}-bit minimum for newly uploaded RSA keys.`,
    };
  }
  if (key.family === "unknown") {
    return { severity: "info", algorithm, summary: "This key type was not recognized, so it could not be assessed." };
  }
  return {
    severity: "moderate",
    algorithm,
    summary: "Not broken today. A large future quantum computer could recover the private key from the public key.",
  };
}

const worst = (a: KeySeverity, b: KeySeverity) =>
  KEY_SEVERITY_ORDER.indexOf(a) <= KEY_SEVERITY_ORDER.indexOf(b) ? a : b;

export function buildKeyReport(
  keys: ParsedKey[],
  platform: Platform,
  { unreadable = 0, expired = 0 }: { unreadable?: number; expired?: number } = {},
): KeyReport {
  const assessed = keys.map((k) => ({ key: k, ...assessKey(k, platform) }));
  const algorithms: Record<string, number> = {};
  for (const a of assessed) algorithms[a.algorithm] = (algorithms[a.algorithm] ?? 0) + 1;

  const count = (pred: (a: (typeof assessed)[number]) => boolean) => assessed.filter(pred).length;
  const bits = (k: ParsedKey) => k.bits ?? 0;
  const dsa = count((a) => a.key.family === "dsa");
  const weakRsa = count((a) => a.key.family === "rsa" && bits(a.key) < 2048);
  const min = platform.rsaMinimum?.bits ?? 0;
  const midRsa = count((a) => a.key.family === "rsa" && bits(a.key) >= 2048 && bits(a.key) < min);
  const quantum = count((a) => a.key.family !== "unknown");
  const unknown = count((a) => a.key.family === "unknown");
  const hardware = count((a) => a.key.hardwareBacked);

  const findings: KeyFinding[] = [];
  const recommendations: string[] = [];

  if (keys.length === 0) {
    if (unreadable > 0) {
      findings.push({
        severity: "info",
        title: "Keys found but not readable",
        detail: `${platform.name} lists public SSH keys for this account, but none could be parsed. Check them with ssh-keygen -lf.`,
        count: unreadable,
      });
    }
    findings.push({
      severity: "none",
      title: "No public SSH keys found",
      detail: "There are no public SSH keys to assess here. This does not make the account quantum-safe. Only public SSH keys are checked.",
      count: 0,
    });
    return { overall: unreadable ? "info" : "none", keyCount: 0, algorithms, findings, recommendations };
  }

  findings.push({
    severity: "info",
    title: "Public keys are published, not leaked",
    detail: "GitHub publishes SSH public keys so people can verify commits and log in. The fingerprint shown is a SHA-256 hash of that public key, used to identify it. No private key is exposed, and Move On never requests one. The risk below is conditional: a future quantum computer would have to derive a private key from this public key while the key is still accepted.",
    count: 0,
  });

  if (dsa) findings.push({ severity: "high", title: "DSA keys found", detail: "DSA keys are deprecated and no longer supported by recent OpenSSH versions.", count: dsa });
  if (weakRsa) findings.push({ severity: "high", title: "RSA keys below 2048 bits", detail: "NIST no longer approves RSA below 2048 bits for new signatures. They have a much smaller safety margin even before quantum computers.", count: weakRsa });
  if (dsa || weakRsa) recommendations.push(`Replace the high severity keys now with ssh-keygen -t ed25519, add the new key to ${platform.name}, then delete the old one.`);
  if (quantum) findings.push({
    severity: "moderate",
    title: "Keys a future quantum computer could break",
    detail: "RSA, ECDSA and Ed25519 rely on problems that Shor's algorithm solves on a large quantum computer. No such computer exists today. If one is built, an attacker could derive a private key from the public key while it is still accepted.",
    count: quantum,
  });
  if (midRsa && platform.rsaMinimum) findings.push({
    severity: "moderate",
    title: `RSA keys between 2048 and ${min - 1} bits`,
    detail: `These keys still work. Since ${platform.rsaMinimum.since}, ${platform.name} requires new RSA keys to be at least ${min} bits. A longer RSA key only improves classical security, not quantum security.`,
    count: midRsa,
  });
  if (expired) findings.push({ severity: "info", title: "Expired keys", detail: `${platform.name} marks these keys as expired, so they can no longer be used. Delete them to keep the key list clean.`, count: expired });
  if (unknown) findings.push({ severity: "info", title: "Unrecognized key types", detail: "These keys could not be identified. Check them with ssh-keygen -lf.", count: unknown });
  if (hardware) findings.push({ severity: "info", title: "Hardware security keys in use", detail: "These keys live on a FIDO device, which protects the private key from theft. The algorithm is still quantum-vulnerable.", count: hardware });

  findings.push({
    severity: "info",
    title: `Post-quantum SSH keys are not available on ${platform.name} yet`,
    detail: `As of ${platform.checked}, ${platform.name} does not accept a post-quantum SSH key type. The connection itself already uses hybrid key exchange (${platform.pqKex.map((k) => `\`${k}\``).join(" and ")}), which protects recorded sessions from later decryption.`,
    count: 0,
  });

  recommendations.push(
    `Delete unused keys in ${platform.keySettings}. Fewer keys means fewer targets.`,
    "Keep OpenSSH up to date so hybrid key exchange is used automatically.",
    "Rotate keys regularly and switch to a post-quantum key type when the host supports one.",
    "Follow the Cryptography Incident Review Group at cirg.org for verified news on cryptanalysis.",
  );

  return {
    overall: findings.reduce<KeySeverity>((acc, f) => worst(acc, f.severity), "info"),
    keyCount: keys.length,
    algorithms,
    findings,
    recommendations,
  };
}
