// moveon-scan-ignore: detection rule definitions name the algorithms they detect
import { REPLACEMENTS } from "../standards";
import type { Algorithm, Category, Confidence, Complexity, Exposure, Severity, Usage } from "../types";

export interface SourceRule {
  id: string;
  title: string;
  algorithm: Algorithm;
  category: Extract<Category, "source" | "configuration">;
  severity: Severity;
  usage: Usage;
  confidence: Confidence;
  complexity: Complexity;
  pattern: RegExp;
  pathPattern?: RegExp;
  exposure?: Exposure;
  detail: string;
  recommendation: string;
  tags: string[];
}

export interface DependencyRule {
  id: string;
  title: string;
  algorithm: Algorithm;
  packages: string[];
  severity: Severity;
  complexity: Complexity;
  detail: string;
  recommendation: string;
  tags: string[];
}

const nist = (algorithm: Algorithm) => REPLACEMENTS[algorithm].references;

export const SOURCE_RULES: SourceRule[] = [
  {
    id: "pq-mlkem-usage",
    title: "Post-quantum key establishment in use",
    algorithm: "ECDH",
    category: "source",
    severity: "positive",
    usage: "confirmed",
    confidence: "medium",
    complexity: "low",
    pattern: /\bML-KEM\b|\bMLKEM\b|mlkem768|mlkem1024|X25519MLKEM768|kyber(?:768|1024)?\b/i,
    detail: "This source names ML-KEM, the FIPS 203 key establishment algorithm, or a hybrid key exchange built on it. This is a positive observation. It does not make the application quantum-safe, and the implementation should still be reviewed against a verified library.",
    recommendation: "Keep the implementation behind one interface and confirm that both peers negotiate the hybrid group in production.",
    tags: ["post-quantum", "adopted"],
  },
  {
    id: "pq-mldsa-usage",
    title: "Post-quantum signature in use",
    algorithm: "ECDSA",
    category: "source",
    severity: "positive",
    usage: "confirmed",
    confidence: "medium",
    complexity: "low",
    pattern: /\bML-DSA\b|\bMLDSA\b|mldsa(?:44|65|87)|dilithium(?:2|3|5)?\b/i,
    detail: "This source names ML-DSA, the FIPS 204 signature algorithm, or its earlier Dilithium name. This is a positive observation. It does not make the application quantum-safe by itself.",
    recommendation: "Confirm the library is a verified implementation and that verification still accepts legacy signatures during the transition.",
    tags: ["post-quantum", "adopted"],
  },
  {
    id: "private-key-material",
    title: "Possible private key material in source",
    algorithm: "Unknown",
    category: "source",
    severity: "high",
    usage: "confirmed",
    confidence: "high",
    complexity: "low",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    detail: "A private key marker appears in a source file. The content is never shown or stored. If this is real key material, treat it as exposed, rotate it, and remove it from the repository and its history.",
    recommendation: "Replace the literal key with a secret manager or environment variable, rotate the credential, and check the Git history for copies.",
    tags: ["secrets", "human-review"],
  },
  {
    id: "weak-rsa-size",
    title: "RSA key size below 2048 bits",
    algorithm: "RSA",
    category: "source",
    severity: "high",
    usage: "confirmed",
    confidence: "high",
    complexity: "low",
    pattern: /(?:modulusLength|keySize|bits)\s*[:=]\s*(?:1024|1536)\b|(?:RSA\.generate|genrsa\s)\s*\(?\s*(?:1024|1536)\b|(?:\brsa\.generate_private_key\s*\((?:[^\n]{0,200}?\bkey_size\s*=\s*|\s*65537\s*,\s*)|\bRSA(?:CryptoServiceProvider|Cng)\s*\(\s*|\bRSA\.Create\s*\(\s*(?:keySizeInBits\s*:\s*)?|\bPKey::RSA\.(?:new|generate)(?:\s*\(\s*|\s+)|\brsa\.GenerateKey\s*\([^,\n]{1,200},\s*|\bRsaPrivateKey::new\s*\([^,\n]{1,200},\s*)(?:512|768|1024|1536)\b/,
    detail: "NIST no longer approves RSA below 2048 bits for new signatures. This is a classical weakness today, separate from any quantum consideration.",
    recommendation: "Raise the key size now, then plan the move to ML-DSA for signatures or ML-KEM for key establishment.",
    tags: ["deprecated"],
  },
  {
    id: "rsa-key-generation",
    title: "RSA key generation",
    algorithm: "RSA",
    category: "source",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /generateKeyPair(?:Sync)?\s*\(\s*["']rsa|RSA\.generate\s*\(|genrsa\b|rsa\.GenerateKey|crypto\/rsa|asymmetric\.rsa|\brsa\.generate_private_key\s*\(|KeyPairGenerator\.getInstance\s*\(\s*"RSA|\bRSA\.Create\s*\(\s*\d|OPENSSL_KEYTYPE_RSA|\bPKey::RSA(?:\.new(?:\s*\(\s*|\s+)\d|\.generate\b)|\bRsaPrivateKey::new\s*\(/i,
    detail: "The code generates RSA keys. RSA relies on factoring, which a sufficiently large quantum computer could solve with Shor's algorithm. Nothing here is broken today.",
    recommendation: "Wrap key generation behind an interface so the algorithm can change without rewriting callers, then pilot ML-KEM or ML-DSA for the specific job.",
    tags: ["key-generation"],
  },
  {
    id: "rsa-signature",
    title: "RSA-based signing",
    algorithm: "RSA",
    category: "source",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /createSign\s*\(\s*["']RSA-|RSA-SHA(?:1|256|384|512)|sign\s*\([^)\n]{0,200}RSA|\bPSS\b|pkcs1v15|(?:MD5|SHA-?\d+)withRSA|RSASSA-PKCS1-v1_5|\bpkcs1_15\.new\s*\(/i,
    detail: "A signature operation uses RSA. A future quantum computer could forge signatures once it can recover the private key. Confirm which clients verify these signatures before changing the algorithm.",
    recommendation: "Plan an ML-DSA migration with a transition period where both old and new signatures verify.",
    tags: ["signing"],
  },
  {
    id: "rsa-usage",
    title: "RSA encryption or key handling",
    algorithm: "RSA",
    category: "source",
    severity: "moderate",
    usage: "confirmed",
    confidence: "medium",
    complexity: "medium",
    pattern: /\bRSA-OAEP\b|(?:Cipher|KeyFactory)\.getInstance\s*\(\s*"RSA|\bRSA\.(?:import_?key|construct)\s*\(|\bRSA\.Create\s*\((?!\s*\d)|\bRSA(?:CryptoServiceProvider|Cng)\b|\bPKCS1_(?:OAEP|v1_5)\.new\s*\(|\basymmetric\s+import\s+(?:[^#\n]{0,200}[\s,(])?rsa\b|\b(?:publicEncrypt|privateDecrypt)\s*\(|\brsa\.(?:Encrypt|Decrypt)(?:OAEP|PKCS1v15)\b|\bPKey::RSA\b(?!\.generate\b|\.new(?:\s*\(\s*|\s+)\d)|\bRsaPublicKey::/,
    detail: "The code uses RSA to encrypt data or to load and handle keys. Data encrypted with RSA today can be recorded and decrypted later by a sufficiently large quantum computer. Nothing here is broken today.",
    recommendation: "Confirm whether each key encrypts or signs, then plan ML-KEM for key establishment or ML-DSA for signatures.",
    tags: ["rsa"],
  },
  {
    id: "ecdh-usage",
    title: "Elliptic curve Diffie-Hellman key agreement",
    algorithm: "ECDH",
    category: "source",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /\bec\.ECDH\s*\(|\bname["']?\s*:\s*["']ECDH["']|KeyAgreement\.getInstance\s*\(\s*"ECDH|\bECDiffieHellman(?:Cng)?(?:\.Create\b|\s*\()|crypto\/ecdh\b/,
    detail: "Keys are agreed with elliptic curve Diffie-Hellman. Traffic recorded today could be decrypted later by a sufficiently large quantum computer. Nothing here is broken today.",
    recommendation: "Plan a hybrid key establishment that combines the current curve with ML-KEM.",
    tags: ["ecc"],
  },
  {
    id: "jwt-rsa",
    title: "JWT signed with RSA",
    algorithm: "JWT",
    category: "configuration",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /\b(?:RS|PS)(?:256|384|512)\b/i,
    pathPattern: /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|cs|json|ya?ml|toml)$/i,
    detail: "A JWT signing or verification algorithm is RSA based. Tokens signed today remain verifiable with the old key after migration, so plan a key and algorithm rotation window.",
    recommendation: "Add algorithm agility to token verification, then pilot ML-DSA JWT signing when your JOSE library supports it.",
    tags: ["jwt", "signing"],
  },
  {
    id: "jwt-ecdsa",
    title: "JWT signed with ECDSA",
    algorithm: "JWT",
    category: "configuration",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /\bES(?:256|384|512)\b/i,
    pathPattern: /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|cs|json|ya?ml|toml)$/i,
    detail: "A JWT uses an ECDSA signature. It is safe today and quantum-vulnerable in the long term.",
    recommendation: "Plan ML-DSA JWT signing with dual verification during rollout.",
    tags: ["jwt", "signing"],
  },
  {
    id: "ecdsa-usage",
    title: "ECDSA key or signature usage",
    algorithm: "ECDSA",
    category: "source",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /ECDSA\b|createECDH|generateKeyPair(?:Sync)?\s*\(\s*["']ec\b|ec\.generate_private_key|secp(?:256k1|384r1|521r1)|prime256v1|nistp(?:256|384|521)|crypto\/ecdsa|(?:KeyPairGenerator|KeyFactory)\.getInstance\s*\(\s*"EC"|OPENSSL_KEYTYPE_EC\b|\bPKey::EC\b|\basymmetric\s+import\s+(?:[^#\n]{0,200}[\s,(])?ec\b/i,
    detail: "Elliptic curve operations are present. ECDSA signatures and ECDH key agreement are both expected to fall to a large quantum computer.",
    recommendation: "Separate signing from key agreement in the design, then map each to ML-DSA or ML-KEM respectively.",
    tags: ["ecc"],
  },
  {
    id: "ed25519-usage",
    title: "Ed25519 or X25519 usage",
    algorithm: "Ed25519",
    category: "source",
    severity: "moderate",
    usage: "confirmed",
    confidence: "high",
    complexity: "medium",
    pattern: /\bed25519\b|\bx25519\b|nacl\.sign|Ed25519PublicKey/i,
    detail: "Ed25519 signatures and X25519 key exchange are strong against classical attacks but quantum-vulnerable. Security keys using Ed25519 need a device or protocol upgrade too.",
    recommendation: "Track vendor support for ML-DSA signing and hybrid X25519 with ML-KEM key exchange.",
    tags: ["ecc"],
  },
  {
    id: "dsa-usage",
    title: "DSA usage",
    algorithm: "DSA",
    category: "source",
    severity: "high",
    usage: "confirmed",
    confidence: "medium",
    complexity: "low",
    pattern: /\bDSA\b|ssh-dss|ssh-dsa/i,
    detail: "DSA is deprecated and no longer supported by recent OpenSSH versions. Replace it regardless of quantum risk.",
    recommendation: "Replace DSA now with a supported algorithm, then include it in the post-quantum migration plan.",
    tags: ["deprecated"],
  },
  {
    id: "tls-legacy",
    title: "Legacy TLS protocol configuration",
    algorithm: "TLS",
    category: "configuration",
    severity: "high",
    usage: "confirmed",
    confidence: "high",
    complexity: "low",
    pattern: /TLSv1(?:\.[01])?(?!\.?\d)\b|SSLv2|SSLv3/i,
    detail: "An old TLS protocol is configured. This is a problem today and offers no post-quantum key exchange.",
    recommendation: "Require TLS 1.3 and remove TLS 1.0 and 1.1 from all public endpoints now.",
    tags: ["tls", "deprecated"],
  },
  {
    id: "tls-no-pq",
    title: "TLS 1.2 configuration without post-quantum key exchange",
    algorithm: "TLS",
    category: "configuration",
    severity: "info",
    usage: "suspected",
    confidence: "medium",
    complexity: "medium",
    pattern: /TLSv1\.2|tls_min_version\s*[:=]\s*["']?1\.2/i,
    detail: "TLS 1.2 is not broken, but classic TLS 1.2 key exchange does not provide post-quantum confidentiality. Verify the endpoint's negotiated key share.",
    recommendation: "Enable TLS 1.3 with a hybrid post-quantum key share such as X25519MLKEM768 where clients support it.",
    tags: ["tls"],
  },
  {
    id: "ssh-host-key",
    title: "Legacy SSH host key algorithm",
    algorithm: "DSA",
    category: "configuration",
    severity: "high",
    usage: "suspected",
    confidence: "medium",
    complexity: "low",
    pattern: /HostKeyAlgorithms[^\n]{0,1000}(?:ssh-rsa|ssh-dss)/i,
    detail: "The SSH configuration allows a legacy host key algorithm. Confirm the effective server configuration.",
    recommendation: "Prefer modern host keys and add post-quantum key exchange support through a current OpenSSH version.",
    tags: ["ssh"],
  },
];

export const DEPENDENCY_RULES: DependencyRule[] = [
  {
    id: "dep-pq-library",
    title: "Post-quantum crypto library declared",
    algorithm: "Unknown",
    packages: ["liboqs", "oqs-provider", "pqcrypto", "@noble/post-quantum", "mlkem", "mldsa"],
    severity: "positive",
    complexity: "low",
    detail: "A post-quantum crypto library is declared. This is a positive signal, not proof that a post-quantum algorithm runs. Confirm the call sites and the implementation's provenance.",
    recommendation: "Verify the implementation against the final FIPS standards and keep the algorithm choice configurable.",
    tags: ["post-quantum", "dependency"],
  },
  {
    id: "dep-jwt",
    title: "JWT library that can sign with RSA or ECDSA",
    algorithm: "JWT",
    packages: ["jsonwebtoken", "jose", "pyjwt", "authlib", "@node-rs/jwt"],
    severity: "moderate",
    complexity: "medium",
    detail: "A JWT library is declared. The library itself is not proof that RSA or ECDSA signing is used; check the algorithms configured at the call sites.",
    recommendation: "Confirm the signing algorithm, then add algorithm agility and plan ML-DSA support.",
    tags: ["jwt", "dependency"],
  },
  {
    id: "dep-rsa-lib",
    title: "General-purpose crypto library with RSA support",
    algorithm: "RSA",
    packages: ["node-forge", "jsrsasign", "pkijs", "pycryptodome", "bouncycastle", "org.bouncycastle", "cryptography"],
    severity: "moderate",
    complexity: "medium",
    detail: "A crypto library that implements RSA or ECC is a dependency. Finding the package does not prove the vulnerable code path runs.",
    recommendation: "Trace actual call sites before prioritizing. Replace confirmed RSA signing with ML-DSA and confirmed key establishment with ML-KEM.",
    tags: ["dependency"],
  },
  {
    id: "dep-ecc-lib",
    title: "Elliptic curve crypto library",
    algorithm: "ECDSA",
    packages: ["ecdsa", "pynacl", "libsodium", "secp256k1"],
    severity: "moderate",
    complexity: "medium",
    detail: "An elliptic curve library is declared. Confirm which operations are used before treating this as an active dependency.",
    recommendation: "Map signing to ML-DSA and key agreement to ML-KEM once usage is confirmed.",
    tags: ["ecc", "dependency"],
  },
  {
    id: "dep-tls",
    title: "TLS or OpenSSL component",
    algorithm: "TLS",
    packages: ["openssl", "node-forge", "pyopenssl"],
    severity: "moderate",
    complexity: "medium",
    detail: "A TLS or OpenSSL component is declared. Its runtime configuration and negotiated key exchange must be checked separately.",
    recommendation: "Verify TLS 1.3 and hybrid post-quantum key exchange on the deployed endpoints.",
    tags: ["tls", "dependency"],
  },
];

export const replacementFor = (algorithm: Algorithm) => REPLACEMENTS[algorithm].primary;
export const referencesFor = (algorithm: Algorithm) => nist(algorithm);
