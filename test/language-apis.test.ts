import { describe, expect, it } from "vitest";
import { detectFindings } from "../src/lib/scanner";

// Each case is one real library call, scanned alone, with the exact rule IDs it
// must produce. Exact matching also catches one call being reported twice.
const ids = (path: string, content: string) =>
  detectFindings([{ path, content }], []).map((finding) => finding.ruleId).sort();

const cases: [string, string, string, string[]][] = [
  // Python: pyca/cryptography and PyCryptodome
  ["pyca keygen", "a.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)", ["rsa-key-generation"]],
  ["pyca weak keygen", "a.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)", ["rsa-key-generation", "weak-rsa-size"]],
  ["pyca import", "a.py", "from cryptography.hazmat.primitives.asymmetric import padding, rsa", ["rsa-usage"]],
  ["pyca EC import", "a.py", "from cryptography.hazmat.primitives.asymmetric import ec, utils", ["ecdsa-usage"]],
  ["pycryptodome load", "a.py", "key = RSA.import_key(data)", ["rsa-usage"]],
  ["pycryptodome sign", "a.py", "sig = pkcs1_15.new(key).sign(h)", ["rsa-signature"]],
  ["pycryptodome encrypt", "a.py", "cipher = PKCS1_OAEP.new(key)", ["rsa-usage"]],
  ["pyca ECDH", "a.py", "shared = private_key.exchange(ec.ECDH(), peer)", ["ecdh-usage"]],

  // Java and Kotlin (JCA)
  ["JCA RSA keygen", "A.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");', ["rsa-key-generation"]],
  ["JCA RSA cipher", "A.java", 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")', ["rsa-usage"]],
  ["JCA RSA key factory", "A.java", 'KeyFactory.getInstance("RSA")', ["rsa-usage"]],
  ["JCA RSA signature", "A.java", 'Signature.getInstance("SHA256withRSA")', ["rsa-signature"]],
  ["JCA EC keygen", "A.java", 'KeyPairGenerator.getInstance("EC")', ["ecdsa-usage"]],
  ["JCA ECDH", "A.java", 'KeyAgreement.getInstance("ECDH")', ["ecdh-usage"]],

  // .NET
  ["RSA.Create with size", "A.cs", "using var rsa = RSA.Create(2048);", ["rsa-key-generation"]],
  ["RSA.Create without size", "A.cs", "using var rsa = RSA.Create();", ["rsa-usage"]],
  ["weak CSP", "A.cs", "var x = new RSACryptoServiceProvider(1024);", ["rsa-usage", "weak-rsa-size"]],
  ["ECDiffieHellman", "A.cs", "using var e = ECDiffieHellman.Create();", ["ecdh-usage"]],

  // Forms that were missed or mis-sized
  ["pyca weak keygen after a nested call", "a.py", "k = rsa.generate_private_key(public_exponent=65537, backend=default_backend(), key_size=1024)", ["rsa-key-generation", "weak-rsa-size"]],
  ["pyca weak keygen, positional", "a.py", "k = rsa.generate_private_key(65537, 1024)", ["rsa-key-generation", "weak-rsa-size"]],
  ["RSA.Create with a variable size", "A.cs", "var r = RSA.Create(keySize);", ["rsa-usage"]],
  ["RSA.Create with parameters", "A.cs", "var r = RSA.Create(parameters);", ["rsa-usage"]],
  ["RSA.Create with a named weak size", "A.cs", "var r = RSA.Create(keySizeInBits: 1024);", ["rsa-usage", "weak-rsa-size"]],
  ["weak RSACng", "A.cs", "var r = new RSACng(1024);", ["rsa-usage", "weak-rsa-size"]],
  ["Ruby weak keygen without parentheses", "a.rb", "key = OpenSSL::PKey::RSA.new 1024", ["rsa-key-generation", "weak-rsa-size"]],
  ["sign call naming RSA", "a.ts", "const s = sign(data, RSA_KEY);", ["rsa-signature"]],
  ["nginx TLS 1.2", "nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;", ["tls-no-pq"]],
  ["SSH legacy host key", "sshd_config", "HostKeyAlgorithms ssh-ed25519,ssh-rsa", ["ed25519-usage", "ssh-host-key"]],

  // TLS versions
  ["TLS 1.0 and 1.1", "nginx.conf", "ssl_protocols TLSv1 TLSv1.1;", ["tls-legacy"]],
  ["TLS 1.0 spelled out", "openssl.cnf", "MinProtocol = TLSv1.0", ["tls-legacy"]],
  ["TLS 1.0 ending a sentence", "a.md", "This endpoint still allows TLSv1.", ["tls-legacy"]],

  // Web Crypto and Node
  ["WebCrypto RSA-OAEP", "a.ts", 'const alg = { name: "RSA-OAEP", hash: "SHA-256" };', ["rsa-usage"]],
  ["WebCrypto PKCS1", "a.ts", "const alg = { name: 'RSASSA-PKCS1-v1_5' };", ["rsa-signature"]],
  ["WebCrypto ECDH", "a.ts", 'subtle.deriveKey({ name: "ECDH", public: k }, p, a, false, u)', ["ecdh-usage"]],
  ["Node publicEncrypt", "a.ts", "crypto.publicEncrypt(pem, buf)", ["rsa-usage"]],

  // PHP, Ruby, Go, Rust
  ["PHP RSA", "a.php", '$c = ["private_key_type" => OPENSSL_KEYTYPE_RSA];', ["rsa-key-generation"]],
  ["PHP EC", "a.php", '$c = ["private_key_type" => OPENSSL_KEYTYPE_EC];', ["ecdsa-usage"]],
  ["Ruby keygen", "a.rb", "key = OpenSSL::PKey::RSA.new(2048)", ["rsa-key-generation"]],
  ["Ruby weak keygen", "a.rb", "key = OpenSSL::PKey::RSA.generate(1024)", ["rsa-key-generation", "weak-rsa-size"]],
  ["Ruby load", "a.rb", "key = OpenSSL::PKey::RSA.new(pem)", ["rsa-usage"]],
  ["Go weak keygen", "a.go", "k, err := rsa.GenerateKey(rand.Reader, 1024)", ["rsa-key-generation", "weak-rsa-size"]],
  ["Go encrypt", "a.go", "c, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)", ["rsa-usage"]],
  ["Go ECDH import", "a.go", 'import "crypto/ecdh"', ["ecdh-usage"]],
  ["Rust keygen", "a.rs", "let k = RsaPrivateKey::new(&mut rng, 2048)?;", ["rsa-key-generation"]],
  ["Rust weak keygen", "a.rs", "let k = RsaPrivateKey::new(&mut rng, 1024)?;", ["rsa-key-generation", "weak-rsa-size"]],
  ["Rust public key", "a.rs", "let p = RsaPublicKey::from(&k);", ["rsa-usage"]],
];

describe("language crypto APIs", () => {
  it.each(cases)("%s", (_name, path, content, expected) => {
    expect(ids(path, content)).toEqual([...expected].sort());
  });

  it.each([
    ["AES from JCA", "A.java", 'Cipher.getInstance("AES/GCM/NoPadding")'],
    ["AES keygen size", "a.py", "key = AESGCM.generate_key(bit_length=128); derive(key_size=1024)"],
    ["HMAC WebCrypto", "a.ts", 'const alg = { name: "HMAC", hash: "SHA-256" };'],
    ["lookalike identifiers", "a.ts", "const universalRSAdapter = traversal.create(1024); myrsa.generate_private_keyring();"],
    ["unrelated asymmetric import", "a.py", "from cryptography.hazmat.primitives.asymmetric import padding"],
    ["TLS 1.3 only", "nginx.conf", "ssl_protocols TLSv1.3;"],
    ["TLS cipher suite name", "a.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;"],
  ])("stays quiet on %s", (_name, path, content) => {
    expect(ids(path, content)).toEqual([]);
  });
});

describe("hostile long lines", () => {
  it.each([
    "from x.asymmetric import ",
    "rsa.generate_private_key( ",
    "rsa.GenerateKey(",
    "RsaPrivateKey::new(",
    "sign(",
    "ssl_protocols ",
    "HostKeyAlgorithms ",
  ])("scans a 180 KB line of repeated %j quickly", (seed) => {
    const content = seed.repeat(Math.ceil(180_000 / seed.length)).slice(0, 180_000);
    const started = performance.now();
    detectFindings([{ path: "a.py", content }], []);
    expect(performance.now() - started).toBeLessThan(1500);
  });
});
