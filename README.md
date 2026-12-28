# Move On

[![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextjs&logoColor=white)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Vitest](https://img.shields.io/badge/Tests-Vitest-6E9F18?logo=vitest&logoColor=white)](https://vitest.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Connect your software. Discover your cryptographic risks. Get a migration plan you can actually implement.

Move On is a single-page developer tool for post-quantum cryptography readiness. It finds where software depends on quantum-vulnerable cryptography, classifies each finding with evidence and confidence, builds a prioritized migration roadmap, and runs the whole assessment without an AI in the loop.

## What it does

- Scans a public GitHub repository, checks a website, reads an SSH server handshake, parses an SBOM, or accepts uploaded source files and a pasted inventory.
- Inspects a website in one pass: DNSSEC keys, a real TLS handshake (protocol, cipher, certificate, signature algorithm, key size/curve, validity, and whether the certificate names the host), and HTTP security headers.
- Detects RSA, ECC, ECDH, ECDSA, Ed25519, DSA, JWT signing algorithms, TLS configuration, and crypto libraries.
- Separates confirmed usage from suspected dependencies, reports positive post-quantum adoption, and never calls a finding "broken".
- Scores findings by severity, exposure, migration complexity, and confidence.
- Produces a NIST-aligned migration roadmap with tests and verification steps.
- Checks public SSH keys on GitHub and GitLab accounts using reusable code from Am I Quantum Ready.
- Computes a priority score from data sensitivity, retention, and exposure, and publishes the formula.
- Compares two assessments by pasting an older JSON report, with no storage.
- Copies or exports a technical assessment as Markdown or JSON, with copy controls for individual findings and fingerprints.

## Quick start

```bash
bun install
bun run dev
```

Open http://localhost:3000. No API keys are required.

```bash
bun run test        # unit tests
bun run check   # type check
bun run build   # production build
```

## Optional configuration

Copy `.env.example` to `.env.local` and set any of these:

| Variable | Purpose |
| --- | --- |
| `GITHUB_TOKEN` | Raises GitHub API limits for repository and public key checks. |

## CLI and CI

The same deterministic scanner runs without the website. `bun run scan -- --help` (or `help`, or no arguments) prints the usage below and exits 0; there is no per-subcommand `--help`/`-h` (`-h` prints the usage and exits 1):

```bash
bun run scan -- local [path] [--json] [--exclude path] [--fail-on high|moderate|none]
bun run scan -- website <domain> [--json] [--fail-on high|moderate|none]
bun run scan -- ssh <host> [--json] [--fail-on high|moderate|none]
bun run scan -- sbom <file.json> [--json] [--fail-on high|moderate|none]
bun run scan -- compare <old.json> <new.json>
bun run scan -- gate <report.json> --fail-on high|moderate|none
```

Examples:

```bash
bun run scan -- local . --json > report.json
bun run scan -- website example.com --fail-on high
bun run scan -- ssh ssh.example.com
bun run scan -- sbom bom.json
bun run scan -- compare old-report.json report.json
bun run scan -- gate report.json --fail-on high
```

- `local` takes an optional path that defaults to `.`. `--exclude path` is `local`-only and may be repeated; it matches whole path segments from the scan root, so `test/` hides `test/` but not `src/latest/`; the CI scan uses it for `test/`, `scripts/`, and two source files (see Limitations). A file can also opt out of scanning itself with a `moveon-scan-ignore: <reason>` marker in its first 10 lines; detectors skip such files entirely.
- `--json` is supported by `local`, `website`, `ssh`, and `sbom` (Markdown is the default); `compare` always prints JSON and takes neither `--json` nor `--fail-on`. When redirecting output to a file, use `bun run scan -- ...` — or `bunx tsx scripts/scan-cli.ts ...`, as CI does, so only the JSON report reaches the file. Extra banners in the file would make `gate`/`compare` fail to parse it.
- `--fail-on high|moderate|none` (default `none`) is supported by `local`, `website`, `ssh`, `sbom`, and `gate`. `gate` exits 1 when a finding is at or above the chosen threshold and 0 otherwise, so `.github/workflows/crypto-scan.yml` can fail a pull request on a new finding at that severity; the scan commands apply the same gate after printing their report. A missing or unrecognised `--fail-on` value exits 2 with usage instead of disabling the gate. Unknown commands, missing arguments, and unreadable or invalid JSON files also exit 1. No API key or account is needed for local scans.

## Findings

Every engine emits findings with a stable rule ID (`ruleId`; for source/TLS/SSH findings this is also the finding `id`), a severity, and evidence. Severities below are read from the code, not assigned here: `high`, `moderate`, `info`, or `positive` (a positive post-quantum observation). Dynamic IDs are shown with their stable prefix/rule ID.

### Repository (`src/lib/scanner/rules.ts`, `src/lib/scanner/index.ts`)

| Rule ID | Severity | What it means |
| --- | --- | --- |
| `pq-mlkem-usage` | positive | Source names ML-KEM or a hybrid key exchange built on it. |
| `pq-mldsa-usage` | positive | Source names ML-DSA (or Dilithium). |
| `private-key-material` | high | A private-key marker appears in source; the key content is never shown. |
| `weak-rsa-size` | high | RSA key size below 2048 bits (1024/1536) in code. |
| `rsa-key-generation` | moderate | RSA key generation is present. |
| `rsa-signature` | moderate | RSA-based signing (including PSS/PKCS#1 v1.5) is present. |
| `rsa-usage` | moderate | RSA encryption or key loading/handling where the call does not say it generates or signs. |
| `ecdh-usage` | moderate | Elliptic-curve Diffie-Hellman key agreement through a library API. |
| `jwt-rsa` | moderate | A JWT uses an RSA signing algorithm (RS/PS). |
| `jwt-ecdsa` | moderate | A JWT uses an ECDSA signing algorithm (ES). |
| `ecdsa-usage` | moderate | ECDSA/ECDH or named elliptic curves (secp256k1, P-256/384/521) are present. |
| `ed25519-usage` | moderate | Ed25519 signatures or X25519 key exchange are present. |
| `dsa-usage` | high | DSA is used (`DSA`, `ssh-dss`, `ssh-dsa`). |
| `tls-legacy` | high | Legacy TLS (1.0/1.1, SSLv2/v3) is configured. |
| `tls-no-pq` | info | TLS 1.2 is configured, with no post-quantum key exchange shown in the configuration. |
| `ssh-host-key` | high | SSH configuration allows a legacy `ssh-rsa`/`ssh-dss` host key. |
| `dep-pq-library` | positive | A post-quantum crypto library is declared in a manifest. |
| `dep-jwt` | moderate | A JWT library is declared in a manifest (use is not proven). |
| `dep-rsa-lib` | moderate | A general-purpose library with RSA support is declared (use is not proven). |
| `dep-ecc-lib` | moderate | An elliptic-curve library is declared (use is not proven). |
| `dep-tls` | moderate | A TLS/OpenSSL component is declared (runtime configuration is not proven). |
| `inventory-<slug>` | moderate (`info` if the algorithm is `Unknown`) | A self-reported inventory item, slugged from its name. |

### Website (`src/lib/website.ts`, `src/lib/tls.ts`)

The website check combines DNSSEC findings with TLS findings from a live handshake.

| Rule ID | Severity | What it means |
| --- | --- | --- |
| `dnssec-failing` | info | Google Public DNS could not validate the domain's DNSSEC chain. |
| `dnssec-off` | info | No DNSSEC is enabled (no DNSKEY records for the zone). |
| `dnskey-<algorithm>` (finding `id` is `dnskey-<keyTag>`) | high / moderate / info | One finding per DNSSEC key: high if IANA says the algorithm must not sign or an RSA key is below 2048 bits, info for an unrecognised or post-quantum algorithm, otherwise moderate. |
| `tls-unreachable` | info | The TLS handshake could not be completed, so nothing about the cryptography can be concluded. |
| `tls-legacy-protocol` | high | TLS 1.0/1.1 or SSL was negotiated. |
| `tls-1-2` | info | TLS 1.2 was negotiated (classic key exchange gives no post-quantum confidentiality). |
| `tls-weak-cipher` | high | A weak cipher suite (RC4, 3DES/DES, NULL, EXPORT, MD5, anon, PSK) was negotiated. |
| `cert-weak-signature` | high | The certificate is signed with MD5 or SHA-1 (including the raw OID forms). |
| `cert-short-rsa` | high | The certificate RSA key is below 2048 bits. |
| `cert-rsa` | moderate | The certificate uses an RSA key of at least 2048 bits (quantum-vulnerable, not broken today). |
| `cert-weak-ec-curve` | high | The certificate ECDSA curve is below 224 bits. |
| `cert-ecdsa` | moderate | The certificate uses an elliptic-curve key (not the weak-curve case above). |
| `cert-ed25519` | moderate | The certificate subject key is Ed25519 or Ed448 (read from the SPKI OID, not the issuer's signature algorithm). |
| `cert-expired` | high | The certificate has expired. |
| `cert-not-yet-valid` | high | The certificate is not valid yet. |
| `cert-expiring` | info | The certificate expires within 30 days. |
| `cert-name-mismatch` | high | The certificate does not name this host: the DNS/IP SAN must cover the host (a matching CN does not rescue a mismatching SAN), with the CN as fallback when there is no DNS/IP SAN; `*.suffix` covers exactly one label. |
| `cert-untrusted` | high | A strict TLS connection failed verification (self-signed, missing intermediate, or name mismatch are all possible). |
| `cert-inventory` | info | Certificate details (subject, issuer, SHA-256 fingerprint) recorded for inventory; not a risk by itself. |
| `hsts-missing` | info | No `Strict-Transport-Security` header was observed. |
| `tls-kex-unobserved` | info | Post-quantum key exchange was not observed; this TLS client does not expose the negotiated key-exchange group, so this is a limit of the check, not a vulnerability finding. |

### SSH server (`src/lib/ssh-server.ts`)

| Rule ID | Severity | What it means |
| --- | --- | --- |
| `ssh-unreachable` | info | The SSH server could not be reached, so nothing about its cryptography can be concluded. |
| `ssh-pq-kex` | positive | A post-quantum key exchange (ML-KEM, sntrup761, Kyber, or similar) is offered. |
| `ssh-no-pq-kex` | moderate | Only classical key exchange is offered. |
| `ssh-legacy-host-key` | high | A legacy `ssh-dss` or plain `ssh-rsa` host key is offered. |
| `ssh-classical-host-key` | moderate | Classical (ECDSA, Ed25519, RSA-SHA2) host keys are offered. |
| `ssh-weak-cipher` | moderate | A deprecated cipher (CBC modes including AES-CBC, 3DES, RC4/`arcfour`, Blowfish, CAST, or `none`) is offered. |
| `ssh-facts` | info | Server banner and offered key-exchange/host-key lists recorded for inventory; not a risk by itself. |

### SBOM (`src/lib/sbom.ts`)

| Rule ID | Severity | What it means |
| --- | --- | --- |
| `sbom-crypto-package` (finding `id` is `sbom-<package>`) | moderate | The SBOM lists a package matching the built-in crypto-package patterns (JWT, general RSA, elliptic-curve, or post-quantum libraries); this does not prove the code path runs. |
| `osv-vulnerability` (finding `id` is `osv-<vulnerability>-<package>`) | high | OSV reports a known vulnerability for that package version. |

The GitHub/GitLab account key check (`src/lib/keys/`) emits no rule IDs: it grades each public SSH key and aggregates titled findings instead (for example, DSA and RSA below 2048 bits are high; other recognised classical keys are moderate).

## Architecture

The app is one Next.js page with small API routes. Scanning is deterministic and runs on the server: a GitHub repository read, a DNS lookup, a TLS handshake, and HTTP header inspection all happen without any model. No user data or scan results are saved; results stay in the browser tab. There are no accounts, no database, and no cookies. Page views are counted with Vercel Web Analytics, which does not use cookies.

The website check runs DNS, TLS, and header inspection concurrently. TLS evidence comes from a fresh connection to the host, and the certificate signature algorithm is parsed from the DER certificate rather than guessed. Findings are backed by the observed value, and the report says what the check could not see.

The cryptographic key assessment code in `src/lib/keys/` is adapted from [matinzd/amiquantumready](https://github.com/matinzd/amiquantumready) under the MIT license. The loading state in `src/components/ai-loading-state.tsx` is from [kokonut-labs/kokonutui](https://github.com/kokonut-labs/kokonutui) under the MIT license.

## Limitations

A repository scan cannot see managed cloud services, proprietary SaaS, runtime configuration, or external TLS endpoints. Source detection matches one line at a time against known library calls (including Python, Java, .NET, Web Crypto, PHP, Ruby, Go and Rust forms), so a call split across lines, an algorithm name held in a variable, or an unlisted library can be missed. In particular, a Java `initialize(1024)` call, or a Python `key_size=1024` argument on its own line, is not flagged as a weak key size because the line does not name the algorithm. A clean result does not prove that no quantum-vulnerable cryptography is present. The website TLS check opens a connection from this server, so a CDN or load balancer may present a different certificate than the origin. The TLS client does not expose the negotiated key exchange group, so post-quantum key exchange is reported as not observed rather than confirmed or denied. DNSKEY records for the whole zone are shown, and some may be published temporarily during a key rollover. Findings are leads for a human reviewer, not a certification of safety or of compromise. Never paste private keys, passwords, or secrets into the tool.

The repository's own CI scan (`.github/workflows/crypto-scan.yml`) excludes `test/`, `scripts/`, `src/components/scan-workspace.tsx`, and `src/app/api/scan/route.ts`, to avoid flagging its own fixtures. Scanner engine and data files under `src/lib/` that name the algorithms they handle (the rules, key assessment, TLS and SSH probes, and the standards/support data) carry a `moveon-scan-ignore: <reason>` header in their first lines, and the scanner skips marked files; every other file under `src/lib/` is scanned. That CI gate uses `--fail-on moderate`, so high and moderate findings fail the scan.

## Standards and further reading

- [NIST Post-Quantum Cryptography](https://www.nist.gov/pqc)
- [NIST Migration to PQC Guidance](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/)
- [Cryptography Incident Review Group](https://cirg.org/)
- [CIRG statement 1: Initial Assessment of Anthropic's Findings on Lattice Cryptography](https://cirg.org/statements/1/) (November 30, 2026) — finds the reported quantum attack on module lattices far from compromising current ML-KEM and ML-DSA parameters, and recommends continuing the transition, choosing the highest security level available, using hybrids, and keeping systems crypto agile.

The page includes a dated, sourced support matrix in `src/lib/support.ts`. Update the `checked` date and source when a vendor fact changes, and remove claims that cannot be backed by a link.

Move On is independent and is not endorsed, certified, or partnered with CIRG or NIST.

## License

MIT. See [LICENSE](LICENSE).
