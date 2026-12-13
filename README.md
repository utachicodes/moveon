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
- Inspects a website in one pass: DNSSEC keys, a real TLS handshake (protocol, cipher, certificate chain, signature algorithm, key size, validity), and HTTP security headers.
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
npm install
npm run dev
```

Open http://localhost:3000. No API keys are required.

```bash
npm test        # unit tests
npm run check   # type check
npm run build   # production build
```

## Optional configuration

Copy `.env.example` to `.env.local` and set any of these:

| Variable | Purpose |
| --- | --- |
| `GITHUB_TOKEN` | Raises GitHub API limits for repository and public key checks. |

## CLI and CI

The same deterministic scanner runs without the website. `npm run scan -- --help` (or `help`, or no arguments) prints the usage below and exits 0; there is no per-subcommand `--help`/`-h` (`-h` prints the usage and exits 1):

```bash
npm run scan -- local [path] [--json] [--exclude path] [--fail-on high|moderate|none]
npm run scan -- website <domain> [--json] [--fail-on high|moderate|none]
npm run scan -- ssh <host> [--json] [--fail-on high|moderate|none]
npm run scan -- sbom <file.json> [--json] [--fail-on high|moderate|none]
npm run scan -- compare <old.json> <new.json>
npm run scan -- gate <report.json> --fail-on high|moderate|none
```

Examples:

```bash
npm run --silent scan -- local . --json > report.json
npm run scan -- website example.com --fail-on high
npm run scan -- ssh ssh.example.com
npm run scan -- sbom bom.json
npm run scan -- compare old-report.json report.json
npm run scan -- gate report.json --fail-on high
```

- `local` takes an optional path that defaults to `.`. `--exclude path` is `local`-only and may be repeated; the CI scan uses it for `src/lib/`, `test/`, `scripts/`, and two source files (see Limitations).
- `--json` is supported by `local`, `website`, `ssh`, and `sbom` (Markdown is the default); `compare` always prints JSON and takes neither `--json` nor `--fail-on`. When redirecting output to a file, use `npm run --silent scan -- ...` — or `npx tsx scripts/scan-cli.ts ...`, as CI does — because without `--silent` npm prints a banner to stdout that corrupts `report.json`, and `gate`/`compare` then fail to parse it.
- `--fail-on high|moderate|none` (default `none`) is supported by `local`, `website`, `ssh`, `sbom`, and `gate`. `gate` exits 1 when a finding is at or above the chosen threshold and 0 otherwise, so `.github/workflows/crypto-scan.yml` can fail a pull request on a new finding at that severity; the scan commands apply the same gate after printing their report. Unknown commands, missing arguments, and unreadable or invalid JSON files also exit 1. No API key or account is needed for local scans.

## Architecture

The app is one Next.js page with small API routes. Scanning is deterministic and runs on the server: a GitHub repository read, a DNS lookup, a TLS handshake, and HTTP header inspection all happen without any model. No user data or scan results are saved; results stay in the browser tab. There are no accounts, no database, and no cookies. Page views are counted with Vercel Web Analytics, which does not use cookies.

The website check runs DNS, TLS, and header inspection concurrently. TLS evidence comes from a fresh connection to the host, and the certificate signature algorithm is parsed from the DER certificate rather than guessed. Findings are backed by the observed value, and the report says what the check could not see.

The cryptographic key assessment code in `src/lib/keys/` is adapted from [matinzd/amiquantumready](https://github.com/matinzd/amiquantumready) under the MIT license. The loading state in `src/components/ai-loading-state.tsx` is from [kokonut-labs/kokonutui](https://github.com/kokonut-labs/kokonutui) under the MIT license.

## Limitations

A repository scan cannot see managed cloud services, proprietary SaaS, runtime configuration, or external TLS endpoints. The website TLS check opens a connection from this server, so a CDN or load balancer may present a different certificate than the origin. The TLS client does not expose the negotiated key exchange group, so post-quantum key exchange is reported as not observed rather than confirmed or denied. DNSKEY records for the whole zone are shown, and some may be published temporarily during a key rollover. Findings are leads for a human reviewer, not a certification of safety or of compromise. Never paste private keys, passwords, or secrets into the tool.

The repository's own CI scan (`.github/workflows/crypto-scan.yml`) excludes `src/lib/` (which holds the detection rules themselves), `test/`, `scripts/`, `src/components/scan-workspace.tsx`, and `src/app/api/scan/route.ts`, to avoid flagging its own fixtures and engines — so the scanner's engine code is not self-scanned. That CI gate uses `--fail-on moderate`, so high and moderate findings fail the scan.

## Standards and further reading

- [NIST Post-Quantum Cryptography](https://www.nist.gov/pqc)
- [NIST Migration to PQC Guidance](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/)
- [Cryptography Incident Review Group](https://cirg.org/)
- [CIRG statement 1: Initial Assessment of Anthropic's Findings on Lattice Cryptography](https://cirg.org/statements/1/) (November 30, 2026) — finds the reported quantum attack on module lattices far from compromising current ML-KEM and ML-DSA parameters, and recommends continuing the transition, choosing the highest security level available, using hybrids, and keeping systems crypto agile.

The page includes a dated, sourced support matrix in `src/lib/support.ts`. Update the `checked` date and source when a vendor fact changes, and remove claims that cannot be backed by a link.

Move On is independent and is not endorsed, certified, or partnered with CIRG or NIST.

## License

MIT. See [LICENSE](LICENSE).
