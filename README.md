# Move On

[![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextjs&logoColor=white)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Vitest](https://img.shields.io/badge/Tests-Vitest-6E9F18?logo=vitest&logoColor=white)](https://vitest.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Connect your software. Discover your cryptographic risks. Get a migration plan you can actually implement.

Move On is a single-page developer tool for post-quantum cryptography readiness. It finds where software depends on quantum-vulnerable cryptography, classifies each finding with evidence and confidence, builds a prioritized migration roadmap, and explains the next step with an AI assistant grounded in the scan results.

## What it does

- Scans a public GitHub repository, checks a website's public DNSSEC and HTTPS headers, or accepts uploaded source files and a pasted inventory.
- Detects RSA, ECC, ECDH, ECDSA, Ed25519, DSA, JWT signing algorithms, TLS configuration, and crypto libraries.
- Separates confirmed usage from suspected dependencies, and never calls a finding "broken".
- Scores findings by severity, exposure, migration complexity, and confidence.
- Produces a NIST-aligned migration roadmap with tests and verification steps.
- Explains findings in an AI assistant that cites the evidence for every answer.
- Generates a ready-to-paste handoff prompt that tells a coding model how to implement the fixes.
- Checks public SSH keys on GitHub and GitLab accounts using reusable code from Am I Quantum Ready.
- Exports a technical assessment as Markdown or JSON.

## Quick start

```bash
npm install
npm run dev
```

Open http://localhost:3000. No API keys are required. Without `OPENROUTER_API_KEY` the assistant runs in an offline, deterministic mode and says so explicitly.

```bash
npm test        # unit tests
npm run check   # type check
npm run build   # production build
```

## Optional configuration

Copy `.env.example` to `.env.local` and set any of these:

| Variable | Purpose |
| --- | --- |
| `OPENROUTER_API_KEY` | Enables live AI answers through OpenRouter. |
| `OPENROUTER_MODEL` | Model id, default `openai/gpt-4o-mini`. |
| `GITHUB_TOKEN` | Raises GitHub API limits for repository and public key checks. |

## Architecture

The app is one Next.js page with small API routes. Scanning is deterministic and runs on the server, but no user data or scan results are saved. Results stay in the browser tab, and the assistant receives them with each question. No accounts, no database, no cookies. Page views are counted with Vercel Web Analytics, which does not use cookies. AI only interprets findings and never decides what is a vulnerability.

The cryptographic key assessment code in `src/lib/keys.ts` is adapted from [matinzd/amiquantumready](https://github.com/matinzd/amiquantumready) under the MIT license. The AI loading state in `src/components/ai-loading-state.tsx` is from [kokonut-labs/kokonutui](https://github.com/kokonut-labs/kokonutui) under the MIT license.

## Limitations

A repository scan cannot see managed cloud services, proprietary SaaS, runtime configuration, or external TLS endpoints. The website check reads public DNS records and HTTP headers only; it cannot see the negotiated TLS key exchange. These need separate verification, and Move On says so in every report. Findings are leads for a human reviewer, not a certification of safety or of compromise. Never paste private keys, passwords, or secrets into the tool.

## Standards and further reading

- [NIST Post-Quantum Cryptography](https://www.nist.gov/pqc)
- [NIST Migration to PQC Guidance](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/)
- [Cryptography Incident Review Group](https://cirg.org/)

Move On is independent and is not endorsed, certified, or partnered with CIRG or NIST.

## License

MIT. See [LICENSE](LICENSE).
