# Contributing to Move On

Thank you for contributing. This file explains how to set up the project, run the checks, and open a pull request.

## Setup

You need Node.js 22 (the version CI uses) and npm.

```bash
npm ci
npm run dev
```

Open http://localhost:3000. No API keys are required to run the app or the tests.

`npm ci` installs the exact versions locked in `package-lock.json`. Use `npm install` only when you intend to change dependencies, and commit the updated lockfile with your change.

Optional configuration: copy `.env.example` to `.env.local` and set values there. The only variable is `GITHUB_TOKEN`, which raises GitHub API limits for repository and public-key checks. Never commit `.env.local`.

## Verify commands

Run all three checks before opening a pull request. CI runs the same commands and gates merges on them.

```bash
npm run check   # type check (tsc --noEmit)
npm test        # unit tests (vitest run)
npm run build   # production build (next build)
```

These map to the scripts in `package.json`. `npm run test:watch` runs the tests in watch mode while you work. `npm start` serves a production build locally.

If you change dependencies, run `npm ci` from a clean state first, then the three checks above.

## Scanner CLI

The same deterministic scanner runs without the website. Example uses:

```bash
npm run scan -- local . --json > report.json
npm run scan -- website example.com --fail-on high
npm run scan -- ssh ssh.example.com
npm run scan -- sbom bom.json
npm run scan -- compare old-report.json report.json
npm run scan -- gate report.json --fail-on high
```

`npm run scan -- --help` prints the full usage.

`gate` exits non-zero when a finding meets the chosen threshold. The `crypto-scan` workflow uses it to fail a pull request on a new high-severity finding. No API key or account is needed for local scans. Nothing is stored.

## Branch and pull request flow

1. Branch from an up-to-date `main`:

   ```bash
   git checkout main
   git pull
   git checkout -b <type>/<short-name>
   ```

   Examples: `fix/ssh-timeout`, `docs/contributing-pack`, `feature/support-matrix`.

2. Keep one concern per branch and per pull request.
3. Run `npm run check`, `npm test`, and `npm run build` locally. Paste the results (or a link to the CI run) in the pull request description.
4. Open the pull request against `main`. Fill in the pull request template.
5. Wait for CI. The `test` job runs typecheck, unit tests, and build. The `scan` job runs the crypto scan and gates on high-severity findings. Both must be green (a Vercel deployment check blocked by the account is noted in the PR, not hidden).
6. Address review comments with new commits on the same branch. Do not force-push a branch under review without saying so in the PR.

## Code style

- TypeScript is strict (`"strict": true` in `tsconfig.json`). Do not work around the type checker with `any` casts or `@ts-ignore` unless the PR explains why.
- Target is ES2022. Modules use `esnext` with `bundler` resolution.
- Use the `@/*` path alias for imports from `src/` (configured in `tsconfig.json`).
- This is Next.js 16. APIs and conventions may differ from older versions. Read the guide in `node_modules/next/dist/docs/` before changing Next.js code (see `AGENTS.md`).
- Match the surrounding code. Prefer small, plain functions over new abstractions.
- There is no lint or formatter script in `package.json`. Do not introduce one casually; if a change needs it, discuss it in the PR first.
- Update docs when behavior changes. If a claim in the README or support matrix changes, update its source link and checked date.
- Deterministic scanner code must not call an AI model. Findings need evidence and confidence, and the report must say what a check could not see.

## Secrets and sensitive data

- Never commit secrets: tokens, passwords, private keys, or `.env.local`. Refer to `.env.example` variable names only.
- Never paste private keys, passwords, or secrets into the tool, an issue, or a pull request.
- When reporting a bug with a scan, scrub tokens and private material from the report first. Share the smallest file or excerpt that reproduces the issue.
- If you find a security issue, do not open a public issue with exploit details. Contact the maintainers privately through GitHub first.

## Tests

Tests live in `test/` and run with Vitest. Add or update tests with behavior changes, especially scanner and detection rules. A green test run is necessary but not sufficient: state in the PR what you tried to break (edge cases, malformed input, failure modes) and what happened.

## Code of conduct

Participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md). Report violations to the repository maintainers.

## License

Contributions are licensed under the MIT license. See [LICENSE](LICENSE).
