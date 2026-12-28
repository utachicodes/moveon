#!/usr/bin/env node
// Move On deterministic scanner CLI. No AI, no accounts, no uploads.

import { readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { UsageError, parseThreshold } from "../src/lib/cli-args";
import { compareProjects } from "../src/lib/compare";
import { isExcluded } from "../src/lib/exclude";
import { toMarkdown } from "../src/lib/export";
import { checkSbom } from "../src/lib/sbom";
import { buildProject } from "../src/lib/scanner";
import { DEFAULT_CONTEXT } from "../src/lib/score";
import { assessSshServer, inspectSshServer } from "../src/lib/ssh-server";
import { summarize } from "../src/lib/scanner";
import type { Finding, Project, ScanFile, Severity } from "../src/lib/types";
import { checkWebsite } from "../src/lib/website";

const ALLOWED = /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|cs|php|rs|json|ya?ml|toml|ini|conf|properties|gradle)$/i;
const SKIP = /(?:^|\/)(?:node_modules|\.git|\.next|dist|build|vendor|coverage|\.data)(?:\/|$)/i;
const MAX_FILES = 500;
const MAX_BYTES = 180_000;

function usage(): void {
  console.log(`Move On scanner

Usage:
  bun run scan -- local [path] [--json] [--exclude path] [--fail-on high|moderate|none]
  bun run scan -- website <domain> [--json] [--fail-on high|moderate|none]
  bun run scan -- ssh <host> [--json] [--fail-on high|moderate|none]
  bun run scan -- sbom <file.json> [--json] [--fail-on high|moderate|none]
  bun run scan -- compare <old.json> <new.json>
  bun run scan -- gate <report.json> --fail-on high|moderate|none

The gateway commands read local files and public endpoints only. Nothing is stored.`);
}

function has(args: string[], flag: string): boolean {
  return args.includes(flag);
}

async function walk(root: string, excludes: string[]): Promise<ScanFile[]> {
  const files: ScanFile[] = [];
  async function visit(dir: string): Promise<void> {
    if (files.length >= MAX_FILES) return;
    let entries: { name: string; isDirectory(): boolean; isFile(): boolean }[] = [];
    try {
      entries = await readdir(dir, { withFileTypes: true, encoding: "utf8" });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= MAX_FILES) return;
      const full = path.join(dir, entry.name);
      const relative = path.relative(root, full);
      if (SKIP.test(relative) || isExcluded(relative, excludes)) continue;
      if (entry.isDirectory()) {
        await visit(full);
      } else if (entry.isFile() && ALLOWED.test(entry.name)) {
        const info = await stat(full);
        if (info.size > MAX_BYTES) continue;
        files.push({ path: relative, content: (await readFile(full, "utf8")).slice(0, MAX_BYTES) });
      }
    }
  }
  await visit(root);
  return files;
}

function gate(project: Project, threshold: Severity | "none"): number {
  if (threshold === "none") {
    console.log("Gate passed: no threshold set.");
    return 0;
  }
  const rank: Record<Severity, number> = { high: 3, moderate: 2, info: 1, positive: 0 };
  const blocking = project.findings.filter((f) => rank[f.severity] >= rank[threshold]);
  if (blocking.length) {
    console.error(`Gate failed: ${blocking.length} finding(s) at or above ${threshold}.`);
    for (const finding of blocking.slice(0, 20)) {
      console.error(` - ${finding.severity}: ${finding.title}`);
    }
    return 1;
  }
  console.log(`Gate passed: no findings at or above ${threshold}.`);
  return 0;
}

function print(project: Project, json: boolean): void {
  process.stdout.write(json ? `${JSON.stringify(project, null, 2)}\n` : `${toMarkdown(project)}\n`);
}

function sshProject(host: string, facts: Awaited<ReturnType<typeof inspectSshServer>>): Project {
  const findings: Finding[] = assessSshServer(facts);
  return {
    id: randomUUID(),
    name: host,
    source: { kind: "website", ref: `ssh://${host}` },
    stack: [],
    createdAt: new Date().toISOString(),
    filesScanned: 0,
    findings,
    summary: summarize(findings),
    limits: ["This reads the public handshake only. No login is attempted."],
    context: DEFAULT_CONTEXT,
  };
}

async function main(): Promise<number> {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === "--help" || command === "help") {
    usage();
    return 0;
  }

  const json = has(args, "--json");
  let threshold: Severity | "none";
  try {
    threshold = parseThreshold(args);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    console.error(error.message);
    usage();
    return 2;
  }
  const excludes: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--exclude" && args[i + 1]) excludes.push(args[++i]);
  }

  if (command === "gate") {
    const file = args[0];
    if (!file) throw new Error("Usage: gate <report.json> --fail-on high");
    return gate(JSON.parse(await readFile(file, "utf8")) as Project, threshold);
  }

  if (command === "compare") {
    const [oldFile, newFile] = args;
    if (!oldFile || !newFile) throw new Error("Usage: compare <old.json> <new.json>");
    const previous = JSON.parse(await readFile(oldFile, "utf8")) as Project;
    const current = JSON.parse(await readFile(newFile, "utf8")) as Project;
    const result = compareProjects(previous, current);
    console.log(JSON.stringify({
      added: result.added.map((f) => f.title),
      fixed: result.fixed.map((f) => f.title),
      changed: result.changed.map((c) => ({ title: c.after.title, fields: c.fields })),
      unchanged: result.unchanged,
    }, null, 2));
    return 0;
  }

  let project: Project;
  if (command === "local") {
    const target = args[0] && !args[0].startsWith("--") ? args[0] : ".";
    const files = await walk(path.resolve(target), excludes);
    project = buildProject({ kind: "upload", name: `CLI scan: ${target}`, files, inventory: [], stack: [], context: DEFAULT_CONTEXT }, randomUUID());
  } else if (command === "website") {
    if (!args[0]) throw new Error("Usage: website <domain>");
    project = await checkWebsite(args[0], `Website: ${args[0]}`);
  } else if (command === "ssh") {
    if (!args[0]) throw new Error("Usage: ssh <host>");
    project = sshProject(args[0], await inspectSshServer(args[0]));
  } else if (command === "sbom") {
    if (!args[0]) throw new Error("Usage: sbom <file.json>");
    project = await checkSbom(await readFile(args[0], "utf8"), `SBOM: ${args[0]}`);
  } else {
    usage();
    return 1;
  }

  print(project, json);
  if (threshold === "none") return 0;
  return gate(project, threshold);
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
