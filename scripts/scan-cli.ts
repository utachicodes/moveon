#!/usr/bin/env node
// Move On deterministic scanner CLI. No AI, no accounts, no uploads.

import { readFile } from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { compareProjects } from "../src/lib/compare";
import { toMarkdown } from "../src/lib/export";
import { DEFAULT_MAX_FILES, walk } from "../src/lib/local-walk";
import { checkSbom } from "../src/lib/sbom";
import { buildProject } from "../src/lib/scanner";
import { DEFAULT_CONTEXT } from "../src/lib/score";
import { assessSshServer, inspectSshServer } from "../src/lib/ssh-server";
import { summarize } from "../src/lib/scanner";
import type { Finding, Project, ScanFile, Severity } from "../src/lib/types";
import { checkWebsite } from "../src/lib/website";

function usage(): void {
  console.log(`Move On scanner

Usage:
  bun run scan -- local [path] [--json] [--exclude path] [--max-files n] [--fail-on high|moderate|none]
  bun run scan -- website <domain> [--json] [--fail-on high|moderate|none]
  bun run scan -- ssh <host> [--json] [--fail-on high|moderate|none]
  bun run scan -- sbom <file.json> [--json] [--fail-on high|moderate|none]
  bun run scan -- compare <old.json> <new.json>
  bun run scan -- gate <report.json> --fail-on high|moderate|none

The gateway commands read local files and public endpoints only. Nothing is stored.`);
}

function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function has(args: string[], flag: string): boolean {
  return args.includes(flag);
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
  const threshold = (option(args, "--fail-on") || "none") as Severity | "none";
  const maxFilesArg = option(args, "--max-files");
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
    const maxFiles = maxFilesArg === undefined ? DEFAULT_MAX_FILES : Number(maxFilesArg);
    if (!Number.isInteger(maxFiles) || maxFiles < 1) throw new Error("--max-files must be a positive integer");
    const walked = await walk(path.resolve(target), excludes, maxFiles);
    project = buildProject({ kind: "upload", name: `CLI scan: ${target}`, files: walked.files, inventory: [], stack: [], context: DEFAULT_CONTEXT }, randomUUID());
    project.limits = [...walked.limits, ...project.limits];
    for (const limit of walked.limits) console.error(`Warning: ${limit}`);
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
