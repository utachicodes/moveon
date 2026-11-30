import { redact } from "../redact";
import { LIMITATIONS } from "../standards";
import type {
  Evidence,
  Exposure,
  Finding,
  Project,
  ProjectSummary,
  ScanInput,
  Severity,
} from "../types";
import {
  DEPENDENCY_RULES,
  SOURCE_RULES,
  referencesFor,
  replacementFor,
  type DependencyRule,
  type SourceRule,
} from "./rules";

const MAX_EVIDENCE = 4;
const MANIFEST = /(?:^|\/)(?:package\.json|requirements[^\/]*\.txt|pyproject\.toml|Pipfile|go\.mod|pom\.xml|build\.gradle(?:\.kts)?|Cargo\.toml|Gemfile|composer\.json)$/i;
const SKIP_PATH = /(?:^|\/)(?:node_modules|\.git|dist|build|vendor|coverage|\.next)(?:\/|$)/i;

function exposureForPath(path: string): Exposure {
  if (/(?:nginx|apache|tls|cert|ingress|gateway|server|api|deploy)/i.test(path)) return "internet";
  if (/(?:test|spec|example|demo|docs|fixture)/i.test(path)) return "local";
  return "unknown";
}

function matchingLines(content: string, pattern: RegExp): { line: number; text: string }[] {
  const re = new RegExp(pattern.source, pattern.flags.replace("g", ""));
  const out: { line: number; text: string }[] = [];
  content.split(/\r?\n/).forEach((text, i) => {
    if (out.length < MAX_EVIDENCE && re.test(text)) out.push({ line: i + 1, text });
  });
  return out;
}

function containsPackage(text: string, name: string): boolean {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?:^|[^a-z0-9_-])${escaped}(?:$|[^a-z0-9_-])`, "i").test(text);
}

interface FindingBase {
  ruleId: string;
  title: string;
  algorithm: Finding["algorithm"];
  category: Finding["category"];
  severity: Severity;
  confidence: Finding["confidence"];
  usage: Finding["usage"];
  exposure: Exposure;
  complexity: Finding["complexity"];
  detail: string;
  recommendation: string;
  tags: string[];
}

const toFinding = (base: FindingBase, evidence: Evidence[]): Finding => ({
  ...base,
  id: base.ruleId,
  replacement: replacementFor(base.algorithm),
  references: referencesFor(base.algorithm),
  evidence,
});

function sourceBase(rule: SourceRule, exposure: Exposure): FindingBase {
  return {
    ruleId: rule.id,
    title: rule.title,
    algorithm: rule.algorithm,
    category: rule.category,
    severity: rule.severity,
    confidence: rule.confidence,
    usage: rule.usage,
    exposure: rule.exposure ?? exposure,
    complexity: rule.complexity,
    detail: rule.detail,
    recommendation: rule.recommendation,
    tags: rule.tags,
  };
}

function dependencyBase(rule: DependencyRule): FindingBase {
  return {
    ruleId: rule.id,
    title: rule.title,
    algorithm: rule.algorithm,
    category: "dependency",
    severity: rule.severity,
    confidence: "high",
    usage: "suspected",
    exposure: "unknown",
    complexity: rule.complexity,
    detail: rule.detail,
    recommendation: rule.recommendation,
    tags: rule.tags,
  };
}

export function detectFindings(files: ScanInput["files"], inventory: ScanInput["inventory"]): Finding[] {
  const bases = new Map<string, FindingBase>();
  const evidence = new Map<string, Evidence[]>();
  const add = (base: FindingBase, items: Evidence[]) => {
    if (!items.length) return;
    bases.set(base.ruleId, base);
    const existing = evidence.get(base.ruleId) ?? [];
    evidence.set(base.ruleId, [...existing, ...items].slice(0, MAX_EVIDENCE));
  };

  for (const file of files) {
    if (SKIP_PATH.test(file.path)) continue;

    for (const rule of SOURCE_RULES) {
      if (rule.pathPattern && !rule.pathPattern.test(file.path)) continue;
      const items = matchingLines(file.content, rule.pattern).map(({ line, text }) => ({
        file: file.path,
        line,
        snippet: redact(text),
        ruleId: rule.id,
      }));
      add(sourceBase(rule, exposureForPath(file.path)), items);
    }

    if (MANIFEST.test(file.path)) {
      for (const rule of DEPENDENCY_RULES) {
        const items: Evidence[] = [];
        for (const [index, text] of file.content.split(/\r?\n/).entries()) {
          if (!rule.packages.some((name) => containsPackage(text, name))) continue;
          items.push({ file: file.path, line: index + 1, snippet: redact(text), ruleId: rule.id });
          if (items.length >= MAX_EVIDENCE) break;
        }
        add(dependencyBase(rule), items);
      }
    }
  }

  for (const item of inventory) {
    const slug = item.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "") || "entry";
    const ruleId = `inventory-${slug}`;
    const algorithm = item.algorithm ?? "Unknown";
    add(
      {
        ruleId,
        title: item.name,
        algorithm,
        category: "infrastructure",
        severity: algorithm === "Unknown" ? "info" : "moderate",
        confidence: "medium",
        usage: "confirmed",
        exposure: item.exposure,
        complexity: "medium",
        detail: item.detail?.trim() || "Self-reported dependency. Confirm the algorithm and configuration with the system owner.",
        recommendation: `Confirm the implementation and plan the move to ${replacementFor(algorithm)}.`,
        tags: ["inventory", "human-review"],
      },
      [{ file: "", line: null, snippet: redact(`${item.type}: ${item.name}`), ruleId }],
    );
  }

  const order: Record<Severity, number> = { high: 0, moderate: 1, info: 2, positive: 3 };
  return Array.from(bases.values())
    .map((base) => toFinding(base, evidence.get(base.ruleId) ?? []))
    .sort((a, b) => order[a.severity] - order[b.severity] || a.title.localeCompare(b.title));
}

export function summarize(findings: Finding[]): ProjectSummary {
  const count = (severity: Severity) => findings.filter((f) => f.severity === severity).length;
  const high = count("high");
  const moderate = count("moderate");
  const posture = high > 0 ? "needs-work" : moderate > 0 ? "in-progress" : "no-findings";
  return {
    total: findings.length,
    high,
    moderate,
    info: count("info"),
    positive: count("positive"),
    confirmed: findings.filter((f) => f.usage === "confirmed").length,
    suspected: findings.filter((f) => f.usage === "suspected").length,
    internetFacing: findings.filter((f) => f.exposure === "internet").length,
    posture,
  };
}

export function buildProject(input: ScanInput, id: string): Project {
  const findings = detectFindings(input.files, input.inventory);
  const repoLimits = input.kind === "github" ? input.limits : [];
  return {
    id,
    name: input.name,
    source: { kind: input.kind, ref: input.kind === "github" ? input.repo : input.name },
    stack: input.stack,
    createdAt: new Date().toISOString(),
    filesScanned: input.files.length,
    findings,
    summary: summarize(findings),
    limits: [...new Set([...repoLimits, ...LIMITATIONS])],
    context: input.context,
  };
}
