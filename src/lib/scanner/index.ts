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

const SUPPRESS_MARKER = /moveon-scan-ignore:\s*\S+/;

/**
 * A file opts out of scanning when one of its first 10 lines carries
 * `moveon-scan-ignore: <reason>`. The reason is required: detector
 * engines and crypto data files name the algorithms they handle, and
 * each opt-out must say why in the file itself. Exported for tests and
 * for `filesScanned` accounting in `buildProject`.
 */
export function isScanSuppressed(content: string): boolean {
  return content
    .split(/\r?\n/)
    .slice(0, 10)
    .some((line) => SUPPRESS_MARKER.test(line));
}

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

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function containsPackage(text: string, name: string): boolean {
  return new RegExp(`(?:^|[^a-z0-9_-])${escapeRegExp(name)}(?:$|[^a-z0-9_-])`, "i").test(text);
}

/**
 * Package names declared in a JSON manifest's dependency sections, or null
 * when the JSON cannot be parsed. Dependency findings in JSON manifests are
 * only reported for these declared names, so prose in fields such as
 * "description" can never trigger a rule (issue #7).
 */
function jsonDeclaredPackages(manifestPath: string, content: string): Set<string> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return new Set();
  const record = parsed as Record<string, unknown>;
  const sections = /composer\.json$/i.test(manifestPath)
    ? ["require", "require-dev"]
    : ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "bundledDependencies", "bundleDependencies"];
  const names = new Set<string>();
  for (const section of sections) {
    const value = record[section];
    if (Array.isArray(value)) {
      for (const entry of value) {
        if (typeof entry === "string") names.add(entry.toLowerCase());
      }
    } else if (value && typeof value === "object") {
      for (const key of Object.keys(value)) names.add(key.toLowerCase());
    }
  }
  return names;
}

function tokenDeclaresPackage(token: string, packages: string[]): boolean {
  const lower = token.toLowerCase();
  return packages.some((name) => {
    const pkg = name.toLowerCase();
    return lower === pkg || containsPackage(lower, pkg);
  });
}

function firstQuotedString(text: string): string | null {
  const match = text.match(/"([^"]*)"|'([^']*)'/);
  return match ? (match[1] ?? match[2] ?? "") : null;
}

/** Lines that are prose (XML <description> blocks, multi-line description strings). */
function proseLineFlags(lines: string[]): boolean[] {
  const flags = lines.map(() => false);
  let inXmlDescription = false;
  let multilineDelim = "";
  lines.forEach((line, index) => {
    if (inXmlDescription) {
      flags[index] = true;
      if (line.includes("</description>")) inXmlDescription = false;
      return;
    }
    if (multilineDelim) {
      flags[index] = true;
      if (line.includes(multilineDelim)) multilineDelim = "";
      return;
    }
    if (/<description\b[^>]*>/i.test(line) && !line.includes("</description>")) {
      flags[index] = true;
      inXmlDescription = true;
      return;
    }
    const match = line.match(/^\s*(?:description|summary)\s*=\s*("""|''')/);
    if (match && !line.slice(line.indexOf(match[1]) + match[1].length).includes(match[1])) {
      flags[index] = true;
      multilineDelim = match[1];
    }
  });
  return flags;
}

/**
 * True when a non-JSON manifest line declares a dependency: the package must
 * appear as an identifier (line-leading key/token, a `require`/`gem`/Gradle
 * declaration argument, an XML artifactId/groupId, or a quoted entry of a
 * `dependencies = [...]` list), never as prose in a description/metadata field.
 */
function lineDeclaresPackage(rawLine: string, packages: string[]): boolean {
  const line = rawLine.trim();
  if (!line || line.startsWith("#") || line.startsWith("//") || line.startsWith("<!--")) return false;
  // Metadata assignments / elements describe the project itself, not a dependency.
  if (/^(?:description|summary|title|homepage|readme|license|authors?|maintainers?)\b[^=<>]*[=:]/i.test(line)) return false;
  if (/^<(?:description|name|summary|title|url|licenses?)>/i.test(line)) return false;

  const xmlIds = [...line.matchAll(/<(?:artifactId|groupId)>\s*([^<]+?)\s*</gi)];
  if (xmlIds.length) return xmlIds.some((m) => tokenDeclaresPackage(m[1], packages));

  if (line.startsWith("[")) {
    const segments = line.replace(/^\[+|\]+$/g, "").split(".").map((part) => part.trim().toLowerCase());
    const depIndex = segments.findIndex((part) => part === "dependencies" || part.endsWith("-dependencies"));
    if (depIndex < 0) return false;
    return segments.slice(depIndex + 1).some((segment) => tokenDeclaresPackage(segment, packages));
  }

  const keyword = line.match(/^(require|gem|implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|classpath|kapt|annotationProcessor)\b/i);
  if (keyword) {
    const rest = line.slice(keyword[0].length).trim();
    const quoted = firstQuotedString(rest);
    const token = quoted ?? rest.split(/[\s("']/, 1)[0] ?? "";
    return tokenDeclaresPackage(token, packages);
  }

  if (/^["']?[\w.-]*dependencies["']?\s*[:=]/i.test(line) && line.includes("=")) {
    const quotedStrings = [...line.matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2] ?? "");
    if (quotedStrings.some((value) => tokenDeclaresPackage(value, packages))) return true;
  }

  const stripped = line.replace(/^[-*]\s+/, "").replace(/^["']/, "");
  const tokenMatch = stripped.match(/^([^\s"'<>=~!()\[\]{},;]+)/);
  if (!tokenMatch) return false;
  const token = tokenMatch[1];
  if (!tokenDeclaresPackage(token, packages)) return false;
  const rest = stripped.slice(token.length).trimStart();
  if (!rest) return true;
  // `pkg = ...`, `pkg>=1`, `pkg "1"`, `pkg v1.2`, `pkg,`, `pkg; marker` are
  // declarations; `pkg is a ...` / `pkg readiness ...` is prose.
  return /^[=<>~!["'({,;:]/.test(rest) || /^v?\d/.test(rest);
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
    if (SKIP_PATH.test(file.path) || isScanSuppressed(file.content)) continue;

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
      const lines = file.content.split(/\r?\n/);
      const isJsonManifest = /(?:package\.json|composer\.json)$/i.test(file.path);
      const declared = isJsonManifest ? jsonDeclaredPackages(file.path, file.content) : null;
      const prose = isJsonManifest ? null : proseLineFlags(lines);
      const toEvidence = (ruleId: string, indexes: number[]): Evidence[] =>
        indexes.slice(0, MAX_EVIDENCE).map((index) => ({
          file: file.path,
          line: index + 1,
          snippet: redact(lines[index]),
          ruleId,
        }));

      for (const rule of DEPENDENCY_RULES) {
        let indexes: number[] = [];
        if (isJsonManifest && declared) {
          // Declared keys only: description/keyword prose cannot match.
          const matched = rule.packages.filter((name) => declared.has(name.toLowerCase()));
          if (matched.length) {
            indexes = lines.flatMap((text, index) =>
              matched.some((name) => new RegExp(`["']${escapeRegExp(name)}["']\\s*:`, "i").test(text)) ? [index] : [],
            );
            if (!indexes.length) {
              indexes = lines.flatMap((text, index) =>
                matched.some((name) => containsPackage(text, name)) ? [index] : [],
              );
            }
          }
        } else if (isJsonManifest) {
          // Unparseable JSON: still require the package to be a key, not a value.
          indexes = lines.flatMap((text, index) =>
            rule.packages.some((name) => new RegExp(`["']${escapeRegExp(name)}["']\\s*:`, "i").test(text)) ? [index] : [],
          );
        } else {
          indexes = lines.flatMap((text, index) =>
            !prose?.[index] && lineDeclaresPackage(text, rule.packages) ? [index] : [],
          );
        }
        add(dependencyBase(rule), toEvidence(rule.id, indexes));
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
    filesScanned: input.files.filter((file) => !isScanSuppressed(file.content)).length,
    findings,
    summary: summarize(findings),
    limits: [...new Set([...repoLimits, ...LIMITATIONS])],
    context: input.context,
  };
}
