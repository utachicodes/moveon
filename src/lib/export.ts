import { buildRoadmap } from "./roadmap";
import { readinessScore } from "./score";
import type { Finding, Project } from "./types";

const label = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);
const list = (items: string[]) => (items.length ? items.map((i) => `- ${i}`).join("\n") : "- None");

function findingBlock(f: Finding): string {
  const evidence = f.evidence
    .map((e) => `  - ${e.file || "inventory"}${e.line ? `:${e.line}` : ""} \`${e.snippet}\``)
    .join("\n");
  return [
    `### ${f.title}`,
    "",
    `- Algorithm: ${f.algorithm}`,
    `- Category: ${f.category}`,
    `- Severity: ${label(f.severity)}`,
    `- Usage: ${label(f.usage)}`,
    `- Confidence: ${label(f.confidence)}`,
    `- Exposure: ${label(f.exposure)}`,
    `- Migration complexity: ${label(f.complexity)}`,
    `- Evidence rule: \`${f.ruleId}\``,
    "",
    f.detail,
    "",
    `**Recommended replacement:** ${f.replacement}`,
    "",
    `**Next action:** ${f.recommendation}`,
    "",
    "Evidence (redacted):",
    evidence,
    "",
    `References: ${f.references.join(", ")}`,
  ].join("\n");
}

export function toMarkdown(project: Project): string {
  const roadmap = buildRoadmap(project);
  const score = readinessScore(project);
  const bySeverity = (s: Finding["severity"]) => project.findings.filter((f) => f.severity === s).length;
  return [
    `# Technical assessment: ${project.name}`,
    "",
    `Generated: ${project.createdAt}`,
    `Source: ${project.source.kind} (${project.source.ref})`,
    `Files scanned: ${project.filesScanned}`,
    "",
    "## Executive summary",
    "",
    `Move On found ${project.summary.total} cryptographic ${project.summary.total === 1 ? "dependency" : "dependencies"}: ${bySeverity("high")} high severity, ${bySeverity("moderate")} moderate, ${bySeverity("info")} informational, and ${bySeverity("positive")} positive post-quantum observations. ${project.summary.confirmed} findings are confirmed in source or configuration, and ${project.summary.suspected} are suspected dependencies that need human verification. ${project.summary.internetFacing} findings are on paths that look internet facing.`,
    "",
    `Readiness score: ${score.score}/100 (${score.label}).`,
    ...score.inputs.map((line) => `- ${line}`),
    `Formula: ${score.formula}. The score is a prioritization aid, not a certification.`,
    "",
    "Nothing in this report means a system is broken today. Quantum-vulnerable means a sufficiently large future quantum computer could break the scheme. No system is declared quantum-safe by this tool.",
    "",
    "## Identified dependencies",
    "",
    project.findings.length
      ? project.findings.map((f) => `- [${label(f.severity)}] ${f.title} (${f.algorithm}, ${label(f.usage)}), ${f.evidence.length} evidence item(s)`).join("\n")
      : "No cryptographic dependencies were detected in the scanned material.",
    "",
    "## Findings in detail",
    "",
    project.findings.map(findingBlock).join("\n\n") || "No findings to report.",
    "",
    "## Risk and confidence assessment",
    "",
    "Severity reflects classical deprecation and future quantum exposure. Confidence reflects how strongly the pattern was detected, not whether the code path runs. Confirmed means the pattern appears in source or configuration. Suspected means a dependency exists without proof of active use.",
    "",
    "## Migration roadmap",
    "",
    ...roadmap.flatMap((step) => [
      `### ${step.phase}: ${step.title}`,
      "",
      step.why,
      "",
      "Actions:",
      list(step.actions),
      "",
      "Verification:",
      list(step.verification),
      "",
    ]),
    "## Testing and verification strategy",
    "",
    list(roadmap.flatMap((s) => s.verification)),
    "",
    "## Remaining uncertainties",
    "",
    list(project.limits),
    "",
    "## References",
    "",
    list([...new Set(project.findings.flatMap((f) => f.references).concat(roadmap.flatMap((s) => s.references)))]),
    "",
  ].join("\n");
}
