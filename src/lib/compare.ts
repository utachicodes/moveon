import type { Finding, Project, Severity } from "./types";

export interface Comparison {
  added: Finding[];
  fixed: Finding[];
  changed: { before: Finding; after: Finding; fields: string[] }[];
  unchanged: number;
}

const key = (f: Finding) => `${f.ruleId}:${f.title.toLowerCase()}`;
const order: Record<Severity, number> = { high: 0, moderate: 1, info: 2, positive: 3 };

export function compareProjects(previous: Project, current: Project): Comparison {
  const before = new Map(previous.findings.map((f) => [key(f), f]));
  const after = new Map(current.findings.map((f) => [key(f), f]));

  const added: Finding[] = [];
  const changed: Comparison["changed"] = [];
  for (const [id, finding] of after) {
    const old = before.get(id);
    if (!old) {
      added.push(finding);
      continue;
    }
    const fields: string[] = [];
    if (old.severity !== finding.severity) fields.push(`severity ${old.severity} to ${finding.severity}`);
    if (old.usage !== finding.usage) fields.push(`usage ${old.usage} to ${finding.usage}`);
    if (old.evidence.length !== finding.evidence.length) fields.push(`evidence ${old.evidence.length} to ${finding.evidence.length}`);
    if (fields.length) changed.push({ before: old, after: finding, fields });
  }

  const fixed = [...before.entries()]
    .filter(([id]) => !after.has(id))
    .map(([, finding]) => finding);

  const stable = after.size - added.length - changed.length;
  const sort = (a: Finding, b: Finding) => order[a.severity] - order[b.severity];
  return {
    added: added.sort(sort),
    fixed: fixed.sort(sort),
    changed: changed.sort((a, b) => order[a.after.severity] - order[b.after.severity]),
    unchanged: Math.max(0, stable),
  };
}

export function parseProject(text: string): Project {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("That is not valid JSON. Paste an exported assessment.");
  }
  if (!value || typeof value !== "object") throw new Error("That JSON is not an assessment.");
  const project = value as Partial<Project>;
  if (!Array.isArray(project.findings) || !project.summary) throw new Error("That JSON is not a Move On assessment.");
  return project as Project;
}
