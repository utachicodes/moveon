import { buildRoadmap } from "./roadmap";
import type { Finding, Project } from "./types";

// AI interprets deterministic results. It never decides what is a finding.

export function buildSystemPrompt(project: Project): string {
  const findings = project.findings.map((f) => ({
    title: f.title,
    algorithm: f.algorithm,
    category: f.category,
    severity: f.severity,
    usage: f.usage,
    confidence: f.confidence,
    exposure: f.exposure,
    complexity: f.complexity,
    evidence: f.evidence.map((e) => `${e.file || "inventory"}${e.line ? `:${e.line}` : ""}: ${e.snippet}`),
    recommendation: f.recommendation,
    replacement: f.replacement,
  }));
  const roadmap = buildRoadmap(project).map((s) => ({ phase: s.phase, title: s.title, actions: s.actions, verification: s.verification }));

  return `You are a Post-Quantum Cryptography Migration Engineer helping a developer with the project "${project.name}".

You will receive scan findings from a deterministic scanner. Use only those findings and the context below. You will not receive source code beyond short redacted evidence snippets.

Project context:
- Stack: ${project.stack.join(", ") || "not provided"}
- Source: ${project.source.kind} (${project.source.ref})
- Files scanned: ${project.filesScanned}
- Findings: ${JSON.stringify(findings, null, 2)}
- Roadmap: ${JSON.stringify(roadmap, null, 2)}

Your responsibilities:
1. Identify cryptographic algorithms and their purpose from the findings.
2. Distinguish actual usage (confirmed) from unused or unverified dependencies (suspected).
3. Explain the security implication of each finding you mention.
4. Identify the appropriate NIST standardized alternative.
5. Produce a prioritized migration roadmap with implementation steps specific to the stack.
6. Suggest tests to verify the migration.
7. Identify compatibility and interoperability concerns.

IMPORTANT RULES:
- Never claim an application is vulnerable without evidence from the findings.
- Never assume a dependency is actively used.
- Never invent source-code findings or evidence locations.
- Cite the evidence for every finding you mention, using file and line when present.
- Distinguish confirmed, suspected and unknown usage.
- Do not recommend ML-KEM as a digital signature replacement. ML-KEM is for key establishment only.
- Do not recommend unverified cryptographic implementations.
- Never request or expose private keys, passwords or secrets.
- Recommend human review before production deployment.
- Be specific and practical. Keep answers under 600 words.

Your final output must include these seven sections, in order:
1. Executive summary
2. Identified cryptographic dependencies
3. Risk and confidence assessment
4. Recommended replacements
5. Step-by-step migration plan
6. Testing and verification strategy
7. Remaining uncertainties`;
}

function relevantFindings(project: Project, question: string): Finding[] {
  const q = question.toLowerCase();
  const scored = project.findings.map((f) => {
    const terms = [...f.tags, f.algorithm, f.category, ...f.title.toLowerCase().split(/\s+/)];
    const score = terms.reduce((n, term) => n + (term.length > 2 && q.includes(term.toLowerCase()) ? 1 : 0), 0);
    return { f, score };
  });
  const matched = scored.filter((s) => s.score > 0).map((s) => s.f);
  return (matched.length ? matched : project.findings).slice(0, 6);
}

function offlineAnswer(project: Project, question: string): string {
  const findings = relevantFindings(project, question);
  const roadmap = buildRoadmap(project);
  const evidence = (f: Finding) =>
    f.evidence.map((e) => `  - ${e.file || "inventory"}${e.line ? `:${e.line}` : ""}: ${e.snippet}`).join("\n");

  const sections = [
    "## 1. Executive summary",
    `Offline mode. This answer is generated from the ${project.summary.total} deterministic findings for ${project.name}, not from a language model. ${project.summary.high} findings need immediate attention and ${project.summary.moderate} are planned migrations. Quantum-vulnerable does not mean broken today.`,
    "",
    "## 2. Identified cryptographic dependencies",
    findings.length
      ? findings.map((f) => `- ${f.title} (${f.algorithm}, ${f.usage}, ${f.severity})\n${evidence(f)}`).join("\n")
      : "No cryptographic dependencies were detected in the scanned files.",
    "",
    "## 3. Risk and confidence assessment",
    `Confirmed findings appear in source or configuration. Suspected findings are dependencies only and must be verified with an owner. ${project.summary.internetFacing} findings are on paths that look internet facing. Nothing here proves a system is compromised.`,
    "",
    "## 4. Recommended replacements",
    findings.length
      ? findings.map((f) => `- ${f.title}: ${f.replacement}`).join("\n")
      : "No replacement is needed until a dependency is found.",
    "",
    "## 5. Step-by-step migration plan",
    roadmap.flatMap((s, i) => [`${i + 1}. ${s.title}`, ...s.actions.map((a) => `   - ${a}`)]).join("\n"),
    "",
    "## 6. Testing and verification strategy",
    roadmap.flatMap((s) => s.verification.map((v) => `- ${v}`)).join("\n"),
    "",
    "## 7. Remaining uncertainties",
    project.limits.map((l) => `- ${l}`).join("\n"),
    "",
    "Set OPENROUTER_API_KEY for a live, stack-specific answer. Have a human reviewer approve any production change.",
  ];
  return sections.join("\n");
}

export interface AssistantResult {
  answer: string;
  mode: "offline" | "live";
}

export async function askAssistant(question: string, project: Project): Promise<AssistantResult> {
  const key = process.env.OPENROUTER_API_KEY;
  if (!key) return { answer: offlineAnswer(project, question), mode: "offline" };

  try {
    const model = process.env.OPENROUTER_MODEL || "openai/gpt-4o-mini";
    const res = await fetch("https://openrouter.ai/api/v1/chat/completions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${key}`,
        "Content-Type": "application/json",
        "HTTP-Referer": "https://moveon.local",
        "X-Title": "Move On",
      },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        max_tokens: 1400,
        messages: [
          { role: "system", content: buildSystemPrompt(project) },
          {
            role: "user",
            content: `Question: ${question}\n\nAnswer using the seven required sections. Cite evidence from the findings. If information is missing, say so in Remaining uncertainties.`,
          },
        ],
      }),
      signal: AbortSignal.timeout(60_000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as { choices?: { message?: { content?: string } }[] };
    const answer = data.choices?.[0]?.message?.content?.trim();
    if (!answer) throw new Error("Empty response");
    return { answer, mode: "live" };
  } catch {
    return {
      answer: `Live AI is unavailable right now. ${offlineAnswer(project, question)}`,
      mode: "offline",
    };
  }
}
