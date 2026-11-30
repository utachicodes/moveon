import { buildRoadmap } from "./roadmap";
import type { Project } from "./types";

// A handoff prompt for a coding agent. It is grounded in deterministic scan
// results and is safe to paste into another tool because evidence is redacted.

function evidenceList(project: Project): string {
  return project.findings
    .map((f) => {
      const evidence = f.evidence
        .map((e) => `  - ${e.file || "inventory"}${e.line ? `:${e.line}` : ""}: ${e.snippet}`)
        .join("\n");
      return [
        `- ${f.title} (${f.algorithm}, ${f.severity}, ${f.usage}, ${f.confidence} confidence)`,
        `  Replacement: ${f.replacement}`,
        `  Action: ${f.recommendation}`,
        evidence,
      ].join("\n");
    })
    .join("\n");
}

export function buildAgentPrompt(project: Project): string {
  const roadmap = buildRoadmap(project)
    .map((s) => `- ${s.title}: ${s.actions.join("; ")}`)
    .join("\n");

  return `You are a senior software engineer performing a post-quantum cryptography migration on "${project.name}".

Stack: ${project.stack.join(", ") || "not provided"}
Source: ${project.source.kind} (${project.source.ref})
Files scanned: ${project.filesScanned}

Deterministic scan findings:
${evidenceList(project) || "No cryptographic dependencies were detected."}

Migration roadmap:
${roadmap}

Your job is to implement the migration, not just describe it.

Work in this order:
1. Restate the confirmed findings you will change and name the files you expect to touch. For suspected findings, verify the real call site before editing.
2. Put algorithm choices behind one abstraction for signing and a separate one for key establishment so future changes stay small.
3. Apply the NIST replacement for each confirmed finding. For signatures use ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) when stateless signing is required. For key establishment use ML-KEM (FIPS 203), preferably as a hybrid with X25519.
4. Keep interoperability during rollout. Verify both legacy and new signatures where external clients still depend on old tokens or messages.
5. Add or update tests that exercise the new algorithm, the legacy path during transition, and key rotation.
6. Run the project's test suite and report what passed and what did not.
7. Return a short summary of changes, tests, and anything you could not verify.

Rules:
- Never use ML-KEM as a digital signature replacement.
- Do not request, print, or store private keys, passwords, tokens, or other secrets.
- Do not change a dependency just because it appears in a manifest.
- Do not claim a system is quantum-safe or broken.
- If evidence is missing, list it under Remaining uncertainties instead of guessing.
- Require human review before any production deployment.

Scope limits:
${project.limits.map((l) => `- ${l}`).join("\n")}
`;
}

export function agentPromptSystem(project: Project): string {
  return `You write handoff prompts for coding agents. Produce a single, ready-to-paste prompt that tells another AI model how to implement a post-quantum cryptography migration. The prompt must be grounded only in the findings below.

Project: ${project.name}
Stack: ${project.stack.join(", ") || "not provided"}
Findings: ${JSON.stringify(project.findings.map((f) => ({
    title: f.title,
    algorithm: f.algorithm,
    severity: f.severity,
    usage: f.usage,
    confidence: f.confidence,
    evidence: f.evidence.map((e) => `${e.file || "inventory"}${e.line ? `:${e.line}` : ""}: ${e.snippet}`),
    replacement: f.replacement,
    action: f.recommendation,
  })), null, 2)}
Roadmap: ${JSON.stringify(buildRoadmap(project).map((s) => ({ title: s.title, actions: s.actions, verification: s.verification })), null, 2)}

The prompt you write must:
- Tell the agent to implement changes, not only explain them.
- Use ML-DSA for signatures and ML-KEM for key establishment, never ML-KEM for signatures.
- Keep suspected dependencies unverified until their call sites are confirmed.
- Include tests, interoperability checks, and a final summary.
- Never ask for or expose private keys, passwords, or secrets.
- Require human review before production.
- List remaining uncertainties from the scope limits.

Output only the prompt text. No preamble, no commentary, no markdown fence.`;
}
