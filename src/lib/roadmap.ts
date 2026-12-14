// moveon-scan-ignore: roadmap data names algorithms
import type { Finding, Project } from "./types";

export interface RoadmapStep {
  id: string;
  phase: string;
  priority: "now" | "next" | "later" | "ongoing";
  title: string;
  why: string;
  findingIds: string[];
  actions: string[];
  verification: string[];
  references: string[];
}

const unique = (values: string[]) => [...new Set(values)];
const ids = (findings: Finding[]) => findings.map((f) => f.id);

export function buildRoadmap(project: Project): RoadmapStep[] {
  const steps: RoadmapStep[] = [];
  const high = project.findings.filter((f) => f.severity === "high");
  const moderate = project.findings.filter((f) => f.severity === "moderate");
  const confirmed = project.findings.filter((f) => f.usage === "confirmed");
  const suspected = project.findings.filter((f) => f.usage === "suspected");

  if (high.length) {
    steps.push({
      id: "fix-deprecated",
      phase: "1. Fix problems that exist today",
      priority: "now",
      title: "Replace deprecated algorithms and exposed key material",
      why: "These findings are weak or deprecated against classical attacks, so they should not wait for a quantum computer.",
      findingIds: ids(high),
      actions: unique([
        ...high.map((f) => f.recommendation),
        "Confirm each finding with the system owner before changing production configuration.",
      ]),
      verification: [
        "Re-run the scan and confirm the high severity findings are gone.",
        "Check deployed TLS and SSH configuration, not only the repository.",
        "If key material was exposed, confirm rotation in the credential store.",
      ],
      references: ["https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/"],
    });
  }

  if (project.findings.length) {
    steps.push({
      id: "crypto-agility",
      phase: "2. Make the system crypto agile",
      priority: "next",
      title: "Put algorithm choices behind a small interface",
      why: "Migration is much cheaper when the algorithm is a configuration decision instead of code scattered across the application.",
      findingIds: ids([...confirmed, ...suspected]),
      actions: [
        "List every place that names an algorithm, key size, JWT alg, TLS policy, or certificate type.",
        "Introduce a single abstraction for signing and for key establishment. Keep these two roles separate.",
        "Record client and partner interoperability requirements. Some clients will verify only legacy algorithms for years.",
        "Confirm the suspected dependencies by tracing actual call sites before assigning implementation work.",
        "Choose the NIST replacement for each confirmed use: ML-DSA for signatures, ML-KEM for key establishment.",
        "Follow CIRG's advice to keep a hybrid path and a way to replace a scheme quickly if the need arises.",
      ],
      verification: [
        "A new algorithm can be selected in one place and exercised by an automated test.",
        "Documented interoperability constraints cover every external client.",
      ],
      references: [
        "https://www.nist.gov/pqc",
        "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
        "https://cirg.org/statements/1/",
      ],
    });
  }

  if (moderate.length) {
    steps.push({
      id: "pilot",
      phase: "3. Pilot the post-quantum replacements",
      priority: "later",
      title: "Pilot ML-DSA and ML-KEM with dual support",
      why: "These algorithms are quantum-resistant but need careful validation, and peers may not support them yet.",
      findingIds: ids(moderate),
      actions: unique([
        ...moderate.map((f) => `Pilot ${f.replacement} for: ${f.title.toLowerCase()}.`),
        "Use a hybrid key exchange where possible, for example X25519 together with ML-KEM.",
        "During rollout, verify both legacy and new signatures so old tokens and messages keep working.",
        "Plan a key and certificate rotation window with owners of dependent systems.",
      ]),
      verification: [
        "Interoperability tests pass with representative legacy and updated clients.",
        "Hybrid handshakes negotiate the expected post-quantum key share.",
        "Key rotation is repeatable and documented.",
      ],
      references: ["https://www.nist.gov/pqc"],
    });
  }

  steps.push({
    id: "track",
    phase: "4. Keep the inventory current",
    priority: "ongoing",
    title: "Track verified cryptanalysis and re-scan",
    why: "A one-time scan becomes stale as dependencies and configuration change, and verified cryptanalysis can change the guidance.",
    findingIds: [],
    actions: [
      "Re-scan after dependency upgrades, TLS changes, and new services.",
      "Add external endpoints, managed cloud services, and SaaS dependencies to the inventory manually.",
      "Follow verified incident information from the Cryptography Incident Review Group, including its November 2026 statement on lattice cryptography.",
      "Use the highest security level each application supports, and keep a path to replace a scheme if the need arises.",
      "Have a cryptographer or security reviewer approve production changes.",
    ],
    verification: ["The inventory has a named owner and a review date."],
    references: ["https://cirg.org/", "https://cirg.org/statements/1/"],
  });

  return steps;
}
