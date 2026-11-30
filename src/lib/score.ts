import type { Project, ScanContext } from "./types";

export interface ReadinessScore {
  score: number;
  label: string;
  inputs: string[];
  formula: string;
}

// Published formula so the number is never a black box.
export function readinessScore(project: Project, context: ScanContext = project.context): ReadinessScore {
  const s = project.summary;
  const base = 100 - s.high * 12 - s.moderate * 5 + s.positive * 4;
  const retention = { short: 1, long: 1.15, permanent: 1.3 }[context.retention];
  const sensitivity = { public: 0.8, internal: 1, confidential: 1.2 }[context.sensitivity];
  const exposure = context.publicFacing ? 1.1 : 1;
  const raw = base / (retention * sensitivity * exposure);
  const score = Math.max(0, Math.min(100, Math.round(raw)));
  const label = score >= 80 ? "low concern" : score >= 50 ? "needs planning" : "needs work";

  return {
    score,
    label,
    inputs: [
      `Base: 100 - ${s.high} high x 12 - ${s.moderate} moderate x 5 + ${s.positive} adopted x 4 = ${base}`,
      `Retention ${context.retention} factor ${retention}`,
      `Sensitivity ${context.sensitivity} factor ${sensitivity}`,
      `Public facing factor ${exposure}`,
    ],
    formula: "(100 - high*12 - moderate*5 + adopted*4) / (retention * sensitivity * publicFacing), clamped to 0-100",
  };
}

export const DEFAULT_CONTEXT: ScanContext = {
  sensitivity: "internal",
  retention: "long",
  publicFacing: true,
};
