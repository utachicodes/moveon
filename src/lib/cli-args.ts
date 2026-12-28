export type FailOn = "high" | "moderate" | "none";

const VALID: readonly string[] = ["high", "moderate", "none"];

export class UsageError extends Error {}

/**
 * Parse --fail-on. Absent means "none". A missing, flag-like or unrecognised
 * value throws UsageError so a typo can never silently disable the gate.
 */
export function parseThreshold(args: string[]): FailOn {
  const i = args.indexOf("--fail-on");
  if (i < 0) return "none";
  const value = args[i + 1];
  if (value === undefined || value.startsWith("--")) {
    throw new UsageError("--fail-on requires a value: high, moderate or none.");
  }
  if (!VALID.includes(value)) {
    throw new UsageError(`Invalid --fail-on value "${value}": expected high, moderate or none.`);
  }
  return value as FailOn;
}
