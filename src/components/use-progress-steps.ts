"use client";

import { useCallback, useRef, useState } from "react";
import type { AgentStep } from "@/components/ai-loading-state";

// The loading-state component renders whatever steps it is given. This hook
// makes sure a run is visible all the way through: it advances one step at a
// time, holds the last step in the running state until the work is done, and
// only then marks everything complete.
export function useProgressSteps(definition: AgentStep[]) {
  const [steps, setSteps] = useState<AgentStep[]>(definition);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  const started = useRef(0);

  const start = useCallback(() => {
    if (timer.current) clearInterval(timer.current);
    started.current = Date.now();
    let current = 0;
    setSteps(definition.map((step, i) => ({ ...step, status: i === 0 ? "running" : "pending" })));
    timer.current = setInterval(() => {
      current = Math.min(current + 1, definition.length - 1);
      setSteps((prev) =>
        prev.map((step, i) => ({
          ...step,
          status: i < current ? "done" : i === current ? "running" : "pending",
        })),
      );
    }, 650);
  }, [definition]);

  const settle = useCallback(async (ok: boolean, minMs: number) => {
    const remaining = Math.max(0, minMs - (Date.now() - started.current));
    if (remaining) await new Promise((resolve) => setTimeout(resolve, remaining));
    if (timer.current) {
      clearInterval(timer.current);
      timer.current = null;
    }
    setSteps((prev) =>
      prev.map((step) => {
        if (!ok) return step.status === "running" ? { ...step, status: "error" as const } : step;
        return { ...step, status: "done" as const };
      }),
    );
  }, []);

  const reset = useCallback(() => {
    if (timer.current) clearInterval(timer.current);
    timer.current = null;
    setSteps(definition);
  }, [definition]);

  return { steps, start, settle, reset };
}
