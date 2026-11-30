import { NextResponse } from "next/server";
import { askAssistant } from "@/lib/ai";
import { agentPromptSystem, buildAgentPrompt } from "@/lib/agent-prompt";
import type { Project } from "@/lib/types";

export const runtime = "nodejs";

function isProject(value: unknown): value is Project {
  if (!value || typeof value !== "object") return false;
  const p = value as Partial<Project>;
  return typeof p.name === "string" && Array.isArray(p.findings) && Array.isArray(p.limits) && !!p.summary;
}

function runLive(model: string, key: string, system: string, user: string): Promise<string | null> {
  return fetch("https://openrouter.ai/api/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
      "HTTP-Referer": "https://moveon.utachi.website",
      "X-Title": "Move On",
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      max_tokens: 1600,
      messages: [
        { role: "system", content: system },
        { role: "user", content: user },
      ],
    }),
    signal: AbortSignal.timeout(60_000),
  })
    .then(async (res) => {
      if (!res.ok) return null;
      const data = (await res.json()) as { choices?: { message?: { content?: string } }[] };
      return data.choices?.[0]?.message?.content?.trim() || null;
    })
    .catch(() => null);
}

export async function POST(request: Request) {
  let body: { question?: unknown; project?: unknown; kind?: unknown };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const question = typeof body.question === "string" ? body.question.trim().slice(0, 1200) : "";
  if (!question) return NextResponse.json({ error: "Ask a question first." }, { status: 400 });
  if (!isProject(body.project)) return NextResponse.json({ error: "Run a scan first." }, { status: 400 });

  if (body.kind === "agent-prompt") {
    const fallback = buildAgentPrompt(body.project);
    const key = process.env.OPENROUTER_API_KEY;
    if (!key) return NextResponse.json({ answer: fallback, mode: "offline" as const });
    const written = await runLive(
      process.env.OPENROUTER_MODEL || "openai/gpt-4o-mini",
      key,
      agentPromptSystem(body.project),
      "Write the handoff prompt now. Output only the prompt text.",
    );
    return NextResponse.json({ answer: written || fallback, mode: written ? ("live" as const) : ("offline" as const) });
  }

  const result = await askAssistant(question, body.project);
  return NextResponse.json(result);
}
