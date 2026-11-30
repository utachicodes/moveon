import { NextResponse } from "next/server";
import { askAssistant } from "@/lib/ai";
import type { Project } from "@/lib/types";

export const runtime = "nodejs";

function isProject(value: unknown): value is Project {
  if (!value || typeof value !== "object") return false;
  const p = value as Partial<Project>;
  return typeof p.name === "string" && Array.isArray(p.findings) && Array.isArray(p.limits) && !!p.summary;
}

export async function POST(request: Request) {
  let body: { question?: unknown; project?: unknown };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const question = typeof body.question === "string" ? body.question.trim().slice(0, 1200) : "";
  if (!question) return NextResponse.json({ error: "Ask a question first." }, { status: 400 });
  if (!isProject(body.project)) return NextResponse.json({ error: "Run a scan first." }, { status: 400 });

  const result = await askAssistant(question, body.project);
  return NextResponse.json(result);
}
