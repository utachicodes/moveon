import { NextResponse } from "next/server";
import { askAssistant } from "@/lib/ai";
import { getProject } from "@/lib/store";

export const runtime = "nodejs";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  const project = await getProject(id);
  if (!project) return NextResponse.json({ error: "Assessment not found." }, { status: 404 });

  let question: string;
  try {
    const body = (await request.json()) as { question?: unknown };
    question = typeof body.question === "string" ? body.question.trim().slice(0, 1200) : "";
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }
  if (!question) return NextResponse.json({ error: "Ask a question first." }, { status: 400 });

  const result = await askAssistant(question, project);
  return NextResponse.json(result);
}
