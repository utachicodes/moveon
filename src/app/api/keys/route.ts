import { NextResponse } from "next/server";
import { runAccountCheck, ScanError } from "@/lib/keys/accounts";

export const runtime = "nodejs";

export async function POST(request: Request) {
  let body: { service?: unknown; username?: unknown };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }
  if (body.service !== "github" && body.service !== "gitlab") {
    return NextResponse.json({ error: "Choose GitHub or GitLab." }, { status: 400 });
  }
  const username = typeof body.username === "string" ? body.username.trim().slice(0, 100) : "";
  if (!username) return NextResponse.json({ error: "Enter a username." }, { status: 400 });

  try {
    const report = await runAccountCheck(body.service, username);
    return NextResponse.json(report);
  } catch (error) {
    if (error instanceof ScanError) {
      return NextResponse.json({ error: error.message }, { status: error.kind === "not-found" ? 404 : 400 });
    }
    return NextResponse.json({ error: "The key check could not be completed. Try again." }, { status: 500 });
  }
}
