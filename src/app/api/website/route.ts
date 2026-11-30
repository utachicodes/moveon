import { NextResponse } from "next/server";
import { checkWebsite } from "@/lib/website";

export const runtime = "nodejs";

export async function POST(request: Request) {
  let domain: string;
  try {
    const body = (await request.json()) as { domain?: unknown };
    domain = typeof body.domain === "string" ? body.domain.trim().slice(0, 253) : "";
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }
  if (!domain) return NextResponse.json({ error: "Enter a domain name." }, { status: 400 });

  try {
    const project = await checkWebsite(domain);
    return NextResponse.json({ project });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "The website check could not be completed." },
      { status: 400 },
    );
  }
}
