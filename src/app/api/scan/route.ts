import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { scanGitHubRepository, ScanError } from "@/lib/github";
import { buildProject, summarize } from "@/lib/scanner";
import { checkSbom } from "@/lib/sbom";
import { assessSshServer, inspectSshServer } from "@/lib/ssh-server";
import { DEFAULT_CONTEXT } from "@/lib/score";
import type { Algorithm, Exposure, InventoryItem, ScanContext, ScanFile, ScanInput } from "@/lib/types";
import { checkWebsite } from "@/lib/website";

export const runtime = "nodejs";

const MAX_FILES = 80;
const MAX_FILE_BYTES = 180_000;
const MAX_TOTAL = 2_000_000;
const EXPOSURES: Exposure[] = ["internet", "internal", "local", "unknown"];
const ALGORITHMS: Algorithm[] = ["RSA", "ECDSA", "ECDH", "Ed25519", "DSA", "TLS", "JWT", "Unknown"];
const SENSITIVITIES: ScanContext["sensitivity"][] = ["public", "internal", "confidential"];
const RETENTIONS: ScanContext["retention"][] = ["short", "long", "permanent"];

function contextOf(value: unknown): ScanContext {
  if (!value || typeof value !== "object") return DEFAULT_CONTEXT;
  const raw = value as Partial<ScanContext>;
  return {
    sensitivity: SENSITIVITIES.includes(raw.sensitivity as ScanContext["sensitivity"]) ? raw.sensitivity! : DEFAULT_CONTEXT.sensitivity,
    retention: RETENTIONS.includes(raw.retention as ScanContext["retention"]) ? raw.retention! : DEFAULT_CONTEXT.retention,
    publicFacing: typeof raw.publicFacing === "boolean" ? raw.publicFacing : DEFAULT_CONTEXT.publicFacing,
  };
}

function bad(message: string, status = 400) {
  return NextResponse.json({ error: message }, { status });
}

async function buildHandshakeProject(host: string, label: string) {
  const facts = await inspectSshServer(host);
  if (facts.error && /private|loopback|reserved/i.test(facts.error)) {
    throw new Error(facts.error);
  }
  const findings = assessSshServer(facts);
  return {
    id: randomUUID(),
    name: label || host,
    source: { kind: "website" as const, ref: `ssh://${host}` },
    stack: [],
    createdAt: new Date().toISOString(),
    filesScanned: 0,
    findings,
    summary: summarize(findings),
    limits: [
      "This reads the public handshake only. No login is attempted and no keys are exchanged.",
      "The server may offer different algorithms to different clients depending on the connecting address.",
    ],
    context: DEFAULT_CONTEXT,
  };
}

export async function POST(request: Request) {
  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return bad("Invalid JSON body.");
  }

  const mode = body.mode;
  const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 120) : "";
  if (!name) return bad("Give this assessment a name.");

  if (mode === "website" || mode === "ssh") {
    const domain = typeof body.domain === "string" ? body.domain.trim() : "";
    if (!domain) return bad(mode === "ssh" ? "Enter a hostname." : "Enter a domain name.");
    try {
      const project = mode === "website"
        ? await checkWebsite(domain, name)
        : await buildHandshakeProject(domain, name);
      project.context = contextOf(body.context);
      return NextResponse.json({ project });
    } catch (error) {
      return bad(error instanceof Error ? error.message : "The check could not be completed.");
    }
  }

  if (mode === "sbom") {
    const text = typeof body.sbom === "string" ? body.sbom.trim() : "";
    if (!text) return bad("Paste an SBOM or choose a JSON file.");
    try {
      const project = await checkSbom(text, name);
      project.context = contextOf(body.context);
      return NextResponse.json({ project });
    } catch (error) {
      return bad(error instanceof Error ? error.message : "The SBOM could not be read.");
    }
  }

  let input: ScanInput;
  if (mode === "github") {
    const repo = typeof body.repo === "string" ? body.repo : "";
    try {
      const scanned = await scanGitHubRepository(repo);
      input = {
        kind: "github",
        name,
        repo,
        files: scanned.files,
        inventory: [],
        stack: scanned.stack,
        limits: scanned.limits,
        context: contextOf(body.context),
      };
    } catch (error) {
      if (error instanceof ScanError) return bad(error.message, error.kind === "not-found" ? 404 : 400);
      return bad("The repository could not be scanned. Try again later.", 500);
    }
  } else if (mode === "upload" || mode === "manual") {
    const rawFiles = Array.isArray(body.files) ? body.files : [];
    const rawInventory = Array.isArray(body.inventory) ? body.inventory : [];
    if (rawFiles.length > MAX_FILES) return bad(`Upload at most ${MAX_FILES} files.`);

    const files: ScanFile[] = [];
    let total = 0;
    for (const item of rawFiles) {
      const file = item as Partial<ScanFile>;
      if (typeof file?.path !== "string" || typeof file.content !== "string") continue;
      total += file.content.length;
      if (total > MAX_TOTAL) return bad("The uploaded material is too large. Upload fewer files.");
      files.push({ path: file.path.slice(0, 300), content: file.content.slice(0, MAX_FILE_BYTES) });
    }

    const inventory: InventoryItem[] = [];
    for (const item of rawInventory) {
      const entry = item as Partial<InventoryItem>;
      if (typeof entry?.name !== "string" || !entry.name.trim()) continue;
      inventory.push({
        name: entry.name.trim().slice(0, 120),
        type: typeof entry.type === "string" ? entry.type.slice(0, 80) : "Service",
        exposure: EXPOSURES.includes(entry.exposure as Exposure) ? (entry.exposure as Exposure) : "unknown",
        algorithm: ALGORITHMS.includes(entry.algorithm as Algorithm) ? (entry.algorithm as Algorithm) : undefined,
        detail: typeof entry.detail === "string" ? entry.detail.slice(0, 400) : undefined,
      });
    }

    if (!files.length && !inventory.length) return bad("Add at least one file or inventory item.");
    const stack = Array.isArray(body.stack)
      ? body.stack.filter((s): s is string => typeof s === "string").slice(0, 10)
      : [];
    input = { kind: mode, name, files, inventory, stack, context: contextOf(body.context) };
  } else {
    return bad("Choose a repository, file upload, or manual inventory.");
  }

  try {
    const project = buildProject(input, randomUUID());
    return NextResponse.json({ project });
  } catch {
    return bad("The scan could not be completed. Try again.", 500);
  }
}
