import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { scanGitHubRepository, ScanError } from "@/lib/github";
import { buildProject } from "@/lib/scanner";
import type { Algorithm, Exposure, InventoryItem, ScanFile, ScanInput } from "@/lib/types";
import { checkWebsite } from "@/lib/website";

export const runtime = "nodejs";

const MAX_FILES = 80;
const MAX_FILE_BYTES = 180_000;
const MAX_TOTAL = 2_000_000;
const EXPOSURES: Exposure[] = ["internet", "internal", "local", "unknown"];
const ALGORITHMS: Algorithm[] = ["RSA", "ECDSA", "ECDH", "Ed25519", "DSA", "TLS", "JWT", "Unknown"];

function bad(message: string, status = 400) {
  return NextResponse.json({ error: message }, { status });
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

  if (mode === "website") {
    const domain = typeof body.domain === "string" ? body.domain.trim() : "";
    if (!domain) return bad("Enter a domain name.");
    try {
      const project = await checkWebsite(domain, name);
      return NextResponse.json({ project });
    } catch (error) {
      return bad(error instanceof Error ? error.message : "The website check could not be completed.");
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
    input = { kind: mode, name, files, inventory, stack };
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
