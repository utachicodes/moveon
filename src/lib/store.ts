import { randomUUID } from "node:crypto";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Project } from "./types";

const dir = () => process.env.DATA_DIR || path.join(process.cwd(), ".data");
const file = (id: string) => path.join(dir(), `${id}.json`);

export function newId(): string {
  return randomUUID();
}

export async function saveProject(project: Project): Promise<void> {
  await mkdir(dir(), { recursive: true });
  await writeFile(/*turbopackIgnore: true*/ file(project.id), JSON.stringify(project, null, 2), "utf8");
}

export async function getProject(id: string): Promise<Project | null> {
  if (!/^[a-f\d-]{36}$/.test(id)) return null;
  try {
    return JSON.parse(await readFile(/*turbopackIgnore: true*/ file(id), "utf8")) as Project;
  } catch {
    return null;
  }
}

export async function listProjects(): Promise<Project[]> {
  try {
    const names = (await readdir(/*turbopackIgnore: true*/ dir())).filter((n) => n.endsWith(".json"));
    const projects = await Promise.all(names.map((n) => getProject(n.slice(0, -5))));
    return projects
      .filter((p): p is Project => p !== null)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  } catch {
    return [];
  }
}
