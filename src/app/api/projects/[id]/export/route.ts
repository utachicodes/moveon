import { toMarkdown } from "@/lib/export";
import { getProject } from "@/lib/store";

export const runtime = "nodejs";

export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  const project = await getProject(id);
  if (!project) return Response.json({ error: "Assessment not found." }, { status: 404 });

  const format = new URL(request.url).searchParams.get("format") || "md";
  const slug = project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "") || "assessment";
  if (format === "json") {
    return new Response(JSON.stringify(project, null, 2), {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${slug}-assessment.json"`,
      },
    });
  }
  return new Response(toMarkdown(project), {
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="${slug}-assessment.md"`,
    },
  });
}
