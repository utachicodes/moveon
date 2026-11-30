"use client";

import { useState } from "react";
import AILoadingState, { type AgentStep } from "@/components/ai-loading-state";
import CopyButton from "@/components/copy-button";
import { useProgressSteps } from "@/components/use-progress-steps";
import { compareProjects, parseProject, type Comparison } from "@/lib/compare";
import { toMarkdown } from "@/lib/export";
import { DEFAULT_CONTEXT, readinessScore } from "@/lib/score";
import { buildRoadmap, type RoadmapStep } from "@/lib/roadmap";
import type { Algorithm, Exposure, Finding, InventoryItem, Project, Retention, ScanContext, ScanFile, Sensitivity } from "@/lib/types";
import { cn } from "@/lib/utils";

type Mode = "github" | "website" | "ssh" | "sbom" | "upload" | "manual";
type ResultTab = "findings" | "roadmap" | "compare";
type Filter = "all" | "high" | "moderate" | "info" | "positive";

const SCAN_STEPS: AgentStep[] = [
  { id: "collect", label: "Collecting source and configuration", status: "pending", detail: ["reading public files", "skipping generated code"] },
  { id: "match", label: "Matching cryptographic patterns", status: "pending", detail: ["source and configuration", "dependency manifests"] },
  { id: "assess", label: "Assessing risk and confidence", status: "pending", detail: ["separating confirmed from suspected", "checking exposure"] },
  { id: "roadmap", label: "Writing the migration roadmap", status: "pending", detail: ["mapping NIST replacements", "adding verification tests"] },
];

const SENSITIVITIES: Sensitivity[] = ["public", "internal", "confidential"];
const RETENTIONS: Retention[] = ["short", "long", "permanent"];

const EXPOSURES: Exposure[] = ["internet", "internal", "local", "unknown"];
const ALGORITHMS: Algorithm[] = ["RSA", "ECDSA", "ECDH", "Ed25519", "DSA", "TLS", "JWT", "Unknown"];

function Inline({ text }: { text: string }) {
  return (
    <>
      {text.split(/(`[^`]+`)/g).map((part, i) =>
        part.startsWith("`") && part.endsWith("`") ? (
          <code className="mono rounded bg-[#f3f4f6] px-1 py-0.5 text-[0.85em] text-[#1d4ed8]" key={i}>
            {part.slice(1, -1)}
          </code>
        ) : (
          <span key={i}>{part}</span>
        ),
      )}
    </>
  );
}

function Markdown({ text }: { text: string }) {
  return (
    <div className="space-y-1 text-sm leading-6 text-[#18181b]">
      {text.split("\n").map((line, i) => {
        if (line.startsWith("### ")) return <h4 className="pt-2 font-semibold text-[#18181b]" key={i}><Inline text={line.slice(4)} /></h4>;
        if (line.startsWith("## ")) return <h3 className="pt-3 text-base font-semibold text-[#18181b]" key={i}><Inline text={line.slice(3)} /></h3>;
        if (line.startsWith("# ")) return <h2 className="pt-2 text-lg font-semibold" key={i}><Inline text={line.slice(2)} /></h2>;
        if (/^\s*[-*] /.test(line)) return <p className="pl-4 text-[0.85rem]" key={i}><span className="mr-2 text-[#2563eb]">-</span><Inline text={line.replace(/^\s*[-*] /, "")} /></p>;
        if (/^\s*\d+\. /.test(line)) return <p className="pl-2 text-[0.85rem]" key={i}><Inline text={line.trim()} /></p>;
        if (!line.trim()) return <div className="h-1" key={i} />;
        return <p key={i}><Inline text={line} /></p>;
      })}
    </div>
  );
}

function SummaryCards({ project }: { project: Project }) {
  const score = readinessScore(project);
  const items = [
    { label: "Priority score", value: `${score.score}`, note: score.label },
    { label: "Findings", value: project.summary.total, note: `${project.filesScanned} files scanned` },
    { label: "High", value: project.summary.high, note: "fix first" },
    { label: "Moderate", value: project.summary.moderate, note: `${project.summary.positive} adopted` },
  ];
  return (
    <div>
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-[#e5e5e7] bg-[#e5e5e7] sm:grid-cols-4">
        {items.map((item) => (
          <div className="bg-white p-4" key={item.label}>
            <p className="text-xs text-[#6b7280]">{item.label}</p>
            <p className="mt-1 text-2xl font-medium">{item.value}</p>
            <p className="mt-1 text-xs text-[#9ca3af]">{item.note}</p>
          </div>
        ))}
      </div>
      <details className="mt-3 text-xs text-[#6b7280]">
        <summary className="cursor-pointer">How the score is calculated</summary>
        <ul className="mt-2 space-y-1">
          {score.inputs.map((line, i) => <li key={i}>- {line}</li>)}
          <li>- Formula: {score.formula}</li>
          <li>- This is a prioritization aid, not a certification.</li>
        </ul>
      </details>
    </div>
  );
}

function FindingsList({ findings }: { findings: Finding[] }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [open, setOpen] = useState<string | null>(findings[0]?.id ?? null);
  const shown = findings.filter((f) => filter === "all" || f.severity === filter);
  const tone: Record<string, string> = {
    high: "text-[#b91c1c]",
    moderate: "text-[#b45309]",
    info: "text-[#1d4ed8]",
    positive: "text-[#047857]",
  };
  return (
    <div>
      <div className="flex gap-5 border-b border-[#e5e5e7]">
        {(["all", "high", "moderate", "info", "positive"] as Filter[]).map((value) => (
          <button
            className={cn(
              "-mb-px border-b-2 pb-2 text-sm",
              filter === value ? "border-[#18181b] text-[#18181b]" : "border-transparent text-[#6b7280]",
            )}
            key={value}
            onClick={() => setFilter(value)}
            type="button"
          >
            {value === "all" ? `All ${findings.length}` : `${value} ${findings.filter((f) => f.severity === value).length}`}
          </button>
        ))}
      </div>
      {shown.length === 0 && <p className="mt-4 text-sm text-[#6b7280]">No findings in this category.</p>}
      <div className="divide-y divide-[#e5e5e7]">
        {shown.map((f) => (
          <div className="py-4" key={f.id}>
            <button
              className="flex w-full items-start gap-3 text-left"
              onClick={() => setOpen(open === f.id ? null : f.id)}
              type="button"
            >
              <span className="mt-0.5 w-3 text-xs text-[#9ca3af]">{open === f.id ? "-" : "+"}</span>
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-baseline gap-2">
                  <span className="font-medium">{f.title}</span>
                  <span className={cn("text-xs", tone[f.severity])}>{f.severity}</span>
                </span>
                <span className="mt-1 block text-xs text-[#6b7280]">
                  {f.algorithm} / {f.usage} / {f.exposure} exposure / {f.confidence} confidence
                </span>
              </span>
            </button>
            {open === f.id && (
              <div className="mt-3 space-y-3 pl-6 text-sm">
                <p className="text-[#6b7280]">{f.detail}</p>
                <div className="mono space-y-1 rounded border border-[#e5e5e7] bg-[#fafafa] p-3 text-xs text-[#6b7280]">
                  {f.evidence.map((e, i) => (
                    <div key={i}>
                      <span className="text-[#1d4ed8]">{e.file || "inventory"}{e.line ? `:${e.line}` : ""}</span>
                      <span className="ml-2 break-all">{e.snippet}</span>
                    </div>
                  ))}
                </div>
                <p><span className="font-medium">Replacement:</span> {f.replacement}</p>
                <p><span className="font-medium">Next action:</span> {f.recommendation}</p>
                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <CopyButton
                    iconOnly
                    label="Copy finding"
                    title="Copy finding as text"
                    value={`${f.title}\nSeverity: ${f.severity} / ${f.usage} / ${f.confidence} confidence\n${f.detail}\n\nReplacement: ${f.replacement}\nNext action: ${f.recommendation}\n\nEvidence:\n${f.evidence.map((e) => `${e.file || "inventory"}${e.line ? `:${e.line}` : ""}: ${e.snippet}`).join("\n")}`}
                  />
                  <span className="text-xs text-[#9ca3af]">{f.tags.join(" / ")}</span>
                  {f.references.map((ref) => (
                    <a className="text-xs underline" href={ref} key={ref} rel="noreferrer" target="_blank">source</a>
                  ))}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function RoadmapList({ steps }: { steps: RoadmapStep[] }) {
  return (
    <div className="divide-y divide-[#e5e5e7]">
      {steps.map((step) => (
        <div className="py-5" key={step.id}>
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h4 className="text-sm text-[#6b7280]">{step.phase}</h4>
            <span className="text-xs text-[#9ca3af]">{step.priority}</span>
          </div>
          <p className="mt-1 text-base font-medium">{step.title}</p>
          <p className="mt-1 text-sm text-[#6b7280]">{step.why}</p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div>
              <p className="text-xs text-[#9ca3af]">Actions</p>
              <ul className="mt-2 space-y-1 text-sm">
                {step.actions.map((a, i) => <li key={i}>- {a}</li>)}
              </ul>
            </div>
            <div>
              <p className="text-xs text-[#9ca3af]">Verification</p>
              <ul className="mt-2 space-y-1 text-sm">
                {step.verification.map((v, i) => <li key={i}>- {v}</li>)}
              </ul>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function ComparePanel({ project }: { project: Project }) {
  const [text, setText] = useState("");
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [error, setError] = useState("");

  function compare() {
    setError("");
    setComparison(null);
    try {
      const previous = parseProject(text);
      setComparison(compareProjects(previous, project));
    } catch (err) {
      setError(err instanceof Error ? err.message : "The comparison could not be made.");
    }
  }

  return (
    <div className="space-y-5">
      <p className="text-sm leading-6 text-[#6b7280]">
        Paste an earlier exported assessment JSON. Nothing is stored. Findings are matched by rule and title so you can see what changed between runs.
      </p>
      <textarea
        className="input mono h-32 resize-y"
        onChange={(e) => setText(e.target.value)}
        placeholder="Paste a previous assessment JSON here"
        value={text}
      />
      <button className="btn btn-primary" disabled={!text.trim()} onClick={compare} type="button">Compare</button>
      {error && <p className="border-l-2 border-[#dc2626] pl-3 text-sm text-[#b91c1c]">{error}</p>}
      {comparison && (
        <div className="space-y-4 text-sm">
          <div className="flex flex-wrap gap-x-6 gap-y-2">
            <span>Added: <strong>{comparison.added.length}</strong></span>
            <span>Fixed: <strong>{comparison.fixed.length}</strong></span>
            <span>Changed: <strong>{comparison.changed.length}</strong></span>
            <span>Unchanged: <strong>{comparison.unchanged}</strong></span>
          </div>
          <div>
            <p className="text-xs text-[#9ca3af]">Fixed since the previous assessment</p>
            <ul className="mt-2 space-y-1">
              {comparison.fixed.length ? comparison.fixed.map((f) => <li key={f.id}>- {f.title}</li>) : <li className="text-[#6b7280]">None</li>}
            </ul>
          </div>
          <div>
            <p className="text-xs text-[#9ca3af]">New findings</p>
            <ul className="mt-2 space-y-1">
              {comparison.added.length ? comparison.added.map((f) => <li key={f.id}>- {f.title} ({f.severity})</li>) : <li className="text-[#6b7280]">None</li>}
            </ul>
          </div>
          <div>
            <p className="text-xs text-[#9ca3af]">Changed findings</p>
            <ul className="mt-2 space-y-1">
              {comparison.changed.length ? comparison.changed.map((c, i) => <li key={i}>- {c.after.title}: {c.fields.join(", ")}</li>) : <li className="text-[#6b7280]">None</li>}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

export default function ScanWorkspace() {
  const [mode, setMode] = useState<Mode>("github");
  const [repo, setRepo] = useState("");
  const [domain, setDomain] = useState("");
  const [sbom, setSbom] = useState("");
  const [name, setName] = useState("");
  const [context, setContext] = useState<ScanContext>(DEFAULT_CONTEXT);
  const [stack, setStack] = useState("");
  const [files, setFiles] = useState<ScanFile[]>([]);
  const [pasteName, setPasteName] = useState("");
  const [pasteText, setPasteText] = useState("");
  const [inventory, setInventory] = useState<InventoryItem[]>([]);
  const [invName, setInvName] = useState("");
  const [invType, setInvType] = useState("");
  const [invExposure, setInvExposure] = useState<Exposure>("internet");
  const [invAlgorithm, setInvAlgorithm] = useState<Algorithm>("RSA");
  const [invDetail, setInvDetail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [project, setProject] = useState<Project | null>(null);
  const [resultTab, setResultTab] = useState<ResultTab>("findings");
  const scanProgress = useProgressSteps(SCAN_STEPS);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setProject(null);
    scanProgress.start();

    try {
      const payload = mode === "github"
        ? { mode, repo, name: name || repo }
        : mode === "website" || mode === "ssh"
          ? { mode, domain, name: name || domain }
          : mode === "sbom"
            ? { mode, sbom, name: name || "SBOM assessment" }
            : { mode, name: name || "Manual assessment", files, inventory, stack: stack.split(",").map((s) => s.trim()).filter(Boolean) };
      Object.assign(payload, { context });
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as { project?: Project; error?: string };
      if (!res.ok || !data.project) throw new Error(data.error || "The scan could not be completed.");
      await scanProgress.settle(true, 2600);
      setProject(data.project);
      setResultTab("findings");
    } catch (err) {
      setError(err instanceof Error ? err.message : "The scan could not be completed.");
      await scanProgress.settle(false, 600);
    } finally {
      setBusy(false);
    }
  }

  async function onUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const selected = Array.from(e.target.files ?? []);
    const read = await Promise.all(selected.map(async (file) => ({ path: file.name, content: await file.text() })));
    setFiles((prev) => [...prev, ...read].slice(0, 80));
    e.target.value = "";
  }

  function download(format: "md" | "json") {
    if (!project) return;
    const content = format === "md" ? toMarkdown(project) : JSON.stringify(project, null, 2);
    const blob = new Blob([content], { type: format === "md" ? "text/markdown" : "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-") || "assessment"}-assessment.${format === "md" ? "md" : "json"}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="border-t border-[#e5e5e7] pt-8" id="scan">
      <h2 className="text-2xl font-medium">Find your cryptographic dependencies</h2>
      <p className="mt-2 max-w-2xl text-sm leading-6 text-[#6b7280]">
        Connect a public repository, upload files, or describe a system manually. Scanning is deterministic and read only.
      </p>

      <form className="mt-8" onSubmit={run}>
        <div className="flex flex-wrap gap-6 border-b border-[#e5e5e7]">
          {([
            ["github", "GitHub repository"],
            ["website", "Website"],
            ["ssh", "SSH server"],
            ["sbom", "SBOM"],
            ["upload", "Upload files"],
            ["manual", "Manual inventory"],
          ] as [Mode, string][]).map(([value, label]) => (
            <button
              className={cn(
                "-mb-px border-b-2 pb-2 text-sm",
                mode === value ? "border-[#18181b] text-[#18181b]" : "border-transparent text-[#6b7280]",
              )}
              key={value}
              onClick={() => setMode(value)}
              type="button"
            >
              {label}
            </button>
          ))}
        </div>

        <div className="mt-5 grid gap-4 sm:grid-cols-2">
          <label className="block text-sm">
            <span className="mb-1 block text-[#6b7280]">Assessment name</span>
            <input className="input" onChange={(e) => setName(e.target.value)} placeholder={mode === "github" ? "defaults to owner/repo" : "e.g. payments service"} value={name} />
          </label>
          {mode === "github" ? (
            <label className="block text-sm">
              <span className="mb-1 block text-[#6b7280]">Public repository</span>
              <input className="input mono" onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo" value={repo} />
            </label>
          ) : mode === "website" || mode === "ssh" ? (
            <label className="block text-sm">
              <span className="mb-1 block text-[#6b7280]">{mode === "ssh" ? "Hostname" : "Domain"}</span>
              <input
                className="input mono"
                onChange={(e) => setDomain(e.target.value)}
                placeholder={mode === "ssh" ? "ssh.example.com" : "example.com"}
                value={domain}
              />
            </label>
          ) : mode === "sbom" ? (
            <label className="block text-sm sm:col-span-2">
              <span className="mb-1 block text-[#6b7280]">CycloneDX, SPDX JSON, or a package array</span>
              <textarea
                className="input mono h-32 resize-y"
                onChange={(e) => setSbom(e.target.value)}
                placeholder='{"bomFormat":"CycloneDX","components":[{"name":"jsonwebtoken","version":"9.0.0","purl":"pkg:npm/jsonwebtoken@9.0.0"}]}'
                value={sbom}
              />
            </label>
          ) : (
            <label className="block text-sm">
              <span className="mb-1 block text-[#6b7280]">Stack, optional</span>
              <input className="input" onChange={(e) => setStack(e.target.value)} placeholder="TypeScript, Python" value={stack} />
            </label>
          )}
        </div>

        {mode === "upload" && (
          <div className="mt-5 space-y-3">
            <label className="block cursor-pointer rounded-lg border border-dashed border-[#d4d4d8] p-5 text-center text-sm text-[#6b7280] hover:border-[#18181b]">
              <input accept=".ts,.tsx,.js,.jsx,.mjs,.cjs,.py,.go,.java,.rb,.cs,.php,.rs,.json,.yml,.yaml,.toml,.ini,.conf,.txt" className="hidden" multiple onChange={onUpload} type="file" />
              Choose source and config files, or drop them here
            </label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input className="input flex-1" onChange={(e) => setPasteName(e.target.value)} placeholder="filename.ts" value={pasteName} />
              <input className="input flex-1" onChange={(e) => setPasteText(e.target.value)} placeholder="Or paste a small file directly" value={pasteText} />
              <button
                className="btn btn-ghost"
                onClick={() => {
                  if (!pasteName.trim() || !pasteText.trim()) return;
                  setFiles((prev) => [...prev, { path: pasteName.trim(), content: pasteText }].slice(0, 80));
                  setPasteName(""); setPasteText("");
                }}
                type="button"
              >
                Add
              </button>
            </div>
            {files.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {files.map((f, i) => (
                  <button className="chip cursor-pointer" key={`${f.path}-${i}`} onClick={() => setFiles(files.filter((_, j) => j !== i))} type="button">
                    {f.path} x
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {mode === "manual" && (
          <div className="mt-5 card-soft p-4">
            <p className="text-sm font-medium">Inventory entry</p>
            <p className="mt-1 text-xs text-[#6b7280]">Describe services the repository cannot see, such as SaaS, cloud services, or TLS endpoints.</p>
            <div className="mt-3 grid gap-2 sm:grid-cols-3">
              <input className="input" onChange={(e) => setInvName(e.target.value)} placeholder="Name, e.g. payment API" value={invName} />
              <input className="input" onChange={(e) => setInvType(e.target.value)} placeholder="Type, e.g. SaaS" value={invType} />
              <select className="input" onChange={(e) => setInvExposure(e.target.value as Exposure)} value={invExposure}>
                {EXPOSURES.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
              <select className="input" onChange={(e) => setInvAlgorithm(e.target.value as Algorithm)} value={invAlgorithm}>
                {ALGORITHMS.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
              <input className="input sm:col-span-2" onChange={(e) => setInvDetail(e.target.value)} placeholder="What do you know about its crypto?" value={invDetail} />
            </div>
            <button
              className="btn btn-ghost mt-3"
              onClick={() => {
                if (!invName.trim()) return;
                setInventory((prev) => [...prev, { name: invName.trim(), type: invType || "Service", exposure: invExposure, algorithm: invAlgorithm, detail: invDetail }]);
                setInvName(""); setInvType(""); setInvDetail("");
              }}
              type="button"
            >
              Add entry
            </button>
            {inventory.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {inventory.map((item, i) => (
                  <button className="chip cursor-pointer" key={`${item.name}-${i}`} onClick={() => setInventory(inventory.filter((_, j) => j !== i))} type="button">
                    {item.name} x
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="mt-6 border-t border-[#e5e5e7] pt-5">
          <p className="text-sm font-medium">Context for this assessment</p>
          <p className="mt-1 text-xs text-[#6b7280]">Used only to weight the priority score. Nothing is stored.</p>
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <label className="block text-xs text-[#6b7280]">
              <span className="mb-1 block">Data sensitivity</span>
              <select className="input" onChange={(e) => setContext({ ...context, sensitivity: e.target.value as Sensitivity })} value={context.sensitivity}>
                {SENSITIVITIES.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </label>
            <label className="block text-xs text-[#6b7280]">
              <span className="mb-1 block">How long it must stay secret</span>
              <select className="input" onChange={(e) => setContext({ ...context, retention: e.target.value as Retention })} value={context.retention}>
                {RETENTIONS.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </label>
            <label className="block text-xs text-[#6b7280]">
              <span className="mb-1 block">Public facing</span>
              <select className="input" onChange={(e) => setContext({ ...context, publicFacing: e.target.value === "yes" })} value={context.publicFacing ? "yes" : "no"}>
                <option value="yes">yes</option>
                <option value="no">no</option>
              </select>
            </label>
          </div>
        </div>

        <div className="mt-5 flex items-center gap-3">
          <button className="btn btn-primary" disabled={busy || (mode === "github" && !repo.trim()) || ((mode === "website" || mode === "ssh") && !domain.trim()) || (mode === "sbom" && !sbom.trim())} type="submit">
            {busy ? "Scanning" : "Run readiness scan"}
          </button>
          <span className="text-xs text-[#9ca3af]">Never paste private keys or secrets.</span>
        </div>
      </form>

      {busy && <AILoadingState className="mt-6 justify-start" steps={scanProgress.steps} />}
      {error && <p className="mt-4 rounded-lg border border-[#dc2626]/40 bg-[#dc2626]/10 p-3 text-sm text-[#b91c1c]">{error}</p>}

      {project && (
        <div className="mt-8 border-t border-[#e5e5e7] pt-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-xl font-medium">Assessment for {project.name}</h3>
              <p className="mt-1 text-xs text-[#6b7280]">
                {new Date(project.createdAt).toLocaleString()} / {project.source.kind} / posture: {project.summary.posture.replace("-", " ")}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <CopyButton label="Copy report" value={toMarkdown(project)} />
              <CopyButton label="Copy JSON" value={JSON.stringify(project, null, 2)} />
              <button className="btn btn-ghost !px-2.5 !py-1.5 !text-xs" onClick={() => download("md")} type="button">Markdown</button>
              <button className="btn btn-ghost !px-2.5 !py-1.5 !text-xs" onClick={() => download("json")} type="button">JSON</button>
            </div>
          </div>

          <div className="mt-6"><SummaryCards project={project} /></div>

          <div className="mt-8 flex gap-6 border-b border-[#e5e5e7]">
            {(["findings", "roadmap", "compare"] as ResultTab[]).map((value) => (
              <button
                className={cn(
                  "-mb-px border-b-2 pb-2 text-sm capitalize",
                  resultTab === value ? "border-[#18181b] text-[#18181b]" : "border-transparent text-[#6b7280]",
                )}
                key={value}
                onClick={() => setResultTab(value)}
                type="button"
              >
                {value}
              </button>
            ))}
          </div>

          <div className="mt-6">
            {resultTab === "findings" && <FindingsList findings={project.findings} />}
            {resultTab === "roadmap" && <RoadmapList steps={buildRoadmap(project)} />}
            {resultTab === "compare" && <ComparePanel project={project} />}
          </div>

          <details className="mt-6 card-soft p-4 text-sm text-[#6b7280]">
            <summary className="cursor-pointer text-[#18181b]">Scope and remaining uncertainties</summary>
            <ul className="mt-3 space-y-1">
              {project.limits.map((limit, i) => <li key={i}>- {limit}</li>)}
            </ul>
          </details>
        </div>
      )}
    </section>
  );
}

