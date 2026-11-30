"use client";

import { useRef, useState } from "react";
import AILoadingState, { type AgentStep } from "@/components/ai-loading-state";
import { buildRoadmap, type RoadmapStep } from "@/lib/roadmap";
import type { Algorithm, Exposure, Finding, InventoryItem, Project, ScanFile } from "@/lib/types";
import { cn } from "@/lib/utils";

type Mode = "github" | "upload" | "manual";
type ResultTab = "findings" | "roadmap" | "assistant";
type Filter = "all" | "high" | "moderate" | "info";

const SCAN_STEPS: AgentStep[] = [
  { id: "collect", label: "Collecting source and configuration", status: "pending", detail: ["reading public files", "skipping generated code"] },
  { id: "match", label: "Matching cryptographic patterns", status: "pending", detail: ["source and configuration", "dependency manifests"] },
  { id: "assess", label: "Assessing risk and confidence", status: "pending", detail: ["separating confirmed from suspected", "checking exposure"] },
  { id: "roadmap", label: "Writing the migration roadmap", status: "pending", detail: ["mapping NIST replacements", "adding verification tests"] },
];

const ANSWER_STEPS: AgentStep[] = [
  { id: "read", label: "Reading the scan results", status: "pending", detail: ["grounding answer in evidence"] },
  { id: "map", label: "Mapping NIST replacements", status: "pending", detail: ["checking algorithm roles"] },
  { id: "write", label: "Writing the migration answer", status: "pending", detail: ["citing evidence", "listing verification steps"] },
];

const SUGGESTIONS = [
  "How do I migrate my Node.js authentication service from RSA to post-quantum signatures?",
  "Which findings need attention first and why?",
  "What should I test to verify the migration?",
];

const EXPOSURES: Exposure[] = ["internet", "internal", "local", "unknown"];
const ALGORITHMS: Algorithm[] = ["RSA", "ECDSA", "ECDH", "Ed25519", "DSA", "TLS", "JWT", "Unknown"];

function Badge({ tone, children }: { tone: string; children: React.ReactNode }) {
  return <span className={cn("chip", `severity-${tone}`)}>{children}</span>;
}

function Inline({ text }: { text: string }) {
  return (
    <>
      {text.split(/(`[^`]+`)/g).map((part, i) =>
        part.startsWith("`") && part.endsWith("`") ? (
          <code className="mono rounded bg-black/30 px-1 py-0.5 text-[0.85em] text-[#b7adff]" key={i}>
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
    <div className="space-y-1 text-sm leading-6 text-[#cfd5e6]">
      {text.split("\n").map((line, i) => {
        if (line.startsWith("### ")) return <h4 className="pt-2 font-semibold text-[#e8ebf5]" key={i}><Inline text={line.slice(4)} /></h4>;
        if (line.startsWith("## ")) return <h3 className="pt-3 text-base font-semibold text-[#e8ebf5]" key={i}><Inline text={line.slice(3)} /></h3>;
        if (line.startsWith("# ")) return <h2 className="pt-2 text-lg font-semibold" key={i}><Inline text={line.slice(2)} /></h2>;
        if (/^\s*[-*] /.test(line)) return <p className="pl-4 text-[0.85rem]" key={i}><span className="mr-2 text-[#8b7cff]">-</span><Inline text={line.replace(/^\s*[-*] /, "")} /></p>;
        if (/^\s*\d+\. /.test(line)) return <p className="pl-2 text-[0.85rem]" key={i}><Inline text={line.trim()} /></p>;
        if (!line.trim()) return <div className="h-1" key={i} />;
        return <p key={i}><Inline text={line} /></p>;
      })}
    </div>
  );
}

function SummaryCards({ project }: { project: Project }) {
  const items = [
    { label: "Findings", value: project.summary.total, note: `${project.filesScanned} files scanned` },
    { label: "High severity", value: project.summary.high, note: "fix before anything else" },
    { label: "Moderate", value: project.summary.moderate, note: "planned migration" },
    { label: "Confirmed", value: project.summary.confirmed, note: `${project.summary.suspected} suspected` },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      {items.map((item) => (
        <div className="card-soft p-4" key={item.label}>
          <p className="text-xs uppercase tracking-wider text-[#8f99b2]">{item.label}</p>
          <p className="mt-1 text-2xl font-semibold">{item.value}</p>
          <p className="mt-1 text-[0.7rem] text-[#7d879e]">{item.note}</p>
        </div>
      ))}
    </div>
  );
}

function FindingsList({ findings }: { findings: Finding[] }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [open, setOpen] = useState<string | null>(findings[0]?.id ?? null);
  const shown = findings.filter((f) => filter === "all" || f.severity === filter);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {(["all", "high", "moderate", "info"] as Filter[]).map((value) => (
          <button
            className={cn("chip cursor-pointer transition", filter === value && "border-[#8b7cff] text-[#b7adff]")}
            key={value}
            onClick={() => setFilter(value)}
            type="button"
          >
            {value === "all" ? `All (${findings.length})` : `${value} (${findings.filter((f) => f.severity === value).length})`}
          </button>
        ))}
      </div>
      {shown.length === 0 && <p className="text-sm text-[#9aa4bb]">No findings in this category.</p>}
      {shown.map((f) => (
        <div className="card overflow-hidden" key={f.id}>
          <button
            className="flex w-full items-start gap-3 p-4 text-left"
            onClick={() => setOpen(open === f.id ? null : f.id)}
            type="button"
          >
            <span className="mt-1 text-[#8b7cff]">{open === f.id ? "v" : ">"}</span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{f.title}</span>
                <Badge tone={f.severity}>{f.severity}</Badge>
                <Badge tone="info">{f.usage}</Badge>
              </span>
              <span className="mt-1 block text-xs text-[#8f99b2]">
                {f.algorithm} / {f.category} / {f.exposure} exposure / {f.confidence} confidence
              </span>
            </span>
          </button>
          {open === f.id && (
            <div className="space-y-3 border-t border-[#232a39] px-4 py-4 text-sm">
              <p className="text-[#cfd5e6]">{f.detail}</p>
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-[#8f99b2]">Evidence, redacted</p>
                <div className="mono mt-2 space-y-1 rounded-lg border border-[#232a39] bg-[#0a0d13] p-3 text-[0.72rem] text-[#9aa4bb]">
                  {f.evidence.map((e, i) => (
                    <div key={i}>
                      <span className="text-[#b7adff]">{e.file || "inventory"}{e.line ? `:${e.line}` : ""}</span>
                      <span className="ml-2 break-all">{e.snippet}</span>
                    </div>
                  ))}
                </div>
              </div>
              <p><span className="font-medium text-[#e8ebf5]">Replacement:</span> {f.replacement}</p>
              <p><span className="font-medium text-[#e8ebf5]">Next action:</span> {f.recommendation}</p>
              <div className="flex flex-wrap gap-2 pt-1">
                {f.tags.map((tag) => <span className="chip" key={tag}>{tag}</span>)}
                {f.references.map((ref) => (
                  <a className="chip hover:text-[#b7adff]" href={ref} key={ref} rel="noreferrer" target="_blank">source</a>
                ))}
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function RoadmapList({ steps }: { steps: RoadmapStep[] }) {
  return (
    <div className="space-y-4">
      {steps.map((step) => (
        <div className="card p-5" key={step.id}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="font-semibold">{step.phase}</h4>
            <Badge tone={step.priority === "now" ? "high" : step.priority === "next" ? "moderate" : "info"}>{step.priority}</Badge>
          </div>
          <p className="mt-1 font-medium text-[#cfd5e6]">{step.title}</p>
          <p className="mt-2 text-sm text-[#9aa4bb]">{step.why}</p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-[#8f99b2]">Actions</p>
              <ul className="mt-2 space-y-1 text-sm text-[#cfd5e6]">
                {step.actions.map((a, i) => <li key={i}>- {a}</li>)}
              </ul>
            </div>
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-[#8f99b2]">Verification</p>
              <ul className="mt-2 space-y-1 text-sm text-[#cfd5e6]">
                {step.verification.map((v, i) => <li key={i}>- {v}</li>)}
              </ul>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function AssistantPanel({ projectId }: { projectId: string }) {
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState("");
  const [mode, setMode] = useState<"offline" | "live" | null>(null);
  const [busy, setBusy] = useState(false);
  const [steps, setSteps] = useState<AgentStep[]>(ANSWER_STEPS);

  async function ask(text: string) {
    if (!text.trim() || busy) return;
    setQuestion(text);
    setBusy(true);
    setAnswer("");
    setMode(null);
    setSteps(ANSWER_STEPS.map((s, i) => ({ ...s, status: i === 0 ? "running" : "pending" })));
    let current = 0;
    const timer = setInterval(() => {
      current += 1;
      setSteps((prev) => prev.map((s, i) => (i < current ? { ...s, status: "done" } : i === current ? { ...s, status: "running" } : s)));
    }, 600);
    try {
      const res = await fetch(`/api/projects/${projectId}/assistant`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: text }),
      });
      const data = (await res.json()) as { answer?: string; mode?: "offline" | "live"; error?: string };
      if (!res.ok || !data.answer) throw new Error(data.error || "The assistant could not answer.");
      setAnswer(data.answer);
      setMode(data.mode ?? "offline");
      setSteps((prev) => prev.map((s) => ({ ...s, status: "done" })));
    } catch (error) {
      setAnswer(error instanceof Error ? error.message : "The assistant could not answer.");
      setSteps((prev) => prev.map((s) => (s.status === "running" ? { ...s, status: "error" } : s)));
    } finally {
      clearInterval(timer);
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="card p-5">
        <div className="flex flex-wrap gap-2">
          {SUGGESTIONS.map((s) => (
            <button className="chip cursor-pointer hover:text-[#b7adff]" key={s} onClick={() => ask(s)} type="button">{s}</button>
          ))}
        </div>
        <form
          className="mt-4 flex flex-col gap-2 sm:flex-row"
          onSubmit={(e) => { e.preventDefault(); void ask(question); }}
        >
          <input
            className="input flex-1"
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask about your findings, a migration, or tests"
            value={question}
          />
          <button className="btn btn-primary" disabled={busy} type="submit">{busy ? "Working" : "Ask"}</button>
        </form>
        {busy && <AILoadingState className="mt-4 justify-start" steps={steps} />}
      </div>
      {answer && (
        <div className="card p-5">
          <div className="mb-3 flex items-center justify-between gap-3">
            <p className="text-xs uppercase tracking-wider text-[#8f99b2]">Answer</p>
            <Badge tone={mode === "live" ? "none" : "info"}>{mode === "live" ? "live model" : "offline mode"}</Badge>
          </div>
          <Markdown text={answer} />
        </div>
      )}
    </div>
  );
}

export default function ScanWorkspace() {
  const [mode, setMode] = useState<Mode>("github");
  const [repo, setRepo] = useState("");
  const [name, setName] = useState("");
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
  const [steps, setSteps] = useState<AgentStep[]>(SCAN_STEPS);
  const [project, setProject] = useState<Project | null>(null);
  const [resultTab, setResultTab] = useState<ResultTab>("findings");
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  function progress(done: boolean) {
    if (timerRef.current) clearInterval(timerRef.current);
    timerRef.current = null;
    setSteps((prev) => prev.map((s) => ({
      ...s,
      status: done ? "done" : s.status === "running" ? "error" : s.status,
    })));
  }

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setProject(null);
    let current = 0;
    setSteps(SCAN_STEPS.map((s, i) => ({ ...s, status: i === 0 ? "running" : "pending" })));
    timerRef.current = setInterval(() => {
      current += 1;
      setSteps((prev) => prev.map((s, i) => (i < current ? { ...s, status: "done" } : i === current ? { ...s, status: "running" } : s)));
    }, 700);

    try {
      const payload = mode === "github"
        ? { mode, repo, name: name || repo }
        : { mode, name: name || "Manual assessment", files, inventory, stack: stack.split(",").map((s) => s.trim()).filter(Boolean) };
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as { id?: string; error?: string };
      if (!res.ok || !data.id) throw new Error(data.error || "The scan could not be completed.");
      const loaded = await fetch(`/api/projects/${data.id}`);
      if (!loaded.ok) throw new Error("The assessment could not be loaded.");
      setProject((await loaded.json()) as Project);
      setResultTab("findings");
      progress(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The scan could not be completed.");
      progress(false);
    } finally {
      if (timerRef.current) clearInterval(timerRef.current);
      setBusy(false);
    }
  }

  async function onUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const selected = Array.from(e.target.files ?? []);
    const read = await Promise.all(selected.map(async (file) => ({ path: file.name, content: await file.text() })));
    setFiles((prev) => [...prev, ...read].slice(0, 80));
    e.target.value = "";
  }

  return (
    <section className="card p-5 sm:p-7" id="scan">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-[#8b7cff]">01 / Scan</p>
          <h2 className="mt-1 text-2xl font-semibold">Find your cryptographic dependencies</h2>
          <p className="mt-1 max-w-2xl text-sm text-[#9aa4bb]">
            Connect a public repository, upload files, or describe a system manually. Scanning is deterministic and read only.
          </p>
        </div>
        <span className="chip">no account needed</span>
      </div>

      <form className="mt-6" onSubmit={run}>
        <div className="flex flex-wrap gap-2">
          {([
            ["github", "GitHub repository"],
            ["upload", "Upload files"],
            ["manual", "Manual inventory"],
          ] as [Mode, string][]).map(([value, label]) => (
            <button
              className={cn("chip cursor-pointer px-3 py-1.5 text-sm", mode === value && "border-[#8b7cff] text-[#b7adff]")}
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
            <span className="mb-1 block text-[#9aa4bb]">Assessment name</span>
            <input className="input" onChange={(e) => setName(e.target.value)} placeholder={mode === "github" ? "defaults to owner/repo" : "e.g. payments service"} value={name} />
          </label>
          {mode === "github" ? (
            <label className="block text-sm">
              <span className="mb-1 block text-[#9aa4bb]">Public repository</span>
              <input className="input mono" onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo" value={repo} />
            </label>
          ) : (
            <label className="block text-sm">
              <span className="mb-1 block text-[#9aa4bb]">Stack, optional</span>
              <input className="input" onChange={(e) => setStack(e.target.value)} placeholder="TypeScript, Python" value={stack} />
            </label>
          )}
        </div>

        {mode === "upload" && (
          <div className="mt-5 space-y-3">
            <label className="block cursor-pointer rounded-xl border border-dashed border-[#30384c] p-5 text-center text-sm text-[#9aa4bb] hover:border-[#8b7cff]">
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
            <p className="mt-1 text-xs text-[#8f99b2]">Describe services the repository cannot see, such as SaaS, cloud services, or TLS endpoints.</p>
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

        <div className="mt-5 flex items-center gap-3">
          <button className="btn btn-primary" disabled={busy || (mode === "github" && !repo.trim())} type="submit">
            {busy ? "Scanning" : "Run readiness scan"}
          </button>
          <span className="text-xs text-[#7d879e]">Never paste private keys or secrets.</span>
        </div>
      </form>

      {busy && <AILoadingState className="mt-6 justify-start" steps={steps} />}
      {error && <p className="mt-4 rounded-lg border border-[#ff7085]/40 bg-[#ff7085]/10 p-3 text-sm text-[#ff9aab]">{error}</p>}

      {project && (
        <div className="mt-8 border-t border-[#232a39] pt-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-xl font-semibold">Assessment for {project.name}</h3>
              <p className="text-xs text-[#8f99b2]">
                {new Date(project.createdAt).toLocaleString()} / {project.source.kind} / posture: {project.summary.posture.replace("-", " ")}
              </p>
            </div>
            <div className="flex gap-2">
              <a className="btn btn-ghost" download href={`/api/projects/${project.id}/export?format=md`}>Download Markdown</a>
              <a className="btn btn-ghost" download href={`/api/projects/${project.id}/export?format=json`}>Download JSON</a>
            </div>
          </div>

          <div className="mt-5"><SummaryCards project={project} /></div>

          <div className="mt-6 flex flex-wrap gap-2">
            {(["findings", "roadmap", "assistant"] as ResultTab[]).map((value) => (
              <button
                className={cn("chip cursor-pointer px-3 py-1.5 text-sm capitalize", resultTab === value && "border-[#8b7cff] text-[#b7adff]")}
                key={value}
                onClick={() => setResultTab(value)}
                type="button"
              >
                {value}
              </button>
            ))}
          </div>

          <div className="mt-4">
            {resultTab === "findings" && <FindingsList findings={project.findings} />}
            {resultTab === "roadmap" && <RoadmapList steps={buildRoadmap(project)} />}
            {resultTab === "assistant" && <AssistantPanel projectId={project.id} />}
          </div>

          <details className="mt-6 card-soft p-4 text-sm text-[#9aa4bb]">
            <summary className="cursor-pointer text-[#cfd5e6]">Scope and remaining uncertainties</summary>
            <ul className="mt-3 space-y-1">
              {project.limits.map((limit, i) => <li key={i}>- {limit}</li>)}
            </ul>
          </details>
        </div>
      )}
    </section>
  );
}

