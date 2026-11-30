"use client";

import { useState } from "react";
import type { AccountReport } from "@/lib/keys/accounts";
import { cn } from "@/lib/utils";

type Service = "github" | "gitlab";

export default function KeyCheck() {
  const [service, setService] = useState<Service>("github");
  const [username, setUsername] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<AccountReport | null>(null);

  async function check(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setReport(null);
    try {
      const res = await fetch("/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ service, username }),
      });
      const data = (await res.json()) as AccountReport | { error: string };
      if (!res.ok) throw new Error("error" in data ? data.error : "The check could not be completed.");
      setReport(data as AccountReport);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The check could not be completed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5 sm:p-7" id="keys">
      <p className="text-xs uppercase tracking-[0.18em] text-[#8b7cff]">02 / Public keys</p>
      <h2 className="mt-1 text-2xl font-semibold">Check a public key footprint</h2>
      <p className="mt-1 max-w-2xl text-sm text-[#9aa4bb]">
        Reads public SSH keys on a GitHub or GitLab.com account and rates the algorithms. Adapted from Am I Quantum Ready.
      </p>

      <form className="mt-5 flex flex-col gap-3 sm:flex-row" onSubmit={check}>
        <div className="flex gap-2">
          {(["github", "gitlab"] as Service[]).map((value) => (
            <button
              className={cn("chip cursor-pointer px-3 py-2 text-sm capitalize", service === value && "border-[#8b7cff] text-[#b7adff]")}
              key={value}
              onClick={() => setService(value)}
              type="button"
            >
              {value}
            </button>
          ))}
        </div>
        <input className="input flex-1" onChange={(e) => setUsername(e.target.value)} placeholder="username" value={username} />
        <button className="btn btn-primary" disabled={busy || !username.trim()} type="submit">{busy ? "Checking" : "Check keys"}</button>
      </form>
      {error && <p className="mt-3 rounded-lg border border-[#ff7085]/40 bg-[#ff7085]/10 p-3 text-sm text-[#ff9aab]">{error}</p>}

      {report && (
        <div className="mt-6 border-t border-[#232a39] pt-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="font-medium">
                <a className="hover:text-[#b7adff]" href={report.user.profileUrl} rel="noreferrer" target="_blank">@{report.user.login}</a>
                {report.user.name ? ` / ${report.user.name}` : ""}
              </p>
              <p className="text-xs text-[#8f99b2]">{report.report.keyCount} SSH keys assessed / {report.platform.name}</p>
            </div>
            <span className={cn("chip", `severity-${report.report.overall}`)}>{report.report.overall}</span>
          </div>

          {report.keys.length > 0 && (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-xs uppercase tracking-wider text-[#8f99b2]">
                  <tr><th className="py-2">Key</th><th>Use</th><th>Rating</th><th className="hidden sm:table-cell">Fingerprint</th></tr>
                </thead>
                <tbody className="divide-y divide-[#232a39]">
                  {report.keys.map((key, i) => (
                    <tr key={i}>
                      <td className="py-2 pr-3">{key.algorithm}</td>
                      <td className="pr-3 text-[#9aa4bb]">{key.use}</td>
                      <td className={cn("pr-3", `severity-${key.severity}`)}>{key.severity}</td>
                      <td className="mono hidden truncate text-xs text-[#7d879e] sm:table-cell">{key.fingerprint.slice(0, 28)}...</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="mt-4 space-y-2">
            {report.report.findings.map((f, i) => (
              <div className="card-soft p-3 text-sm" key={i}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{f.title}</span>
                  <span className={cn("chip", `severity-${f.severity}`)}>{f.severity}</span>
                  {f.count > 0 && <span className="chip">{f.count}</span>}
                </div>
                <p className="mt-1 text-[#9aa4bb]">{f.detail}</p>
              </div>
            ))}
          </div>

          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-[#8f99b2]">Recommendations</p>
              <ul className="mt-2 space-y-1 text-sm text-[#cfd5e6]">
                {report.report.recommendations.map((r, i) => <li key={i}>- {r}</li>)}
              </ul>
            </div>
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-[#8f99b2]">Platform facts, checked {report.platform.checked}</p>
              <ul className="mt-2 space-y-1 text-sm text-[#cfd5e6]">
                <li>- SSH host: {report.platform.host}</li>
                <li>- Hybrid key exchange: {report.platform.pqKex.join(", ")}</li>
                <li>- Manage keys: {report.platform.keySettings}</li>
                <li>- Only public SSH keys are rated. GPG keys are not assessed in this MVP.</li>
              </ul>
            </div>
          </div>
          {report.truncated && <p className="mt-4 text-xs text-[#f6b84a]">The key list was truncated by the API, so some keys may be missing.</p>}
        </div>
      )}
    </section>
  );
}
