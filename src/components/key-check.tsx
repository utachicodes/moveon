"use client";

import { useState } from "react";
import CopyButton from "@/components/copy-button";
import type { AccountReport } from "@/lib/keys/accounts";
import { cn } from "@/lib/utils";

type Service = "github" | "gitlab";

export default function KeyCheck() {
  const [service, setService] = useState<Service>("github");
  const [username, setUsername] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<AccountReport | null>(null);
  const [openKey, setOpenKey] = useState<number | null>(null);

  async function check(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setReport(null);
    setOpenKey(null);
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
    <section className="border-t border-[#e5e5e7] pt-8" id="keys">
      <h2 className="text-2xl font-medium">Check a public key footprint</h2>
      <p className="mt-2 max-w-2xl text-sm leading-6 text-[#6b7280]">
        Reads public SSH keys on a GitHub or GitLab.com account and rates the algorithms. Adapted from Am I Quantum Ready.
      </p>
      <div className="mt-5 max-w-3xl border-l-2 border-[#e5e5e7] pl-4 text-sm leading-6 text-[#6b7280]">
        <p>
          Nothing here is leaked. GitHub publishes SSH public keys on purpose so people can verify commits and sign in.
          The fingerprint is a SHA-256 hash of that public key, used only to recognize it. The private key stays on the owner&apos;s device and is never requested by Move On.
        </p>
        <p className="mt-2">
          The question is not whether the public key is visible. It is whether a future quantum computer could work backwards from the public key to the private key while this key is still accepted for login. Select a key below to see the reason and the path an attacker would need.
        </p>
      </div>

      <form className="mt-7 flex flex-col gap-3 sm:flex-row" onSubmit={check}>
        <div className="flex gap-5">
          {(["github", "gitlab"] as Service[]).map((value) => (
            <button
              className={cn(
                "text-sm capitalize",
                service === value ? "text-[#18181b] underline" : "text-[#6b7280]",
              )}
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
      {error && <p className="mt-4 border-l-2 border-[#dc2626] pl-3 text-sm text-[#b91c1c]">{error}</p>}

      {report && (
        <div className="mt-8 border-t border-[#e5e5e7] pt-6">
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <div>
              <p className="font-medium">
                <a className="underline decoration-[#d4d4d8]" href={report.user.profileUrl} rel="noreferrer" target="_blank">@{report.user.login}</a>
                {report.user.name ? ` / ${report.user.name}` : ""}
              </p>
              <p className="mt-1 text-xs text-[#6b7280]">{report.report.keyCount} SSH keys assessed / {report.platform.name}</p>
            </div>
            <span className={cn("text-sm", `severity-${report.report.overall}`)}>{report.report.overall}</span>
          </div>

          {report.keys.length > 0 && (
            <div className="mt-5 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-[#e5e5e7] text-xs text-[#6b7280]">
                  <tr><th className="py-2">Key</th><th>Use</th><th>Rating</th><th className="hidden sm:table-cell">Fingerprint</th></tr>
                </thead>
                <tbody className="divide-y divide-[#e5e5e7]">
                  {report.keys.map((key, i) => (
                    <tr key={i}>
                      <td className="py-2 pr-3">{key.algorithm}</td>
                      <td className="pr-3 text-[#6b7280]">{key.use}</td>
                      <td className={cn("pr-3", `severity-${key.severity}`)}>{key.severity}</td>
                      <td className="hidden sm:table-cell">
                        <div className="flex items-center gap-2">
                          <span className="mono truncate text-xs text-[#9ca3af]">{key.fingerprint.slice(0, 28)}...</span>
                          <CopyButton iconOnly label="Copy fingerprint" title="Copy fingerprint" value={key.fingerprint} />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="mt-5 divide-y divide-[#e5e5e7]">
            {report.report.findings.map((f, i) => (
              <div className="py-3 text-sm" key={i}>
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className="font-medium">{f.title}</span>
                  <span className={cn("text-xs", `severity-${f.severity}`)}>{f.severity}</span>
                  {f.count > 0 && <span className="text-xs text-[#9ca3af]">{f.count}</span>}
                </div>
                <p className="mt-1 text-[#6b7280]">{f.detail}</p>
              </div>
            ))}
          </div>

          <div className="mt-5 grid gap-6 md:grid-cols-2">
            <div>
              <p className="text-xs text-[#9ca3af]">Recommendations</p>
              <ul className="mt-2 space-y-1 text-sm">
                {report.report.recommendations.map((r, i) => <li key={i}>- {r}</li>)}
              </ul>
            </div>
            <div>
              <p className="text-xs text-[#9ca3af]">Platform facts, checked {report.platform.checked}</p>
              <ul className="mt-2 space-y-1 text-sm">
                <li>- SSH host: {report.platform.host}</li>
                <li>- Hybrid key exchange: {report.platform.pqKex.join(", ")}</li>
                <li>- Manage keys: {report.platform.keySettings}</li>
                <li>- Only public SSH keys are rated. GPG keys are not assessed in this MVP.</li>
              </ul>
            </div>
          </div>
          {report.truncated && <p className="mt-4 text-xs text-[#b45309]">The key list was truncated by the API, so some keys may be missing.</p>}
        </div>
      )}
    </section>
  );
}
