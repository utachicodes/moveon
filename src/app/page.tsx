import KeyCheck from "@/components/key-check";
import ScanWorkspace from "@/components/scan-workspace";
import { LIMITATIONS } from "@/lib/standards";

const STEPS = [
  {
    number: "01",
    title: "Discover",
    text: "Connect a public repository, upload files, or describe infrastructure that lives outside your code.",
  },
  {
    number: "02",
    title: "Understand",
    text: "Every finding shows the algorithm, where it was seen, confidence, exposure, and migration complexity.",
  },
  {
    number: "03",
    title: "Migrate",
    text: "Get a prioritized roadmap, NIST replacements, verification tests, and an assistant grounded in your results.",
  },
];

const SOURCES = [
  {
    name: "NIST Post-Quantum Cryptography",
    text: "FIPS 203, 204, and 205 standards and the migration timeline.",
    href: "https://www.nist.gov/pqc",
  },
  {
    name: "NIST migration guidance",
    text: "Practical guidance from the National Cybersecurity Center of Excellence.",
    href: "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
  },
  {
    name: "Cryptography Incident Review Group",
    text: "Verified information about cryptanalytic advances and incidents.",
    href: "https://cirg.org/",
  },
];

export default function Home() {
  return (
    <main className="mx-auto max-w-6xl px-4 pb-16 sm:px-6">
      <header className="flex items-center justify-between gap-4 py-6">
        <a className="flex items-center gap-2 font-semibold" href="#top">
          <span className="grid size-8 place-items-center rounded-lg bg-[#8b7cff] text-sm font-bold text-[#08070f]">M</span>
          move on
        </a>
        <nav className="flex flex-wrap items-center gap-3 text-sm text-[#9aa4bb]">
          <a className="hover:text-[#b7adff]" href="#scan">Scan</a>
          <a className="hover:text-[#b7adff]" href="#keys">Public keys</a>
          <a className="hover:text-[#b7adff]" href="#how">How it works</a>
          <a className="btn btn-ghost !px-3 !py-1.5" href="https://github.com/utachicodes/moveon" rel="noreferrer" target="_blank">GitHub</a>
        </nav>
      </header>

      <section className="pt-10 sm:pt-16" id="top">
        <p className="chip border-[#8b7cff]/40 text-[#b7adff]">post-quantum readiness for developers</p>
        <h1 className="mt-5 max-w-4xl text-4xl font-semibold leading-[1.1] tracking-tight sm:text-6xl">
          Know what depends on today&apos;s cryptography.
          <span className="block bg-gradient-to-r from-[#b7adff] to-[#3fd9bd] bg-clip-text text-transparent">Prepare for what comes next.</span>
        </h1>
        <p className="mt-5 max-w-2xl text-lg text-[#aab3c9]">
          Connect your software. Discover your cryptographic risks. Get a migration plan you can actually implement.
        </p>
        <div className="mt-7 flex flex-wrap gap-3">
          <a className="btn btn-primary" href="#scan">Run a readiness scan</a>
          <a className="btn btn-ghost" href="#keys">Check public keys</a>
        </div>
        <p className="mt-4 text-xs text-[#7d879e]">
          Read only scans. No account, no cookies. Quantum-vulnerable does not mean broken today.
        </p>
      </section>

      <section className="mt-14 grid gap-3 sm:grid-cols-3" id="how">
        {STEPS.map((step) => (
          <div className="card p-5" key={step.number}>
            <p className="mono text-xs text-[#8b7cff]">{step.number}</p>
            <h3 className="mt-2 text-lg font-semibold">{step.title}</h3>
            <p className="mt-2 text-sm leading-6 text-[#9aa4bb]">{step.text}</p>
          </div>
        ))}
      </section>

      <div className="mt-8"><ScanWorkspace /></div>
      <div className="mt-6"><KeyCheck /></div>

      <section className="mt-6 card p-5 sm:p-7">
        <p className="text-xs uppercase tracking-[0.18em] text-[#8b7cff]">03 / Scope</p>
        <h2 className="mt-1 text-2xl font-semibold">What a scan cannot see</h2>
        <div className="mt-4 grid gap-2 md:grid-cols-2">
          {LIMITATIONS.map((item, i) => (
            <p className="card-soft p-3 text-sm leading-6 text-[#9aa4bb]" key={i}>{item}</p>
          ))}
        </div>
        <p className="mt-4 text-sm text-[#cfd5e6]">
          Findings are leads for a human reviewer. Move On never claims a system is compromised, and never declares a system quantum-safe.
        </p>
      </section>

      <section className="mt-6 card p-5 sm:p-7" id="sources">
        <p className="text-xs uppercase tracking-[0.18em] text-[#8b7cff]">04 / Sources</p>
        <h2 className="mt-1 text-2xl font-semibold">Standards and verified news</h2>
        <div className="mt-4 grid gap-3 md:grid-cols-3">
          {SOURCES.map((source) => (
            <a className="card-soft block p-4 transition hover:border-[#8b7cff]" href={source.href} key={source.name} rel="noreferrer" target="_blank">
              <p className="font-medium">{source.name}</p>
              <p className="mt-1 text-sm text-[#9aa4bb]">{source.text}</p>
            </a>
          ))}
        </div>
        <p className="mt-4 text-xs text-[#7d879e]">
          Move On is independent. It is not endorsed, certified, or partnered with CIRG or NIST.
        </p>
      </section>

      <footer className="mt-12 flex flex-wrap items-center justify-between gap-3 border-t border-[#232a39] pt-6 text-sm text-[#7d879e]">
        <p>move on / post-quantum readiness, minus the hand waving</p>
        <div className="flex gap-4">
          <a className="hover:text-[#b7adff]" href="https://github.com/utachicodes/moveon" rel="noreferrer" target="_blank">Source</a>
          <a className="hover:text-[#b7adff]" href="https://github.com/matinzd/amiquantumready" rel="noreferrer" target="_blank">Key checks</a>
          <a className="hover:text-[#b7adff]" href="https://kokonutui.com" rel="noreferrer" target="_blank">Loading state</a>
        </div>
      </footer>
    </main>
  );
}
