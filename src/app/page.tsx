import KeyCheck from "@/components/key-check";
import ScanWorkspace from "@/components/scan-workspace";
import { LIMITATIONS } from "@/lib/standards";
import { SUPPORT_FACTS } from "@/lib/support";

const STEPS = [
  {
    title: "Discover",
    text: "Connect a public repository, check a website or SSH server, read an SBOM, upload files, or describe infrastructure outside your code.",
  },
  {
    title: "Understand",
    text: "Every finding shows the algorithm, where it was seen, confidence, exposure, and migration complexity.",
  },
  {
    title: "Migrate",
    text: "Get a prioritized roadmap, NIST replacements, verification tests, and evidence you can hand to a reviewer.",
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
  {
    name: "CIRG statement 1: lattice cryptography",
    text: "November 2026 assessment of Anthropic's lattice results and transition recommendations.",
    href: "https://cirg.org/statements/1/",
  },
];

export default function Home() {
  return (
    <main className="mx-auto max-w-5xl px-5 pb-20 sm:px-8">
      <header className="flex items-center justify-between py-7">
        <a className="text-sm font-semibold" href="#top">move on</a>
        <nav className="flex flex-wrap items-center gap-5 text-sm text-[#6b7280]">
          <a className="hover:text-[#18181b]" href="#scan">Scan</a>
          <a className="hover:text-[#18181b]" href="#keys">Public keys</a>
          <a className="hover:text-[#18181b]" href="#how">How it works</a>
          <a className="hover:text-[#18181b]" href="#support">Support</a>
          <a className="hover:text-[#18181b]" href="https://github.com/utachicodes/moveon" rel="noreferrer" target="_blank">GitHub</a>
        </nav>
      </header>

      <section className="pt-14 sm:pt-20" id="top">
        <h1 className="max-w-3xl text-4xl font-medium leading-[1.12] tracking-tight sm:text-5xl">
          Know what depends on today&apos;s cryptography.
          <span className="mt-1 block text-[#6b7280]">Prepare for what comes next.</span>
        </h1>
        <p className="mt-6 max-w-xl text-base leading-7 text-[#6b7280]">
          Connect your software. Discover your cryptographic risks. Get a migration plan you can actually implement.
        </p>
        <div className="mt-7 flex flex-wrap items-center gap-5">
          <a className="btn btn-primary" href="#scan">Run a readiness scan</a>
          <a className="text-sm text-[#6b7280] underline hover:text-[#18181b]" href="#keys">Check public keys</a>
        </div>
        <p className="mt-6 text-xs text-[#9ca3af]">
          No accounts. No saved scan data. No cookies. Page views are counted without cookies.
        </p>
      </section>

      <section className="mt-16 grid gap-8 border-t border-[#e5e5e7] pt-6 sm:grid-cols-3" id="how">
        {STEPS.map((step) => (
          <div key={step.title}>
            <h3 className="text-sm font-medium">{step.title}</h3>
            <p className="mt-2 text-sm leading-6 text-[#6b7280]">{step.text}</p>
          </div>
        ))}
      </section>

      <div className="mt-16"><ScanWorkspace /></div>
      <div className="mt-12"><KeyCheck /></div>

      <section className="mt-16 border-t border-[#e5e5e7] pt-6">
        <h2 className="text-xl font-medium">What a scan cannot see</h2>
        <ul className="mt-4 space-y-2">
          {LIMITATIONS.map((item, i) => (
            <li className="text-sm leading-6 text-[#6b7280]" key={i}>- {item}</li>
          ))}
        </ul>
        <p className="mt-5 text-sm leading-6">
          Findings are leads for a human reviewer. Move On never claims a system is compromised, and never declares a system quantum-safe.
        </p>
      </section>

      <section className="mt-16 border-t border-[#e5e5e7] pt-6" id="support">
        <h2 className="text-xl font-medium">Vendor and standard support</h2>
        <p className="mt-2 text-sm leading-6 text-[#6b7280]">
          Every claim below is dated and linked. If a vendor has not published a fact, it is not listed here.
        </p>
        <div className="mt-4 divide-y divide-[#e5e5e7]">
          {SUPPORT_FACTS.map((fact) => (
            <div className="py-4" key={fact.id}>
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <p className="text-sm font-medium">{fact.title}</p>
                <p className="text-xs text-[#9ca3af]">{fact.area} / checked {fact.checked}</p>
              </div>
              <p className="mt-1 text-sm leading-6 text-[#6b7280]">{fact.statement}</p>
              <a className="mt-2 inline-block text-xs underline decoration-[#d4d4d8]" href={fact.source} rel="noreferrer" target="_blank">{fact.sourceLabel}</a>
            </div>
          ))}
        </div>
      </section>

      <section className="mt-16 border-t border-[#e5e5e7] pt-6" id="sources">
        <h2 className="text-xl font-medium">Standards and verified news</h2>
        <div className="mt-4 divide-y divide-[#e5e5e7]">
          {SOURCES.map((source) => (
            <a className="flex flex-wrap items-baseline justify-between gap-2 py-3 text-sm" href={source.href} key={source.name} rel="noreferrer" target="_blank">
              <span className="font-medium underline decoration-[#d4d4d8]">{source.name}</span>
              <span className="text-[#6b7280]">{source.text}</span>
            </a>
          ))}
        </div>
        <p className="mt-4 text-xs text-[#9ca3af]">
          Move On is independent. It is not endorsed, certified, or partnered with CIRG or NIST.
        </p>
      </section>

      <footer className="mt-16 flex flex-wrap items-center justify-between gap-3 border-t border-[#e5e5e7] pt-6 text-xs text-[#9ca3af]">
        <p>move on / post-quantum readiness</p>
        <div className="flex gap-4">
          <a className="hover:text-[#18181b]" href="https://github.com/utachicodes/moveon" rel="noreferrer" target="_blank">Source</a>
          <a className="hover:text-[#18181b]" href="https://github.com/matinzd/amiquantumready" rel="noreferrer" target="_blank">Key checks</a>
          <a className="hover:text-[#18181b]" href="https://kokonutui.com" rel="noreferrer" target="_blank">Loading state</a>
        </div>
      </footer>
    </main>
  );
}
