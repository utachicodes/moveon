// moveon-scan-ignore: support matrix data names algorithms
// Dated, sourced facts about post-quantum support. Every entry carries the
// date it was checked and a primary or project source. Claims are kept narrow
// on purpose: if a vendor has not published a fact, we do not invent one.

export interface SupportFact {
  id: string;
  area: string;
  title: string;
  statement: string;
  checked: string;
  source: string;
  sourceLabel: string;
}

export const SUPPORT_FACTS: SupportFact[] = [
  {
    id: "nist-standards",
    area: "Standards",
    title: "FIPS 203, 204 and 205",
    statement: "NIST finalized ML-KEM for key establishment, ML-DSA for signatures, and SLH-DSA as a stateless signature backup in August 2024. Use ML-KEM for encryption or key exchange and ML-DSA for signatures.",
    checked: "November 2026",
    source: "https://www.nist.gov/pqc",
    sourceLabel: "NIST PQC",
  },
  {
    id: "nist-migration",
    area: "Standards",
    title: "Migration planning horizon",
    statement: "NIST's migration guidance uses a 2035 horizon for moving away from RSA and elliptic curve cryptography. Treat it as a planning target, not a deadline or a claim that systems break in 2035.",
    checked: "November 2026",
    source: "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
    sourceLabel: "NCCoE migration guidance",
  },
  {
    id: "github-ssh",
    area: "Code hosts",
    title: "GitHub SSH",
    statement: "GitHub accepts sntrup761x25519-sha512 and mlkem768x25519-sha256 for SSH key exchange, but no post-quantum SSH key type. New RSA keys must be at least 3072 bits since October 14, 2026.",
    checked: "November 2026",
    source: "https://github.blog/changelog/2026-09-22-security-improvements-for-ssh",
    sourceLabel: "GitHub changelog",
  },
  {
    id: "gitlab-ssh",
    area: "Code hosts",
    title: "GitLab.com SSH",
    statement: "GitLab.com negotiates mlkem768x25519-sha256 for SSH key exchange. It does not accept post-quantum SSH key types.",
    checked: "November 2026",
    source: "https://docs.gitlab.com/user/ssh/",
    sourceLabel: "GitLab SSH docs",
  },
  {
    id: "browsers",
    area: "Browsers",
    title: "Desktop and mobile browsers",
    statement: "Hybrid post-quantum key exchange is available in Chrome 131 or later, Firefox 132 or later on desktop, and Safari on iOS 26 and macOS 26. A VPN or HTTPS inspection proxy can replace it with a classical connection.",
    checked: "November 2026",
    source: "https://github.com/matinzd/amiquantumready",
    sourceLabel: "Am I Quantum Ready browser guidance",
  },
  {
    id: "cloudflare",
    area: "Infrastructure",
    title: "Cloudflare TLS",
    statement: "Cloudflare has offered hybrid post-quantum TLS since 2023 and publishes a public endpoint that reports the negotiated key exchange.",
    checked: "November 2026",
    source: "https://blog.cloudflare.com/post-quantum-tls/",
    sourceLabel: "Cloudflare blog",
  },
  {
    id: "openssh",
    area: "Infrastructure",
    title: "OpenSSH key exchange",
    statement: "Recent OpenSSH releases offer hybrid post-quantum key exchange. Whether it is negotiated depends on both ends and on the configured algorithms, so check the live server rather than assuming from a version number.",
    checked: "November 2026",
    source: "https://www.openssh.com/",
    sourceLabel: "OpenSSH",
  },
  {
    id: "certificates",
    area: "Web PKI",
    title: "Public certificate authorities",
    statement: "Public CAs do not yet issue ML-DSA certificates by default. Confirm your CA's current support before planning certificate migration, and do not deploy an unverified implementation.",
    checked: "November 2026",
    source: "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
    sourceLabel: "NCCoE migration guidance",
  },
  {
    id: "cirg",
    area: "Incidents",
    title: "CIRG statement 1: lattice cryptography",
    statement: "On November 30, 2026 the Cryptography Incident Review Group published its first statement on Anthropic's lattice-cryptography results. It says the reported quantum attack on module lattices falls far short of compromising the NIST standards ML-KEM and ML-DSA, and reports no improved classical attacks on mainstream lattices or improved quantum attacks on unstructured lattices. The significance is asymptotic, not a practical break of current parameters.",
    checked: "December 2026",
    source: "https://cirg.org/statements/1/",
    sourceLabel: "CIRG statement 1",
  },
  {
    id: "cirg-guidance",
    area: "Guidance",
    title: "CIRG transition recommendations",
    statement: "CIRG recommends continuing the post-quantum transition, choosing the highest security level each application supports, using hybrids that combine different mathematical foundations, and designing systems so individual schemes can be replaced quickly. It also urges NIST to standardize diverse designs and frontier AI labs to share findings with the cryptographic community.",
    checked: "December 2026",
    source: "https://cirg.org/statements/1/",
    sourceLabel: "CIRG statement 1",
  },
];
