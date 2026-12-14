// moveon-scan-ignore: standards data table names algorithms
// A small, explicit knowledge base. Everything here is traceable to NIST
// FIPS 203/204/205 and the NIST PQC migration guidance. No unverified
// library or implementation is recommended.

import type { Algorithm } from "./types";

export const REPLACEMENTS: Record<Algorithm, { primary: string; note: string; references: string[] }> = {
  RSA: {
    primary: "ML-DSA (FIPS 204) for signatures; ML-KEM (FIPS 203) for key establishment",
    note: "RSA does one of two jobs. Pick the matching replacement. ML-KEM is not a signature scheme.",
    references: ["https://www.nist.gov/pqc", "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/"],
  },
  ECDSA: {
    primary: "ML-DSA (FIPS 204), with SLH-DSA (FIPS 205) where stateless signatures are needed",
    note: "ECDSA is a signature scheme. Do not replace it with ML-KEM.",
    references: ["https://www.nist.gov/pqc"],
  },
  Ed25519: {
    primary: "ML-DSA (FIPS 204)",
    note: "Ed25519 is strong classically but quantum-vulnerable. FIDO security keys need a firmware or protocol upgrade.",
    references: ["https://www.nist.gov/pqc"],
  },
  DSA: {
    primary: "ML-DSA (FIPS 204)",
    note: "DSA is deprecated today. Replace it now, independently of quantum risk.",
    references: ["https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/"],
  },
  ECDH: {
    primary: "ML-KEM (FIPS 203), usually as a hybrid alongside X25519",
    note: "Key establishment is not signing. Hybrid deployments protect against both classical and quantum attackers.",
    references: ["https://www.nist.gov/pqc"],
  },
  TLS: {
    primary: "TLS 1.3 with a hybrid post-quantum key exchange such as X25519MLKEM768",
    note: "Upgrade legacy protocols now. Certificate signatures move to ML-DSA when the PKI supports it.",
    references: ["https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/"],
  },
  JWT: {
    primary: "ML-DSA signatures when your JOSE stack supports them",
    note: "Keep an interoperable verification path for legacy clients during the transition.",
    references: ["https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/"],
  },
  Unknown: {
    primary: "Identify the algorithm first, then map it to a FIPS 203/204/205 replacement",
    note: "Do not assume an unrecognized dependency is safe or unsafe.",
    references: ["https://www.nist.gov/pqc"],
  },
};

export const LIMITATIONS = [
  "A repository scan cannot discover managed cloud services, proprietary SaaS, runtime configuration, or external TLS endpoints.",
  "A dependency in a manifest does not prove the code path is used at runtime. Confirm each suspected finding with an owner.",
  "Quantum-vulnerable means a sufficiently large future quantum computer could break the scheme. It does not mean broken today.",
  "A reported cryptanalytic advance is not proof that a standard is broken. Check dated primary sources, such as CIRG statements, before changing a migration plan.",
  "No account or project is declared quantum-safe by this tool. Human review is required before production changes.",
];
