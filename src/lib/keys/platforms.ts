// moveon-scan-ignore: platform support data names algorithms
// Verified facts from matinzd/amiquantumready (MIT license).
// Every value here should be checked against a primary source and dated.

export interface Platform {
  id: "github" | "gitlab";
  name: string;
  host: string;
  keySettings: string;
  rsaMinimum?: { bits: number; since: string };
  pqKex: string[];
  checked: string;
}

export const GITHUB: Platform = {
  id: "github",
  name: "GitHub",
  host: "github.com",
  keySettings: "GitHub -> Settings -> SSH and GPG keys",
  rsaMinimum: { bits: 3072, since: "October 14, 2026" },
  pqKex: ["sntrup761x25519-sha512", "mlkem768x25519-sha256"],
  checked: "November 2026",
};

export const GITLAB: Platform = {
  id: "gitlab",
  name: "GitLab",
  host: "gitlab.com",
  keySettings: "GitLab -> avatar -> Edit profile -> Access -> SSH keys",
  pqKex: ["mlkem768x25519-sha256"],
  checked: "November 2026",
};

export const PLATFORMS = { github: GITHUB, gitlab: GITLAB } as const;
