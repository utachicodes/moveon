// Never store or return key material, tokens, or passwords from scanned files.
// This runs on every evidence snippet before it reaches a report or the AI.

const PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----[^\n]*(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?/g;
const SECRET_ASSIGNMENT = /\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\b\s*[:=]\s*["'`]?[^\s"'`,\}]{6,}/gi;
const LONG_B64 = /\b[A-Za-z0-9+/]{60,}={0,2}\b/g;

export function redact(text: string): string {
  return text
    .replace(PRIVATE_KEY, "[private key material redacted]")
    .replace(SECRET_ASSIGNMENT, "$1=[redacted]")
    .replace(LONG_B64, "[long encoded value redacted]")
    .trim()
    .slice(0, 240);
}
