import { createHash } from "node:crypto";

// PII patterns for inline regex detection
const PII_PATTERNS = [
  { name: "email", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, mask: (m) => m[0] + "***@" + m.split("@")[1].split(".")[0].charAt(0) + "***." + m.split(".").pop() },
  { name: "credit_card", regex: /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, mask: () => "****-****-****-****" },
  { name: "ssn", regex: /\b\d{3}-\d{2}-\d{4}\b/g, mask: () => "***-**-****" },
  { name: "phone", regex: /\b\+?1?[-.]?\(?\d{3}\)?[-.]?\d{3}[-.]?\d{4}\b/g, mask: (m) => m.replace(/\d/g, "*") },
  { name: "ipv4", regex: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, mask: () => "***.***.***.***" },
];

// Secret/API key patterns
const SECRET_PATTERNS = [
  { name: "openai_key", regex: /\bsk-[A-Za-z0-9_-]{32,}\b/g, mask: () => "sk-***REDACTED***" },
  { name: "anthropic_key", regex: /\bsk-ant-[A-Za-z0-9]{32,}\b/g, mask: () => "sk-ant-***REDACTED***" },
  { name: "github_token", regex: /\bghp_[A-Za-z0-9]{36,}\b/g, mask: () => "ghp_***REDACTED***" },
  { name: "jwt", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, mask: () => "eyJ***.***.***" },
  { name: "aws_key", regex: /\bAKIA[0-9A-Z]{16}\b/g, mask: () => "AKIA***REDACTED***" },
  { name: "generic_api_key", regex: /\b(?:api[_-]?key|apikey|secret|token|auth)\s*[=:]\s*["']?[A-Za-z0-9_\-.]{20,}["']?/gi, mask: (m) => m.replace(/=.*/, "= ***REDACTED***") },
];

export function maskPII(text) {
  let masked = String(text);
  for (const { name, regex, mask } of PII_PATTERNS) {
    masked = masked.replace(regex, (match) => {
      return typeof mask === "function" ? mask(match) : mask;
    });
  }
  return masked;
}

export function maskSecrets(text) {
  let masked = String(text);
  for (const { name, regex, mask } of SECRET_PATTERNS) {
    masked = masked.replace(regex, (match) => {
      return typeof mask === "function" ? mask(match) : mask;
    });
  }
  return masked;
}

export function maskAll(text) {
  return maskSecrets(maskPII(String(text)));
}

export function hashSensitiveValue(value) {
  return "sha256:" + createHash("sha256").update(String(value)).digest("hex").substring(0, 16);
}
