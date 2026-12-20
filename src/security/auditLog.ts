import fs from 'node:fs';
import path from 'node:path';

export interface AuditRecord {
  timestamp: string;
  event: 'tool_call' | 'oauth' | 'auth_fail' | 'server';
  name: string;
  ok: boolean;
  durationMs?: number;
  detail?: unknown;
  error?: string;
}

const SECRET_PATTERNS: RegExp[] = [
  /(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi,
  /(sk-[A-Za-z0-9]{16,})/g,
  /(gh[pousr]_[A-Za-z0-9]{20,})/g,
  /(AIza[0-9A-Za-z_-]{20,})/g,
  /((?:access_token|refresh_token|client_secret|owner_code|code_verifier)=)[^&\s"']+/gi,
];

export function redactSecrets(input: string): string {
  let out = input;
  for (const re of SECRET_PATTERNS) {
    out = out.replace(re, (_match, prefix?: string) => {
      if (prefix && (prefix.includes(' ') || prefix.includes('='))) {
        return `${prefix}[REDACTED]`;
      }
      return '[REDACTED]';
    });
  }
  return out;
}

function sanitizeValue(value: unknown, maxStr = 300): unknown {
  if (typeof value === 'string') {
    const redacted = redactSecrets(value);
    return redacted.length > maxStr ? `${redacted.slice(0, maxStr)}…(${redacted.length} chars)` : redacted;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeValue(item, maxStr));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (/secret|token|password|owner.?code|verifier/i.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeValue(v, maxStr);
      }
    }
    return out;
  }
  return value;
}

export class AuditLog {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  }

  public record(entry: Omit<AuditRecord, 'timestamp'>): void {
    const full: AuditRecord = {
      timestamp: new Date().toISOString(),
      ...entry,
      detail: entry.detail !== undefined ? sanitizeValue(entry.detail) : undefined,
      error: entry.error !== undefined ? redactSecrets(entry.error) : undefined,
    };
    try {
      fs.appendFileSync(this.filePath, JSON.stringify(full) + '\n', { mode: 0o600 });
    } catch {
      // Auditing must never crash the server.
    }
  }
}
