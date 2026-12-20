import path from 'node:path';

export class CommandSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CommandSecurityError';
  }
}

interface DenyRule {
  reason: string;
  pattern: RegExp;
}

const DEFAULT_DENY_RULES: DenyRule[] = [
  {
    reason: 'Recursive deletion of root, home, or parent directory is blocked',
    pattern:
      /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+)(?:-[a-zA-Z]+\s+)*(?:\/|~|\$HOME|\$\{HOME\}|\/\*|~\/\*|\.\.\/?)(?:\s|$|;|&|\|)/,
  },
  {
    reason: 'Privilege escalation (sudo/su/doas) is blocked',
    pattern: /(?:^|[;&|(\s])(?:sudo|su|doas)(?:\s|$)/,
  },
  {
    reason: 'Filesystem formatting / raw disk write commands are blocked',
    pattern: /(?:^|[;&|(\s])(?:mkfs(?:\.\w+)?|fdisk|diskutil\s+erase|dd\s+.*of=\/dev\/)/i,
  },
  {
    reason: 'System power control commands are blocked',
    pattern: /(?:^|[;&|(\s])(?:shutdown|reboot|halt|poweroff)(?:\s|$)/,
  },
  {
    reason: 'Fork bomb pattern is blocked',
    pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/,
  },
  {
    reason: 'Piping remote download directly into a shell is blocked',
    pattern: /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|dash|ksh|node|python3?)\b/i,
  },
  {
    reason: 'Force pushing git history is blocked',
    pattern: /\bgit\b[^;&|\n]*\bpush\b[^;&|\n]*(?:\s--force(?:-with-lease)?(?:\s|$)|\s-[a-zA-Z]*f[a-zA-Z]*(?:\s|$)|\s\+[a-zA-Z0-9_/-]+)/i,
  },
  {
    reason: 'Destructive git clean (-fdx) is blocked',
    pattern: /\bgit\b[^;&|\n]*\bclean\b[^;&|\n]*(?:-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*x|-[a-zA-Z]*x[a-zA-Z]*d[a-zA-Z]*f|--force.*-x)/i,
  },
  {
    reason: 'Accessing sensitive credential directories is blocked',
    pattern:
      /(?:~|\$HOME|\$\{HOME\}|\/Users\/[^/\s]+|\/home\/[^/\s]+)\/(?:\.ssh|\.aws|\.gnupg|\.kube|Library\/Keychains|\.gemini-mcp)\b/i,
  },
  {
    reason: 'Accessing MCP state/secrets file directly is blocked',
    pattern: /\.gemini-mcp|secrets\.json/i,
  },
];

const SAFE_ENV_KEYS = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TERM',
  'COLORTERM',
  'LANG',
  'LANGUAGE',
  'TMPDIR',
  'TEMP',
  'TMP',
  'TZ',
  'EDITOR',
  'VISUAL',
  'PAGER',
  'PWD',
  'NODE_ENV',
  'PNPM_HOME',
  'NPM_CONFIG_CACHE',
  'COREPACK_HOME',
  'XDG_CONFIG_HOME',
  'XDG_CACHE_HOME',
  'XDG_DATA_HOME',
  'XDG_RUNTIME_DIR',
  'NO_COLOR',
  'FORCE_COLOR',
  'CI',
]);

export class CommandGuard {
  private readonly rules: DenyRule[];
  private readonly stateDir: string;

  constructor(options: { stateDir: string; extraDeniedPatterns?: string[] }) {
    this.stateDir = path.resolve(options.stateDir);
    this.rules = [
      ...DEFAULT_DENY_RULES,
      ...(options.extraDeniedPatterns ?? []).map((p) => ({
        reason: `Command matched configured deny pattern: ${p}`,
        pattern: new RegExp(p, 'i'),
      })),
    ];
  }

  public check(command: string): void {
    const trimmed = command.trim();
    if (!trimmed) {
      throw new CommandSecurityError('Command must not be empty.');
    }
    if (trimmed.includes('\0')) {
      throw new CommandSecurityError('Command must not contain null bytes.');
    }

    // Light normalization for quote-split obfuscation (e.g., s'u'do).
    const dequoted = trimmed.replace(/['"]/g, '');

    if (trimmed.includes(this.stateDir) || dequoted.includes(this.stateDir)) {
      throw new CommandSecurityError(
        'Command references the MCP state directory, which is blocked.'
      );
    }

    for (const rule of this.rules) {
      if (rule.pattern.test(trimmed) || rule.pattern.test(dequoted)) {
        throw new CommandSecurityError(rule.reason);
      }
    }
  }

  /**
   * Builds a sanitized environment map containing only safe non-secret keys.
   */
  public sanitizedEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (value === undefined) continue;
      if (SAFE_ENV_KEYS.has(key) || key.startsWith('LC_')) {
        env[key] = value;
      }
    }
    env.GIT_TERMINAL_PROMPT = '0';
    env.GIT_PAGER = 'cat';
    env.PAGER = 'cat';
    for (const [key, value] of Object.entries(extra)) {
      env[key] = value;
    }
    return env;
  }
}
