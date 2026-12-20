import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface AppConfig {
  /** HTTP listen host (keep 127.0.0.1 when fronted by Tailscale Funnel). */
  host: string;
  /** HTTP listen port. */
  port: number;
  /**
   * Public HTTPS base URL exposed by Tailscale Funnel, e.g.
   * "https://my-mac.tail1234.ts.net". When omitted, derived from Host header
   * only if explicitly allowed or defaults to http://127.0.0.1:<port>.
   */
  publicBaseUrl?: string;
  /** Allowed workspace root directories. All file/git/shell tools are scoped inside these. */
  workspaceRoots: string[];
  /** Directory storing config, secrets, undo backups, and audit logs. */
  stateDir: string;
  /** Maximum bytes allowed for read_file responses. */
  maxReadBytes: number;
  /** Maximum characters returned from shell / git commands. */
  maxOutputChars: number;
  /** Default command timeout in milliseconds. */
  commandTimeoutMs: number;
  /** Maximum undo snapshots kept per server lifetime. */
  maxUndoSnapshots: number;
  /** Access token TTL in seconds. */
  accessTokenTtlSec: number;
  /** Refresh token TTL in seconds. */
  refreshTokenTtlSec: number;
  /**
   * Whether to trust X-Forwarded-Proto / Host headers from the local proxy (Tailscale Funnel).
   */
  trustProxy: boolean;
  /** Extra sensitive path glob/segment patterns to deny. */
  extraDeniedPathPatterns: string[];
  /** Extra command regex strings to deny in relaxed mode. */
  extraDeniedCommandPatterns: string[];
}

export function defaultStateDir(): string {
  return process.env.GEMINI_MCP_STATE_DIR
    ? path.resolve(process.env.GEMINI_MCP_STATE_DIR)
    : path.join(os.homedir(), '.gemini-mcp');
}

export function configFilePath(stateDir = defaultStateDir()): string {
  return path.join(stateDir, 'config.json');
}

export function secretsFilePath(stateDir = defaultStateDir()): string {
  return path.join(stateDir, 'secrets.json');
}

export function auditLogPath(stateDir = defaultStateDir()): string {
  return path.join(stateDir, 'audit.jsonl');
}

export function undoDirPath(stateDir = defaultStateDir()): string {
  return path.join(stateDir, 'undo');
}

export function defaultConfig(stateDir = defaultStateDir()): AppConfig {
  return {
    host: '127.0.0.1',
    port: 3847,
    workspaceRoots: [process.cwd()],
    stateDir,
    maxReadBytes: 256 * 1024,
    maxOutputChars: 64 * 1024,
    commandTimeoutMs: 60_000,
    maxUndoSnapshots: 50,
    accessTokenTtlSec: 3600,
    refreshTokenTtlSec: 30 * 24 * 3600,
    trustProxy: true,
    extraDeniedPathPatterns: [],
    extraDeniedCommandPatterns: [],
  };
}

export function ensureStateDir(stateDir: string): void {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
}

export function normalizeBaseUrl(raw: string): string {
  const url = new URL(raw);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error(`Invalid publicBaseUrl protocol: ${url.protocol}`);
  }
  return url.origin + url.pathname.replace(/\/+$/, '');
}

export function loadConfig(): AppConfig {
  const stateDir = defaultStateDir();
  const defaults = defaultConfig(stateDir);
  const cfgPath = configFilePath(stateDir);

  let fileCfg: Partial<AppConfig> = {};
  if (fs.existsSync(cfgPath)) {
    const raw = fs.readFileSync(cfgPath, 'utf8');
    fileCfg = JSON.parse(raw) as Partial<AppConfig>;
  }

  const envRoots = process.env.GEMINI_MCP_WORKSPACES
    ? process.env.GEMINI_MCP_WORKSPACES.split(path.delimiter)
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;

  const envPort = process.env.GEMINI_MCP_PORT
    ? Number.parseInt(process.env.GEMINI_MCP_PORT, 10)
    : undefined;

  const rawRoots = envRoots ?? fileCfg.workspaceRoots ?? defaults.workspaceRoots;
  const workspaceRoots = rawRoots.map((r) => path.resolve(expandHome(r)));

  const publicBaseUrlRaw =
    process.env.GEMINI_MCP_PUBLIC_URL ?? fileCfg.publicBaseUrl ?? undefined;

  return {
    host: process.env.GEMINI_MCP_HOST ?? fileCfg.host ?? defaults.host,
    port: Number.isFinite(envPort) ? (envPort as number) : (fileCfg.port ?? defaults.port),
    publicBaseUrl: publicBaseUrlRaw ? normalizeBaseUrl(publicBaseUrlRaw) : undefined,
    workspaceRoots,
    stateDir,
    maxReadBytes: fileCfg.maxReadBytes ?? defaults.maxReadBytes,
    maxOutputChars: fileCfg.maxOutputChars ?? defaults.maxOutputChars,
    commandTimeoutMs: fileCfg.commandTimeoutMs ?? defaults.commandTimeoutMs,
    maxUndoSnapshots: fileCfg.maxUndoSnapshots ?? defaults.maxUndoSnapshots,
    accessTokenTtlSec: fileCfg.accessTokenTtlSec ?? defaults.accessTokenTtlSec,
    refreshTokenTtlSec: fileCfg.refreshTokenTtlSec ?? defaults.refreshTokenTtlSec,
    trustProxy: fileCfg.trustProxy ?? defaults.trustProxy,
    extraDeniedPathPatterns: fileCfg.extraDeniedPathPatterns ?? [],
    extraDeniedCommandPatterns: fileCfg.extraDeniedCommandPatterns ?? [],
  };
}

export function writeDefaultConfigFile(workspaceRoots?: string[]): string {
  const stateDir = defaultStateDir();
  ensureStateDir(stateDir);
  const cfgPath = configFilePath(stateDir);
  const cfg = defaultConfig(stateDir);
  if (workspaceRoots && workspaceRoots.length > 0) {
    cfg.workspaceRoots = workspaceRoots.map((r) => path.resolve(expandHome(r)));
  }
  const { stateDir: _omit, ...serializable } = cfg;
  fs.writeFileSync(cfgPath, JSON.stringify(serializable, null, 2) + '\n', { mode: 0o600 });
  return cfgPath;
}

export function expandHome(inputPath: string): string {
  if (inputPath === '~') return os.homedir();
  if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return inputPath;
}
