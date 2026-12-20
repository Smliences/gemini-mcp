import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expandHome } from '../config.js';

export class PathSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathSecurityError';
  }
}

export interface PathGuardOptions {
  workspaceRoots: string[];
  stateDir: string;
  extraDeniedPatterns?: string[];
}

const SENSITIVE_HOME_DIRS = [
  '.ssh',
  '.aws',
  '.gnupg',
  '.kube',
  '.docker',
  '.config/gcloud',
  '.config/gh',
  '.netrc',
  '.npmrc',
  '.pypirc',
  'Library/Keychains',
  'Library/Application Support/Google/Chrome',
  'Library/Application Support/Firefox',
  'Library/Application Support/BraveSoftware',
  'Library/Application Support/Microsoft Edge',
  'Library/Cookies',
];

const SENSITIVE_BASENAME_REGEXES = [
  /^\.env(\..+)?$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.p12$/i,
  /\.pfx$/i,
  /\.keystore$/i,
  /\.jks$/i,
  /^secrets\.json$/i,
  /^credentials\.json$/i,
];

function canonicalizeExistingOrParent(targetPath: string): string {
  const absolute = path.resolve(targetPath);
  try {
    return fs.realpathSync.native(absolute);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT' && code !== 'ENOTDIR') {
      throw err;
    }
  }

  const missingParts: string[] = [];
  let cursor = absolute;
  while (true) {
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return absolute;
    }
    missingParts.unshift(path.basename(cursor));
    cursor = parent;
    try {
      const realParent = fs.realpathSync.native(cursor);
      return path.join(realParent, ...missingParts);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        throw err;
      }
    }
  }
}

function isInsideRoot(candidate: string, root: string): boolean {
  const rel = path.relative(root, candidate);
  if (rel === '') return true;
  return !rel.startsWith('..') && !path.isAbsolute(rel);
}

export class PathGuard {
  public readonly workspaceRoots: string[];
  private readonly deniedAbsolutePrefixes: string[];
  private readonly extraDeniedRegexes: RegExp[];

  constructor(options: PathGuardOptions) {
    if (options.workspaceRoots.length === 0) {
      throw new Error('At least one workspace root must be configured.');
    }

    this.workspaceRoots = options.workspaceRoots.map((r) => {
      const resolved = path.resolve(expandHome(r));
      return canonicalizeExistingOrParent(resolved);
    });

    const home = os.homedir();
    const stateReal = canonicalizeExistingOrParent(path.resolve(options.stateDir));

    this.deniedAbsolutePrefixes = [
      stateReal,
      ...SENSITIVE_HOME_DIRS.map((rel) =>
        canonicalizeExistingOrParent(path.join(home, rel))
      ),
    ];

    this.extraDeniedRegexes = (options.extraDeniedPatterns ?? []).map(
      (p) => new RegExp(p, 'i')
    );
  }

  public get defaultRoot(): string {
    return this.workspaceRoots[0] as string;
  }

  /**
   * Resolves a user-supplied path (relative to defaultRoot or baseDir, or absolute)
   * and enforces workspace containment + sensitive path blocking.
   */
  public resolve(
    inputPath: string,
    opts: { baseDir?: string; allowGitDir?: boolean; allowMissing?: boolean } = {}
  ): string {
    if (typeof inputPath !== 'string' || inputPath.length === 0) {
      throw new PathSecurityError('Path must be a non-empty string.');
    }
    if (inputPath.includes('\0')) {
      throw new PathSecurityError('Path must not contain null bytes.');
    }
    // Block UNC-style mixed slash paths.
    if (/^(\\\\|\/\/|\/\\|\\\/)/.test(inputPath)) {
      throw new PathSecurityError(`Network/UNC path is not allowed: ${inputPath}`);
    }

    const expanded = expandHome(inputPath);
    const base = opts.baseDir
      ? canonicalizeExistingOrParent(opts.baseDir)
      : this.defaultRoot;

    const candidateAbs = path.isAbsolute(expanded)
      ? path.resolve(expanded)
      : path.resolve(base, expanded);

    const canonical = canonicalizeExistingOrParent(candidateAbs);

    // 1. Check explicit sensitive absolute prefixes (e.g., ~/.ssh, ~/.gemini-mcp).
    for (const prefix of this.deniedAbsolutePrefixes) {
      if (isInsideRoot(canonical, prefix)) {
        throw new PathSecurityError(`Access denied to sensitive path: ${inputPath}`);
      }
    }

    // 2. Check workspace containment.
    const inWorkspace = this.workspaceRoots.some((root) => isInsideRoot(canonical, root));
    if (!inWorkspace) {
      throw new PathSecurityError(
        `Path escapes allowed workspace roots: ${inputPath}`
      );
    }

    // 3. Check sensitive filenames & extra patterns.
    const segments = canonical.split(path.sep);
    if (!opts.allowGitDir && segments.includes('.git')) {
      throw new PathSecurityError(
        `Direct file access inside .git is blocked; use git_* tools instead: ${inputPath}`
      );
    }

    const basename = path.basename(canonical);
    for (const re of SENSITIVE_BASENAME_REGEXES) {
      if (re.test(basename)) {
        throw new PathSecurityError(`Access denied to sensitive file: ${basename}`);
      }
    }

    for (const re of this.extraDeniedRegexes) {
      if (re.test(canonical)) {
        throw new PathSecurityError(`Path blocked by configured deny pattern: ${inputPath}`);
      }
    }

    // 4. Optional existence check (after security checks to avoid leaking existence).
    if (opts.allowMissing === false && !fs.existsSync(canonical)) {
      throw new PathSecurityError(`Path does not exist: ${inputPath}`);
    }

    return canonical;
  }

  /**
   * Resolves a working directory for git / shell commands.
   */
  public resolveDir(inputDir?: string): string {
    const resolved = this.resolve(inputDir ?? this.defaultRoot, {
      allowGitDir: false,
      allowMissing: false,
    });
    const stat = fs.statSync(resolved);
    if (!stat.isDirectory()) {
      throw new PathSecurityError(`Expected directory, got file: ${inputDir ?? resolved}`);
    }
    return resolved;
  }

  /**
   * Returns a compact workspace-relative path for display/audit logs.
   */
  public displayPath(canonicalPath: string): string {
    for (const root of this.workspaceRoots) {
      if (isInsideRoot(canonicalPath, root)) {
        const rel = path.relative(root, canonicalPath);
        return rel === '' ? '.' : rel;
      }
    }
    return canonicalPath;
  }
}
