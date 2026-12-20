import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AppConfig } from '../config.js';
import type { AuditLog } from '../security/auditLog.js';
import { redactSecrets } from '../security/auditLog.js';
import type { CommandGuard } from '../security/commandGuard.js';
import type { PathGuard } from '../security/pathGuard.js';
import type { UndoStore } from '../security/undoStore.js';

export interface ToolContext {
  config: AppConfig;
  pathGuard: PathGuard;
  commandGuard: CommandGuard;
  undoStore: UndoStore;
  auditLog: AuditLog;
}

export interface ExecResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  truncated: boolean;
}

export function truncateText(text: string, maxChars: number): { text: string; truncated: boolean } {
  if (text.length <= maxChars) {
    return { text, truncated: false };
  }
  return {
    text: `${text.slice(0, maxChars)}\n... [truncated, ${text.length - maxChars} more chars]`,
    truncated: true,
  };
}

export function atomicWriteFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = path.join(
    path.dirname(filePath),
    `.${path.basename(filePath)}.${process.pid}.${Date.now()}.tmp`
  );
  fs.writeFileSync(tmpPath, content, 'utf8');
  fs.renameSync(tmpPath, filePath);
}

export function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  let nonPrintable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const byte = buf[i];
    if (byte === undefined) continue;
    if (byte === 0) return true;
    if (byte < 7 || (byte > 14 && byte < 32)) {
      nonPrintable++;
    }
  }
  return sampleLen > 0 && nonPrintable / sampleLen > 0.2;
}

export function runProcess(
  command: string,
  args: string[],
  options: {
    cwd: string;
    env: NodeJS.ProcessEnv;
    timeoutMs: number;
    maxOutputChars: number;
    shell?: boolean;
  }
): Promise<ExecResult> {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      shell: options.shell ?? false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let totalBytes = 0;
    const hardByteLimit = options.maxOutputChars * 4;
    let truncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      setTimeout(() => {
        if (!child.killed) {
          child.kill('SIGKILL');
        }
      }, 2000).unref();
    }, options.timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (totalBytes < hardByteLimit) {
        stdoutChunks.push(chunk);
        totalBytes += chunk.length;
      } else {
        truncated = true;
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (totalBytes < hardByteLimit) {
        stderrChunks.push(chunk);
        totalBytes += chunk.length;
      } else {
        truncated = true;
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        exitCode: 1,
        signal: null,
        stdout: '',
        stderr: redactSecrets(err.message),
        timedOut: false,
        truncated: false,
      });
    });

    child.on('close', (code, signal) => {
      clearTimeout(timer);
      const outRaw = redactSecrets(Buffer.concat(stdoutChunks).toString('utf8'));
      const errRaw = redactSecrets(Buffer.concat(stderrChunks).toString('utf8'));
      const outT = truncateText(outRaw, options.maxOutputChars);
      const errT = truncateText(errRaw, Math.floor(options.maxOutputChars / 2));
      resolve({
        exitCode: code,
        signal,
        stdout: outT.text,
        stderr: errT.text,
        timedOut,
        truncated: truncated || outT.truncated || errT.truncated,
      });
    });
  });
}

export function formatExecResult(res: ExecResult): string {
  const parts: string[] = [];
  if (res.timedOut) {
    parts.push('[TIMED OUT]');
  }
  parts.push(`exit_code: ${res.exitCode ?? 'null'}${res.signal ? ` (signal: ${res.signal})` : ''}`);
  if (res.stdout) {
    parts.push(`\n--- stdout ---\n${res.stdout}`);
  }
  if (res.stderr) {
    parts.push(`\n--- stderr ---\n${res.stderr}`);
  }
  if (!res.stdout && !res.stderr) {
    parts.push('(no output)');
  }
  return parts.join('\n');
}
