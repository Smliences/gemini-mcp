import os from 'node:os';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { formatExecResult, runProcess, type ToolContext } from './context.js';
import type { ToolRunner } from './files.js';

export function registerShellTools(
  server: McpServer,
  ctx: ToolContext,
  runTool: ToolRunner
): void {
  server.tool(
    'run_command',
    'Run a shell command inside the workspace (relaxed mode: blocks high-risk commands and sensitive credential access; sanitized env).',
    {
      command: z.string().min(1).describe('Shell command to execute.'),
      cwd: z.string().optional().describe('Working directory inside workspace.'),
      timeout_ms: z.number().int().min(1000).max(300_000).optional(),
    },
    (args) =>
      runTool('run_command', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        ctx.commandGuard.check(args.command);
        const shell = process.env.SHELL || '/bin/zsh';
        const res = await runProcess(shell, ['-c', args.command], {
          cwd,
          env: ctx.commandGuard.sanitizedEnv({ PWD: cwd }),
          timeoutMs: args.timeout_ms ?? ctx.config.commandTimeoutMs,
          maxOutputChars: ctx.config.maxOutputChars,
        });
        return {
          content: [{ type: 'text', text: formatExecResult(res) }],
          isError: res.exitCode !== 0 || res.timedOut,
        };
      })
  );

  server.tool(
    'local_info',
    'Return local workspace roots, runtime info, and recent undo snapshots.',
    {},
    () =>
      runTool('local_info', {}, async () => {
        const info = {
          mode: 'relaxed (sensitive paths & high-risk commands blocked)',
          transport: 'streamable-http',
          platform: `${os.platform()} ${os.release()} (${os.arch()})`,
          node: process.version,
          workspaceRoots: ctx.pathGuard.workspaceRoots,
          recentUndoCount: ctx.undoStore.listRecent(100).length,
          recentUndo: ctx.undoStore.listRecent(5).map((e) => ({
            id: e.id,
            action: e.action,
            path: ctx.pathGuard.displayPath(e.filePath),
            timestamp: e.timestamp,
          })),
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(info, null, 2) }],
        };
      })
  );
}
