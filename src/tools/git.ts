import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { formatExecResult, runProcess, type ToolContext } from './context.js';
import type { ToolRunner } from './files.js';

async function runGit(
  ctx: ToolContext,
  cwd: string,
  args: string[],
  timeoutMs?: number
) {
  return runProcess('git', args, {
    cwd,
    env: ctx.commandGuard.sanitizedEnv(),
    timeoutMs: timeoutMs ?? ctx.config.commandTimeoutMs,
    maxOutputChars: ctx.config.maxOutputChars,
  });
}

export function registerGitTools(
  server: McpServer,
  ctx: ToolContext,
  runTool: ToolRunner
): void {
  server.tool(
    'git_status',
    'Show working tree status (short format + branch info).',
    {
      cwd: z.string().optional().describe('Repository directory (defaults to primary workspace root).'),
    },
    (args) =>
      runTool('git_status', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        const res = await runGit(ctx, cwd, ['status', '--short', '--branch']);
        return {
          content: [{ type: 'text', text: formatExecResult(res) }],
          isError: res.exitCode !== 0,
        };
      })
  );

  server.tool(
    'git_diff',
    'Show git diff (staged or unstaged, optionally scoped to a path or ref).',
    {
      cwd: z.string().optional(),
      staged: z.boolean().optional().default(false),
      ref: z.string().optional().describe('Optional git ref or range (e.g., HEAD~1..HEAD).'),
      path: z.string().optional().describe('Optional file or directory path filter.'),
    },
    (args) =>
      runTool('git_diff', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        const gitArgs = ['diff'];
        if (args.staged) gitArgs.push('--staged');
        if (args.ref) gitArgs.push(args.ref);
        if (args.path) {
          const safePath = ctx.pathGuard.resolve(args.path, { baseDir: cwd, allowMissing: true });
          gitArgs.push('--', safePath);
        }
        const res = await runGit(ctx, cwd, gitArgs);
        return {
          content: [{ type: 'text', text: formatExecResult(res) }],
          isError: res.exitCode !== 0,
        };
      })
  );

  server.tool(
    'git_log',
    'Show recent git commit history.',
    {
      cwd: z.string().optional(),
      limit: z.number().int().min(1).max(100).optional().default(20),
      oneline: z.boolean().optional().default(true),
    },
    (args) =>
      runTool('git_log', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        const gitArgs = ['log', '-n', String(args.limit)];
        if (args.oneline) {
          gitArgs.push('--oneline', '--decorate');
        }
        const res = await runGit(ctx, cwd, gitArgs);
        return {
          content: [{ type: 'text', text: formatExecResult(res) }],
          isError: res.exitCode !== 0,
        };
      })
  );

  server.tool(
    'git_branch',
    'List branches, create a new branch, or switch to an existing branch.',
    {
      cwd: z.string().optional(),
      action: z.enum(['list', 'create', 'checkout']).default('list'),
      name: z.string().optional().describe('Branch name (required for create/checkout).'),
      from: z.string().optional().describe('Base ref when creating a branch.'),
    },
    (args) =>
      runTool('git_branch', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        let gitArgs: string[];
        if (args.action === 'list') {
          gitArgs = ['branch', '-vv'];
        } else if (args.action === 'create') {
          if (!args.name) throw new Error('Branch name is required for action=create.');
          gitArgs = args.from
            ? ['checkout', '-b', args.name, args.from]
            : ['checkout', '-b', args.name];
        } else {
          if (!args.name) throw new Error('Branch name is required for action=checkout.');
          gitArgs = ['checkout', args.name];
        }
        const res = await runGit(ctx, cwd, gitArgs);
        return {
          content: [{ type: 'text', text: formatExecResult(res) }],
          isError: res.exitCode !== 0,
        };
      })
  );

  server.tool(
    'git_commit',
    'Stage specified files (or all tracked/untracked changes) and create a commit.',
    {
      cwd: z.string().optional(),
      message: z.string().min(1).describe('Commit message.'),
      files: z.array(z.string()).optional().describe('Files to stage. If omitted, runs git add -A.'),
    },
    (args) =>
      runTool('git_commit', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        const addArgs =
          args.files && args.files.length > 0
            ? [
                'add',
                '--',
                ...args.files.map((f) =>
                  ctx.pathGuard.resolve(f, { baseDir: cwd, allowMissing: true })
                ),
              ]
            : ['add', '-A'];

        const addRes = await runGit(ctx, cwd, addArgs);
        if (addRes.exitCode !== 0) {
          return {
            content: [{ type: 'text', text: `git add failed:\n${formatExecResult(addRes)}` }],
            isError: true,
          };
        }

        const commitRes = await runGit(ctx, cwd, ['commit', '-m', args.message]);
        return {
          content: [{ type: 'text', text: formatExecResult(commitRes) }],
          isError: commitRes.exitCode !== 0,
        };
      })
  );

  server.tool(
    'git_exec',
    'Execute a general git command in the workspace (relaxed mode; blocks force-push and destructive clean -fdx).',
    {
      cwd: z.string().optional(),
      args: z.array(z.string().min(1)).min(1).describe('Arguments passed to git, e.g. ["pull", "--rebase"].'),
    },
    (args) =>
      runTool('git_exec', args, async () => {
        const cwd = ctx.pathGuard.resolveDir(args.cwd);
        ctx.commandGuard.check(`git ${args.args.join(' ')}`);
        const res = await runGit(ctx, cwd, args.args);
        return {
          content: [{ type: 'text', text: formatExecResult(res) }],
          isError: res.exitCode !== 0,
        };
      })
  );
}
