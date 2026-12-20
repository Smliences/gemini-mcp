import fs from 'node:fs';
import path from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { atomicWriteFile, isBinaryBuffer, runProcess, type ToolContext } from './context.js';
import { redactSecrets } from '../security/auditLog.js';

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.turbo',
  'coverage',
  '__pycache__',
  '.venv',
]);

export type ToolRunner = <TArgs extends Record<string, unknown>>(
  name: string,
  args: TArgs,
  fn: () => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>
) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>;

function walkFiles(
  rootDir: string,
  maxDepth: number,
  maxEntries: number,
  includeIgnored: boolean
): { entries: string[]; truncated: boolean } {
  const results: string[] = [];
  let truncated = false;

  const visit = (dir: string, depth: number) => {
    if (results.length >= maxEntries) {
      truncated = true;
      return;
    }
    let dirEntries: fs.Dirent[];
    try {
      dirEntries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    dirEntries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of dirEntries) {
      if (results.length >= maxEntries) {
        truncated = true;
        return;
      }
      if (!includeIgnored && ent.isDirectory() && DEFAULT_IGNORED_DIRS.has(ent.name)) {
        continue;
      }
      if (ent.name === '.git') continue;

      const full = path.join(dir, ent.name);
      const rel = path.relative(rootDir, full);
      results.push(ent.isDirectory() ? `${rel}/` : rel);

      if (ent.isDirectory() && depth < maxDepth) {
        visit(full, depth + 1);
      }
    }
  };

  visit(rootDir, 1);
  return { entries: results, truncated };
}

export function registerFileTools(
  server: McpServer,
  ctx: ToolContext,
  runTool: ToolRunner
): void {
  server.tool(
    'list_files',
    'List files and directories inside an allowed workspace directory.',
    {
      path: z.string().optional().describe('Directory path (relative to workspace root or absolute). Defaults to primary workspace root.'),
      max_depth: z.number().int().min(1).max(10).optional().default(3),
      max_entries: z.number().int().min(1).max(1000).optional().default(200),
      include_ignored: z.boolean().optional().default(false),
    },
    (args) =>
      runTool('list_files', args, async () => {
        const dir = ctx.pathGuard.resolveDir(args.path);
        const { entries, truncated } = walkFiles(
          dir,
          args.max_depth,
          args.max_entries,
          args.include_ignored
        );
        const header = `Root: ${ctx.pathGuard.displayPath(dir)} (${entries.length} entries${truncated ? ', truncated' : ''})`;
        return {
          content: [{ type: 'text', text: `${header}\n${entries.join('\n')}` }],
        };
      })
  );

  server.tool(
    'read_file',
    'Read a UTF-8 text file within the workspace, optionally sliced by line numbers.',
    {
      path: z.string().describe('File path to read.'),
      start_line: z.number().int().min(1).optional().describe('1-based inclusive start line.'),
      end_line: z.number().int().min(1).optional().describe('1-based inclusive end line.'),
    },
    (args) =>
      runTool('read_file', args, async () => {
        const resolved = ctx.pathGuard.resolve(args.path, { allowMissing: false });
        const stat = fs.statSync(resolved);
        if (!stat.isFile()) {
          throw new Error(`Not a regular file: ${args.path}`);
        }
        const raw = fs.readFileSync(resolved);
        if (isBinaryBuffer(raw)) {
          throw new Error(`Refusing to read binary file: ${args.path} (${stat.size} bytes)`);
        }

        const text = raw.toString('utf8');
        const lines = text.split(/\r?\n/);
        const start = args.start_line ?? 1;
        const end = args.end_line ?? lines.length;
        if (end < start) {
          throw new Error(`end_line (${end}) must be >= start_line (${start})`);
        }

        const slice = lines.slice(start - 1, end);
        let output = slice
          .map((line, i) => `${start + i}: ${line}`)
          .join('\n');

        let truncated = false;
        if (Buffer.byteLength(output, 'utf8') > ctx.config.maxReadBytes) {
          output = Buffer.from(output, 'utf8')
            .subarray(0, ctx.config.maxReadBytes)
            .toString('utf8');
          truncated = true;
        }

        const header = `File: ${ctx.pathGuard.displayPath(resolved)} (lines ${start}-${Math.min(end, lines.length)} of ${lines.length}${truncated ? ', truncated' : ''})`;
        return {
          content: [{ type: 'text', text: `${header}\n${redactSecrets(output)}` }],
        };
      })
  );

  server.tool(
    'search_files',
    'Search text or regex across files in the workspace (uses ripgrep when available).',
    {
      query: z.string().min(1).describe('Text or regex pattern to search for.'),
      path: z.string().optional().describe('Subdirectory to search in.'),
      is_regex: z.boolean().optional().default(false),
      max_results: z.number().int().min(1).max(200).optional().default(50),
    },
    (args) =>
      runTool('search_files', args, async () => {
        const dir = ctx.pathGuard.resolveDir(args.path);
        const rgArgs = [
          '--no-heading',
          '--line-number',
          '--color',
          'never',
          '--max-count',
          String(args.max_results),
          '--glob',
          '!.git/**',
          '--glob',
          '!.env',
          '--glob',
          '!.env.*',
          '--glob',
          '!*.pem',
          '--glob',
          '!*.key',
        ];
        if (!args.is_regex) {
          rgArgs.push('--fixed-strings');
        }
        rgArgs.push('--', args.query, '.');

        const res = await runProcess('rg', rgArgs, {
          cwd: dir,
          env: ctx.commandGuard.sanitizedEnv(),
          timeoutMs: 15_000,
          maxOutputChars: ctx.config.maxOutputChars,
        });

        if (res.exitCode === 0) {
          return {
            content: [{ type: 'text', text: res.stdout || '(no matches)' }],
          };
        }
        if (res.exitCode === 1) {
          return {
            content: [{ type: 'text', text: '(no matches)' }],
          };
        }

        // Pure JS fallback if rg is unavailable or failed.
        const matches: string[] = [];
        const re = args.is_regex
          ? new RegExp(args.query, 'i')
          : null;
        const qLower = args.query.toLowerCase();

        const walk = (current: string) => {
          if (matches.length >= args.max_results) return;
          let ents: fs.Dirent[];
          try {
            ents = fs.readdirSync(current, { withFileTypes: true });
          } catch {
            return;
          }
          for (const ent of ents) {
            if (matches.length >= args.max_results) return;
            if (ent.isDirectory() && DEFAULT_IGNORED_DIRS.has(ent.name)) continue;
            const full = path.join(current, ent.name);
            if (ent.isDirectory()) {
              walk(full);
            } else if (ent.isFile()) {
              try {
                ctx.pathGuard.resolve(full);
                const buf = fs.readFileSync(full);
                if (buf.length > 512 * 1024 || isBinaryBuffer(buf)) continue;
                const lines = buf.toString('utf8').split(/\r?\n/);
                for (let i = 0; i < lines.length; i++) {
                  const line = lines[i] ?? '';
                  const hit = re ? re.test(line) : line.toLowerCase().includes(qLower);
                  if (hit) {
                    matches.push(`${path.relative(dir, full)}:${i + 1}:${redactSecrets(line)}`);
                    if (matches.length >= args.max_results) return;
                  }
                }
              } catch {
                // Skip blocked or unreadable files.
              }
            }
          }
        };
        walk(dir);

        return {
          content: [{ type: 'text', text: matches.length ? matches.join('\n') : '(no matches)' }],
        };
      })
  );

  server.tool(
    'write_file',
    'Create or overwrite a UTF-8 text file atomically within the workspace (saves an undo snapshot).',
    {
      path: z.string().describe('Target file path.'),
      content: z.string().describe('Full file contents to write.'),
    },
    (args) =>
      runTool('write_file', { path: args.path, bytes: Buffer.byteLength(args.content, 'utf8') }, async () => {
        const resolved = ctx.pathGuard.resolve(args.path, { allowMissing: true });
        const snap = ctx.undoStore.snapshot(resolved, 'write');
        atomicWriteFile(resolved, args.content);
        return {
          content: [
            {
              type: 'text',
              text: `Wrote ${Buffer.byteLength(args.content, 'utf8')} bytes to ${ctx.pathGuard.displayPath(resolved)} (undo_id: ${snap.id})`,
            },
          ],
        };
      })
  );

  server.tool(
    'edit_file',
    'Replace exact matching text inside an existing workspace file atomically (saves an undo snapshot).',
    {
      path: z.string().describe('Target file path.'),
      target: z.string().min(1).describe('Exact existing text to replace.'),
      replacement: z.string().describe('Replacement text.'),
      replace_all: z.boolean().optional().default(false),
    },
    (args) =>
      runTool(
        'edit_file',
        { path: args.path, replace_all: args.replace_all },
        async () => {
          const resolved = ctx.pathGuard.resolve(args.path, { allowMissing: false });
          const original = fs.readFileSync(resolved, 'utf8');
          const count = original.split(args.target).length - 1;
          if (count === 0) {
            throw new Error(`Target text not found in ${ctx.pathGuard.displayPath(resolved)}`);
          }
          if (!args.replace_all && count > 1) {
            throw new Error(
              `Target text matched ${count} times in ${ctx.pathGuard.displayPath(resolved)}; pass more context or set replace_all: true.`
            );
          }

          const updated = args.replace_all
            ? original.split(args.target).join(args.replacement)
            : original.replace(args.target, args.replacement);

          const snap = ctx.undoStore.snapshot(resolved, 'edit');
          atomicWriteFile(resolved, updated);
          return {
            content: [
              {
                type: 'text',
                text: `Edited ${ctx.pathGuard.displayPath(resolved)} (${args.replace_all ? count : 1} replacement(s), undo_id: ${snap.id})`,
              },
            ],
          };
        }
      )
  );

  server.tool(
    'move_file',
    'Move or rename a file within the allowed workspace (records an undo entry).',
    {
      from: z.string().describe('Source path.'),
      to: z.string().describe('Destination path.'),
    },
    (args) =>
      runTool('move_file', args, async () => {
        const src = ctx.pathGuard.resolve(args.from, { allowMissing: false });
        const dst = ctx.pathGuard.resolve(args.to, { allowMissing: true });
        if (fs.existsSync(dst)) {
          throw new Error(`Destination already exists: ${args.to}`);
        }
        const snap = ctx.undoStore.snapshot(src, 'move', dst);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.renameSync(src, dst);
        return {
          content: [
            {
              type: 'text',
              text: `Moved ${ctx.pathGuard.displayPath(src)} -> ${ctx.pathGuard.displayPath(dst)} (undo_id: ${snap.id})`,
            },
          ],
        };
      })
  );

  server.tool(
    'delete_file',
    'Delete a single file within the allowed workspace (saves an undo snapshot first).',
    {
      path: z.string().describe('File path to delete.'),
    },
    (args) =>
      runTool('delete_file', args, async () => {
        const resolved = ctx.pathGuard.resolve(args.path, { allowMissing: false });
        const stat = fs.statSync(resolved);
        if (!stat.isFile()) {
          throw new Error(`delete_file only supports regular files: ${args.path}`);
        }
        const snap = ctx.undoStore.snapshot(resolved, 'delete');
        fs.unlinkSync(resolved);
        return {
          content: [
            {
              type: 'text',
              text: `Deleted ${ctx.pathGuard.displayPath(resolved)} (undo_id: ${snap.id})`,
            },
          ],
        };
      })
  );

  server.tool(
    'undo_file',
    'Restore a file from the most recent undo snapshot (optionally scoped to a specific path).',
    {
      path: z.string().optional().describe('Optional file path to restore; defaults to the latest change.'),
    },
    (args) =>
      runTool('undo_file', args, async () => {
        const target = args.path ? ctx.pathGuard.resolve(args.path, { allowMissing: true }) : undefined;
        const result = ctx.undoStore.undo(target);
        return {
          content: [{ type: 'text', text: result.message }],
        };
      })
  );
}
