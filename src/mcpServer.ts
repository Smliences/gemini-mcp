import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ToolContext } from './tools/context.js';
import { registerFileTools, type ToolRunner } from './tools/files.js';
import { registerGitTools } from './tools/git.js';
import { registerShellTools } from './tools/shell.js';

export function createMcpServer(ctx: ToolContext): McpServer {
  const server = new McpServer({
    name: 'gemini-mcp',
    version: '0.1.0',
  });

  const runTool: ToolRunner = async (name, args, fn) => {
    const started = Date.now();
    try {
      const result = await fn();
      ctx.auditLog.record({
        event: 'tool_call',
        name,
        ok: !result.isError,
        durationMs: Date.now() - started,
        detail: args,
      });
      return result;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      ctx.auditLog.record({
        event: 'tool_call',
        name,
        ok: false,
        durationMs: Date.now() - started,
        detail: args,
        error: message,
      });
      return {
        isError: true,
        content: [{ type: 'text', text: `Error: ${message}` }],
      };
    }
  };

  registerFileTools(server, ctx, runTool);
  registerGitTools(server, ctx, runTool);
  registerShellTools(server, ctx, runTool);

  return server;
}
