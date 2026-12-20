import http from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { AppConfig } from './config.js';
import { normalizeBaseUrl } from './config.js';
import { createMcpServer } from './mcpServer.js';
import { handleOAuthRequest } from './oauth/router.js';
import type { OAuthStore } from './oauth/store.js';
import { SlidingWindowRateLimiter } from './security/rateLimit.js';
import type { ToolContext } from './tools/context.js';

export interface HttpServerHandle {
  server: http.Server;
  url: string;
  close: () => Promise<void>;
}

function getClientIp(req: http.IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.length > 0) {
      return fwd.split(',')[0]?.trim() || 'unknown';
    }
  }
  return req.socket.remoteAddress ?? 'unknown';
}

function deriveBaseUrl(req: http.IncomingMessage, config: AppConfig): string {
  if (config.publicBaseUrl) {
    return config.publicBaseUrl;
  }
  if (config.trustProxy) {
    const protoHeader = req.headers['x-forwarded-proto'];
    const hostHeader = req.headers['x-forwarded-host'] ?? req.headers.host;
    if (typeof hostHeader === 'string' && hostHeader.length > 0) {
      const proto =
        typeof protoHeader === 'string' && protoHeader.length > 0
          ? protoHeader.split(',')[0]?.trim()
          : 'http';
      return normalizeBaseUrl(`${proto}://${hostHeader}`);
    }
  }
  return `http://${config.host}:${config.port}`;
}

export function createHttpServer(
  ctx: ToolContext,
  oauthStore: OAuthStore
): HttpServerHandle {
  const oauthLimiter = new SlidingWindowRateLimiter(30, 60_000);
  const mcpLimiter = new SlidingWindowRateLimiter(120, 60_000);

  const server = http.createServer(async (req, res) => {
    try {
      const baseUrl = deriveBaseUrl(req, ctx.config);
      const url = new URL(req.url ?? '/', baseUrl);
      const clientIp = getClientIp(req, ctx.config.trustProxy);

      // Health check endpoint (non-sensitive).
      if (req.method === 'GET' && url.pathname === '/health') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(
          JSON.stringify({
            ok: true,
            name: 'gemini-mcp',
            transport: 'streamable-http',
          })
        );
        return;
      }

      // OAuth 2.1 + discovery routes.
      const handledOAuth = await handleOAuthRequest(req, res, url, clientIp, {
        store: oauthStore,
        auditLog: ctx.auditLog,
        rateLimiter: oauthLimiter,
        getBaseUrl: (r) => deriveBaseUrl(r, ctx.config),
      });
      if (handledOAuth) return;

      // MCP Streamable HTTP endpoint.
      if (url.pathname === '/mcp') {
        if (!mcpLimiter.allow(`mcp:${clientIp}`)) {
          res.writeHead(429, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'too_many_requests' }));
          return;
        }

        const authHeader = req.headers.authorization;
        const match =
          typeof authHeader === 'string'
            ? /^Bearer\s+(.+)$/i.exec(authHeader.trim())
            : null;
        const bearerToken = match?.[1]?.trim();
        const mcpResource = `${baseUrl}/mcp`;

        if (!bearerToken || !oauthStore.verifyAccessToken(bearerToken, mcpResource)) {
          ctx.auditLog.record({
            event: 'auth_fail',
            name: '/mcp',
            ok: false,
            detail: { clientIp, reason: bearerToken ? 'invalid_token' : 'missing_token' },
          });
          res.writeHead(401, {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'WWW-Authenticate': `Bearer realm="gemini-mcp", resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`,
          });
          res.end(
            JSON.stringify({
              error: 'unauthorized',
              error_description: 'Valid OAuth 2.1 Bearer token required.',
            })
          );
          return;
        }

        // Stateless Streamable HTTP transport: clean lifecycle per request.
        const mcpServer = createMcpServer(ctx);
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
        });

        res.on('close', () => {
          void transport.close();
          void mcpServer.close();
        });

        await mcpServer.connect(transport);
        await transport.handleRequest(req, res);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'not_found' }));
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      ctx.auditLog.record({
        event: 'server',
        name: 'http_error',
        ok: false,
        error: message,
      });
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'internal_server_error' }));
      }
    }
  });

  return {
    server,
    url: `http://${ctx.config.host}:${ctx.config.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
