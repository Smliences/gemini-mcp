import type http from 'node:http';
import { URLSearchParams } from 'node:url';
import type { AuditLog } from '../security/auditLog.js';
import type { SlidingWindowRateLimiter } from '../security/rateLimit.js';
import { verifyPkceS256, type OAuthStore } from './store.js';

export interface OAuthRouterDeps {
  store: OAuthStore;
  auditLog: AuditLog;
  rateLimiter: SlidingWindowRateLimiter;
  getBaseUrl: (req: http.IncomingMessage) => string;
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(payload);
}

function sendHtml(res: http.ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http:;",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end(html);
}

async function readBody(req: http.IncomingMessage, maxBytes = 64 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error('Request body too large');
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function renderConsentPage(params: {
  clientName: string;
  scope: string;
  csrf: string;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  resource: string;
  error?: string;
}): string {
  const errHtml = params.error
    ? `<div class="err">${escapeHtml(params.error)}</div>`
    : '';
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Authorize gemini-mcp</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px; max-width: 420px; width: 100%; box-shadow: 0 20px 45px rgba(0,0,0,0.4); }
    h1 { font-size: 20px; margin: 0 0 8px; }
    p { color: #94a3b8; font-size: 14px; line-height: 1.5; margin: 0 0 18px; }
    .meta { background: #0f172a; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 18px; word-break: break-all; }
    .meta div { margin: 4px 0; }
    label { display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }
    input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 16px; letter-spacing: 0.1em; text-transform: uppercase; }
    button { margin-top: 16px; width: 100%; padding: 11px; border: 0; border-radius: 8px; background: #3b82f6; color: #fff; font-size: 15px; font-weight: 600; cursor: pointer; }
    button:hover { background: #2563eb; }
    .err { background: #7f1d1d; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>授权访问 gemini-mcp</h1>
    <p>请输入本地终端启动时显示的 <strong>Owner Code</strong> 以允许该客户端访问你的本地工作区 MCP 工具。</p>
    <div class="meta">
      <div><strong>Client:</strong> ${escapeHtml(params.clientName)}</div>
      <div><strong>Redirect:</strong> ${escapeHtml(params.redirectUri)}</div>
      <div><strong>Scope:</strong> ${escapeHtml(params.scope)}</div>
    </div>
    ${errHtml}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf" value="${escapeHtml(params.csrf)}" />
      <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(params.codeChallengeMethod)}" />
      <input type="hidden" name="scope" value="${escapeHtml(params.scope)}" />
      <input type="hidden" name="resource" value="${escapeHtml(params.resource)}" />
      <label for="owner_code">Owner Code</label>
      <input id="owner_code" name="owner_code" type="password" autocomplete="one-time-code" required placeholder="XXXX-XXXX" />
      <button type="submit">授权并继续</button>
    </form>
  </div>
</body>
</html>`;
}

function isValidRedirectUri(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === 'https:') return true;
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function handleOAuthRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  url: URL,
  clientIp: string,
  deps: OAuthRouterDeps
): Promise<boolean> {
  const pathname = url.pathname;
  const baseUrl = deps.getBaseUrl(req);
  const mcpResource = `${baseUrl}/mcp`;

  // 1. Protected Resource Metadata (RFC 9728)
  if (
    req.method === 'GET' &&
    (pathname === '/.well-known/oauth-protected-resource' ||
      pathname === '/.well-known/oauth-protected-resource/mcp')
  ) {
    sendJson(res, 200, {
      resource: mcpResource,
      authorization_servers: [baseUrl],
      scopes_supported: ['mcp:tools'],
      bearer_methods_supported: ['header'],
    });
    return true;
  }

  // 2. Authorization Server Metadata (RFC 8414)
  if (
    req.method === 'GET' &&
    (pathname === '/.well-known/oauth-authorization-server' ||
      pathname === '/.well-known/openid-configuration')
  ) {
    sendJson(res, 200, {
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      registration_endpoint: `${baseUrl}/oauth/register`,
      revocation_endpoint: `${baseUrl}/oauth/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
      scopes_supported: ['mcp:tools'],
    });
    return true;
  }

  // Rate limit mutating OAuth endpoints.
  if (pathname.startsWith('/oauth/') && !deps.rateLimiter.allow(`oauth:${clientIp}`)) {
    deps.auditLog.record({
      event: 'auth_fail',
      name: pathname,
      ok: false,
      detail: { clientIp, reason: 'rate_limited' },
    });
    sendJson(res, 429, { error: 'too_many_requests', error_description: 'Rate limit exceeded' });
    return true;
  }

  // 3. Dynamic Client Registration (RFC 7591)
  if (req.method === 'POST' && pathname === '/oauth/register') {
    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(await readBody(req)) as Record<string, unknown>;
    } catch {
      sendJson(res, 400, { error: 'invalid_client_metadata', error_description: 'Invalid JSON body' });
      return true;
    }

    const redirectUris = payload.redirect_uris;
    if (
      !Array.isArray(redirectUris) ||
      redirectUris.length === 0 ||
      !redirectUris.every((u) => typeof u === 'string' && isValidRedirectUri(u))
    ) {
      sendJson(res, 400, {
        error: 'invalid_redirect_uri',
        error_description: 'redirect_uris must be non-empty array of HTTPS (or localhost HTTP) URIs',
      });
      return true;
    }

    const client = deps.store.registerClient({
      client_name: typeof payload.client_name === 'string' ? payload.client_name : undefined,
      redirect_uris: redirectUris as string[],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    });

    deps.auditLog.record({
      event: 'oauth',
      name: 'register',
      ok: true,
      detail: { clientId: client.client_id, clientName: client.client_name },
    });

    sendJson(res, 201, {
      client_id: client.client_id,
      client_id_issued_at: client.created_at,
      client_name: client.client_name,
      redirect_uris: client.redirect_uris,
      token_endpoint_auth_method: client.token_endpoint_auth_method,
      grant_types: client.grant_types,
      response_types: client.response_types,
    });
    return true;
  }

  // 4. Authorization Endpoint (GET)
  if (req.method === 'GET' && pathname === '/oauth/authorize') {
    const clientId = url.searchParams.get('client_id') ?? '';
    const redirectUri = url.searchParams.get('redirect_uri') ?? '';
    const responseType = url.searchParams.get('response_type') ?? '';
    const codeChallenge = url.searchParams.get('code_challenge') ?? '';
    const codeChallengeMethod = url.searchParams.get('code_challenge_method') ?? '';
    const state = url.searchParams.get('state') ?? '';
    const scope = url.searchParams.get('scope') || 'mcp:tools';
    const resource = url.searchParams.get('resource') || mcpResource;

    const client = deps.store.getClient(clientId);
    if (!client) {
      sendHtml(res, 400, '<p>Invalid or unknown client_id.</p>');
      return true;
    }
    if (!deps.store.isRedirectAllowed(client, redirectUri)) {
      sendHtml(res, 400, '<p>redirect_uri does not match registered client.</p>');
      return true;
    }
    if (responseType !== 'code') {
      sendHtml(res, 400, '<p>Unsupported response_type; expected code.</p>');
      return true;
    }
    const isConfidential = Boolean(client.client_secret_hash);
    if (!isConfidential && (!codeChallenge || codeChallengeMethod !== 'S256')) {
      sendHtml(res, 400, '<p>PKCE with code_challenge_method=S256 is required.</p>');
      return true;
    }
    if (codeChallenge && codeChallengeMethod !== 'S256') {
      sendHtml(res, 400, '<p>Unsupported code_challenge_method; expected S256.</p>');
      return true;
    }

    const csrf = deps.store.createCsrfToken();
    sendHtml(
      res,
      200,
      renderConsentPage({
        clientName: client.client_name ?? client.client_id,
        scope,
        csrf,
        clientId,
        redirectUri,
        state,
        codeChallenge,
        codeChallengeMethod,
        resource,
      })
    );
    return true;
  }

  // 5. Authorization Endpoint (POST)
  if (req.method === 'POST' && pathname === '/oauth/authorize') {
    const raw = await readBody(req);
    const form = new URLSearchParams(raw);
    const csrf = form.get('csrf') ?? '';
    const clientId = form.get('client_id') ?? '';
    const redirectUri = form.get('redirect_uri') ?? '';
    const state = form.get('state') ?? '';
    const codeChallenge = form.get('code_challenge') ?? '';
    const codeChallengeMethod = form.get('code_challenge_method') ?? '';
    const scope = form.get('scope') || 'mcp:tools';
    const resource = form.get('resource') || mcpResource;
    const ownerCode = form.get('owner_code') ?? '';

    const client = deps.store.getClient(clientId);
    const isConfidential = Boolean(client?.client_secret_hash);
    if (
      !client ||
      !deps.store.isRedirectAllowed(client, redirectUri) ||
      (!isConfidential && (!codeChallenge || codeChallengeMethod !== 'S256')) ||
      (codeChallenge && codeChallengeMethod !== 'S256')
    ) {
      sendHtml(res, 400, '<p>Invalid authorization request.</p>');
      return true;
    }

    if (!deps.store.consumeCsrfToken(csrf)) {
      const nextCsrf = deps.store.createCsrfToken();
      sendHtml(
        res,
        403,
        renderConsentPage({
          clientName: client.client_name ?? client.client_id,
          scope,
          csrf: nextCsrf,
          clientId,
          redirectUri,
          state,
          codeChallenge,
          codeChallengeMethod,
          resource,
          error: '表单已过期，请重新输入 Owner Code。',
        })
      );
      return true;
    }

    if (!deps.store.verifyOwnerCode(ownerCode)) {
      deps.auditLog.record({
        event: 'auth_fail',
        name: 'authorize',
        ok: false,
        detail: { clientIp, clientId, reason: 'invalid_owner_code' },
      });
      const nextCsrf = deps.store.createCsrfToken();
      sendHtml(
        res,
        403,
        renderConsentPage({
          clientName: client.client_name ?? client.client_id,
          scope,
          csrf: nextCsrf,
          clientId,
          redirectUri,
          state,
          codeChallenge,
          codeChallengeMethod,
          resource,
          error: 'Owner Code 不正确，请检查本地终端输出。',
        })
      );
      return true;
    }

    const authCode = deps.store.createAuthCode({
      clientId,
      redirectUri,
      codeChallenge: codeChallenge || undefined,
      codeChallengeMethod: codeChallenge ? 'S256' : undefined,
      scope,
      resource,
    });

    deps.auditLog.record({
      event: 'oauth',
      name: 'authorize',
      ok: true,
      detail: { clientId, scope },
    });

    const redirect = new URL(redirectUri);
    redirect.searchParams.set('code', authCode.code);
    if (state) redirect.searchParams.set('state', state);

    res.writeHead(302, { Location: redirect.toString(), 'Cache-Control': 'no-store' });
    res.end();
    return true;
  }

  // 6. Token Endpoint (authorization_code + refresh_token)
  if (req.method === 'POST' && pathname === '/oauth/token') {
    const raw = await readBody(req);
    const contentType = req.headers['content-type'] ?? '';
    const params = contentType.includes('application/json')
      ? new URLSearchParams(JSON.parse(raw) as Record<string, string>)
      : new URLSearchParams(raw);

    // Support both client_secret_basic (Authorization header) and client_secret_post (body).
    let basicClientId = '';
    let basicClientSecret = '';
    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string' && /^Basic\s+/i.test(authHeader)) {
      try {
        const decoded = Buffer.from(authHeader.replace(/^Basic\s+/i, '').trim(), 'base64').toString('utf8');
        const sep = decoded.indexOf(':');
        if (sep >= 0) {
          basicClientId = decodeURIComponent(decoded.slice(0, sep));
          basicClientSecret = decodeURIComponent(decoded.slice(sep + 1));
        }
      } catch {
        sendJson(res, 401, { error: 'invalid_client', error_description: 'Malformed Basic auth header' });
        return true;
      }
    }

    const grantType = params.get('grant_type') ?? '';
    if (grantType === 'authorization_code') {
      const code = params.get('code') ?? '';
      const clientId = params.get('client_id') || basicClientId;
      const clientSecret = params.get('client_secret') || basicClientSecret;
      const redirectUri = params.get('redirect_uri') ?? '';
      const codeVerifier = params.get('code_verifier') ?? '';
      const resource = params.get('resource') ?? undefined;

      const record = deps.store.consumeAuthCode(code);
      if (!record) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired authorization code' });
        return true;
      }
      if (record.clientId !== clientId || (redirectUri && record.redirectUri !== redirectUri)) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'client_id or redirect_uri mismatch' });
        return true;
      }
      const client = deps.store.getClient(record.clientId);
      if (!client || !deps.store.verifyClientSecret(client, clientSecret)) {
        sendJson(res, 401, { error: 'invalid_client', error_description: 'Invalid client_secret' });
        return true;
      }
      if (record.codeChallenge) {
        if (!codeVerifier || !verifyPkceS256(codeVerifier, record.codeChallenge)) {
          sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
          return true;
        }
      } else if (!client.client_secret_hash) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE required for public clients' });
        return true;
      }
      if (resource && record.resource && resource !== record.resource) {
        sendJson(res, 400, { error: 'invalid_target', error_description: 'resource mismatch' });
        return true;
      }

      const pair = deps.store.issueTokenPair({
        clientId: record.clientId,
        scope: record.scope,
        resource: record.resource,
      });
      deps.auditLog.record({
        event: 'oauth',
        name: 'token_issue',
        ok: true,
        detail: { clientId: record.clientId, grantType },
      });
      sendJson(res, 200, pair);
      return true;
    }

    if (grantType === 'refresh_token') {
      const refreshToken = params.get('refresh_token') ?? '';
      const clientId = params.get('client_id') || basicClientId;
      const clientSecret = params.get('client_secret') || basicClientSecret;
      const record = deps.store.consumeRefreshToken(refreshToken);
      if (!record || (clientId && record.clientId !== clientId)) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired refresh token' });
        return true;
      }
      const client = deps.store.getClient(record.clientId);
      if (client?.client_secret_hash && !deps.store.verifyClientSecret(client, clientSecret)) {
        sendJson(res, 401, { error: 'invalid_client', error_description: 'Invalid client_secret' });
        return true;
      }
      const pair = deps.store.issueTokenPair({
        clientId: record.clientId,
        scope: record.scope,
        resource: record.resource,
        familyId: record.familyId,
      });
      deps.auditLog.record({
        event: 'oauth',
        name: 'token_refresh',
        ok: true,
        detail: { clientId: record.clientId },
      });
      sendJson(res, 200, pair);
      return true;
    }

    sendJson(res, 400, { error: 'unsupported_grant_type' });
    return true;
  }

  // 7. Revocation Endpoint
  if (req.method === 'POST' && pathname === '/oauth/revoke') {
    const raw = await readBody(req);
    const params = new URLSearchParams(raw);
    const token = params.get('token') ?? '';
    if (token) {
      deps.store.revokeToken(token);
    }
    sendJson(res, 200, { revoked: true });
    return true;
  }

  return false;
}
