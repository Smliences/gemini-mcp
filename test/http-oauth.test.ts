import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createHttpServer, type HttpServerHandle } from '../src/httpServer.js';
import { OAuthStore, sha256Base64Url } from '../src/oauth/store.js';
import { AuditLog } from '../src/security/auditLog.js';
import { CommandGuard } from '../src/security/commandGuard.js';
import { PathGuard } from '../src/security/pathGuard.js';
import { UndoStore } from '../src/security/undoStore.js';

describe('HTTP + OAuth 2.1 + MCP integration', () => {
  let tmp = '';
  let workspace = '';
  let stateDir = '';
  let handle: HttpServerHandle;
  let baseUrl = '';
  let oauthStore: OAuthStore;
  const ownerCode = 'TEST-CODE';

  before(async () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gemini-mcp-http-'));
    workspace = path.join(tmp, 'ws');
    stateDir = path.join(tmp, 'state');
    fs.mkdirSync(workspace, { recursive: true });
    fs.mkdirSync(stateDir, { recursive: true });
    fs.writeFileSync(path.join(workspace, 'sample.txt'), 'line1\nline2\nline3');

    oauthStore = new OAuthStore({
      secretsPath: path.join(stateDir, 'secrets.json'),
      accessTokenTtlSec: 3600,
      refreshTokenTtlSec: 3600,
      ownerCode,
    });

    const config = {
      host: '127.0.0.1',
      port: 0,
      workspaceRoots: [workspace],
      stateDir,
      maxReadBytes: 1024 * 64,
      maxOutputChars: 1024 * 64,
      commandTimeoutMs: 10_000,
      maxUndoSnapshots: 20,
      accessTokenTtlSec: 3600,
      refreshTokenTtlSec: 3600,
      trustProxy: false,
      extraDeniedPathPatterns: [],
      extraDeniedCommandPatterns: [],
    };

    handle = createHttpServer(
      {
        config,
        pathGuard: new PathGuard({ workspaceRoots: [workspace], stateDir }),
        commandGuard: new CommandGuard({ stateDir }),
        undoStore: new UndoStore(path.join(stateDir, 'undo'), 20),
        auditLog: new AuditLog(path.join(stateDir, 'audit.jsonl')),
      },
      oauthStore
    );

    await new Promise<void>((resolve) => {
      handle.server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = handle.server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
    config.port = addr.port;
  });

  after(async () => {
    await handle.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('serves /health and OAuth discovery metadata', async () => {
    const health = await fetch(`${baseUrl}/health`);
    assert.equal(health.status, 200);
    const prm = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    assert.equal(prm.status, 200);
    const prmJson = (await prm.json()) as { resource: string };
    assert.equal(prmJson.resource, `${baseUrl}/mcp`);

    const asm = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(asm.status, 200);
    const asmJson = (await asm.json()) as { code_challenge_methods_supported: string[] };
    assert.deepEqual(asmJson.code_challenge_methods_supported, ['S256']);
  });

  it('rejects unauthenticated /mcp with 401 and resource_metadata challenge', async () => {
    const res = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
    });
    assert.equal(res.status, 401);
    const wwwAuth = res.headers.get('www-authenticate') ?? '';
    assert.match(wwwAuth, /resource_metadata=/);
  });

  it('completes DCR + PKCE S256 OAuth flow and calls MCP tools', async () => {
    // 1. Register client
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'test-client',
        redirect_uris: ['https://example.com/callback'],
      }),
    });
    assert.equal(regRes.status, 201);
    const client = (await regRes.json()) as { client_id: string };

    // 2. GET /oauth/authorize to fetch CSRF token
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = sha256Base64Url(verifier);
    const authUrl = new URL(`${baseUrl}/oauth/authorize`);
    authUrl.searchParams.set('client_id', client.client_id);
    authUrl.searchParams.set('redirect_uri', 'https://example.com/callback');
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('state', 'xyz');
    authUrl.searchParams.set('resource', `${baseUrl}/mcp`);

    const formPage = await fetch(authUrl);
    assert.equal(formPage.status, 200);
    const html = await formPage.text();
    const csrfMatch = /name="csrf" value="([^"]+)"/.exec(html);
    assert.ok(csrfMatch?.[1]);

    // 3. POST wrong owner code -> 403
    const badRes = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf: csrfMatch[1],
        client_id: client.client_id,
        redirect_uri: 'https://example.com/callback',
        state: 'xyz',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp:tools',
        resource: `${baseUrl}/mcp`,
        owner_code: 'WRONG-CODE',
      }),
    });
    assert.equal(badRes.status, 403);
    const retryHtml = await badRes.text();
    const csrfMatch2 = /name="csrf" value="([^"]+)"/.exec(retryHtml);
    assert.ok(csrfMatch2?.[1]);

    // 4. POST valid owner code -> 302 with code
    const okRes = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf: csrfMatch2[1],
        client_id: client.client_id,
        redirect_uri: 'https://example.com/callback',
        state: 'xyz',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp:tools',
        resource: `${baseUrl}/mcp`,
        owner_code: ownerCode,
      }),
    });
    assert.equal(okRes.status, 302);
    const loc = new URL(okRes.headers.get('location') ?? '');
    const code = loc.searchParams.get('code') ?? '';
    assert.ok(code);
    assert.equal(loc.searchParams.get('state'), 'xyz');

    // 5. Exchange code for tokens
    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: client.client_id,
        redirect_uri: 'https://example.com/callback',
        code_verifier: verifier,
        resource: `${baseUrl}/mcp`,
      }),
    });
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string };
    assert.ok(tokens.access_token);
    assert.ok(tokens.refresh_token);

    // 6. Call MCP tools/list over Streamable HTTP
    const listRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      }),
    });
    assert.equal(listRes.status, 200);
    const listBody = await listRes.text();
    assert.match(listBody, /read_file/);
    assert.match(listBody, /git_status/);
    assert.match(listBody, /run_command/);

    // 7. Call read_file tool
    const readRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'read_file',
          arguments: { path: 'sample.txt', start_line: 1, end_line: 2 },
        },
      }),
    });
    assert.equal(readRes.status, 200);
    const readBody = await readRes.text();
    assert.match(readBody, /1: line1/);
    assert.match(readBody, /2: line2/);
  });

  it('supports pre-configured static confidential client with Basic auth', async () => {
    const authUrl = new URL(`${baseUrl}/oauth/authorize`);
    authUrl.searchParams.set('client_id', oauthStore.staticClientId);
    authUrl.searchParams.set('redirect_uri', 'https://oauth.example.com/cb');
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('state', 'st1');

    const formPage = await fetch(authUrl);
    assert.equal(formPage.status, 200);
    const html = await formPage.text();
    const csrfMatch = /name="csrf" value="([^"]+)"/.exec(html);
    assert.ok(csrfMatch?.[1]);

    const okRes = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf: csrfMatch[1],
        client_id: oauthStore.staticClientId,
        redirect_uri: 'https://oauth.example.com/cb',
        state: 'st1',
        scope: 'mcp:tools',
        resource: `${baseUrl}/mcp`,
        owner_code: ownerCode,
      }),
    });
    assert.equal(okRes.status, 302);
    const code = new URL(okRes.headers.get('location') ?? '').searchParams.get('code') ?? '';
    assert.ok(code);

    const basic = Buffer.from(
      `${oauthStore.staticClientId}:${oauthStore.staticClientSecret}`
    ).toString('base64');

    // Wrong secret fails with 401
    const badToken = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${Buffer.from(`${oauthStore.staticClientId}:wrong`).toString('base64')}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'https://oauth.example.com/cb',
      }),
    });
    assert.equal(badToken.status, 401);

    // Re-authorize because consumed code is single-use
    const formPage2 = await fetch(authUrl);
    const csrf2 = /name="csrf" value="([^"]+)"/.exec(await formPage2.text())?.[1] ?? '';
    const okRes2 = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf: csrf2,
        client_id: oauthStore.staticClientId,
        redirect_uri: 'https://oauth.example.com/cb',
        state: 'st2',
        scope: 'mcp:tools',
        resource: `${baseUrl}/mcp`,
        owner_code: ownerCode,
      }),
    });
    const code2 = new URL(okRes2.headers.get('location') ?? '').searchParams.get('code') ?? '';

    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${basic}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code2,
        redirect_uri: 'https://oauth.example.com/cb',
      }),
    });
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as { access_token: string };
    assert.ok(tokens.access_token);
  });
});
