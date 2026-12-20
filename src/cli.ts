#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import {
  auditLogPath,
  ensureStateDir,
  loadConfig,
  secretsFilePath,
  undoDirPath,
  writeDefaultConfigFile,
} from './config.js';
import { createHttpServer } from './httpServer.js';
import { OAuthStore } from './oauth/store.js';
import { AuditLog } from './security/auditLog.js';
import { CommandGuard } from './security/commandGuard.js';
import { PathGuard } from './security/pathGuard.js';
import { UndoStore } from './security/undoStore.js';

function printUsage(): void {
  console.log(`Usage:
  gemini-mcp init [workspace-dir...]   Create ~/.gemini-mcp/config.json
  gemini-mcp start                     Start Streamable HTTP MCP server (local only)
  gemini-mcp session                   Start Tailscale Funnel + MCP server (auto-closes Funnel on exit)
  gemini-mcp revoke                    Revoke all issued OAuth tokens
`);
}

function resolveTailscaleDns(): string | undefined {
  const res = spawnSync('tailscale', ['status', '--json'], { encoding: 'utf8' });
  if (res.status !== 0 || !res.stdout) return undefined;
  try {
    const data = JSON.parse(res.stdout) as { Self?: { DNSName?: string } };
    const name = data.Self?.DNSName?.replace(/\.$/, '');
    return name || undefined;
  } catch {
    return undefined;
  }
}

async function cmdStart(options: { funnel?: boolean } = {}): Promise<void> {
  const config = loadConfig();
  ensureStateDir(config.stateDir);

  const funnelPort = process.env.GEMINI_MCP_FUNNEL_PORT || '8443';
  let funnelEnabled = false;
  if (options.funnel) {
    if (!config.publicBaseUrl) {
      const dns = resolveTailscaleDns();
      if (dns) {
        config.publicBaseUrl = funnelPort === '443' ? `https://${dns}` : `https://${dns}:${funnelPort}`;
      }
    }
    console.log(`Starting Tailscale Funnel (https:${funnelPort}) -> http://127.0.0.1:${config.port} ...`);
    const up = spawnSync(
      'tailscale',
      ['funnel', '--bg', `--https=${funnelPort}`, `http://127.0.0.1:${config.port}`],
      { stdio: 'inherit' }
    );
    if (up.status !== 0) {
      throw new Error(`Failed to start Tailscale Funnel on port ${funnelPort}.`);
    }
    funnelEnabled = true;
  }

  const pathGuard = new PathGuard({
    workspaceRoots: config.workspaceRoots,
    stateDir: config.stateDir,
    extraDeniedPatterns: config.extraDeniedPathPatterns,
  });
  const commandGuard = new CommandGuard({
    stateDir: config.stateDir,
    extraDeniedPatterns: config.extraDeniedCommandPatterns,
  });
  const undoStore = new UndoStore(undoDirPath(config.stateDir), config.maxUndoSnapshots);
  const auditLog = new AuditLog(auditLogPath(config.stateDir));
  const oauthStore = new OAuthStore({
    secretsPath: secretsFilePath(config.stateDir),
    accessTokenTtlSec: config.accessTokenTtlSec,
    refreshTokenTtlSec: config.refreshTokenTtlSec,
  });

  const handle = createHttpServer(
    { config, pathGuard, commandGuard, undoStore, auditLog },
    oauthStore
  );

  await new Promise<void>((resolve) => {
    handle.server.listen(config.port, config.host, () => resolve());
  });

  const publicUrl = config.publicBaseUrl ?? `http://${config.host}:${config.port}`;
  auditLog.record({
    event: 'server',
    name: 'start',
    ok: true,
    detail: { host: config.host, port: config.port, publicUrl, workspaces: pathGuard.workspaceRoots },
  });

  console.log('────────────────────────────────────────────────────────');
  console.log('  gemini-mcp server is running (Streamable HTTP)');
  console.log('────────────────────────────────────────────────────────');
  console.log(`  Local listen : http://${config.host}:${config.port}/mcp`);
  console.log(`  Public MCP   : ${publicUrl}/mcp`);
  console.log(`  Owner Code   : ${oauthStore.ownerCodeDisplay}   (输入到 OAuth 授权页)`);
  console.log(`  Client ID    : ${oauthStore.staticClientId}   (若界面必填则填写)`);
  console.log(`  Client Secret: ${oauthStore.staticClientSecret}`);
  console.log(`  Workspaces   : ${pathGuard.workspaceRoots.join(', ')}`);
  console.log(`  Mode         : relaxed (sensitive paths & high-risk cmds blocked)`);
  console.log(`  Audit log    : ${auditLogPath(config.stateDir)}`);
  console.log('────────────────────────────────────────────────────────');

  const closeFunnel = () => {
    if (!funnelEnabled) return;
    funnelEnabled = false;
    console.log(`Closing Tailscale Funnel on HTTPS port ${funnelPort}...`);
    spawnSync('tailscale', ['funnel', `--https=${funnelPort}`, 'off'], { stdio: 'ignore' });
    console.log('Funnel stopped.');
  };

  const shutdown = async (signal: string) => {
    console.log(`\nReceived ${signal}, shutting down...`);
    auditLog.record({ event: 'server', name: 'stop', ok: true, detail: { signal } });
    closeFunnel();
    await handle.close();
    process.exit(0);
  };

  process.on('exit', closeFunnel);
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

async function main(): Promise<void> {
  const [, , cmd = 'start', ...rest] = process.argv;

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printUsage();
    return;
  }

  if (cmd === 'init') {
    const dirs = rest.filter((arg) => arg !== '--');
    const cfgPath = writeDefaultConfigFile(dirs.length > 0 ? dirs : undefined);
    console.log(`Initialized config at: ${cfgPath}`);
    return;
  }

  if (cmd === 'revoke') {
    const config = loadConfig();
    const store = new OAuthStore({
      secretsPath: secretsFilePath(config.stateDir),
      accessTokenTtlSec: config.accessTokenTtlSec,
      refreshTokenTtlSec: config.refreshTokenTtlSec,
    });
    const count = store.revokeAll();
    console.log(`Revoked ${count} token record(s).`);
    return;
  }

  if (cmd === 'start') {
    await cmdStart({ funnel: false });
    return;
  }

  if (cmd === 'session') {
    await cmdStart({ funnel: true });
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
