import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface OAuthClient {
  client_id: string;
  client_name?: string;
  client_secret_hash?: string;
  redirect_uris: string[];
  token_endpoint_auth_method: string;
  grant_types: string[];
  response_types: string[];
  created_at: number;
}

export interface TokenRecord {
  tokenHash: string;
  clientId: string;
  scope: string;
  resource?: string;
  expiresAt: number;
  kind: 'access' | 'refresh';
  familyId: string;
}

interface PersistedSecrets {
  clients: Record<string, OAuthClient>;
  tokens: TokenRecord[];
  staticClient?: {
    client_id: string;
    client_secret: string;
  };
}

export interface AuthCodeRecord {
  code: string;
  clientId: string;
  redirectUri: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256';
  scope: string;
  resource?: string;
  expiresAt: number;
}

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sha256Base64Url(input: string): string {
  return crypto.createHash('sha256').update(input).digest('base64url');
}

export function verifyPkceS256(codeVerifier: string, codeChallenge: string): boolean {
  const computed = sha256Base64Url(codeVerifier);
  const a = Buffer.from(computed);
  const b = Buffer.from(codeChallenge);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function generateOwnerCode(): string {
  // 8-char uppercase alphanumeric code excluding confusing chars (O, 0, I, 1).
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(8);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    out += alphabet[b % alphabet.length];
    if (i === 3) out += '-';
  }
  return out;
}

function normalizeOwnerCode(code: string): string {
  return code.trim().toUpperCase().replace(/[\s-]+/g, '');
}

export class OAuthStore {
  private readonly secretsPath: string;
  private readonly accessTokenTtlSec: number;
  private readonly refreshTokenTtlSec: number;
  private clients = new Map<string, OAuthClient>();
  private tokens: TokenRecord[] = [];
  private authCodes = new Map<string, AuthCodeRecord>();
  private csrfTokens = new Map<string, number>();

  private ownerSalt: Buffer;
  private ownerHash: Buffer;
  public readonly ownerCodeDisplay: string;
  public staticClientId = '';
  public staticClientSecret = '';

  constructor(options: {
    secretsPath: string;
    accessTokenTtlSec: number;
    refreshTokenTtlSec: number;
    ownerCode?: string;
  }) {
    this.secretsPath = options.secretsPath;
    this.accessTokenTtlSec = options.accessTokenTtlSec;
    this.refreshTokenTtlSec = options.refreshTokenTtlSec;

    this.ownerCodeDisplay = options.ownerCode ?? generateOwnerCode();
    this.ownerSalt = crypto.randomBytes(16);
    this.ownerHash = crypto.scryptSync(normalizeOwnerCode(this.ownerCodeDisplay), this.ownerSalt, 32);

    this.load();
    this.ensureStaticClient();
  }

  private ensureStaticClient(): void {
    const envId = process.env.GEMINI_MCP_CLIENT_ID;
    const envSecret = process.env.GEMINI_MCP_CLIENT_SECRET;
    if (envId && envSecret) {
      this.staticClientId = envId;
      this.staticClientSecret = envSecret;
    } else if (!this.staticClientId || !this.staticClientSecret) {
      this.staticClientId = `gmc_static_${crypto.randomBytes(12).toString('base64url')}`;
      this.staticClientSecret = `gms_${crypto.randomBytes(24).toString('base64url')}`;
    }

    const existing = this.clients.get(this.staticClientId);
    const expectedHash = sha256Hex(this.staticClientSecret);
    if (!existing || existing.client_secret_hash !== expectedHash) {
      this.clients.set(this.staticClientId, {
        client_id: this.staticClientId,
        client_name: 'gemini-mcp static client',
        client_secret_hash: expectedHash,
        redirect_uris: ['*'],
        token_endpoint_auth_method: 'client_secret_post',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        created_at: Math.floor(Date.now() / 1000),
      });
      this.save();
    }
  }

  public verifyClientSecret(client: OAuthClient, candidate?: string): boolean {
    if (!client.client_secret_hash) return true;
    if (!candidate) return false;
    const a = Buffer.from(sha256Hex(candidate));
    const b = Buffer.from(client.client_secret_hash);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  public isRedirectAllowed(client: OAuthClient, redirectUri: string): boolean {
    if (client.redirect_uris.includes(redirectUri)) return true;
    if (client.redirect_uris.includes('*')) {
      try {
        const parsed = new URL(redirectUri);
        if (parsed.protocol === 'https:') return true;
        if (
          parsed.protocol === 'http:' &&
          (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
        ) {
          return true;
        }
      } catch {
        return false;
      }
    }
    return false;
  }

  public verifyOwnerCode(candidate: string): boolean {
    if (!candidate || typeof candidate !== 'string') return false;
    const derived = crypto.scryptSync(normalizeOwnerCode(candidate), this.ownerSalt, 32);
    return crypto.timingSafeEqual(derived, this.ownerHash);
  }

  public createCsrfToken(): string {
    const token = crypto.randomBytes(24).toString('base64url');
    this.csrfTokens.set(token, Date.now() + 10 * 60_000);
    return token;
  }

  public consumeCsrfToken(token: string): boolean {
    const exp = this.csrfTokens.get(token);
    this.csrfTokens.delete(token);
    return exp !== undefined && exp > Date.now();
  }

  public registerClient(input: {
    client_name?: string;
    redirect_uris: string[];
    token_endpoint_auth_method?: string;
    grant_types?: string[];
    response_types?: string[];
  }): OAuthClient {
    const client_id = `gmc_${crypto.randomBytes(16).toString('base64url')}`;
    const client: OAuthClient = {
      client_id,
      client_name: input.client_name,
      redirect_uris: input.redirect_uris,
      token_endpoint_auth_method: input.token_endpoint_auth_method ?? 'none',
      grant_types: input.grant_types ?? ['authorization_code', 'refresh_token'],
      response_types: input.response_types ?? ['code'],
      created_at: Math.floor(Date.now() / 1000),
    };
    this.clients.set(client_id, client);
    this.save();
    return client;
  }

  public getClient(clientId: string): OAuthClient | undefined {
    return this.clients.get(clientId);
  }

  public createAuthCode(params: Omit<AuthCodeRecord, 'code' | 'expiresAt'>): AuthCodeRecord {
    this.pruneExpired();
    const code = crypto.randomBytes(32).toString('base64url');
    const record: AuthCodeRecord = {
      ...params,
      code,
      expiresAt: Date.now() + 120_000,
    };
    this.authCodes.set(code, record);
    return record;
  }

  public consumeAuthCode(code: string): AuthCodeRecord | undefined {
    const record = this.authCodes.get(code);
    this.authCodes.delete(code);
    if (!record || record.expiresAt <= Date.now()) {
      return undefined;
    }
    return record;
  }

  public issueTokenPair(params: {
    clientId: string;
    scope: string;
    resource?: string;
    familyId?: string;
  }): { access_token: string; refresh_token: string; token_type: 'Bearer'; expires_in: number; scope: string } {
    this.pruneExpired();
    const now = Date.now();
    const familyId = params.familyId ?? crypto.randomUUID();
    const accessToken = `gma_${crypto.randomBytes(32).toString('base64url')}`;
    const refreshToken = `gmr_${crypto.randomBytes(32).toString('base64url')}`;

    this.tokens.push(
      {
        tokenHash: sha256Hex(accessToken),
        clientId: params.clientId,
        scope: params.scope,
        resource: params.resource,
        expiresAt: now + this.accessTokenTtlSec * 1000,
        kind: 'access',
        familyId,
      },
      {
        tokenHash: sha256Hex(refreshToken),
        clientId: params.clientId,
        scope: params.scope,
        resource: params.resource,
        expiresAt: now + this.refreshTokenTtlSec * 1000,
        kind: 'refresh',
        familyId,
      }
    );
    this.save();

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      token_type: 'Bearer',
      expires_in: this.accessTokenTtlSec,
      scope: params.scope,
    };
  }

  public verifyAccessToken(token: string, expectedResource?: string): TokenRecord | undefined {
    this.pruneExpired();
    const hash = sha256Hex(token);
    const rec = this.tokens.find((t) => t.kind === 'access' && t.tokenHash === hash);
    if (!rec) return undefined;
    if (expectedResource && rec.resource && rec.resource !== expectedResource) {
      return undefined;
    }
    return rec;
  }

  public consumeRefreshToken(token: string): TokenRecord | undefined {
    this.pruneExpired();
    const hash = sha256Hex(token);
    const idx = this.tokens.findIndex((t) => t.kind === 'refresh' && t.tokenHash === hash);
    if (idx < 0) return undefined;
    const [rec] = this.tokens.splice(idx, 1);
    this.save();
    return rec;
  }

  public revokeToken(token: string): boolean {
    const hash = sha256Hex(token);
    const target = this.tokens.find((t) => t.tokenHash === hash);
    if (!target) return false;
    const before = this.tokens.length;
    this.tokens = this.tokens.filter((t) => t.familyId !== target.familyId);
    this.save();
    return this.tokens.length !== before;
  }

  public revokeAll(): number {
    const count = this.tokens.length;
    this.tokens = [];
    this.authCodes.clear();
    this.save();
    return count;
  }

  private pruneExpired(): void {
    const now = Date.now();
    this.tokens = this.tokens.filter((t) => t.expiresAt > now);
    for (const [k, rec] of this.authCodes.entries()) {
      if (rec.expiresAt <= now) this.authCodes.delete(k);
    }
    for (const [k, exp] of this.csrfTokens.entries()) {
      if (exp <= now) this.csrfTokens.delete(k);
    }
  }

  private load(): void {
    if (!fs.existsSync(this.secretsPath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.secretsPath, 'utf8')) as PersistedSecrets;
      if (raw.clients && typeof raw.clients === 'object') {
        for (const [id, client] of Object.entries(raw.clients)) {
          this.clients.set(id, client);
        }
      }
      if (Array.isArray(raw.tokens)) {
        this.tokens = raw.tokens;
      }
      if (raw.staticClient?.client_id && raw.staticClient?.client_secret) {
        this.staticClientId = raw.staticClient.client_id;
        this.staticClientSecret = raw.staticClient.client_secret;
      }
      this.pruneExpired();
    } catch {
      // Corrupt secrets file starts fresh.
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.secretsPath), { recursive: true, mode: 0o700 });
    const data: PersistedSecrets = {
      clients: Object.fromEntries(this.clients.entries()),
      tokens: this.tokens,
      staticClient:
        this.staticClientId && this.staticClientSecret
          ? {
              client_id: this.staticClientId,
              client_secret: this.staticClientSecret,
            }
          : undefined,
    };
    const tmp = `${this.secretsPath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, this.secretsPath);
  }
}
