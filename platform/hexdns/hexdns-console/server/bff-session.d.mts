import type { IncomingMessage, ServerResponse } from "node:http";

export interface BffSessionStore {
  assertReady?(): Promise<void>;
  reserveLogin(values: {
    key: string;
    currentTime: number;
    expiresAt: number;
    maxEntries: number;
  }): Promise<boolean>;
  createOidcTransaction(values: {
    key: string;
    transaction: Record<string, unknown>;
    currentTime: number;
    expiresAt: number;
    maxEntries: number;
  }): Promise<boolean>;
  consumeOidcTransaction(values: {
    key: string;
    currentTime: number;
    reservationExpiresAt: number;
  }): Promise<
    { status: "missing" | "expired" } | { status: "consumed"; transaction: Record<string, unknown> }
  >;
  completeSession(values: {
    reservationKey: string;
    sessionKey: string;
    session: Record<string, unknown>;
    currentTime: number;
  }): Promise<boolean>;
  resolveSession(values: {
    key: string;
    currentTime: number;
  }): Promise<
    { status: "missing" | "expired" } | { status: "found"; session: Record<string, unknown> }
  >;
  mutateSession(values: {
    key: string;
    currentTime: number;
    oidcIdentityHash?: string;
    oidcSubject?: string;
    mutate(session: Record<string, unknown>): Promise<Record<string, unknown>>;
  }): Promise<Record<string, unknown>>;
  takeSession(values: {
    key: string;
    currentTime: number;
  }): Promise<
    { status: "missing" | "expired" } | { status: "found"; session: Record<string, unknown> }
  >;
  deleteEntry(values: { key: string }): Promise<boolean>;
  consumeRateLimit(values: {
    scope: "login" | "login_account" | "api";
    keys: string[];
    currentTime: number;
    windowMs: number;
    limit: number;
    maxEntries: number;
  }): Promise<{ allowed: true } | { allowed: false; retryAfterSeconds: number }>;
  close?(): Promise<void>;
}

export interface BffSessionOptions {
  managerBaseUrl: string;
  allowedOrigin: string;
  secureCookies?: boolean;
  managerCAFile?: string;
  managerClientCertificateFile?: string;
  managerClientKeyFile?: string;
  sessionAbsoluteTtlMs?: number;
  sessionIdleTtlMs?: number;
  maxSessions?: number;
  maxBodyBytes?: number;
  managerTimeoutMs?: number;
  authMode?: "local" | "oidc";
  oidcClient?: {
    issuer: string;
    authorizationURL(values: {
      state: string;
      nonce: string;
      codeChallenge: string;
      forceReauthentication?: boolean;
    }): Promise<URL>;
    exchangeAuthorizationCode(values: {
      code: string;
      codeVerifier: string;
      nonce: string;
    }): Promise<{
      accessToken: string;
      refreshToken?: string;
      idToken?: string;
      subject: string;
      acr?: string;
      amr?: readonly string[];
      authenticatedAt?: number;
      assuranceExpiresAt?: number;
      accessExpiresAt: number;
      refreshExpiresAt?: number;
    }>;
    refreshTokens(values: { refreshToken: string; subject: string; nonce?: string }): Promise<{
      accessToken: string;
      refreshToken?: string;
      idToken?: string;
      subject: string;
      acr?: string;
      amr?: readonly string[];
      authenticatedAt?: number;
      assuranceExpiresAt?: number;
      accessExpiresAt: number;
      refreshExpiresAt?: number;
    }>;
    revokeTokens(values: { accessToken?: string; refreshToken?: string }): Promise<void>;
  };
  oidcTransactionTtlMs?: number;
  oidcRefreshSkewMs?: number;
  localStepUpMaxAgeMs?: number;
  oidcStepUpMaxAgeMs?: number;
  onSecurityEvent?: (event: Readonly<BffOidcContainmentSecurityEvent>) => void | Promise<void>;
  loginReservationTtlMs?: number;
  loginRateLimitWindowMs?: number;
  loginRateLimitMaxAttempts?: number;
  loginAccountRateLimitWindowMs?: number;
  loginAccountRateLimitMaxAttempts?: number;
  apiRateLimitWindowMs?: number;
  apiRateLimitMaxRequests?: number;
  rateLimitMaxKeysPerLimiter?: number;
  rateLimitHashKey?: Buffer;
  rateLimitHashKeys?: Buffer[];
  sessionStore?: BffSessionStore;
  now?: () => number;
  managerTransport?: (request: Request, accessToken?: string) => Promise<Response>;
}

export interface BffOidcContainmentSecurityEvent {
  eventType: "bff.oidc.invalid_grant_containment";
  affectedSessionCount: number;
}

export interface BffSessionHandler {
  handle(request: Request, context?: { clientAddress?: string }): Promise<Response | null>;
  reloadManagerTransport?(): void;
}

export function createBffSessionHandler(options: BffSessionOptions): BffSessionHandler;

export function parseTrustedProxyAddresses(value?: string): readonly string[];

export function createNodeBffMiddleware(
  handler: BffSessionHandler,
  options?: {
    protocol?: "http" | "https";
    trustedProxyAddresses?: readonly string[];
  },
): (request: IncomingMessage, response: ServerResponse, next?: () => void) => Promise<void>;
