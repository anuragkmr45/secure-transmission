export interface OidcTokenSet {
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
}

export interface OidcClient {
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
  }): Promise<OidcTokenSet>;
  refreshTokens(values: { refreshToken: string; subject: string }): Promise<OidcTokenSet>;
  revokeTokens(values: { accessToken?: string; refreshToken?: string }): Promise<void>;
}

export class OidcRefreshTokenRejectedError extends Error {}

export interface OidcClientOptions {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  /** Resolve the current server-side secret for each token or revocation request. */
  clientSecretProvider?: () => string | undefined;
  redirectUri: string;
  caFile?: string;
  allowInsecureHTTP?: boolean;
  clockSkewMs?: number;
  jwksTtlMs?: number;
  timeoutMs?: number;
  maxResponseBytes?: number;
  requiredAcrValues?: readonly string[];
  requiredAmrValues?: readonly string[];
  maxAuthenticationAgeSeconds?: number;
  requireAuthenticationAssurance?: boolean;
  now?: () => number;
  transport?: (url: URL | string, options?: RequestInit) => Promise<Response>;
}

export function createOidcClient(options: OidcClientOptions): OidcClient;
