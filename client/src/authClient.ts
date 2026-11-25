import { codeChallenge, generateCodeVerifier, generateState } from './pkce.js';

export interface Session {
  accessToken: string;
  idToken: string;
  /** Epoch milliseconds. */
  expiresAt: number;
}

export interface User {
  sub: string;
  username?: string;
  email?: string;
  email_verified?: boolean | string;
  name?: string;
  groups: string[];
}

export interface AuthClientOptions {
  /** Path where the auth service is routed. Default `/api/auth`. */
  basePath?: string;
  fetch?: typeof fetch;
  /** Where the PKCE verifier and state survive the redirect. Default `sessionStorage`. */
  storage?: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;
  /** Full-page navigation. Default `window.location.assign`. */
  navigate?: (url: string) => void;
  /** Clock in epoch milliseconds, for tests. */
  now?: () => number;
  /** The access token is renewed when it expires within this many seconds. Default 60. */
  refreshMarginSeconds?: number;
}

export interface AuthClient {
  readonly session: Session | null;
  readonly isAuthenticated: boolean;
  /** Starts the login: redirects to the Hosted UI. `returnTo` is given back by `handleCallback`. */
  login(returnTo?: string): Promise<void>;
  /** Completes the login on the redirect URI. Returns the `returnTo` passed to `login`. */
  handleCallback(url: string): Promise<string | undefined>;
  /** At startup: renews the session from the cookie, if any. */
  restore(): Promise<boolean>;
  /** Renews the tokens. Resolves to null when there is no session (anymore). */
  refresh(): Promise<Session | null>;
  /** A valid access token, renewed if needed, or null when not logged in. */
  getAccessToken(): Promise<string | null>;
  me(): Promise<User>;
  /** Ends the session here, on the service and on the Hosted UI (full-page navigation). */
  logout(): void;
  subscribe(listener: (session: Session | null) => void): () => void;
}

export class AuthError extends Error {
  constructor(
    readonly code: string,
    message?: string,
    readonly status?: number,
  ) {
    super(message ?? code);
    this.name = 'AuthError';
  }
}

interface ServiceConfig {
  client_id: string;
  authorize_url: string;
  redirect_uri: string;
  scopes: string[];
}

interface TokenResponse {
  access_token: string;
  id_token: string;
  expires_in: number;
}

interface PendingLogin {
  verifier: string;
  state: string;
  returnTo?: string;
}

const PENDING_KEY = 'auth-client:pending';

export function createAuthClient(options: AuthClientOptions = {}): AuthClient {
  const basePath = '/' + (options.basePath ?? '/api/auth').replace(/^\/+|\/+$/g, '');
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const storage = options.storage ?? globalThis.sessionStorage;
  const navigate = options.navigate ?? ((url: string) => window.location.assign(url));
  const now = options.now ?? Date.now;
  const marginMs = (options.refreshMarginSeconds ?? 60) * 1000;

  let session: Session | null = null;
  let refreshing: Promise<Session | null> | null = null;
  const listeners = new Set<(session: Session | null) => void>();

  function setSession(next: Session | null) {
    session = next;
    listeners.forEach((listener) => listener(session));
  }

  function fromTokens(body: TokenResponse): Session {
    return { accessToken: body.access_token, idToken: body.id_token, expiresAt: now() + body.expires_in * 1000 };
  }

  async function call(method: string, path: string, init: RequestInit = {}): Promise<Response> {
    try {
      return await doFetch(basePath + path, { ...init, method, credentials: 'same-origin' });
    } catch (e) {
      throw new AuthError('network_error', e instanceof Error ? e.message : String(e));
    }
  }

  async function failure(response: Response): Promise<AuthError> {
    const body = (await response.json().catch(() => ({}))) as { error?: string };
    return new AuthError(body.error ?? `http_${response.status}`, undefined, response.status);
  }

  function readPending(): PendingLogin | null {
    const raw = storage.getItem(PENDING_KEY);
    storage.removeItem(PENDING_KEY);
    try {
      return raw ? (JSON.parse(raw) as PendingLogin) : null;
    } catch {
      return null;
    }
  }

  async function doRefresh(): Promise<Session | null> {
    const response = await call('POST', '/refresh');
    if (response.status === 401) {
      setSession(null);
      return null;
    }
    if (!response.ok) {
      throw await failure(response);
    }
    setSession(fromTokens((await response.json()) as TokenResponse));
    return session;
  }

  const client: AuthClient = {
    get session() {
      return session;
    },

    get isAuthenticated() {
      return session !== null;
    },

    async login(returnTo) {
      const response = await call('GET', '/config');
      if (!response.ok) {
        throw await failure(response);
      }
      const config = (await response.json()) as ServiceConfig;
      const pending: PendingLogin = { verifier: generateCodeVerifier(), state: generateState(), returnTo };
      storage.setItem(PENDING_KEY, JSON.stringify(pending));

      const url = new URL(config.authorize_url);
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('client_id', config.client_id);
      url.searchParams.set('redirect_uri', config.redirect_uri);
      url.searchParams.set('scope', config.scopes.join(' '));
      url.searchParams.set('state', pending.state);
      url.searchParams.set('code_challenge', await codeChallenge(pending.verifier));
      url.searchParams.set('code_challenge_method', 'S256');
      navigate(url.toString());
    },

    async handleCallback(url) {
      const params = new URL(url, 'https://placeholder.invalid').searchParams;
      const pending = readPending();
      const error = params.get('error');
      if (error) {
        throw new AuthError(error, params.get('error_description') ?? undefined);
      }
      if (!pending) {
        throw new AuthError('no_pending_login');
      }
      const code = params.get('code');
      if (!code || params.get('state') !== pending.state) {
        throw new AuthError('state_mismatch');
      }
      const response = await call('POST', '/callback', {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code, code_verifier: pending.verifier }),
      });
      if (!response.ok) {
        throw await failure(response);
      }
      setSession(fromTokens((await response.json()) as TokenResponse));
      return pending.returnTo;
    },

    async restore() {
      return (await client.refresh()) !== null;
    },

    refresh() {
      refreshing ??= doRefresh().finally(() => {
        refreshing = null;
      });
      return refreshing;
    },

    async getAccessToken() {
      if (session && session.expiresAt - marginMs > now()) {
        return session.accessToken;
      }
      return (await client.refresh())?.accessToken ?? null;
    },

    async me() {
      if (!session || session.expiresAt - marginMs <= now()) {
        await client.refresh();
      }
      if (!session) {
        throw new AuthError('not_authenticated');
      }
      const response = await call('GET', '/me', { headers: { Authorization: `Bearer ${session.idToken}` } });
      if (!response.ok) {
        throw await failure(response);
      }
      return (await response.json()) as User;
    },

    logout() {
      setSession(null);
      navigate(basePath + '/logout');
    },

    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
  return client;
}
