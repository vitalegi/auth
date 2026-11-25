import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthError, createAuthClient, type AuthClient } from '../src/authClient';
import { codeChallenge } from '../src/pkce';
import { fakeServer, json, memoryStorage, tokens } from './fakes';

const CONFIG = {
  client_id: 'pf-client',
  authorize_url: 'https://login.example.com/oauth2/authorize',
  redirect_uri: 'https://app.test/auth/callback',
  scopes: ['openid', 'email'],
};

describe('AuthClient', () => {
  let server: ReturnType<typeof fakeServer>;
  let storage: Storage;
  let navigate: ReturnType<typeof vi.fn<(url: string) => void>>;
  let now: number;
  let auth: AuthClient;

  beforeEach(() => {
    server = fakeServer();
    server.on('GET /api/auth/config', () => json(200, CONFIG));
    storage = memoryStorage();
    navigate = vi.fn<(url: string) => void>();
    now = 1_000_000;
    auth = createAuthClient({ fetch: server.fetch, storage, navigate, now: () => now });
  });

  async function loginAndGetAuthorizeUrl(returnTo?: string): Promise<URL> {
    await auth.login(returnTo);
    expect(navigate).toHaveBeenCalledOnce();
    return new URL(navigate.mock.calls[0]![0]);
  }

  async function loggedIn() {
    server.on('POST /api/auth/callback', () => json(200, tokens('1')));
    const authorize = await loginAndGetAuthorizeUrl();
    await auth.handleCallback(`https://app.test/auth/callback?code=c&state=${authorize.searchParams.get('state')}`);
  }

  describe('login', () => {
    it('redirects to the Hosted UI with PKCE and state', async () => {
      const url = await loginAndGetAuthorizeUrl('/campaigns/3');

      expect(url.origin + url.pathname).toBe(CONFIG.authorize_url);
      expect(url.searchParams.get('response_type')).toBe('code');
      expect(url.searchParams.get('client_id')).toBe('pf-client');
      expect(url.searchParams.get('redirect_uri')).toBe(CONFIG.redirect_uri);
      expect(url.searchParams.get('scope')).toBe('openid email');
      expect(url.searchParams.get('code_challenge_method')).toBe('S256');
      expect(url.searchParams.get('state')).toBeTruthy();

      const pending = JSON.parse(storage.getItem('auth-client:pending')!);
      expect(pending.state).toBe(url.searchParams.get('state'));
      expect(pending.returnTo).toBe('/campaigns/3');
      expect(url.searchParams.get('code_challenge')).toBe(await codeChallenge(pending.verifier));
    });
  });

  describe('handleCallback', () => {
    it('exchanges the code and starts the session', async () => {
      server.on('POST /api/auth/callback', () => json(200, tokens('1', 600)));
      const listener = vi.fn();
      auth.subscribe(listener);
      const authorize = await loginAndGetAuthorizeUrl('/campaigns/3');
      const pending = JSON.parse(storage.getItem('auth-client:pending')!);

      const returnTo = await auth.handleCallback(
        `https://app.test/auth/callback?code=the-code&state=${authorize.searchParams.get('state')}`,
      );

      expect(returnTo).toBe('/campaigns/3');
      expect(server.callsTo('POST /api/auth/callback')[0]!.body).toEqual({
        code: 'the-code',
        code_verifier: pending.verifier,
      });
      expect(auth.isAuthenticated).toBe(true);
      expect(auth.session).toEqual({ accessToken: 'access-1', idToken: 'id-1', expiresAt: now + 600_000 });
      expect(storage.getItem('auth-client:pending')).toBeNull();
      expect(listener).toHaveBeenCalledWith(auth.session);
    });

    it('rejects a state that does not match the pending login', async () => {
      await loginAndGetAuthorizeUrl();
      await expect(auth.handleCallback('https://app.test/auth/callback?code=c&state=forged')).rejects.toMatchObject({
        code: 'state_mismatch',
      });
      expect(server.callsTo('POST /api/auth/callback')).toHaveLength(0);
      expect(storage.getItem('auth-client:pending')).toBeNull();
    });

    it('rejects a callback without a pending login', async () => {
      await expect(auth.handleCallback('https://app.test/auth/callback?code=c&state=s')).rejects.toMatchObject({
        code: 'no_pending_login',
      });
    });

    it('reports the error returned by the Hosted UI', async () => {
      await loginAndGetAuthorizeUrl();
      const error = await auth
        .handleCallback('https://app.test/auth/callback?error=access_denied&error_description=nope')
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(AuthError);
      expect(error).toMatchObject({ code: 'access_denied', message: 'nope' });
    });

    it('reports a failed exchange', async () => {
      server.on('POST /api/auth/callback', () => json(400, { error: 'invalid_grant' }));
      const authorize = await loginAndGetAuthorizeUrl();
      await expect(
        auth.handleCallback(`https://app.test/auth/callback?code=c&state=${authorize.searchParams.get('state')}`),
      ).rejects.toMatchObject({ code: 'invalid_grant' });
      expect(auth.isAuthenticated).toBe(false);
    });
  });

  describe('refresh', () => {
    it('renews the session from the cookie', async () => {
      server.on('POST /api/auth/refresh', () => json(200, tokens('2')));
      const session = await auth.refresh();
      expect(session?.accessToken).toBe('access-2');
      expect(auth.isAuthenticated).toBe(true);
    });

    it('ends the session when the service answers 401', async () => {
      await loggedIn();
      server.on('POST /api/auth/refresh', () => json(401, { error: 'invalid_grant' }));
      expect(await auth.refresh()).toBeNull();
      expect(auth.session).toBeNull();
    });

    it('keeps the session and throws when the service is unavailable', async () => {
      await loggedIn();
      server.on('POST /api/auth/refresh', () => json(502, { error: 'cognito_unavailable' }));
      await expect(auth.refresh()).rejects.toMatchObject({ code: 'cognito_unavailable' });
      expect(auth.session?.accessToken).toBe('access-1');
    });

    it('shares one request between concurrent callers', async () => {
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      server.on('POST /api/auth/refresh', async () => {
        await gate;
        return json(200, tokens('2'));
      });
      const results = Promise.all([auth.refresh(), auth.refresh(), auth.getAccessToken()]);
      release();
      const [a, b, token] = await results;
      expect(a?.accessToken).toBe('access-2');
      expect(b).toEqual(a);
      expect(token).toBe('access-2');
      expect(server.callsTo('POST /api/auth/refresh')).toHaveLength(1);
    });
  });

  describe('restore', () => {
    it('tells whether the cookie still holds a session', async () => {
      server.on('POST /api/auth/refresh', () => json(401, { error: 'no_session' }));
      expect(await auth.restore()).toBe(false);
      server.on('POST /api/auth/refresh', () => json(200, tokens('2')));
      expect(await auth.restore()).toBe(true);
    });
  });

  describe('getAccessToken', () => {
    it('returns the current token while it is valid', async () => {
      await loggedIn();
      now += 3_000_000; // 50 minutes, still more than the 60s margin before expiry
      expect(await auth.getAccessToken()).toBe('access-1');
      expect(server.callsTo('POST /api/auth/refresh')).toHaveLength(0);
    });

    it('refreshes the token close to expiry', async () => {
      await loggedIn();
      server.on('POST /api/auth/refresh', () => json(200, tokens('2')));
      now += 3_550_000; // 50s before expiry
      expect(await auth.getAccessToken()).toBe('access-2');
    });

    it('returns null without a session', async () => {
      server.on('POST /api/auth/refresh', () => json(401, { error: 'no_session' }));
      expect(await auth.getAccessToken()).toBeNull();
    });
  });

  describe('me', () => {
    it('sends the id token', async () => {
      await loggedIn();
      server.on('GET /api/auth/me', () => json(200, { sub: 'user-1', email: 'u@example.com', groups: [] }));
      expect(await auth.me()).toMatchObject({ sub: 'user-1' });
      expect(server.callsTo('GET /api/auth/me')[0]!.headers.get('Authorization')).toBe('Bearer id-1');
    });

    it('fails without a session', async () => {
      server.on('POST /api/auth/refresh', () => json(401, { error: 'no_session' }));
      await expect(auth.me()).rejects.toMatchObject({ code: 'not_authenticated' });
    });
  });

  describe('logout', () => {
    it('drops the session and navigates to the logout endpoint', async () => {
      await loggedIn();
      const listener = vi.fn();
      auth.subscribe(listener);
      navigate.mockClear();

      auth.logout();

      expect(auth.session).toBeNull();
      expect(listener).toHaveBeenCalledWith(null);
      expect(navigate).toHaveBeenCalledWith('/api/auth/logout');
    });
  });

  it('supports a custom base path and unsubscribing', async () => {
    server.on('POST /auth/refresh', () => json(200, tokens('9')));
    const custom = createAuthClient({ basePath: '/auth/', fetch: server.fetch, storage, navigate });
    const listener = vi.fn();
    const unsubscribe = custom.subscribe(listener);
    unsubscribe();
    expect((await custom.refresh())?.accessToken).toBe('access-9');
    expect(listener).not.toHaveBeenCalled();
  });
});
