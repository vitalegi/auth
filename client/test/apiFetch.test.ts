import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createAuthClient, type AuthClient } from '../src/authClient';
import { createApiFetch } from '../src/apiFetch';
import { fakeServer, json, memoryStorage, tokens } from './fakes';

describe('createApiFetch', () => {
  let server: ReturnType<typeof fakeServer>;
  let auth: AuthClient;
  let onUnauthenticated: ReturnType<typeof vi.fn>;
  let api: typeof fetch;
  let refreshes: number;

  beforeEach(async () => {
    server = fakeServer();
    refreshes = 0;
    server.on('POST /api/auth/refresh', () => json(200, tokens(String(++refreshes))));
    auth = createAuthClient({ fetch: server.fetch, storage: memoryStorage(), navigate: vi.fn() });
    onUnauthenticated = vi.fn();
    api = createApiFetch(auth, { fetch: server.fetch, onUnauthenticated });
    await auth.restore();
  });

  it('adds the bearer token and keeps the request options', async () => {
    server.on('POST /api/media', () => json(201, { id: 1 }));

    const response = await api('/api/media', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Trace': 't' },
      body: JSON.stringify({ title: 'x' }),
    });

    expect(response.status).toBe(201);
    const call = server.callsTo('POST /api/media')[0]!;
    expect(call.headers.get('Authorization')).toBe('Bearer access-1');
    expect(call.headers.get('X-Trace')).toBe('t');
    expect(call.body).toEqual({ title: 'x' });
  });

  it('refreshes and retries once on 401', async () => {
    server.on('GET /api/media', (call) =>
      call.headers.get('Authorization') === 'Bearer access-2' ? json(200, []) : json(401, {}),
    );

    const response = await api('/api/media');

    expect(response.status).toBe(200);
    expect(server.callsTo('GET /api/media')).toHaveLength(2);
    expect(onUnauthenticated).not.toHaveBeenCalled();
  });

  it('gives up after the retry and reports the lost session', async () => {
    server.on('GET /api/media', () => json(401, {}));

    const response = await api('/api/media');

    expect(response.status).toBe(401);
    expect(server.callsTo('GET /api/media')).toHaveLength(2);
    expect(onUnauthenticated).toHaveBeenCalledOnce();
  });

  it('reports a session that cannot be renewed', async () => {
    server.on('GET /api/media', () => json(401, {}));
    server.on('POST /api/auth/refresh', () => json(401, { error: 'invalid_grant' }));

    const response = await api('/api/media');

    expect(response.status).toBe(401);
    expect(server.callsTo('GET /api/media')).toHaveLength(1);
    expect(onUnauthenticated).toHaveBeenCalledOnce();
  });

  it('sends requests without a token when not logged in', async () => {
    server.on('POST /api/auth/refresh', () => json(401, { error: 'no_session' }));
    auth.logout();
    server.on('GET /api/public', () => json(200, {}));

    const response = await api('/api/public');

    expect(response.status).toBe(200);
    expect(server.callsTo('GET /api/public')[0]!.headers.has('Authorization')).toBe(false);
  });

  it('does not retry requests whose body cannot be replayed', async () => {
    server.on('POST /api/upload', () => json(401, {}));
    const stream = new ReadableStream({ start: (c) => c.close() });

    const response = await api('/api/upload', { method: 'POST', body: stream, duplex: 'half' } as RequestInit);

    expect(response.status).toBe(401);
    expect(server.callsTo('POST /api/upload')).toHaveLength(1);
  });
});
