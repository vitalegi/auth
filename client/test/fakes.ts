import { vi } from 'vitest';

export interface Call {
  method: string;
  path: string;
  headers: Headers;
  body: unknown;
}

type Handler = (call: Call) => Response | Promise<Response>;

/** Minimal fake of the auth service (and of any other API), routed by "METHOD path". */
export function fakeServer() {
  const routes = new Map<string, Handler>();
  const calls: Call[] = [];
  const fetch = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(String(input), 'https://app.test');
    const method = (init.method ?? 'GET').toUpperCase();
    const call: Call = {
      method,
      path: url.pathname,
      headers: new Headers(init.headers),
      body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const handler = routes.get(`${method} ${url.pathname}`);
    if (!handler) {
      return json(404, { error: 'not_found' });
    }
    return handler(call);
  });
  return {
    fetch: fetch as unknown as typeof globalThis.fetch,
    calls,
    on(route: string, handler: Handler) {
      routes.set(route, handler);
    },
    callsTo(route: string) {
      return calls.filter((c) => `${c.method} ${c.path}` === route);
    },
  };
}

export function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

export function tokens(suffix = '1', expiresIn = 3600) {
  return { access_token: `access-${suffix}`, id_token: `id-${suffix}`, expires_in: expiresIn, token_type: 'Bearer' };
}

export function memoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear: () => data.clear(),
    getItem: (k) => data.get(k) ?? null,
    key: (i) => [...data.keys()][i] ?? null,
    removeItem: (k) => void data.delete(k),
    setItem: (k, v) => void data.set(k, v),
  };
}
