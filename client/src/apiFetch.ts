import type { AuthClient } from './authClient.js';

export interface ApiFetchOptions {
  fetch?: typeof fetch;
  /** Called when the backend still answers 401 and the session cannot be renewed: e.g. go to login. */
  onUnauthenticated?: () => void;
}

/**
 * A `fetch` for the app backend: adds `Authorization: Bearer <access token>` and, on a 401,
 * renews the session once and retries. Errors of the auth service (e.g. 502) are thrown as `AuthError`.
 */
export function createApiFetch(auth: AuthClient, options: ApiFetchOptions = {}): typeof fetch {
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const onUnauthenticated = options.onUnauthenticated ?? (() => {});

  return async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const send = (token: string | null) => {
      const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      }
      const target = input instanceof Request ? input.clone() : input;
      return doFetch(target, { ...init, headers });
    };

    const token = await auth.getAccessToken();
    const response = await send(token);
    if (response.status !== 401) {
      return response;
    }
    if (!token || isStream(init.body)) {
      onUnauthenticated();
      return response;
    }
    const renewed = await auth.refresh();
    if (!renewed) {
      onUnauthenticated();
      return response;
    }
    const retry = await send(renewed.accessToken);
    if (retry.status === 401) {
      onUnauthenticated();
    }
    return retry;
  };
}

/** A streamed body is consumed by the first attempt and cannot be sent again (a Request is cloned instead). */
function isStream(body: BodyInit | null | undefined): boolean {
  return typeof ReadableStream !== 'undefined' && body instanceof ReadableStream;
}
