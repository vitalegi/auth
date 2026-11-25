# @vitalegi/auth-client

Client browser del servizio `auth`: login PKCE con la Hosted UI, refresh dei token, logout e un `fetch` autenticato per i backend delle app.
Non dipende da nessun framework: lo store dell'app (ad esempio `useAuthStore` con Pinia) lo avvolge.

```ts
import { createApiFetch, createAuthClient } from '@vitalegi/auth-client';

export const auth = createAuthClient();               // basePath default: /api/auth
export const apiFetch = createApiFetch(auth, {
  onUnauthenticated: () => auth.login(location.pathname),
});

// avvio dell'app: la sessione sopravvive al reload grazie al cookie HttpOnly
await auth.restore();

// pulsante "Accedi"
await auth.login('/pagina-di-ritorno');

// route del redirect_uri (es. /auth/callback)
const returnTo = await auth.handleCallback(location.href);
router.replace(returnTo ?? '/');

// chiamate al backend: Authorization aggiunto, refresh e retry su 401
const response = await apiFetch('/api/media');

// stato reattivo
auth.subscribe((session) => { store.loggedIn = session !== null; });

auth.logout();
```

Comportamento:
- `login` legge `/config`, salva `code_verifier`, `state` e `returnTo` in `sessionStorage` e naviga verso la Hosted UI.
- `handleCallback` verifica lo `state` (errore `state_mismatch`), scambia il code e restituisce il `returnTo`.
- `refresh` è single-flight: le chiamate concorrenti condividono una sola richiesta. Un `401` del servizio chiude la sessione (risolve `null`); altri errori vengono lanciati come `AuthError` e la sessione resta.
- `getAccessToken` rinnova il token se scade entro 60 secondi (`refreshMarginSeconds`).
- I token stanno solo in memoria; il refresh token non è mai accessibile da JavaScript.

## Sviluppo

```bash
npm install
npm test          # vitest
npm run typecheck
npm run build     # dist/
```
