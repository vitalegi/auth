# auth

Microservizio condiviso che gestisce il login SSO con Cognito per le app personali (Pathfinder, Cosucce, Mangar, ...).
Le app tengono solo la validazione del JWT; scambio del code, refresh, logout e lettura dell'utente stanno qui.

- Vert.x 5 su Java 21, un solo verticle su virtual thread (`Future.await()`, codice sequenziale)
- Stateless: nessun DB, l'unico stato è il refresh token in un cookie `HttpOnly; Secure; SameSite=Strict`
- Fat jar (maven-shade) in un'immagine `eclipse-temurin:21-jre-alpine` con utente non-root

## Endpoint

Tutti sotto `/api/auth` (configurabile con `http.basePath`). L'app viene scelta dall'header `Host`: un host non configurato riceve `404 unknown_app`.
Tutte le risposte hanno `Cache-Control: no-store`.

| Metodo | Path | Cosa fa |
|---|---|---|
| `GET` | `/config` | Impostazioni pubbliche dell'app per avviare il PKCE: `client_id`, `authorize_url`, `redirect_uri`, `scopes` |
| `POST` | `/callback` | Body `{"code", "code_verifier"}`. Scambia il code su `/oauth2/token`, mette il refresh token nel cookie, restituisce `access_token`, `id_token`, `expires_in`, `token_type` |
| `POST` | `/refresh` | Rinnova i token a partire dal cookie. `401 no_session` senza cookie; `401 invalid_grant` (e cookie cancellato) se il refresh token è scaduto o revocato. Se la rotazione è attiva, aggiorna il cookie |
| `GET` | `/logout` | Revoca il refresh token (`/oauth2/revoke`), cancella il cookie e fa `302` al `/logout` della Hosted UI. Da usare come navigazione (`window.location.href = '/api/auth/logout'`) |
| `POST` | `/logout` | Come sopra, ma risponde `200 {"logout_url": ...}` invece del redirect |
| `GET` | `/me` | Dati utente (`sub`, `username`, `email`, `email_verified`, `name`, `groups`) dall'id token passato come `Authorization: Bearer <id_token>`, validato con le JWKS del pool (firma, `iss`, `exp`, `aud` = client id dell'app, `token_use` = `id`) |
| `GET` | `/health` | Healthcheck (fuori da `/api/auth`, quindi non esposto da Caddy) |

Il refresh token non arriva mai al JavaScript. Access token e id token restano in memoria nel frontend.

Errori Cognito: un rifiuto (4xx) diventa `400` sul callback e `401` sul refresh, con il codice OAuth in `error`. Cognito irraggiungibile o 5xx diventa `502 cognito_unavailable`, e il cookie non viene toccato.

### Protezioni CSRF

Oltre a `SameSite=Strict`, ogni richiesta viene rifiutata con `403 cross_origin` se:
- l'header `Origin` è presente e il suo host non coincide con `Host`, oppure
- `Sec-Fetch-Site` vale `cross-site` (copre anche il `GET /logout`).

### Flusso lato frontend

1. `GET /api/auth/config`
2. Genera `code_verifier` e `state`, salvali in `sessionStorage`, e redirect a `authorize_url?response_type=code&client_id=...&redirect_uri=...&scope=...&code_challenge=...&code_challenge_method=S256&state=...`
3. Sulla route di `redirect_uri` verifica lo `state` e fai `POST /api/auth/callback` con `code` e `code_verifier`
4. Prima della scadenza, o su un `401` del backend, fai `POST /api/auth/refresh`. All'avvio dell'app un refresh riuscito significa che la sessione è ancora valida
5. Logout: `window.location.href = '/api/auth/logout'`

È la parte da portare nel pacchetto npm condiviso (`useAuthStore`, PKCE, `apiClient`).

## Configurazione

File JSON indicato da `AUTH_CONFIG` (default `/config/config.json`). Le system property sovrascrivono le chiavi, ad esempio `-Dhttp.port=9090`. Esempio completo in [`config/config.example.json`](config/config.example.json).

```json
{
  "http":   { "port": 8080, "basePath": "/api/auth", "clientTimeoutMs": 10000 },
  "cookie": { "name": "__Secure-auth_rt", "maxAgeSeconds": 2592000 },
  "apps": {
    "pathfinder": {
      "hosts": ["pathfinder.example.com"],
      "region": "eu-west-1",
      "userPoolId": "eu-west-1_PERSONAL",
      "cognitoDomain": "https://login.example.com",
      "clientId": "...",
      "redirectUri": "https://pathfinder.example.com/auth/callback",
      "logoutUri": "https://pathfinder.example.com/",
      "scopes": ["openid", "email", "profile"]
    }
  }
}
```

- `issuer` si può dare esplicitamente al posto di `region` + `userPoolId`.
- `clientSecret` è facoltativo, solo per client confidenziali; con PKCE e client pubblico non serve.
- `cookie.path` vale di default `basePath`, così il cookie viaggia solo verso questo servizio.
- `cookie.maxAgeSeconds` va allineato alla validità del refresh token impostata sull'app client.
- La config viene validata all'avvio: URL `https` (salvo loopback), `redirectUri` e `logoutUri` sugli host dell'app. Se non è valida il processo termina.
- Le app che condividono il pool condividono anche la cache delle JWKS. L'app con utenti esterni punta semplicemente a un altro `userPoolId`/`cognitoDomain`.
- Su ogni app client di Cognito vanno registrati `redirectUri` come callback URL e `logoutUri` come sign-out URL.

Il file reale (`config/config.json`) è in `.gitignore`.

## Integrazione

**Caddy**: in ogni dominio `/api/auth/*` va al container `auth`. Caddy inoltra l'`Host` originale, che è quello che seleziona il profilo. Vedi [`Caddyfile.example`](Caddyfile.example).

**Backend delle app**: validano l'access token con il supporto nativo del framework. Gli access token di Cognito non hanno `aud`, quindi il controllo va fatto sul claim `client_id` (altrimenti un token di Cosucce varrebbe anche per Pathfinder, essendo lo stesso pool).

Quarkus (`quarkus-oidc`):

```properties
quarkus.oidc.auth-server-url=https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_PERSONAL
quarkus.oidc.application-type=service
quarkus.oidc.token.required-claims.client_id=pathfinder-client-id
quarkus.oidc.token.required-claims.token_use=access
```

Spring (resource server):

```java
@Bean
JwtDecoder jwtDecoder() {
    NimbusJwtDecoder decoder = JwtDecoders.fromIssuerLocation(issuer);
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
            JwtValidators.createDefaultWithIssuer(issuer),
            new JwtClaimValidator<String>("client_id", clientId::equals),
            new JwtClaimValidator<String>("token_use", "access"::equals)));
    return decoder;
}
```

## Client per i frontend

[`client/`](client/README.md) contiene `@vitalegi/auth-client`: login PKCE, refresh, logout e un `fetch` autenticato con retry su 401. Sostituisce `useAuthStore`/PKCE/`apiClient` duplicati nelle app.

## Build e deploy

```bash
mvn package                  # test + target/auth.jar
docker compose up -d --build
scripts/smoke-test.sh        # avvia il container con l'hardening del compose e lo verifica
```

`docker-compose.yml` accetta `AUTH_IMAGE` e `AUTH_CONFIG_FILE` per scegliere immagine e file di config.
La CI (`.github/workflows/ci.yml`) esegue i test del servizio, quelli del client e lo smoke test dell'immagine.

[`docker-compose.yml`](docker-compose.yml) applica lo stesso hardening degli altri stack: `read_only`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit` basso, `tmpfs` su `/tmp`, healthcheck e `restart: unless-stopped`.

## Test

Lo sviluppo segue il TDD.

- `mvn test`: i test d'integrazione avviano il verticle vero con WireMock al posto di Cognito e una chiave RSA generata al volo; `AuthConfigTest` copre la validazione della config; `IdTokenVerifierTest` la cache JWKS (rotazione, deduplica, JWKS irraggiungibile) con un clock finto.
- `cd client && npm test`: client npm.
- `scripts/smoke-test.sh`: immagine Docker.

## Assunzioni

Le decisioni ancora da confermare sono elencate in [`docs/ASSUMPTIONS.md`](docs/ASSUMPTIONS.md), ognuna con una issue.

## Limiti accettati

- È un single point of failure per login e refresh. I token già emessi restano validi fino alla scadenza.
- Niente DI, niente dev mode: il servizio deve restare piccolo e non diventare un gateway generico.
