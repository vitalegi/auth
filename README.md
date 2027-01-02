# auth

Microservizio condiviso che gestisce il login SSO con Cognito per le app personali (Pathfinder, Spando, Spesucce, Mangar, ...).
Le app tengono solo la validazione del JWT; scambio del code, refresh, logout e lettura dell'utente stanno qui.

È lo standard per parlare con l'identity provider in tutte le app: il suo posto nell'architettura comune (percorso
delle richieste, flusso di login, stack) è descritto in `vitalegi/platform-3` (privato),
[`architecture.md`](https://github.com/vitalegi/platform-3/blob/main/docs/architecture.md#autenticazione). Qui i dettagli del servizio.

- Vert.x 5 su Java 21, un solo verticle su virtual thread (`Future.await()`, codice sequenziale)
- Stateless: nessun DB, lo stato sono refresh token e id token in cookie `HttpOnly; Secure; SameSite=Strict`
- Fat jar (maven-shade) in un'immagine `eclipse-temurin:21-jre-alpine` con utente non-root

## Endpoint

Tutti sotto `/api/auth` (configurabile con `http.basePath`). L'app viene scelta dall'header `Host`: un host non configurato riceve `404 unknown_app`.
Tutte le risposte hanno `Cache-Control: no-store`.

| Metodo | Path | Cosa fa |
|---|---|---|
| `GET` | `/config` | Impostazioni pubbliche dell'app per avviare il PKCE: `client_id`, `authorize_url`, `redirect_uri`, `scopes` |
| `POST` | `/callback` | Body `{"code", "code_verifier"}`. Scambia il code su `/oauth2/token`, mette refresh token e id token nei cookie, restituisce `access_token`, `expires_in`, `token_type` |
| `POST` | `/refresh` | Rinnova i token a partire dal cookie: nuovo access token nel body, nuovo id token nel cookie. `401 no_session` senza cookie; `401 invalid_grant` (e cookie cancellati) se il refresh token è scaduto o revocato. Se la rotazione è attiva, aggiorna anche il cookie del refresh token |
| `GET` | `/logout` | Revoca il refresh token (`/oauth2/revoke`), cancella i cookie e fa `302` al `/logout` della Hosted UI. Da usare come navigazione (`window.location.href = '/api/auth/logout'`) |
| `POST` | `/logout` | Come sopra, ma risponde `200 {"logout_url": ...}` invece del redirect |
| `GET` | `/me` | Dati utente (`sub`, `username`, `email`, `email_verified`, `name`, `groups`). La richiesta si autentica con l'access token in `Authorization: Bearer` (`token_use=access`, `client_id` dell'app); i dati vengono dall'id token nel cookie (`token_use=id`, `aud` dell'app, stesso `sub`). Entrambi validati con le JWKS del pool. Errori: `401 missing_token`, `invalid_token`, `missing_id_token`, `invalid_id_token` |
| `GET` | `/health` | Healthcheck (fuori da `/api/auth`, quindi non esposto da Caddy) |
| `GET` | `/internal/jwks/<app>` | Chiavi pubbliche (JWKS) del pool dell'app, per il suo backend. Fuori da `/api/auth`, quindi solo sulla rete interna; `<app>` è il nome in `apps`, perché il backend chiama il servizio con il nome interno e non con l'host dell'app. Errori: `404 unknown_app`, `502 cognito_unavailable` se le chiavi non sono mai state caricate |

Al JavaScript arriva solo l'access token, da tenere in memoria. Refresh token e id token stanno in cookie `HttpOnly` con `Path=/api/auth`, quindi viaggiano solo verso questo servizio:

| Cookie | Contenuto | Durata |
|---|---|---|
| `__Secure-auth_rt` | refresh token | `cookie.maxAgeSeconds` (30 giorni) |
| `__Secure-auth_id` | id token | fino al suo `exp`, rinnovato a ogni refresh |

Errori Cognito: un rifiuto (4xx) diventa `400` sul callback e `401` sul refresh, con il codice OAuth in `error`. Cognito irraggiungibile o 5xx diventa `502 cognito_unavailable`, e i cookie non vengono toccati.

### Protezioni CSRF

1. **`SameSite=Strict`** su entrambi i cookie: il browser non li invia mai su richieste partite da un altro sito, quindi una pagina esterna non può fare refresh o logout a nome dell'utente.
2. **Controllo dell'origine**, su ogni richiesta, rifiutata con `403 cross_origin` se:
   - l'header `Origin` è presente e il suo host non coincide con `Host`, oppure
   - `Sec-Fetch-Site` vale `cross-site` (copre anche il `GET /logout`, che come navigazione non manda `Origin`).
3. **`/me` richiede l'access token in un header**, che un altro sito non può impostare.
4. **Login CSRF** (far completare all'utente un login con il code dell'attaccante): lo blocca lo `state` verificato dal frontend prima del `POST /callback`, oltre al controllo dell'origine.

Le richieste senza `Origin` sono accettate: arrivano da client non browser, che non hanno i cookie dell'utente.

### Flusso lato frontend

1. `GET /api/auth/config`
2. Genera `code_verifier` e `state`, salvali in `sessionStorage`, e redirect a `authorize_url?response_type=code&client_id=...&redirect_uri=...&scope=...&code_challenge=...&code_challenge_method=S256&state=...`
3. Sulla route di `redirect_uri` verifica lo `state` e fai `POST /api/auth/callback` con `code` e `code_verifier`; tieni l'access token in memoria
4. Chiamate ai backend con `Authorization: Bearer <access_token>`. Prima della scadenza, o su un `401`, fai `POST /api/auth/refresh` (un solo refresh alla volta) e ritenta. All'avvio dell'app un refresh riuscito significa che la sessione è ancora valida
5. Dati utente: `GET /api/auth/me` con l'access token
6. Logout: `window.location.href = '/api/auth/logout'`

Il client è implementato in ogni app: è poco codice.

## Configurazione

File JSON indicato da `AUTH_CONFIG` (default `/config/config.json`). Le system property sovrascrivono le chiavi, ad esempio `-Dhttp.port=9090`. Esempio completo in [`config/config.example.json`](config/config.example.json).

```json
{
  "http":   { "port": 8080, "basePath": "/api/auth", "clientTimeoutMs": 10000 },
  "cookie": { "refreshTokenName": "__Secure-auth_rt", "idTokenName": "__Secure-auth_id", "maxAgeSeconds": 2592000 },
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
- `cookie.path` vale di default `basePath`, così i cookie viaggiano solo verso questo servizio.
- `cookie.maxAgeSeconds` va allineato alla validità del refresh token impostata sull'app client.
- La config viene validata all'avvio: URL `https` (salvo loopback), `redirectUri` e `logoutUri` sugli host dell'app. Se non è valida il processo termina.
- Le app che condividono il pool condividono anche la cache delle JWKS. L'app con utenti esterni punta semplicemente a un altro `userPoolId`/`cognitoDomain`.
- Le JWKS di ogni pool vengono scaricate all'avvio e poi ogni 5 minuti da un timer, anche senza traffico, così una rotazione delle chiavi su Cognito viene recepita entro 5 minuti. La validazione di un token non scarica mai le chiavi, salvo per un pool che non ne ha ancora (download fallito all'avvio). Se un download fallisce si continuano a usare le chiavi note e il servizio parte comunque.
- Su ogni app client di Cognito vanno registrati `redirectUri` come callback URL e `logoutUri` come sign-out URL.

Il file reale (`config/config.json`) è in `.gitignore`.

## Integrazione

**Caddy**: in ogni dominio `/api/auth/*` va al container `auth`. Caddy inoltra l'`Host` originale, che è quello che seleziona il profilo. Vedi [`Caddyfile.example`](Caddyfile.example).

**Backend delle app**: validano l'access token con il supporto nativo del framework. Gli access token di Cognito non hanno `aud`, quindi il controllo va fatto sul claim `client_id` (altrimenti un token di Spando varrebbe anche per Pathfinder, essendo lo stesso pool).

Le chiavi si possono leggere da questo servizio (`/internal/jwks/<app>`) invece che da Cognito: il backend non ha più bisogno di uscire verso internet. Le risposte arrivano dalla cache, quindi continuano anche se Cognito non risponde. Chi controlla `auth` può però far accettare token falsi a tutte le app, e un backend riavviato mentre `auth` è fermo non può validare i token.

Quarkus (`quarkus-oidc`), con le chiavi servite da `auth`:

```properties
quarkus.oidc.auth-server-url=https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_PERSONAL
quarkus.oidc.discovery-enabled=false
quarkus.oidc.jwks-path=http://auth:8080/internal/jwks/pathfinder
quarkus.oidc.token.issuer=${quarkus.oidc.auth-server-url}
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

## Build e deploy

```bash
mvn package                  # test + target/auth.jar
docker compose up -d --build
scripts/smoke-test.sh        # avvia il container con l'hardening del compose e lo verifica
```

`docker-compose.yml` accetta `AUTH_IMAGE` e `AUTH_CONFIG_FILE` per scegliere immagine e file di config.

Il container gira come utente non root con uid e gid `10001`, che sull'host non coincidono con nessun utente. Il file di config montato deve essere leggibile da quel gruppo: il proprietario resta chi lo modifica, il container lo legge tramite il gruppo.

```bash
sudo chgrp 10001 config.json && chmod 640 config.json
```

La CI (`.github/workflows/ci.yml`) esegue i test del servizio, solo sulle PR: la release controlla che le modifiche vengano da PR con la CI verde e ripete i test solo se non è così (per esempio un commit diretto su `main`). Su `main`, quando cambia il `pom.xml`, si compila senza test per riempire la cache Maven. Sulle PR che toccano Dockerfile, pom, compose o smoke test, `build-images-check.yml` costruisce l'immagine `linux/arm64` (senza pubblicarla) e lancia lo smoke test. La release non ripete lo smoke test: ogni build dell'immagine scarica tutte le dipendenze da Maven Central, che può rispondere `429` ai runner di GitHub.

[`docker-compose.yml`](docker-compose.yml) applica le [convenzioni comuni degli stack Docker](https://github.com/vitalegi/platform-3/blob/main/docs/architecture.md#convenzioni-degli-stack-docker): `read_only`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit` basso, `tmpfs` su `/tmp`, healthcheck e `restart: unless-stopped`.

## Test

Lo sviluppo segue il TDD.

- `mvn test`: i test d'integrazione avviano il verticle vero con WireMock al posto di Cognito e una chiave RSA generata al volo; `AuthConfigTest` copre la validazione della config; `TokenVerifierTest` id e access token e la cache JWKS (refresh per pool, rotazione, deduplica, JWKS irraggiungibile); `AuthVerticleTest` anche il download all'avvio e il timer (con un intervallo breve).
- `scripts/smoke-test.sh`: immagine Docker, montando la config come in produzione (gruppo `10001`, permessi `640`) e controllando utente, hardening e uscita su config non valida.

## Rilascio

```powershell
.\deploy\script\bump-version.ps1 X.Y.Z            # dalla radice del repository
.\deploy\script\bump-version.ps1 X.Y.Z -DryRun    # solo controlli e bump, poi annulla: non pubblica nulla
```

**Senza PC**: Actions → *Bump version* → Run workflow (anche dal telefono) su `main`: `bump` = `patch` (predefinito), `minor` o `major` calcola la versione dall'ultimo tag, oppure si scrive `X.Y.Z` in `version`. Fa le
stesse cose dello script (versione, elenco delle dipendenze, commit, tag, release GitHub) e avvia il workflow Release sul tag. La logica è nel workflow condiviso `bump-version.yml` di `platform-3-workflows`.

Script standard di tutte le applicazioni (vedi [platform-3](https://github.com/vitalegi/platform-3/blob/main/docs/architecture.md#rilascio)):
controlla che il repository sia su `main`, pulito e allineato e che il tag sia libero; imposta la versione nel
`pom.xml`; genera l'elenco delle dipendenze (`target/release/`, non committato); crea commit e tag annotato `vX.Y.Z`, li
pubblica e crea la release GitHub con le note generate (`.github/release.yml`) e l'elenco in allegato. Servono `git`,
`gh` (autenticato) e Maven.

**Immagine**: il tag `vX.Y.Z` avvia `.github/workflows/release.yml` (controllo della CI delle PR, build `linux/arm64`, scansione Trivy, push su
`ghcr.io/vitalegi/auth:X.Y.Z`, senza `latest`) con il workflow condiviso `build-image.yml` di `platform-3-workflows`.
`build-images-check.yml` costruisce l'immagine senza pubblicarla sulle PR che toccano `Dockerfile` o `pom.xml`;
`cleanup-images.yml` tiene le ultime 5 versioni. Il segreto `DOCKERHUB_TOKEN` (in Actions e in Dependabot, sola lettura,
facoltativo) evita il limite dei download anonimi da Docker Hub. Sul Raspberry lo stack è in `platform-3` (`stacks/auth`): `release.sh X.Y.Z`.

## Assunzioni

Le decisioni prese durante l'implementazione, tutte confermate, sono elencate in [`docs/ASSUMPTIONS.md`](docs/ASSUMPTIONS.md), ognuna con una issue.

## Limiti accettati

- È un single point of failure per login e refresh. I token già emessi restano validi fino alla scadenza.
- Niente DI, niente dev mode: il servizio deve restare piccolo e non diventare un gateway generico.
