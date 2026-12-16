# Assunzioni

Decisioni prese durante l'implementazione. Ognuna ha una issue con etichetta `assumption`, con dettagli e checklist.

## Da confermare

| # | Tema | Stato |
|---|---|---|
| [#2](https://github.com/vitalegi/auth/issues/2) | `/me` | Deciso: access token in header, id/refresh token nei cookie. Da confermare i dettagli (vedi issue) |
| [#3](https://github.com/vitalegi/auth/issues/3) | Contratto HTTP | Body e codici di errore; `GET /config` aggiunto; logout anche in `GET` |
| [#5](https://github.com/vitalegi/auth/issues/5) | Config | https obbligatorio salvo loopback; redirect/logout URI sugli host dell'app; niente override da env |
| [#6](https://github.com/vitalegi/auth/issues/6) | JWKS | Deciso: chiavi scaricate all'avvio e poi da un timer ogni 5 minuti ([#11](https://github.com/vitalegi/auth/issues/11)). Da confermare la tolleranza di 30 secondi su `exp`/`iat` |
| [#9](https://github.com/vitalegi/auth/issues/9) | Fuori repo | Migrazione di Pathfinder e delle altre app, setup Cognito e Caddy |

## Chiuse

| # | Tema | Esito |
|---|---|---|
| [#1](https://github.com/vitalegi/auth/issues/1) | Selezione app | Confermato: profilo scelto dall'header `Host` |
| [#7](https://github.com/vitalegi/auth/issues/7) | Client npm | Scartato: il client è implementato in ogni app |
| [#4](https://github.com/vitalegi/auth/issues/4) | Cookie e CSRF | Confermato: `SameSite=Strict` (un dominio per app), confronto `Origin`/`Host` sul solo nome host, niente obbligo di `Content-Type: application/json` |
| [#8](https://github.com/vitalegi/auth/issues/8) | Docker | Confermato: 160 MiB, healthcheck solo liveness |
