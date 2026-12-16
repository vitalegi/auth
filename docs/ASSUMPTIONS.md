# Assunzioni

Decisioni prese durante l'implementazione. Ognuna ha una issue con etichetta `assumption`, con dettagli e checklist.
Sono tutte confermate o chiuse; una nuova assunzione va aggiunta qui con la sua issue.

| # | Tema | Esito |
|---|---|---|
| [#1](https://github.com/vitalegi/auth/issues/1) | Selezione app | Confermato: profilo scelto dall'header `Host` |
| [#2](https://github.com/vitalegi/auth/issues/2) | `/me` | Confermato: access token in header, id e refresh token nei cookie; dettagli nell'issue |
| [#3](https://github.com/vitalegi/auth/issues/3) | Contratto HTTP | Confermato: body e codici di errore, `GET /config`, logout anche in `GET` |
| [#4](https://github.com/vitalegi/auth/issues/4) | Cookie e CSRF | Confermato: `SameSite=Strict` (un dominio per app), confronto `Origin`/`Host` sul solo nome host, niente obbligo di `Content-Type: application/json` |
| [#5](https://github.com/vitalegi/auth/issues/5) | Config | Confermato: https obbligatorio salvo loopback; redirect/logout URI sugli host dell'app; niente override da env |
| [#6](https://github.com/vitalegi/auth/issues/6) | JWKS | Confermato: chiavi scaricate all'avvio e poi da un timer ogni 5 minuti ([#11](https://github.com/vitalegi/auth/issues/11)); tolleranza di 30 secondi su `exp`/`iat` |
| [#7](https://github.com/vitalegi/auth/issues/7) | Client npm | Scartato: il client è implementato in ogni app |
| [#8](https://github.com/vitalegi/auth/issues/8) | Docker | Confermato: 160 MiB, healthcheck solo liveness |
| [#9](https://github.com/vitalegi/auth/issues/9) | Fuori repo | Chiusa: migrazione delle app, setup Cognito e Caddy |
