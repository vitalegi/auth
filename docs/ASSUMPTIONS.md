# Assunzioni da confermare

Decisioni prese durante l'implementazione senza conferma esplicita. Ognuna ha una issue con etichetta `assumption`, con dettagli e checklist: va chiusa quando è confermata o corretta.

| # | Tema | Assunzione in breve |
|---|---|---|
| [#1](https://github.com/vitalegi/auth/issues/1) | Selezione app | Profilo scelto dall'header `Host`, non da un prefisso `/auth/{app}` |
| [#2](https://github.com/vitalegi/auth/issues/2) | `/me` | id_token inviato dal frontend in `Authorization: Bearer` |
| [#3](https://github.com/vitalegi/auth/issues/3) | Contratto HTTP | Body e codici di errore; `GET /config` aggiunto; logout anche in `GET` |
| [#4](https://github.com/vitalegi/auth/issues/4) | Cookie e CSRF | `__Secure-auth_rt`, `Path=/api/auth`, 30 giorni; controllo Origin/`Sec-Fetch-Site` |
| [#5](https://github.com/vitalegi/auth/issues/5) | Config | https obbligatorio salvo loopback; redirect/logout URI sugli host dell'app; niente override da env |
| [#6](https://github.com/vitalegi/auth/issues/6) | JWKS | Refetch al massimo ogni 5 minuti; leeway 30 s; chiavi note mantenute se il refetch fallisce |
| [#7](https://github.com/vitalegi/auth/issues/7) | Client npm | Framework-agnostico; `useAuthStore` nelle app; distribuzione da decidere |
| [#8](https://github.com/vitalegi/auth/issues/8) | Docker | 160 MiB, healthcheck solo liveness, immagini per tag, nessun access log |
| [#9](https://github.com/vitalegi/auth/issues/9) | Fuori repo | Migrazione di Pathfinder e delle altre app, setup Cognito e Caddy |
