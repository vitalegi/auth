# auth

Microservizio condiviso del login SSO con Cognito per le app personali (Vert.x 5, Java 21, stateless, senza database).
Endpoint, configurazione, integrazione, test e rilascio sono nel [`README.md`](README.md); il suo posto nell'architettura
comune è in `vitalegi/platform-3` (privato, `docs/architecture.md`, sezione Autenticazione).

## Comandi

- `mvn test`: test d'integrazione (verticle vero, WireMock al posto di Cognito); `mvn package`: test e `target/auth.jar`.
- **Maven Central e 429**: CI e Dockerfile lanciano Maven con `scripts/mvn-retry.sh` (ripete solo i download rifiutati; con `MVN_CMD=./mvnw` per il wrapper) e la CI usa `actions/cache` su `~/.m2/repository` con chiave di ripiego. Test dello script: `scripts/test-mvn-retry.sh` (gira in CI).
- `scripts/smoke-test.sh`: avvia l'immagine Docker con l'hardening del compose e la verifica.
- Rilascio: `deploy/script/bump-version.ps1 X.Y.Z` oppure Actions → *Bump version* (vedi README, sezione Rilascio).

<!-- standard:inizio — copia di platform-3/docs/claude-md-standard.md: modificare lì, non qui -->
## Regole comuni

**Richieste**
- Richieste non chiare: **fermarsi e chiedere prima di lavorare**, con una domanda breve e le opzioni, anche se una
  lettura sembra la più probabile. Sui dettagli con una scelta ovvia si procede e si dice quale scelta è stata fatta.
  Le attività automatiche (es. l'aggiornamento delle librerie) non hanno nessuno a cui chiedere: scelgono l'opzione
  più prudente e la segnalano nel riepilogo.

**Git**
- Prima di staccare un branch: `git fetch` e allineare a `origin/main`. Un branch già mergiato non si riusa: si riparte da `main`.
- Prima di aprire una PR: `git fetch` e controllare di essere allineati a `origin/main` (rebase o merge), poi rilanciare i controlli.
- Preferire **un solo argomento per PR**; la PR segue il template del repository. Il merge lo fa il proprietario.
- Messaggi di commit in inglese.

**Test**
- **TDD**: prima il test che fallisce, poi il codice.
- Un test verifica un **effetto** del codice (risposta, stato del database, calcolo, chiamata con parametri calcolati,
  gestione di un errore), con asserzioni sensate; mai solo i dati preparati dal test, mai scritto per alzare la coverage.
  Ogni test ha almeno un'asserzione.
- Mai saltare, disabilitare o mettere in quarantena un test per avere la CI verde: si corregge il test o il codice.
- Prima di ogni commit si eseguono i controlli locali del repository (comandi in questo file).

**Dipendenze, documentazione, segreti**
- Nuove librerie o estensioni: **chiedere prima** (licenza MIT o Apache-2.0, nessuna chiave di licenza).
- La documentazione di una funzionalità va nello stesso commit.
- Mai segreti nei file. Nei repository pubblici nessuna informazione sull'infrastruttura (host, domini, ID, percorsi).
- Date in UTC; gli orari dati al proprietario sono in Europe/Rome (con CET/CEST).
<!-- standard:fine -->
