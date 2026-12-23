# syntax=docker/dockerfile:1
# --- build ---------------------------------------------------------------------------------------
# Lo stage di build gira sulla piattaforma del runner (--platform=$BUILDPLATFORM): il jar e' lo stesso per ogni
# architettura, cosi' l'immagine linux/arm64 non compila sotto emulazione
FROM --platform=$BUILDPLATFORM maven:3.10.3-eclipse-temurin-21 AS build
# Niente dependency:go-offline: scarica circa il triplo degli artefatti (plugin e dipendenze non usati per il jar) e
# il suo layer non servirebbe nelle release, dove la versione nel pom cambia sempre. Meno richieste a Maven Central,
# che risponde 429 ai runner di GitHub. La cache mount evita di riscaricare tra build sulla stessa macchina.
WORKDIR /build
# mvn-retry.sh ripete la build solo se il fallimento e' un download rifiutato (429); la cache su /root/.m2 tiene
# quanto gia' scaricato, quindi i tentativi successivi completano il lavoro.
COPY scripts/mvn-retry.sh /usr/local/bin/mvn-retry
COPY pom.xml .
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn-retry -q -B -ntp package -DskipTests

# --- runtime -------------------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine
# uid/gid fissi: il file di configurazione montato va reso leggibile al gruppo 10001 (README, Deploy). Con i valori
# scelti da adduser -S cambierebbero con l'immagine base; 10001 non coincide con nessun utente dell'host
RUN addgroup -S -g 10001 auth && adduser -S -u 10001 -G auth -H -s /sbin/nologin auth
WORKDIR /app
COPY --from=build /build/target/auth.jar /app/auth.jar

ENV AUTH_CONFIG=/config/config.json

USER auth
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-XX:MaxRAMPercentage=70", "-Xss512k", "-XX:TieredStopAtLevel=1", \
            "-Djava.io.tmpdir=/tmp", "-Dvertx.cacheDirBase=/tmp/vertx-cache", "-Dvertx.disableFileCPResolving=true", \
            "-jar", "/app/auth.jar"]
