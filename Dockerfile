# --- build ---------------------------------------------------------------------------------------
# Lo stage di build gira sulla piattaforma del runner (--platform=$BUILDPLATFORM): il jar e' lo stesso per ogni
# architettura, cosi' l'immagine linux/arm64 non compila sotto emulazione
FROM --platform=$BUILDPLATFORM maven:3.9.16-eclipse-temurin-21 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B package -DskipTests

# --- runtime -------------------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S auth && adduser -S -G auth -H -s /sbin/nologin auth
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
