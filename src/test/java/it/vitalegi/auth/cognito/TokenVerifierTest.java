package it.vitalegi.auth.cognito;

import com.github.tomakehurst.wiremock.WireMockServer;
import io.vertx.core.Vertx;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.PubSecKeyOptions;
import io.vertx.ext.auth.jwt.JWTAuth;
import io.vertx.ext.auth.jwt.JWTAuthOptions;
import io.vertx.ext.web.client.WebClient;
import it.vitalegi.auth.config.AppProfile;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenVerifierTest {

    private static final String JWKS_PATH = "/pool/.well-known/jwks.json";

    private static WireMockServer cognito;
    private static KeyPair key1;
    private static KeyPair key2;

    private Vertx vertx;
    private WebClient client;
    private MutableClock clock;
    private TokenVerifier verifier;
    private AppProfile app;

    @BeforeAll
    static void start() throws Exception {
        cognito = new WireMockServer(options().dynamicPort());
        cognito.start();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        key1 = generator.generateKeyPair();
        key2 = generator.generateKeyPair();
    }

    @AfterAll
    static void stop() {
        cognito.stop();
    }

    @BeforeEach
    void setUp() {
        cognito.resetAll();
        vertx = Vertx.vertx();
        client = WebClient.create(vertx);
        clock = new MutableClock(Instant.now());
        verifier = new TokenVerifier(vertx, client, Duration.ofSeconds(5), clock);
        app = new AppProfile("pf", List.of("pf.test"), cognito.baseUrl(), "client", Optional.empty(),
                cognito.baseUrl() + "/pool", "https://pf.test/cb", "https://pf.test/", List.of("openid"));
    }

    @AfterEach
    void tearDown() throws Exception {
        vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
    }

    @Test
    void cachesKeys() {
        serveJwks(jwk("kid1", key1));
        String token = sign("kid1", key1);

        assertThat(verifier.verifyIdToken(app, token)).isPresent();
        assertThat(verifier.verifyIdToken(app, token)).isPresent();

        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS_PATH)));
    }

    @Test
    void refreshesKeysOlderThanTheTtl() {
        serveJwks(jwk("kid1", key1));
        String token = sign("kid1", key1);
        assertThat(verifier.verifyIdToken(app, token)).isPresent();

        clock.advance(TokenVerifier.KEYS_TTL.minusSeconds(1));
        assertThat(verifier.verifyIdToken(app, token)).isPresent();
        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS_PATH)));

        clock.advance(Duration.ofSeconds(2));
        assertThat(verifier.verifyIdToken(app, token)).as("keys are refreshed even when the token is valid").isPresent();
        cognito.verify(2, getRequestedFor(urlEqualTo(JWKS_PATH)));
    }

    @Test
    void picksUpRotatedKeysWithinTheTtl() {
        serveJwks(jwk("kid1", key1));
        assertThat(verifier.verifyIdToken(app, sign("kid1", key1))).isPresent();

        // Cognito rotates: the new key is published, tokens are signed with it
        serveJwks(jwk("kid1", key1), jwk("kid2", key2));
        String rotated = sign("kid2", key2);

        clock.advance(Duration.ofMinutes(1));
        assertThat(verifier.verifyIdToken(app, rotated)).as("unknown keys alone do not trigger a download").isEmpty();
        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS_PATH)));

        clock.advance(TokenVerifier.KEYS_TTL);
        assertThat(verifier.verifyIdToken(app, rotated)).isPresent();
        cognito.verify(2, getRequestedFor(urlEqualTo(JWKS_PATH)));
    }

    @Test
    void invalidTokensDoNotTriggerDownloads() {
        serveJwks(jwk("kid1", key1));
        assertThat(verifier.verifyIdToken(app, sign("kid1", key1))).isPresent();

        for (int i = 0; i < 5; i++) {
            assertThat(verifier.verifyIdToken(app, "garbage." + i)).isEmpty();
        }
        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS_PATH)));

        clock.advance(TokenVerifier.KEYS_TTL.plusSeconds(1));
        for (int i = 0; i < 5; i++) {
            assertThat(verifier.verifyIdToken(app, "garbage." + i)).isEmpty();
        }
        cognito.verify(2, getRequestedFor(urlEqualTo(JWKS_PATH)));
    }

    @Test
    void concurrentFirstRequestsFetchKeysOnce() throws Exception {
        cognito.stubFor(get(JWKS_PATH).willReturn(jwksResponse(jwk("kid1", key1)).withFixedDelay(300)));
        String token = sign("kid1", key1);

        List<Future<Optional<JsonObject>>> results = new ArrayList<>();
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 10; i++) {
                results.add(executor.submit((Callable<Optional<JsonObject>>) () -> verifier.verifyIdToken(app, token)));
            }
            for (Future<Optional<JsonObject>> result : results) {
                assertThat(result.get(10, TimeUnit.SECONDS)).isPresent();
            }
        }
        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS_PATH)));
    }

    @Test
    void unavailableJwksOnFirstUseIsACognitoErrorAndIsRetried() {
        cognito.stubFor(get(JWKS_PATH).willReturn(aResponse().withStatus(500)));
        String token = sign("kid1", key1);

        assertThatThrownBy(() -> verifier.verifyIdToken(app, token)).isInstanceOf(CognitoException.class);

        serveJwks(jwk("kid1", key1));
        assertThat(verifier.verifyIdToken(app, token)).isPresent();
    }

    @Test
    void unreachableJwksIsACognitoError() {
        AppProfile unreachable = new AppProfile("pf", List.of("pf.test"), "http://127.0.0.1:1", "client",
                Optional.empty(), "http://127.0.0.1:1/pool", "https://pf.test/cb", "https://pf.test/", List.of());

        assertThatThrownBy(() -> verifier.verifyIdToken(unreachable, sign("kid1", key1)))
                .isInstanceOf(CognitoException.class)
                .satisfies(e -> assertThat(((CognitoException) e).rejected()).isFalse());
    }

    @Test
    void failedRefreshKeepsKnownKeysUntilTheNextAttempt() {
        serveJwks(jwk("kid1", key1));
        String token = sign("kid1", key1);
        // signed now: Vert.x checks iat/exp against the real clock, not the fake one
        String rotated = sign("kid2", key2);
        assertThat(verifier.verifyIdToken(app, token)).isPresent();

        cognito.stubFor(get(JWKS_PATH).willReturn(aResponse().withStatus(500)));
        clock.advance(TokenVerifier.KEYS_TTL.plusSeconds(1));

        assertThat(verifier.verifyIdToken(app, token)).as("stale keys are used when the refresh fails").isPresent();
        assertThat(verifier.verifyIdToken(app, token)).isPresent();
        assertThat(verifier.verifyIdToken(app, rotated)).isEmpty();
        cognito.verify(2, getRequestedFor(urlEqualTo(JWKS_PATH)));

        serveJwks(jwk("kid1", key1), jwk("kid2", key2));
        clock.advance(TokenVerifier.KEYS_TTL.plusSeconds(1));
        assertThat(verifier.verifyIdToken(app, rotated)).isPresent();
    }

    @Test
    void verifiesAccessTokensByClientId() {
        serveJwks(jwk("kid1", key1));

        assertThat(verifier.verifyAccessToken(app, signAccess("client"))).isPresent();
        assertThat(verifier.verifyAccessToken(app, signAccess("other-client"))).as("another app").isEmpty();
        assertThat(verifier.verifyAccessToken(app, sign("kid1", key1))).as("an id token").isEmpty();
        assertThat(verifier.verifyIdToken(app, signAccess("client"))).as("an access token").isEmpty();
    }

    // --- helpers -------------------------------------------------------------------------------------

    private String sign(String kid, KeyPair keys) {
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keys.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        JWTAuth signer = JWTAuth.create(vertx, new JWTAuthOptions()
                .addPubSecKey(new PubSecKeyOptions().setAlgorithm("RS256").setBuffer(pem).setId(kid)));
        long now = clock.instant().getEpochSecond();
        return signer.generateToken(new JsonObject()
                .put("iss", app.issuer())
                .put("aud", app.clientId())
                .put("token_use", "id")
                .put("sub", "user")
                .put("iat", now)
                .put("exp", now + 3600), new JWTOptions().setAlgorithm("RS256"));
    }

    private String signAccess(String clientId) {
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(key1.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        JWTAuth signer = JWTAuth.create(vertx, new JWTAuthOptions()
                .addPubSecKey(new PubSecKeyOptions().setAlgorithm("RS256").setBuffer(pem).setId("kid1")));
        long now = clock.instant().getEpochSecond();
        return signer.generateToken(new JsonObject()
                .put("iss", app.issuer())
                .put("client_id", clientId)
                .put("token_use", "access")
                .put("sub", "user")
                .put("iat", now)
                .put("exp", now + 3600), new JWTOptions().setAlgorithm("RS256"));
    }

    private static void serveJwks(JsonObject... keys) {
        cognito.stubFor(get(JWKS_PATH).willReturn(jwksResponse(keys)));
    }

    private static com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder jwksResponse(JsonObject... keys) {
        return aResponse().withHeader("Content-Type", "application/json")
                .withBody(new JsonObject().put("keys", new JsonArray(List.of((Object[]) keys))).encode());
    }

    private static JsonObject jwk(String kid, KeyPair keys) {
        RSAPublicKey key = (RSAPublicKey) keys.getPublic();
        return new JsonObject()
                .put("kty", "RSA").put("kid", kid).put("alg", "RS256").put("use", "sig")
                .put("n", base64Url(key.getModulus()))
                .put("e", base64Url(key.getPublicExponent()));
    }

    private static String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes[0] == 0) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static final class MutableClock extends Clock {
        private volatile Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
