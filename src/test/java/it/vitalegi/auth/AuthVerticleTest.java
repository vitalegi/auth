package it.vitalegi.auth;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder;
import io.vertx.core.DeploymentOptions;
import io.vertx.core.Future;
import io.vertx.core.ThreadingModel;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.PubSecKeyOptions;
import io.vertx.ext.auth.jwt.JWTAuth;
import io.vertx.ext.auth.jwt.JWTAuthOptions;
import io.vertx.ext.web.client.HttpRequest;
import io.vertx.ext.web.client.HttpResponse;
import io.vertx.ext.web.client.WebClient;
import io.vertx.ext.web.client.WebClientOptions;
import io.vertx.junit5.VertxExtension;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.math.BigInteger;
import java.net.ServerSocket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(VertxExtension.class)
class AuthVerticleTest {

    private static final String PATHFINDER = "pathfinder.test";
    private static final String SECOND_APP = "second.test";
    private static final String PF_CLIENT = "pf-client";
    private static final String SECOND_CLIENT = "second-client";
    private static final String RT_COOKIE = "__Secure-auth_rt";
    private static final String ID_COOKIE = "__Secure-auth_id";
    private static final String JWKS = "/pool/.well-known/jwks.json";

    private static WireMockServer cognito;
    private static KeyPair keys;

    private JWTAuth signer;
    private Vertx vertx;
    private JsonObject config;
    private String deploymentId;
    private WebClient client;
    private int port;

    @BeforeAll
    static void startCognito() throws Exception {
        cognito = new WireMockServer(options().dynamicPort());
        cognito.start();

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keys = generator.generateKeyPair();
    }

    @AfterAll
    static void stopCognito() {
        cognito.stop();
    }

    @BeforeEach
    void deploy() throws Exception {
        cognito.resetAll();
        cognito.stubFor(get("/pool/.well-known/jwks.json").willReturn(aResponse()
                .withHeader("Content-Type", "application/json")
                .withBody(new JsonObject().put("keys", new JsonArray().add(jwk("kid1", (RSAPublicKey) keys.getPublic()))).encode())));

        vertx = Vertx.vertx();
        signer = signer(vertx, keys);

        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        String base = cognito.baseUrl();
        config = new JsonObject()
                .put("http", new JsonObject().put("port", port))
                .put("apps", new JsonObject()
                        .put("pathfinder", app(base, PATHFINDER, PF_CLIENT))
                        .put("second-app", app(base, SECOND_APP, SECOND_CLIENT)));
        deploymentId = await(deploy(new AuthVerticle()));
        client = WebClient.create(vertx, new WebClientOptions().setFollowRedirects(false));
    }

    @AfterEach
    void undeploy() throws Exception {
        await(vertx.close());
    }

    @Test
    void health() throws Exception {
        HttpResponse<Buffer> response = await(client.get(port, "localhost", "/health").send());
        assertThat(response.statusCode()).isEqualTo(200);
    }

    @Test
    void unknownHostIsRejected() throws Exception {
        HttpResponse<Buffer> response = await(request("POST", "unknown.test", "/api/auth/refresh").send());
        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("unknown_app");
    }

    @Test
    void configExposesPublicSettingsOfTheApp() throws Exception {
        HttpResponse<Buffer> response = await(request("GET", SECOND_APP, "/api/auth/config").send());
        assertThat(response.statusCode()).isEqualTo(200);
        JsonObject body = response.bodyAsJsonObject();
        assertThat(body.getString("client_id")).isEqualTo(SECOND_CLIENT);
        assertThat(body.getString("authorize_url")).isEqualTo(cognito.baseUrl() + "/oauth2/authorize");
        assertThat(body.getString("redirect_uri")).isEqualTo("https://" + SECOND_APP + "/auth/callback");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
    }

    // --- keys for the backends ------------------------------------------------------------------------

    @Test
    void jwksServesTheCachedKeysOfTheAppWhateverTheHost() throws Exception {
        HttpResponse<Buffer> response = await(request("GET", "auth", "/internal/jwks/pathfinder").send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.getHeader("Content-Type")).isEqualTo("application/json");
        assertThat(response.bodyAsJsonObject()).isEqualTo(new JsonObject()
                .put("keys", new JsonArray().add(jwk("kid1", (RSAPublicKey) keys.getPublic()))));
        // only the download at startup: the endpoint does not call Cognito
        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS)));
    }

    @Test
    void jwksOfAnUnknownAppIsNotFound() throws Exception {
        HttpResponse<Buffer> response = await(request("GET", "auth", "/internal/jwks/other").send());

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("unknown_app");
    }

    @Test
    void jwksKeepsServingTheKnownKeysWhenCognitoIsDown() throws Exception {
        await(vertx.undeploy(deploymentId));
        await(deploy(new AuthVerticle(Duration.ofMillis(50))));
        cognito.stubFor(get(JWKS).willReturn(aResponse().withStatus(503)));
        cognito.resetRequests();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (jwksRequests() < 2 && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        assertThat(jwksRequests()).as("failed refreshes").isGreaterThanOrEqualTo(2);

        HttpResponse<Buffer> response = await(request("GET", "auth", "/internal/jwks/pathfinder").send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.bodyAsJsonObject().getJsonArray("keys")).hasSize(1);
    }

    @Test
    void jwksNeverLoadedIsAnErrorUntilCognitoIsBack() throws Exception {
        await(vertx.undeploy(deploymentId));
        cognito.stubFor(get(JWKS).willReturn(aResponse().withStatus(503)));
        await(deploy(new AuthVerticle()));

        HttpResponse<Buffer> down = await(request("GET", "auth", "/internal/jwks/pathfinder").send());
        assertThat(down.statusCode()).isEqualTo(502);
        assertThat(down.bodyAsJsonObject().getString("error")).isEqualTo("cognito_unavailable");

        cognito.stubFor(get(JWKS).willReturn(aResponse().withBody(new JsonObject()
                .put("keys", new JsonArray().add(jwk("kid1", (RSAPublicKey) keys.getPublic()))).encode())));
        HttpResponse<Buffer> back = await(request("GET", "auth", "/internal/jwks/pathfinder").send());
        assertThat(back.statusCode()).isEqualTo(200);
        assertThat(back.bodyAsJsonObject().getJsonArray("keys")).hasSize(1);
    }

    // --- callback ------------------------------------------------------------------------------------

    @Test
    void callbackReturnsAccessTokenAndPutsTheOthersInCookies() throws Exception {
        String idToken = idToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600));
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse(idToken, true)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/callback")
                .putHeader("Origin", "https://" + PATHFINDER)
                .sendJsonObject(new JsonObject().put("code", "the-code").put("code_verifier", "the-verifier")));

        assertThat(response.statusCode()).isEqualTo(200);
        JsonObject body = response.bodyAsJsonObject();
        assertThat(body.fieldNames()).containsExactlyInAnyOrder("access_token", "expires_in", "token_type");
        assertThat(body.getString("access_token")).isEqualTo("new-access");

        assertThat(cookie(response, RT_COOKIE)).hasValueSatisfying(c -> assertThat(c)
                .startsWith(RT_COOKIE + "=new-refresh;")
                .containsIgnoringCase("httponly")
                .contains("Path=/api/auth", "Secure", "SameSite=Strict", "Max-Age=2592000"));
        assertThat(cookie(response, ID_COOKIE)).hasValueSatisfying(c -> assertThat(c)
                .startsWith(ID_COOKIE + "=" + idToken + ";")
                .containsIgnoringCase("httponly")
                .contains("Path=/api/auth", "Secure", "SameSite=Strict"));
        assertThat(maxAge(cookie(response, ID_COOKIE).orElseThrow()))
                .as("the id token cookie lives as long as the id token").isBetween(590L, 600L);

        cognito.verify(postRequestedFor(urlEqualTo("/oauth2/token"))
                .withRequestBody(containing("grant_type=authorization_code"))
                .withRequestBody(containing("client_id=" + PF_CLIENT))
                .withRequestBody(containing("code=the-code"))
                .withRequestBody(containing("code_verifier=the-verifier"))
                .withRequestBody(containing("redirect_uri=https%3A%2F%2F" + PATHFINDER + "%2Fauth%2Fcallback")));
    }

    @Test
    void idTokenCookieFallsBackToTheTokenLifetimeOfTheResponse() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse("not-a-jwt", false)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/callback")
                .sendJsonObject(new JsonObject().put("code", "c").put("code_verifier", "v")));

        assertThat(maxAge(cookie(response, ID_COOKIE).orElseThrow())).isEqualTo(3600L);
    }

    @Test
    void callbackWithoutVerifierIsRejected() throws Exception {
        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/callback")
                .sendJsonObject(new JsonObject().put("code", "the-code")));
        assertThat(response.statusCode()).isEqualTo(400);
        cognito.verify(0, postRequestedFor(urlEqualTo("/oauth2/token")));
    }

    @Test
    void callbackWithInvalidCodeReturnsCognitoError() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(oauthError(400, "invalid_grant")));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/callback")
                .sendJsonObject(new JsonObject().put("code", "bad").put("code_verifier", "v")));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("invalid_grant");
        assertThat(response.cookies()).isEmpty();
    }

    @Test
    void crossOriginRequestsAreRejected() throws Exception {
        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Origin", "https://evil.test")
                .putHeader("Cookie", RT_COOKIE + "=rt")
                .send());
        assertThat(response.statusCode()).isEqualTo(403);

        response = await(request("GET", PATHFINDER, "/api/auth/logout")
                .putHeader("Sec-Fetch-Site", "cross-site")
                .putHeader("Cookie", RT_COOKIE + "=rt")
                .send());
        assertThat(response.statusCode()).isEqualTo(403);
        cognito.verify(0, postRequestedFor(urlEqualTo("/oauth2/revoke")));
    }

    // --- refresh -------------------------------------------------------------------------------------

    @Test
    void refreshWithoutCookieIsUnauthorized() throws Exception {
        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh").send());
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("no_session");
    }

    @Test
    void refreshReturnsNewAccessTokenAndRenewsTheIdTokenCookie() throws Exception {
        String idToken = idToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(3600));
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse(idToken, false)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Origin", "https://" + PATHFINDER)
                .putHeader("Cookie", RT_COOKIE + "=old-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.bodyAsJsonObject().fieldNames()).containsExactlyInAnyOrder("access_token", "expires_in", "token_type");
        assertThat(cookie(response, ID_COOKIE)).hasValueSatisfying(c -> assertThat(c).startsWith(ID_COOKIE + "=" + idToken + ";"));
        assertThat(cookie(response, RT_COOKIE)).as("no rotation: refresh cookie untouched").isEmpty();
        cognito.verify(postRequestedFor(urlEqualTo("/oauth2/token"))
                .withRequestBody(containing("grant_type=refresh_token"))
                .withRequestBody(containing("refresh_token=old-refresh"))
                .withRequestBody(containing("client_id=" + PF_CLIENT)));
    }

    @Test
    void refreshUpdatesCookieWhenTokenIsRotated() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse("id", true)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Cookie", RT_COOKIE + "=old-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(cookie(response, RT_COOKIE)).hasValueSatisfying(c -> assertThat(c).startsWith(RT_COOKIE + "=new-refresh;"));
    }

    @Test
    void refreshWithRevokedTokenClearsBothCookies() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(oauthError(400, "invalid_grant")));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Cookie", RT_COOKIE + "=revoked")
                .send());

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("invalid_grant");
        assertCleared(response);
    }

    @Test
    void refreshWhenCognitoIsDownIsBadGatewayAndKeepsCookies() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(aResponse().withStatus(503)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Cookie", RT_COOKIE + "=rt")
                .send());

        assertThat(response.statusCode()).isEqualTo(502);
        assertThat(response.cookies()).isEmpty();
    }

    // --- logout --------------------------------------------------------------------------------------

    @Test
    void logoutRevokesTokenClearsCookiesAndRedirectsToHostedUi() throws Exception {
        cognito.stubFor(post("/oauth2/revoke").willReturn(aResponse().withStatus(200)));

        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/logout")
                .putHeader("Cookie", RT_COOKIE + "=the-refresh; " + ID_COOKIE + "=the-id")
                .send());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.getHeader("Location")).isEqualTo(cognito.baseUrl()
                + "/logout?client_id=" + PF_CLIENT + "&logout_uri=https%3A%2F%2F" + PATHFINDER + "%2F");
        assertCleared(response);
        cognito.verify(postRequestedFor(urlEqualTo("/oauth2/revoke"))
                .withRequestBody(containing("token=the-refresh"))
                .withRequestBody(containing("client_id=" + PF_CLIENT)));
    }

    @Test
    void logoutViaPostReturnsUrlAndSurvivesRevokeFailure() throws Exception {
        cognito.stubFor(post("/oauth2/revoke").willReturn(aResponse().withStatus(500)));

        HttpResponse<Buffer> response = await(request("POST", SECOND_APP, "/api/auth/logout")
                .putHeader("Cookie", RT_COOKIE + "=the-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.bodyAsJsonObject().getString("logout_url"))
                .startsWith(cognito.baseUrl() + "/logout?client_id=" + SECOND_CLIENT);
        assertCleared(response);
    }

    // --- signing keys --------------------------------------------------------------------------------

    @Test
    void signingKeysAreLoadedAtStartup() {
        // both apps share the pool: one download, before any request
        cognito.verify(1, getRequestedFor(urlEqualTo(JWKS)));
    }

    @Test
    void signingKeysAreRefreshedPeriodicallyUntilStop() throws Exception {
        await(vertx.undeploy(deploymentId));
        cognito.resetRequests();

        String id = await(deploy(new AuthVerticle(Duration.ofMillis(100))));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (jwksRequests() < 4 && System.nanoTime() < deadline) {
            Thread.sleep(50);
        }
        assertThat(jwksRequests()).as("startup download plus periodic refreshes, without traffic").isGreaterThanOrEqualTo(4);

        await(vertx.undeploy(id));
        int afterStop = jwksRequests();
        Thread.sleep(500);
        assertThat(jwksRequests()).as("the timer is cancelled when the verticle stops").isEqualTo(afterStop);
    }

    @Test
    void unreachableJwksAtStartupDoesNotPreventTheServiceFromStarting() throws Exception {
        await(vertx.undeploy(deploymentId));
        cognito.stubFor(get(JWKS).willReturn(aResponse().withStatus(500)));

        await(deploy(new AuthVerticle()));

        assertThat(await(client.get(port, "localhost", "/health").send()).statusCode()).isEqualTo(200);
    }

    // --- me ------------------------------------------------------------------------------------------

    @Test
    void meReturnsTheUserOfTheIdTokenCookie() throws Exception {
        HttpResponse<Buffer> response = me(PATHFINDER,
                accessToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600)),
                idToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600)));

        assertThat(response.statusCode()).isEqualTo(200);
        JsonObject body = response.bodyAsJsonObject();
        assertThat(body.getString("sub")).isEqualTo("user-1");
        assertThat(body.getString("username")).isEqualTo("giorgio");
        assertThat(body.getString("email")).isEqualTo("user@example.com");
        assertThat(body.getJsonArray("groups")).containsExactly("admin");

        // keys are cached: further calls do not hit the JWKS endpoint again
        me(PATHFINDER, accessToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600)),
                idToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600)));
        cognito.verify(1, getRequestedFor(urlEqualTo("/pool/.well-known/jwks.json")));
    }

    @Test
    void meRequiresAValidAccessTokenOfTheApp() throws Exception {
        String idToken = idToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600));
        List<String> invalid = List.of(
                accessToken(SECOND_CLIENT, "user-1", Instant.now().plusSeconds(600)),   // another app
                accessToken(PF_CLIENT, "user-1", Instant.now().minusSeconds(600)),  // expired
                idToken,                                                            // not an access token
                forgedAccessToken(),
                "not-a-jwt");
        for (String token : invalid) {
            HttpResponse<Buffer> response = me(PATHFINDER, token, idToken);
            assertThat(response.statusCode()).as(token).isEqualTo(401);
            assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("invalid_token");
        }

        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/me")
                .putHeader("Cookie", ID_COOKIE + "=" + idToken).send());
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("missing_token");
    }

    @Test
    void meRequiresTheIdTokenCookieOfTheSameUserAndApp() throws Exception {
        String access = accessToken(PF_CLIENT, "user-1", Instant.now().plusSeconds(600));

        HttpResponse<Buffer> response = me(PATHFINDER, access, null);
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("missing_id_token");

        for (String idToken : List.of(
                idToken(PF_CLIENT, "user-2", Instant.now().plusSeconds(600)),   // another user
                idToken(SECOND_CLIENT, "user-1", Instant.now().plusSeconds(600)),   // another app
                idToken(PF_CLIENT, "user-1", Instant.now().minusSeconds(600)))) { // expired
            response = me(PATHFINDER, access, idToken);
            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("invalid_id_token");
        }
    }

    // --- helpers -------------------------------------------------------------------------------------

    private HttpResponse<Buffer> me(String host, String accessToken, String idToken) throws Exception {
        HttpRequest<Buffer> request = request("GET", host, "/api/auth/me").bearerTokenAuthentication(accessToken);
        if (idToken != null) {
            request.putHeader("Cookie", ID_COOKIE + "=" + idToken);
        }
        return await(request.send());
    }

    private HttpRequest<Buffer> request(String method, String host, String path) {
        HttpRequest<Buffer> request = "GET".equals(method)
                ? client.get(port, "localhost", path)
                : client.post(port, "localhost", path);
        return request.virtualHost(host);
    }

    private static JsonObject app(String cognitoBase, String host, String clientId) {
        return new JsonObject()
                .put("hosts", new JsonArray().add(host))
                .put("cognitoDomain", cognitoBase)
                .put("issuer", cognitoBase + "/pool")
                .put("clientId", clientId)
                .put("redirectUri", "https://" + host + "/auth/callback")
                .put("logoutUri", "https://" + host + "/");
    }

    private static ResponseDefinitionBuilder tokenResponse(String idToken, boolean withRefresh) {
        JsonObject body = new JsonObject()
                .put("access_token", "new-access")
                .put("id_token", idToken)
                .put("expires_in", 3600)
                .put("token_type", "Bearer");
        if (withRefresh) {
            body.put("refresh_token", "new-refresh");
        }
        return aResponse().withHeader("Content-Type", "application/json").withBody(body.encode());
    }

    private static ResponseDefinitionBuilder oauthError(int status, String error) {
        return aResponse().withStatus(status).withHeader("Content-Type", "application/json")
                .withBody(new JsonObject().put("error", error).encode());
    }

    private String idToken(String audience, String sub, Instant expiry) {
        return signer.generateToken(baseClaims(sub, expiry)
                .put("aud", audience)
                .put("token_use", "id")
                .put("email", "user@example.com")
                .put("email_verified", true), new JWTOptions().setAlgorithm("RS256"));
    }

    private String accessToken(String clientId, String sub, Instant expiry) {
        return signer.generateToken(baseClaims(sub, expiry)
                .put("client_id", clientId)
                .put("token_use", "access")
                .put("scope", "openid email"), new JWTOptions().setAlgorithm("RS256"));
    }

    private String forgedAccessToken() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return signer(vertx, generator.generateKeyPair()).generateToken(
                baseClaims("user-1", Instant.now().plusSeconds(600))
                        .put("client_id", PF_CLIENT).put("token_use", "access"),
                new JWTOptions().setAlgorithm("RS256"));
    }

    private static JsonObject baseClaims(String sub, Instant expiry) {
        return new JsonObject()
                .put("iss", cognito.baseUrl() + "/pool")
                .put("sub", sub)
                .put("cognito:username", "giorgio")
                .put("cognito:groups", new JsonArray().add("admin"))
                .put("iat", expiry.minusSeconds(3600).getEpochSecond())
                .put("exp", expiry.getEpochSecond());
    }

    private static JWTAuth signer(Vertx vertx, KeyPair keyPair) {
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keyPair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        return JWTAuth.create(vertx, new JWTAuthOptions()
                .addPubSecKey(new PubSecKeyOptions().setAlgorithm("RS256").setBuffer(pem).setId("kid1")));
    }

    private static JsonObject jwk(String kid, RSAPublicKey key) {
        return new JsonObject()
                .put("kty", "RSA")
                .put("kid", kid)
                .put("alg", "RS256")
                .put("use", "sig")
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

    private static Optional<String> cookie(HttpResponse<Buffer> response, String name) {
        List<String> matching = response.cookies().stream().filter(c -> c.startsWith(name + "=")).toList();
        assertThat(matching).as("Set-Cookie for " + name).hasSizeLessThanOrEqualTo(1);
        return matching.stream().findFirst();
    }

    private static long maxAge(String cookie) {
        Matcher m = Pattern.compile("Max-Age=(\\d+)").matcher(cookie);
        assertThat(m.find()).as(cookie).isTrue();
        return Long.parseLong(m.group(1));
    }

    private static void assertCleared(HttpResponse<Buffer> response) {
        for (String name : List.of(RT_COOKIE, ID_COOKIE)) {
            assertThat(cookie(response, name)).as(name).hasValueSatisfying(c -> assertThat(c)
                    .startsWith(name + "=;")
                    .contains("Max-Age=0", "Path=/api/auth"));
        }
    }

    private Future<String> deploy(AuthVerticle verticle) {
        return vertx.deployVerticle(verticle, new DeploymentOptions()
                .setThreadingModel(ThreadingModel.VIRTUAL_THREAD)
                .setConfig(config));
    }

    private static int jwksRequests() {
        return cognito.findAll(getRequestedFor(urlEqualTo(JWKS))).size();
    }

    private static <T> T await(Future<T> future) throws Exception {
        return future.toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
    }
}
