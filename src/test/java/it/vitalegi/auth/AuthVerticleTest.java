package it.vitalegi.auth;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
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
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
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
    private static final String COSUCCE = "cosucce.test";
    private static final String PF_CLIENT = "pf-client";
    private static final String CO_CLIENT = "co-client";
    private static final String COOKIE = "__Secure-auth_rt";

    private static WireMockServer cognito;
    private static KeyPair keys;
    private static JWTAuth signer;

    private Vertx vertx;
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
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keys.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        signer = JWTAuth.create(vertx, new JWTAuthOptions()
                .addPubSecKey(new PubSecKeyOptions().setAlgorithm("RS256").setBuffer(pem).setId("kid1")));

        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        String base = cognito.baseUrl();
        JsonObject config = new JsonObject()
                .put("http", new JsonObject().put("port", port))
                .put("apps", new JsonObject()
                        .put("pathfinder", app(base, PATHFINDER, PF_CLIENT))
                        .put("cosucce", app(base, COSUCCE, CO_CLIENT)));
        await(vertx.deployVerticle(new AuthVerticle(), new DeploymentOptions()
                .setThreadingModel(ThreadingModel.VIRTUAL_THREAD)
                .setConfig(config)));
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
        HttpResponse<Buffer> response = await(request("GET", COSUCCE, "/api/auth/config").send());
        assertThat(response.statusCode()).isEqualTo(200);
        JsonObject body = response.bodyAsJsonObject();
        assertThat(body.getString("client_id")).isEqualTo(CO_CLIENT);
        assertThat(body.getString("authorize_url")).isEqualTo(cognito.baseUrl() + "/oauth2/authorize");
        assertThat(body.getString("redirect_uri")).isEqualTo("https://" + COSUCCE + "/auth/callback");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
    }

    @Test
    void callbackExchangesCodeAndSetsCookie() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse(true)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/callback")
                .putHeader("Origin", "https://" + PATHFINDER)
                .sendJsonObject(new JsonObject().put("code", "the-code").put("code_verifier", "the-verifier")));

        assertThat(response.statusCode()).isEqualTo(200);
        JsonObject body = response.bodyAsJsonObject();
        assertThat(body.getString("access_token")).isEqualTo("new-access");
        assertThat(body.getString("id_token")).isEqualTo("new-id");
        assertThat(body.containsKey("refresh_token")).isFalse();

        String cookie = singleCookie(response);
        assertThat(cookie).startsWith(COOKIE + "=new-refresh;")
                .containsIgnoringCase("httponly")
                .contains("Path=/api/auth", "Secure", "SameSite=Strict", "Max-Age=2592000");

        cognito.verify(postRequestedFor(urlEqualTo("/oauth2/token"))
                .withRequestBody(containing("grant_type=authorization_code"))
                .withRequestBody(containing("client_id=" + PF_CLIENT))
                .withRequestBody(containing("code=the-code"))
                .withRequestBody(containing("code_verifier=the-verifier"))
                .withRequestBody(containing("redirect_uri=https%3A%2F%2F" + PATHFINDER + "%2Fauth%2Fcallback")));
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
        cognito.stubFor(post("/oauth2/token").willReturn(aResponse().withStatus(400)
                .withHeader("Content-Type", "application/json").withBody("{\"error\":\"invalid_grant\"}")));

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
                .putHeader("Cookie", COOKIE + "=rt")
                .send());
        assertThat(response.statusCode()).isEqualTo(403);

        response = await(request("GET", PATHFINDER, "/api/auth/logout")
                .putHeader("Sec-Fetch-Site", "cross-site")
                .putHeader("Cookie", COOKIE + "=rt")
                .send());
        assertThat(response.statusCode()).isEqualTo(403);
        cognito.verify(0, postRequestedFor(urlEqualTo("/oauth2/revoke")));
    }

    @Test
    void refreshWithoutCookieIsUnauthorized() throws Exception {
        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh").send());
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("no_session");
    }

    @Test
    void refreshReturnsNewTokensAndKeepsCookie() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse(false)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Origin", "https://" + PATHFINDER)
                .putHeader("Cookie", COOKIE + "=old-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.bodyAsJsonObject().getString("access_token")).isEqualTo("new-access");
        assertThat(response.cookies()).isEmpty();
        cognito.verify(postRequestedFor(urlEqualTo("/oauth2/token"))
                .withRequestBody(containing("grant_type=refresh_token"))
                .withRequestBody(containing("refresh_token=old-refresh"))
                .withRequestBody(containing("client_id=" + PF_CLIENT)));
    }

    @Test
    void refreshUpdatesCookieWhenTokenIsRotated() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(tokenResponse(true)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Cookie", COOKIE + "=old-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(singleCookie(response)).startsWith(COOKIE + "=new-refresh;");
    }

    @Test
    void refreshWithRevokedTokenClearsCookie() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(aResponse().withStatus(400)
                .withHeader("Content-Type", "application/json").withBody("{\"error\":\"invalid_grant\"}")));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Cookie", COOKIE + "=revoked")
                .send());

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("invalid_grant");
        assertThat(singleCookie(response)).startsWith(COOKIE + "=;").contains("Max-Age=0");
    }

    @Test
    void refreshWhenCognitoIsDownIsBadGatewayAndKeepsCookie() throws Exception {
        cognito.stubFor(post("/oauth2/token").willReturn(aResponse().withStatus(503)));

        HttpResponse<Buffer> response = await(request("POST", PATHFINDER, "/api/auth/refresh")
                .putHeader("Cookie", COOKIE + "=rt")
                .send());

        assertThat(response.statusCode()).isEqualTo(502);
        assertThat(response.cookies()).isEmpty();
    }

    @Test
    void logoutRevokesTokenClearsCookieAndRedirectsToHostedUi() throws Exception {
        cognito.stubFor(post("/oauth2/revoke").willReturn(aResponse().withStatus(200)));

        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/logout")
                .putHeader("Cookie", COOKIE + "=the-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.getHeader("Location")).isEqualTo(cognito.baseUrl()
                + "/logout?client_id=" + PF_CLIENT + "&logout_uri=https%3A%2F%2F" + PATHFINDER + "%2F");
        assertThat(singleCookie(response)).startsWith(COOKIE + "=;").contains("Max-Age=0", "Path=/api/auth");
        cognito.verify(postRequestedFor(urlEqualTo("/oauth2/revoke"))
                .withRequestBody(containing("token=the-refresh"))
                .withRequestBody(containing("client_id=" + PF_CLIENT)));
    }

    @Test
    void logoutViaPostReturnsUrlAndSurvivesRevokeFailure() throws Exception {
        cognito.stubFor(post("/oauth2/revoke").willReturn(aResponse().withStatus(500)));

        HttpResponse<Buffer> response = await(request("POST", COSUCCE, "/api/auth/logout")
                .putHeader("Cookie", COOKIE + "=the-refresh")
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.bodyAsJsonObject().getString("logout_url"))
                .startsWith(cognito.baseUrl() + "/logout?client_id=" + CO_CLIENT);
        assertThat(singleCookie(response)).contains("Max-Age=0");
    }

    @Test
    void meReturnsClaimsOfValidIdToken() throws Exception {
        String token = idToken(PF_CLIENT, "id", Instant.now().plusSeconds(600));

        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/me")
                .bearerTokenAuthentication(token)
                .send());

        assertThat(response.statusCode()).isEqualTo(200);
        JsonObject body = response.bodyAsJsonObject();
        assertThat(body.getString("sub")).isEqualTo("user-1");
        assertThat(body.getString("username")).isEqualTo("giorgio");
        assertThat(body.getString("email")).isEqualTo("user@example.com");
        assertThat(body.getJsonArray("groups")).containsExactly("admin");

        // keys are cached: a second call does not hit the JWKS endpoint again
        await(request("GET", PATHFINDER, "/api/auth/me").bearerTokenAuthentication(token).send());
        cognito.verify(1, getRequestedFor(urlEqualTo("/pool/.well-known/jwks.json")));
    }

    @Test
    void meRejectsTokenOfAnotherApp() throws Exception {
        String token = idToken(CO_CLIENT, "id", Instant.now().plusSeconds(600));
        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/me")
                .bearerTokenAuthentication(token).send());
        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void meRejectsAccessTokensExpiredTokensAndMissingTokens() throws Exception {
        String access = idToken(PF_CLIENT, "access", Instant.now().plusSeconds(600));
        String expired = idToken(PF_CLIENT, "id", Instant.now().minusSeconds(600));

        for (String token : List.of(access, expired, "not-a-jwt")) {
            HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/me")
                    .bearerTokenAuthentication(token).send());
            assertThat(response.statusCode()).as(token).isEqualTo(401);
        }
        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/me").send());
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.bodyAsJsonObject().getString("error")).isEqualTo("missing_token");
    }

    @Test
    void meRejectsTokenSignedWithUnknownKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair other = generator.generateKeyPair();
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(other.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        JWTAuth forger = JWTAuth.create(vertx, new JWTAuthOptions()
                .addPubSecKey(new PubSecKeyOptions().setAlgorithm("RS256").setBuffer(pem).setId("kid1")));
        String token = forger.generateToken(claims(PF_CLIENT, "id", Instant.now().plusSeconds(600)),
                new JWTOptions().setAlgorithm("RS256"));

        HttpResponse<Buffer> response = await(request("GET", PATHFINDER, "/api/auth/me")
                .bearerTokenAuthentication(token).send());
        assertThat(response.statusCode()).isEqualTo(401);
    }

    // --- helpers -------------------------------------------------------------------------------------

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

    private static com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder tokenResponse(boolean withRefresh) {
        JsonObject body = new JsonObject()
                .put("access_token", "new-access")
                .put("id_token", "new-id")
                .put("expires_in", 3600)
                .put("token_type", "Bearer");
        if (withRefresh) {
            body.put("refresh_token", "new-refresh");
        }
        return aResponse().withHeader("Content-Type", "application/json").withBody(body.encode());
    }

    private String idToken(String audience, String tokenUse, Instant expiry) {
        return signer.generateToken(claims(audience, tokenUse, expiry), new JWTOptions().setAlgorithm("RS256"));
    }

    private static JsonObject claims(String audience, String tokenUse, Instant expiry) {
        return new JsonObject()
                .put("iss", cognito.baseUrl() + "/pool")
                .put("aud", audience)
                .put("sub", "user-1")
                .put("token_use", tokenUse)
                .put("cognito:username", "giorgio")
                .put("email", "user@example.com")
                .put("email_verified", true)
                .put("cognito:groups", new JsonArray().add("admin"))
                .put("iat", expiry.minusSeconds(3600).getEpochSecond())
                .put("exp", expiry.getEpochSecond());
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
            bytes = java.util.Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String singleCookie(HttpResponse<Buffer> response) {
        assertThat(response.cookies()).hasSize(1);
        return response.cookies().get(0);
    }

    private static <T> T await(Future<T> future) throws Exception {
        return future.toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
    }
}
