package it.vitalegi.auth.config;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthConfigTest {

    @Test
    void appliesDefaults() {
        AuthConfig config = AuthConfig.fromJson(new JsonObject().put("apps", new JsonObject().put("pf", app("pf.example.com"))));

        assertThat(config.port()).isEqualTo(8080);
        assertThat(config.basePath()).isEqualTo("/api/auth");
        assertThat(config.refreshCookieName()).isEqualTo("__Secure-auth_rt");
        assertThat(config.idCookieName()).isEqualTo("__Secure-auth_id");
        assertThat(config.cookiePath()).isEqualTo("/api/auth");
        assertThat(config.cookieMaxAge()).isEqualTo(Duration.ofDays(30));
        assertThat(config.httpTimeout()).isEqualTo(Duration.ofSeconds(10));

        AppProfile app = config.apps().getFirst();
        assertThat(app.name()).isEqualTo("pf");
        assertThat(app.scopes()).containsExactly("openid", "email", "profile");
        assertThat(app.clientSecret()).isEmpty();
    }

    @Test
    void derivesIssuerFromRegionAndPool() {
        AppProfile app = single(app("pf.example.com"));
        assertThat(app.issuer()).isEqualTo("https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_POOL");
        assertThat(app.jwksUri()).isEqualTo("https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_POOL/.well-known/jwks.json");
    }

    @Test
    void explicitIssuerWinsAndTrailingSlashesAreRemoved() {
        AppProfile app = single(app("pf.example.com")
                .put("issuer", "https://issuer.example.com/pool/")
                .put("cognitoDomain", "https://login.example.com/"));
        assertThat(app.issuer()).isEqualTo("https://issuer.example.com/pool");
        assertThat(app.tokenEndpoint()).isEqualTo("https://login.example.com/oauth2/token");
    }

    @Test
    void hostsAreCaseInsensitive() {
        AuthConfig config = config(app("PF.Example.com").put("redirectUri", "https://pf.example.com/cb")
                .put("logoutUri", "https://pf.example.com/"));
        assertThat(config.profilesByHost()).containsKey("pf.example.com");
    }

    @Test
    void requiresAtLeastOneApp() {
        assertThatThrownBy(() -> AuthConfig.fromJson(new JsonObject()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("apps");
    }

    @Test
    void requiresMandatoryFields() {
        for (String key : List.of("clientId", "cognitoDomain", "redirectUri", "logoutUri")) {
            JsonObject app = app("pf.example.com");
            app.remove(key);
            assertThatThrownBy(() -> config(app)).as(key)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("apps.pf." + key);
        }
    }

    @Test
    void requiresIssuerOrRegionAndPool() {
        JsonObject app = app("pf.example.com");
        app.remove("userPoolId");
        assertThatThrownBy(() -> config(app)).hasMessageContaining("apps.pf.userPoolId");
    }

    @Test
    void requiresHosts() {
        JsonObject app = app("pf.example.com").put("hosts", new JsonArray());
        assertThatThrownBy(() -> config(app)).hasMessageContaining("apps.pf.hosts");
    }

    @Test
    void rejectsHostSharedByTwoApps() {
        JsonObject json = new JsonObject().put("apps", new JsonObject()
                .put("a", app("same.example.com"))
                .put("b", app("same.example.com")));
        assertThatThrownBy(() -> AuthConfig.fromJson(json)).hasMessageContaining("same.example.com");
    }

    @Test
    void requiresHttpsUrlsExceptOnLocalhost() {
        for (String key : List.of("cognitoDomain", "issuer", "redirectUri", "logoutUri")) {
            JsonObject app = app("pf.example.com").put(key, "http://pf.example.com/x");
            assertThatThrownBy(() -> config(app)).as(key)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("apps.pf." + key)
                    .hasMessageContaining("https");
        }
        AuthConfig local = config(app("localhost")
                .put("cognitoDomain", "http://localhost:9999")
                .put("issuer", "http://127.0.0.1:9999/pool")
                .put("redirectUri", "http://localhost:5173/auth/callback")
                .put("logoutUri", "http://localhost:5173/"));
        assertThat(local.apps()).hasSize(1);
    }

    @Test
    void rejectsMalformedUrls() {
        JsonObject app = app("pf.example.com").put("cognitoDomain", "not a url");
        assertThatThrownBy(() -> config(app)).hasMessageContaining("apps.pf.cognitoDomain");
    }

    @Test
    void redirectAndLogoutUrisMustPointToTheAppHosts() {
        // the frontend at redirectUri calls /callback on its own origin: another host would pick another profile
        for (String key : List.of("redirectUri", "logoutUri")) {
            JsonObject app = app("pf.example.com").put(key, "https://other.example.com/x");
            assertThatThrownBy(() -> config(app)).as(key)
                    .hasMessageContaining("apps.pf." + key)
                    .hasMessageContaining("other.example.com");
        }
    }

    @Test
    void normalizesBasePath() {
        AuthConfig config = AuthConfig.fromJson(new JsonObject()
                .put("http", new JsonObject().put("basePath", "auth/"))
                .put("apps", new JsonObject().put("pf", app("pf.example.com"))));
        assertThat(config.basePath()).isEqualTo("/auth");
        assertThat(config.cookiePath()).isEqualTo("/auth");
    }

    @Test
    void hostPrefixedCookieRequiresRootPath() {
        JsonObject json = new JsonObject()
                .put("cookie", new JsonObject().put("refreshTokenName", "__Host-rt"))
                .put("apps", new JsonObject().put("pf", app("pf.example.com")));
        assertThatThrownBy(() -> AuthConfig.fromJson(json)).hasMessageContaining("__Host-");

        json.getJsonObject("cookie").put("path", "/");
        assertThat(AuthConfig.fromJson(json).cookiePath()).isEqualTo("/");

        JsonObject idCookie = new JsonObject()
                .put("cookie", new JsonObject().put("idTokenName", "__Host-id"))
                .put("apps", new JsonObject().put("pf", app("pf.example.com")));
        assertThatThrownBy(() -> AuthConfig.fromJson(idCookie)).hasMessageContaining("__Host-");
    }

    @Test
    void cookieNamesMustDiffer() {
        JsonObject json = new JsonObject()
                .put("cookie", new JsonObject().put("refreshTokenName", "same").put("idTokenName", "same"))
                .put("apps", new JsonObject().put("pf", app("pf.example.com")));
        assertThatThrownBy(() -> AuthConfig.fromJson(json)).hasMessageContaining("cookie");
    }

    @Test
    void rejectsNonPositiveDurations() {
        JsonObject json = new JsonObject()
                .put("cookie", new JsonObject().put("maxAgeSeconds", 0))
                .put("apps", new JsonObject().put("pf", app("pf.example.com")));
        assertThatThrownBy(() -> AuthConfig.fromJson(json)).hasMessageContaining("cookie.maxAgeSeconds");

        JsonObject timeout = new JsonObject()
                .put("http", new JsonObject().put("clientTimeoutMs", -1))
                .put("apps", new JsonObject().put("pf", app("pf.example.com")));
        assertThatThrownBy(() -> AuthConfig.fromJson(timeout)).hasMessageContaining("http.clientTimeoutMs");
    }

    @Test
    void clientSecretIsOptionalAndNeverPrinted() {
        AppProfile app = single(app("pf.example.com").put("clientSecret", "s3cr3t"));
        assertThat(app.clientSecret()).isEqualTo(Optional.of("s3cr3t"));
        assertThat(app.toString()).doesNotContain("s3cr3t");
    }

    private static AppProfile single(JsonObject app) {
        return config(app).apps().getFirst();
    }

    private static AuthConfig config(JsonObject app) {
        return AuthConfig.fromJson(new JsonObject().put("apps", new JsonObject().put("pf", app)));
    }

    private static JsonObject app(String host) {
        return new JsonObject()
                .put("hosts", new JsonArray().add(host))
                .put("region", "eu-west-1")
                .put("userPoolId", "eu-west-1_POOL")
                .put("cognitoDomain", "https://login.example.com")
                .put("clientId", "client")
                .put("redirectUri", "https://" + host + "/auth/callback")
                .put("logoutUri", "https://" + host + "/");
    }
}
