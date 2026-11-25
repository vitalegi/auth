package it.vitalegi.auth.config;

import io.vertx.core.json.JsonObject;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Service configuration, read once at startup.
 *
 * @param port        HTTP port
 * @param basePath    path prefix of the endpoints, as routed by Caddy (default {@code /api/auth})
 * @param cookieName  name of the refresh token cookie
 * @param cookiePath  path of the refresh token cookie (default: {@code basePath})
 * @param cookieMaxAge lifetime of the cookie; should match the refresh token validity of the app client
 * @param httpTimeout timeout of the calls to Cognito
 * @param apps        app profiles, by name
 */
public record AuthConfig(
        int port,
        String basePath,
        String cookieName,
        String cookiePath,
        Duration cookieMaxAge,
        Duration httpTimeout,
        List<AppProfile> apps) {

    public static AuthConfig fromJson(JsonObject json) {
        JsonObject http = json.getJsonObject("http", new JsonObject());
        JsonObject cookie = json.getJsonObject("cookie", new JsonObject());
        String basePath = http.getString("basePath", "/api/auth");

        JsonObject appsJson = json.getJsonObject("apps", new JsonObject());
        List<AppProfile> apps = appsJson.fieldNames().stream()
                .sorted()
                .map(name -> AppProfile.fromJson(name, appsJson.getJsonObject(name)))
                .toList();
        if (apps.isEmpty()) {
            throw new IllegalArgumentException("at least one app must be configured under 'apps'");
        }
        AuthConfig config = new AuthConfig(
                http.getInteger("port", 8080),
                basePath,
                cookie.getString("name", "__Secure-auth_rt"),
                cookie.getString("path", basePath),
                Duration.ofSeconds(cookie.getLong("maxAgeSeconds", Duration.ofDays(30).toSeconds())),
                Duration.ofMillis(http.getLong("clientTimeoutMs", 10_000L)),
                apps);
        config.profilesByHost(); // fail fast on duplicated hosts
        return config;
    }

    public Map<String, AppProfile> profilesByHost() {
        Map<String, AppProfile> byHost = new HashMap<>();
        for (AppProfile app : apps) {
            for (String host : app.hosts()) {
                AppProfile previous = byHost.put(host, app);
                if (previous != null) {
                    throw new IllegalArgumentException("host " + host + " is used by both "
                            + previous.name() + " and " + app.name());
                }
            }
        }
        return Map.copyOf(byHost);
    }
}
