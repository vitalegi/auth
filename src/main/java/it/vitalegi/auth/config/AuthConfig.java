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
 * @param refreshCookieName name of the refresh token cookie
 * @param idCookieName name of the id token cookie
 * @param cookiePath  path of both cookies (default: {@code basePath})
 * @param cookieMaxAge lifetime of the cookie; should match the refresh token validity of the app client
 * @param httpTimeout timeout of the calls to Cognito
 * @param apps        app profiles, by name
 */
public record AuthConfig(
        int port,
        String basePath,
        String refreshCookieName,
        String idCookieName,
        String cookiePath,
        Duration cookieMaxAge,
        Duration httpTimeout,
        List<AppProfile> apps) {

    public static AuthConfig fromJson(JsonObject json) {
        JsonObject http = json.getJsonObject("http", new JsonObject());
        JsonObject cookie = json.getJsonObject("cookie", new JsonObject());
        String basePath = normalizePath(http.getString("basePath", "/api/auth"));

        JsonObject appsJson = json.getJsonObject("apps", new JsonObject());
        List<AppProfile> apps = appsJson.fieldNames().stream()
                .sorted()
                .map(name -> AppProfile.fromJson(name, appsJson.getJsonObject(name)))
                .toList();
        if (apps.isEmpty()) {
            throw new IllegalArgumentException("at least one app must be configured under 'apps'");
        }
        String refreshCookieName = cookie.getString("refreshTokenName", "__Secure-auth_rt");
        String idCookieName = cookie.getString("idTokenName", "__Secure-auth_id");
        String cookiePath = cookie.containsKey("path") ? normalizePath(cookie.getString("path")) : basePath;
        if (refreshCookieName.equals(idCookieName)) {
            throw new IllegalArgumentException("cookie.refreshTokenName and cookie.idTokenName must differ");
        }
        for (String name : List.of(refreshCookieName, idCookieName)) {
            if (name.startsWith("__Host-") && !cookiePath.equals("/")) {
                // browsers reject __Host- cookies whose Path is not /
                throw new IllegalArgumentException("a __Host- cookie requires cookie.path = \"/\"");
            }
        }
        AuthConfig config = new AuthConfig(
                http.getInteger("port", 8080),
                basePath,
                refreshCookieName,
                idCookieName,
                cookiePath,
                Duration.ofSeconds(positive("cookie.maxAgeSeconds", cookie.getLong("maxAgeSeconds", Duration.ofDays(30).toSeconds()))),
                Duration.ofMillis(positive("http.clientTimeoutMs", http.getLong("clientTimeoutMs", 10_000L))),
                apps);
        config.profilesByHost(); // fail fast on duplicated hosts
        return config;
    }

    private static String normalizePath(String path) {
        String p = path.trim();
        if (!p.startsWith("/")) {
            p = "/" + p;
        }
        while (p.length() > 1 && p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p;
    }

    private static long positive(String key, long value) {
        if (value <= 0) {
            throw new IllegalArgumentException(key + " must be positive");
        }
        return value;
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
