package it.vitalegi.auth.config;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Cognito settings for a single application. The profile is selected by matching the
 * request {@code Host} header against {@link #hosts()}.
 *
 * @param name              logical name of the app (only used in logs)
 * @param hosts             host names (without port) served by this app
 * @param cognitoDomain     base URL of the Hosted UI, e.g. {@code https://login.example.com}
 * @param clientId          app client id; it is also the expected {@code aud} of id tokens
 * @param clientSecret      app client secret, only for confidential clients (empty for PKCE public clients)
 * @param issuer            user pool issuer, {@code https://cognito-idp.<region>.amazonaws.com/<poolId>}
 * @param redirectUri       redirect URI registered on the app client, used for the code exchange
 * @param logoutUri         sign-out URL registered on the app client, target of the Hosted UI logout
 * @param scopes            scopes requested by the frontend (exposed by {@code /config})
 */
public record AppProfile(
        String name,
        List<String> hosts,
        String cognitoDomain,
        String clientId,
        Optional<String> clientSecret,
        String issuer,
        String redirectUri,
        String logoutUri,
        List<String> scopes) {

    public String tokenEndpoint() {
        return cognitoDomain + "/oauth2/token";
    }

    public String revokeEndpoint() {
        return cognitoDomain + "/oauth2/revoke";
    }

    public String authorizeEndpoint() {
        return cognitoDomain + "/oauth2/authorize";
    }

    public String logoutEndpoint() {
        return cognitoDomain + "/logout";
    }

    public String jwksUri() {
        return issuer + "/.well-known/jwks.json";
    }

    static AppProfile fromJson(String name, JsonObject json) {
        List<String> hosts = strings(json.getJsonArray("hosts")).stream()
                .map(h -> h.toLowerCase(Locale.ROOT))
                .toList();
        if (hosts.isEmpty()) {
            throw new IllegalArgumentException("apps." + name + ".hosts must not be empty");
        }
        String issuer = json.getString("issuer");
        if (issuer == null) {
            String region = required(name, json, "region");
            String poolId = required(name, json, "userPoolId");
            issuer = "https://cognito-idp." + region + ".amazonaws.com/" + poolId;
        }
        List<String> scopes = strings(json.getJsonArray("scopes", new JsonArray().add("openid").add("email").add("profile")));
        return new AppProfile(
                name,
                hosts,
                stripTrailingSlash(required(name, json, "cognitoDomain")),
                required(name, json, "clientId"),
                Optional.ofNullable(json.getString("clientSecret")).filter(s -> !s.isBlank()),
                stripTrailingSlash(issuer),
                required(name, json, "redirectUri"),
                required(name, json, "logoutUri"),
                scopes);
    }

    private static String required(String app, JsonObject json, String key) {
        String value = json.getString(key);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("apps." + app + "." + key + " is required");
        }
        return value;
    }

    private static List<String> strings(JsonArray array) {
        if (array == null) {
            return List.of();
        }
        return array.stream().map(Objects::toString).toList();
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    @Override
    public String toString() {
        // never print the client secret
        return "AppProfile[name=" + name + ", hosts=" + hosts + ", clientId=" + clientId + "]";
    }
}
