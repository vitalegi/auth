package it.vitalegi.auth.cognito;

import io.vertx.core.json.JsonObject;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

/** Response of the Cognito token endpoint. The refresh token is only present on the code exchange (or with rotation). */
public record Tokens(String accessToken, String idToken, Optional<String> refreshToken, long expiresIn, String tokenType) {

    static Tokens fromJson(JsonObject json) {
        return new Tokens(
                json.getString("access_token"),
                json.getString("id_token"),
                Optional.ofNullable(json.getString("refresh_token")),
                json.getLong("expires_in", 3600L),
                json.getString("token_type", "Bearer"));
    }

    /** What is returned to the browser: only the access token. Refresh and id token stay in HttpOnly cookies. */
    public JsonObject toPublicJson() {
        return new JsonObject()
                .put("access_token", accessToken)
                .put("expires_in", expiresIn)
                .put("token_type", tokenType);
    }

    /**
     * Seconds until the id token expires, read from its (unverified: it comes straight from Cognito)
     * {@code exp} claim; {@code expires_in} when it cannot be read.
     */
    public long idTokenLifetimeSeconds(Instant now) {
        try {
            String[] parts = idToken.split("\\.");
            JsonObject payload = new JsonObject(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
            return Math.max(0, payload.getLong("exp") - now.getEpochSecond());
        } catch (RuntimeException e) {
            return expiresIn;
        }
    }
}
