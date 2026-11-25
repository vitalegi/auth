package it.vitalegi.auth.cognito;

import io.vertx.core.json.JsonObject;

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

    /** What is returned to the browser: everything but the refresh token, which stays in the HttpOnly cookie. */
    public JsonObject toPublicJson() {
        return new JsonObject()
                .put("access_token", accessToken)
                .put("id_token", idToken)
                .put("expires_in", expiresIn)
                .put("token_type", tokenType);
    }
}
