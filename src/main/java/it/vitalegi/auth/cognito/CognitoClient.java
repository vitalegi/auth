package it.vitalegi.auth.cognito;

import io.vertx.core.Future;
import io.vertx.core.MultiMap;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.DecodeException;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.client.HttpRequest;
import io.vertx.ext.web.client.HttpResponse;
import io.vertx.ext.web.client.WebClient;
import it.vitalegi.auth.config.AppProfile;

import java.time.Duration;

/**
 * Calls to the Cognito OAuth endpoints. Methods block with {@link Future#await()},
 * so they must run on a virtual thread verticle.
 */
public class CognitoClient {

    private final WebClient client;
    private final Duration timeout;

    public CognitoClient(WebClient client, Duration timeout) {
        this.client = client;
        this.timeout = timeout;
    }

    /** Authorization code grant with PKCE. */
    public Tokens exchangeCode(AppProfile app, String code, String codeVerifier) {
        MultiMap form = MultiMap.caseInsensitiveMultiMap()
                .add("grant_type", "authorization_code")
                .add("client_id", app.clientId())
                .add("code", code)
                .add("code_verifier", codeVerifier)
                .add("redirect_uri", app.redirectUri());
        return Tokens.fromJson(post(app, app.tokenEndpoint(), form));
    }

    public Tokens refresh(AppProfile app, String refreshToken) {
        MultiMap form = MultiMap.caseInsensitiveMultiMap()
                .add("grant_type", "refresh_token")
                .add("client_id", app.clientId())
                .add("refresh_token", refreshToken);
        return Tokens.fromJson(post(app, app.tokenEndpoint(), form));
    }

    /** Revokes the refresh token and the access tokens issued with it. */
    public void revoke(AppProfile app, String refreshToken) {
        MultiMap form = MultiMap.caseInsensitiveMultiMap()
                .add("token", refreshToken)
                .add("client_id", app.clientId());
        post(app, app.revokeEndpoint(), form);
    }

    private JsonObject post(AppProfile app, String url, MultiMap form) {
        HttpRequest<Buffer> request = client.postAbs(url)
                .timeout(timeout.toMillis())
                .putHeader("Accept", "application/json");
        app.clientSecret().ifPresent(secret -> request.basicAuthentication(app.clientId(), secret));

        HttpResponse<Buffer> response;
        try {
            response = request.sendForm(form).await();
        } catch (Exception e) {
            throw new CognitoException("call to " + url + " failed: " + e.getMessage(), e);
        }
        JsonObject body = parse(response);
        if (response.statusCode() != 200) {
            String error = body.getString("error", "http_" + response.statusCode());
            throw new CognitoException(response.statusCode(), error,
                    "Cognito answered " + response.statusCode() + " (" + error + ") to " + url);
        }
        return body;
    }

    private static JsonObject parse(HttpResponse<Buffer> response) {
        Buffer body = response.body();
        if (body == null || body.length() == 0) {
            return new JsonObject();
        }
        try {
            return body.toJsonObject();
        } catch (DecodeException | ClassCastException e) {
            return new JsonObject();
        }
    }
}
