package it.vitalegi.auth.cognito;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.User;
import io.vertx.ext.auth.authentication.TokenCredentials;
import io.vertx.ext.auth.jwt.JWTAuth;
import io.vertx.ext.auth.jwt.JWTAuthOptions;
import io.vertx.ext.web.client.HttpResponse;
import io.vertx.ext.web.client.WebClient;
import it.vitalegi.auth.config.AppProfile;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Validates Cognito id tokens against the JWKS of the user pool.
 * <p>
 * Keys are cached per issuer (apps sharing a pool share the cache). When a token fails
 * validation the keys are fetched again, at most once every {@link #MIN_REFRESH_INTERVAL},
 * to follow key rotation without letting invalid tokens hammer the JWKS endpoint.
 */
public class IdTokenVerifier {

    static final Duration MIN_REFRESH_INTERVAL = Duration.ofMinutes(5);
    private static final System.Logger log = System.getLogger(IdTokenVerifier.class.getName());

    private record CachedKeys(JWTAuth auth, Instant fetchedAt) {
    }

    private final Vertx vertx;
    private final WebClient client;
    private final Duration timeout;
    private final Clock clock;
    private final Map<String, CachedKeys> cache = new ConcurrentHashMap<>();

    public IdTokenVerifier(Vertx vertx, WebClient client, Duration timeout, Clock clock) {
        this.vertx = vertx;
        this.client = client;
        this.timeout = timeout;
        this.clock = clock;
    }

    /** Returns the token claims, or empty if the token is not a valid id token for {@code app}. */
    public Optional<JsonObject> verify(AppProfile app, String idToken) {
        CachedKeys keys = cache.get(app.issuer());
        if (keys == null) {
            keys = fetch(app);
        }
        Optional<JsonObject> claims = tryVerify(keys, app, idToken);
        if (claims.isEmpty() && keys.fetchedAt().plus(MIN_REFRESH_INTERVAL).isBefore(clock.instant())) {
            claims = tryVerify(fetch(app), app, idToken);
        }
        return claims;
    }

    private Optional<JsonObject> tryVerify(CachedKeys keys, AppProfile app, String token) {
        User user;
        try {
            user = keys.auth().authenticate(new TokenCredentials(token)).await();
        } catch (Exception e) {
            log.log(System.Logger.Level.DEBUG, "id token rejected for {0}: {1}", app.name(), e.getMessage());
            return Optional.empty();
        }
        JsonObject claims = user.principal();
        if (!"id".equals(claims.getString("token_use"))) {
            return Optional.empty();
        }
        if (!audience(claims).contains(app.clientId())) {
            return Optional.empty();
        }
        return Optional.of(claims);
    }

    private static List<String> audience(JsonObject claims) {
        Object aud = claims.getValue("aud");
        if (aud instanceof String s) {
            return List.of(s);
        }
        if (aud instanceof JsonArray array) {
            return array.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    private CachedKeys fetch(AppProfile app) {
        HttpResponse<Buffer> response = client.getAbs(app.jwksUri())
                .timeout(timeout.toMillis())
                .send()
                .await();
        if (response.statusCode() != 200) {
            throw new CognitoException(response.statusCode(), "jwks_unavailable",
                    "JWKS endpoint answered " + response.statusCode());
        }
        JsonArray keys = response.bodyAsJsonObject().getJsonArray("keys", new JsonArray());
        JWTAuthOptions options = new JWTAuthOptions()
                .setJWTOptions(new JWTOptions().setIssuer(app.issuer()).setLeeway(30));
        keys.stream()
                .map(JsonObject.class::cast)
                .filter(k -> "RSA".equals(k.getString("kty")))
                .forEach(options::addJwk);
        CachedKeys cached = new CachedKeys(JWTAuth.create(vertx, options), clock.instant());
        cache.put(app.issuer(), cached);
        log.log(System.Logger.Level.INFO, "loaded {0} signing keys for {1}", options.getJwks().size(), app.issuer());
        return cached;
    }
}
