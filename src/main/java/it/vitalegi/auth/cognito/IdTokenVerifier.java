package it.vitalegi.auth.cognito;

import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.User;
import io.vertx.ext.auth.authentication.TokenCredentials;
import io.vertx.ext.auth.jwt.JWTAuth;
import io.vertx.ext.auth.jwt.JWTAuthOptions;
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
 * Validates Cognito tokens against the JWKS of the user pool.
 * <p>
 * Keys are cached per issuer (apps sharing a pool share the cache) and downloaded again
 * when they are older than {@link #KEYS_TTL}, so rotated keys are picked up within that time.
 * Invalid tokens never trigger a download. If a download fails the known keys keep being used
 * until the next attempt, one TTL later.
 */
public class IdTokenVerifier {

    static final Duration KEYS_TTL = Duration.ofMinutes(5);
    private static final System.Logger log = System.getLogger(IdTokenVerifier.class.getName());

    private final Vertx vertx;
    private final WebClient client;
    private final Duration timeout;
    private final Clock clock;
    private final Map<String, JWTAuth> cache = new ConcurrentHashMap<>();
    private final Map<String, Instant> lastFetchAttempt = new ConcurrentHashMap<>();
    private final Map<String, Future<JWTAuth>> inFlight = new ConcurrentHashMap<>();

    public IdTokenVerifier(Vertx vertx, WebClient client, Duration timeout, Clock clock) {
        this.vertx = vertx;
        this.client = client;
        this.timeout = timeout;
        this.clock = clock;
    }

    /**
     * Returns the token claims, or empty if the token is not a valid id token for {@code app}.
     *
     * @throws CognitoException if the keys of the pool were never loaded and cannot be fetched
     */
    public Optional<JsonObject> verify(AppProfile app, String idToken) {
        JWTAuth keys = cache.get(app.issuer());
        if (keys == null) {
            keys = load(app);
        } else if (expired(app.issuer())) {
            try {
                keys = load(app);
            } catch (CognitoException e) {
                // keep using the known keys until the next attempt
                log.log(System.Logger.Level.WARNING, "JWKS refresh failed for {0}: {1}", app.issuer(), e.getMessage());
            }
        }
        return tryVerify(keys, app, idToken);
    }

    private boolean expired(String issuer) {
        Instant last = lastFetchAttempt.get(issuer);
        return last == null || !last.plus(KEYS_TTL).isAfter(clock.instant());
    }

    /** Fetches the keys; concurrent callers for the same issuer share one request. */
    private JWTAuth load(AppProfile app) {
        String issuer = app.issuer();
        Future<JWTAuth> fetch = inFlight.computeIfAbsent(issuer, k -> {
            lastFetchAttempt.put(issuer, clock.instant());
            return fetch(app);
        });
        fetch.onComplete(ar -> inFlight.remove(issuer, fetch));
        try {
            return fetch.await();
        } catch (CognitoException e) {
            throw e;
        } catch (Exception e) {
            throw new CognitoException("JWKS fetch from " + app.jwksUri() + " failed: " + e.getMessage(), e);
        }
    }

    private Optional<JsonObject> tryVerify(JWTAuth keys, AppProfile app, String token) {
        User user;
        try {
            user = keys.authenticate(new TokenCredentials(token)).await();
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

    private Future<JWTAuth> fetch(AppProfile app) {
        return client.getAbs(app.jwksUri())
                .timeout(timeout.toMillis())
                .send()
                .map(response -> {
                    if (response.statusCode() != 200) {
                        throw new CognitoException(response.statusCode() >= 500 ? 0 : response.statusCode(),
                                "jwks_unavailable", "JWKS endpoint answered " + response.statusCode());
                    }
                    JsonArray keys = response.bodyAsJsonObject().getJsonArray("keys", new JsonArray());
                    JWTAuthOptions options = new JWTAuthOptions()
                            .setJWTOptions(new JWTOptions().setIssuer(app.issuer()).setLeeway(30));
                    keys.stream()
                            .map(JsonObject.class::cast)
                            .filter(k -> "RSA".equals(k.getString("kty")))
                            .forEach(options::addJwk);
                    JWTAuth cached = JWTAuth.create(vertx, options);
                    cache.put(app.issuer(), cached);
                    log.log(System.Logger.Level.INFO, "loaded {0} signing keys for {1}",
                            String.valueOf(options.getJwks().size()), app.issuer());
                    return cached;
                });
    }
}
