package it.vitalegi.auth.cognito;

import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.authentication.TokenCredentials;
import io.vertx.ext.auth.jwt.JWTAuth;
import io.vertx.ext.auth.jwt.JWTAuthOptions;
import io.vertx.ext.web.client.WebClient;
import it.vitalegi.auth.config.AppProfile;

import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/**
 * Validates Cognito id and access tokens against the JWKS of the user pool.
 * <p>
 * Keys are cached per issuer (apps sharing a pool share the cache). They are downloaded again only by
 * {@link #refresh}, which the verticle calls at startup and every {@link #KEYS_REFRESH_INTERVAL}, so
 * rotated keys are picked up within that time. Validation downloads keys only for an issuer that has none
 * yet; invalid tokens never trigger a download. If a refresh fails the known keys keep being used.
 */
public class TokenVerifier {

    public static final Duration KEYS_REFRESH_INTERVAL = Duration.ofMinutes(5);
    private static final System.Logger log = System.getLogger(TokenVerifier.class.getName());

    /** The keys of a pool: ready to validate a token, and as downloaded. */
    private record PoolKeys(JWTAuth verifier, JsonArray jwks) {
    }

    private final Vertx vertx;
    private final WebClient client;
    private final Duration timeout;
    private final Map<String, PoolKeys> cache = new ConcurrentHashMap<>();
    private final Map<String, Future<PoolKeys>> inFlight = new ConcurrentHashMap<>();

    public TokenVerifier(Vertx vertx, WebClient client, Duration timeout) {
        this.vertx = vertx;
        this.client = client;
        this.timeout = timeout;
    }

    /**
     * Downloads the keys of every distinct issuer of {@code apps}. Never fails: a failed download is logged
     * and the known keys of that issuer stay in use.
     */
    public Future<Void> refresh(Collection<AppProfile> apps) {
        Map<String, AppProfile> byIssuer = new LinkedHashMap<>();
        apps.forEach(app -> byIssuer.putIfAbsent(app.issuer(), app));
        List<Future<PoolKeys>> fetches = byIssuer.values().stream()
                .map(app -> fetchOnce(app).onFailure(e -> log.log(System.Logger.Level.WARNING,
                        "JWKS refresh failed for {0}: {1}", app.issuer(), e.getMessage())))
                .toList();
        return Future.join(fetches).<Void>mapEmpty().otherwiseEmpty();
    }

    /** Claims of a valid id token of {@code app} ({@code token_use=id}, {@code aud} = client id). */
    public Optional<JsonObject> verifyIdToken(AppProfile app, String token) {
        return verify(app, token, claims -> "id".equals(claims.getString("token_use"))
                && audience(claims).contains(app.clientId()));
    }

    /**
     * Claims of a valid access token of {@code app} ({@code token_use=access}, {@code client_id} = client id:
     * Cognito access tokens have no {@code aud}).
     */
    public Optional<JsonObject> verifyAccessToken(AppProfile app, String token) {
        return verify(app, token, claims -> "access".equals(claims.getString("token_use"))
                && app.clientId().equals(claims.getString("client_id")));
    }

    /**
     * Signature, issuer and expiry are checked against the pool keys, then {@code accept}.
     *
     * @throws CognitoException if the keys of the pool were never loaded and cannot be fetched
     */
    private Optional<JsonObject> verify(AppProfile app, String token, Predicate<JsonObject> accept) {
        return tryVerify(keys(app).verifier(), app, token).filter(accept);
    }

    /**
     * Public signing keys of the pool of {@code app}, as a JWKS document, for the backends that validate the
     * access tokens on their own. Served from the cache, like the validation.
     *
     * @throws CognitoException if the keys of the pool were never loaded and cannot be fetched
     */
    public JsonObject jwks(AppProfile app) {
        return new JsonObject().put("keys", keys(app).jwks());
    }

    private PoolKeys keys(AppProfile app) {
        PoolKeys keys = cache.get(app.issuer());
        return keys == null ? load(app) : keys;
    }

    /** Fetches the keys; concurrent callers for the same issuer share one request. */
    private Future<PoolKeys> fetchOnce(AppProfile app) {
        String issuer = app.issuer();
        Future<PoolKeys> fetch = inFlight.computeIfAbsent(issuer, k -> fetch(app));
        fetch.onComplete(ar -> inFlight.remove(issuer, fetch));
        return fetch;
    }

    /** Keys of an issuer that has none yet, waiting for the download. */
    private PoolKeys load(AppProfile app) {
        try {
            return fetchOnce(app).await();
        } catch (CognitoException e) {
            throw e;
        } catch (Exception e) {
            throw new CognitoException("JWKS fetch from " + app.jwksUri() + " failed: " + e.getMessage(), e);
        }
    }

    private Optional<JsonObject> tryVerify(JWTAuth keys, AppProfile app, String token) {
        try {
            return Optional.of(keys.authenticate(new TokenCredentials(token)).await().principal());
        } catch (Exception e) {
            log.log(System.Logger.Level.DEBUG, "token rejected for {0}: {1}", app.name(), e.getMessage());
            return Optional.empty();
        }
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

    private Future<PoolKeys> fetch(AppProfile app) {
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
                    List<JsonObject> rsaKeys = keys.stream()
                            .map(JsonObject.class::cast)
                            .filter(k -> "RSA".equals(k.getString("kty")))
                            .toList();
                    rsaKeys.forEach(options::addJwk);
                    PoolKeys cached = new PoolKeys(JWTAuth.create(vertx, options), new JsonArray(rsaKeys));
                    cache.put(app.issuer(), cached);
                    log.log(System.Logger.Level.INFO, "loaded {0} signing keys for {1}",
                            String.valueOf(options.getJwks().size()), app.issuer());
                    return cached;
                });
    }
}
