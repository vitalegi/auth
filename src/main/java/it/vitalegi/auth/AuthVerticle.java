package it.vitalegi.auth;

import io.vertx.core.Future;
import io.vertx.core.VerticleBase;
import io.vertx.core.http.HttpServer;
import io.vertx.ext.web.healthchecks.HealthCheckHandler;
import io.vertx.ext.healthchecks.Status;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.client.WebClient;
import io.vertx.ext.web.client.WebClientOptions;
import io.vertx.ext.web.handler.BodyHandler;
import it.vitalegi.auth.cognito.CognitoClient;
import it.vitalegi.auth.cognito.TokenVerifier;
import it.vitalegi.auth.config.AuthConfig;
import it.vitalegi.auth.web.AuthHandlers;

import java.time.Duration;

/** HTTP server. Must be deployed with {@code ThreadingModel.VIRTUAL_THREAD}. */
public class AuthVerticle extends VerticleBase {

    private static final System.Logger log = System.getLogger(AuthVerticle.class.getName());

    private final Duration keysRefreshInterval;
    private WebClient client;
    private long keysTimer = -1;

    public AuthVerticle() {
        this(TokenVerifier.KEYS_REFRESH_INTERVAL);
    }

    /** {@code keysRefreshInterval}: how often the signing keys are downloaded (shorter only in tests). */
    AuthVerticle(Duration keysRefreshInterval) {
        this.keysRefreshInterval = keysRefreshInterval;
    }

    @Override
    public Future<?> start() {
        AuthConfig config = AuthConfig.fromJson(config());

        client = WebClient.create(vertx, new WebClientOptions()
                .setUserAgent("auth-service")
                .setFollowRedirects(false)
                .setConnectTimeout((int) config.httpTimeout().toMillis()));
        TokenVerifier verifier = new TokenVerifier(vertx, client, config.httpTimeout());
        AuthHandlers handlers = new AuthHandlers(config, new CognitoClient(client, config.httpTimeout()), verifier);

        // keys downloaded at startup and then on a timer, with or without traffic; a failure keeps the known keys
        verifier.refresh(config.apps()).await();
        keysTimer = vertx.setPeriodic(keysRefreshInterval.toMillis(), id -> verifier.refresh(config.apps()));

        Router router = Router.router(vertx);
        router.get("/health").handler(HealthCheckHandler.create(vertx)
                .register("server", promise -> promise.complete(Status.OK())));

        // outside the base path: reachable only from the internal network, the reverse proxy does not route it
        router.get("/internal/jwks/:app").handler(handlers::jwks);

        String base = config.basePath();
        router.route(base + "/*").handler(BodyHandler.create().setBodyLimit(16 * 1024));
        router.route(base + "/*").handler(handlers::preamble);
        router.get(base + "/config").handler(handlers::config);
        router.post(base + "/callback").handler(handlers::callback);
        router.post(base + "/refresh").handler(handlers::refresh);
        router.get(base + "/logout").handler(handlers::logout);
        router.post(base + "/logout").handler(handlers::logout);
        router.get(base + "/me").handler(handlers::me);
        router.route().failureHandler(handlers::failure);

        HttpServer server = vertx.createHttpServer().requestHandler(router).listen(config.port()).await();
        log.log(System.Logger.Level.INFO, "auth listening on port {0} under {1}, apps: {2}",
                String.valueOf(server.actualPort()), base, config.apps());
        return Future.succeededFuture();
    }

    @Override
    public Future<?> stop() {
        if (keysTimer >= 0) {
            vertx.cancelTimer(keysTimer);
        }
        if (client != null) {
            client.close();
        }
        return Future.succeededFuture();
    }
}
