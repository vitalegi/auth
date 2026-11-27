package it.vitalegi.auth;

import io.vertx.config.ConfigRetriever;
import io.vertx.config.ConfigRetrieverOptions;
import io.vertx.config.ConfigStoreOptions;
import io.vertx.core.DeploymentOptions;
import io.vertx.core.ThreadingModel;
import io.vertx.core.Vertx;
import io.vertx.core.json.JsonObject;

import java.util.concurrent.TimeUnit;

/**
 * Entry point. Configuration is read from the JSON file in {@code AUTH_CONFIG}
 * (default {@code /config/config.json}); system properties override it.
 */
public final class Main {

    private static final System.Logger log = System.getLogger(Main.class.getName());

    private Main() {
    }

    public static void main(String[] args) {
        Vertx vertx = Vertx.vertx();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> close(vertx)));

        String path = System.getenv().getOrDefault("AUTH_CONFIG", "/config/config.json");
        ConfigRetriever retriever = ConfigRetriever.create(vertx, new ConfigRetrieverOptions()
                .setScanPeriod(0)
                .addStore(new ConfigStoreOptions().setType("file").setFormat("json")
                        .setConfig(new JsonObject().put("path", path)))
                .addStore(new ConfigStoreOptions().setType("sys")
                        .setConfig(new JsonObject().put("hierarchical", true))));

        retriever.getConfig()
                .compose(config -> vertx.deployVerticle(new AuthVerticle(), new DeploymentOptions()
                        .setThreadingModel(ThreadingModel.VIRTUAL_THREAD)
                        .setConfig(config)))
                .onFailure(e -> {
                    log.log(System.Logger.Level.ERROR, "startup failed", e);
                    // not on the event loop: the shutdown hook needs it to close Vert.x
                    Thread.ofPlatform().start(() -> System.exit(1));
                });
    }

    private static void close(Vertx vertx) {
        try {
            vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        } catch (Exception e) {
            log.log(System.Logger.Level.WARNING, "Vert.x did not close cleanly", e);
        }
    }
}
