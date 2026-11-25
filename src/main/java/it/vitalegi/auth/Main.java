package it.vitalegi.auth;

import io.vertx.config.ConfigRetriever;
import io.vertx.config.ConfigRetrieverOptions;
import io.vertx.config.ConfigStoreOptions;
import io.vertx.core.DeploymentOptions;
import io.vertx.core.ThreadingModel;
import io.vertx.core.Vertx;
import io.vertx.core.json.JsonObject;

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
        Runtime.getRuntime().addShutdownHook(new Thread(() -> vertx.close().await()));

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
                    System.exit(1);
                });
    }
}
