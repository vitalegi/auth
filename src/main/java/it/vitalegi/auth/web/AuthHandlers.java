package it.vitalegi.auth.web;

import io.vertx.core.http.Cookie;
import io.vertx.core.http.CookieSameSite;
import io.vertx.core.http.HttpHeaders;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.core.net.HostAndPort;
import io.vertx.ext.web.RoutingContext;
import it.vitalegi.auth.cognito.CognitoClient;
import it.vitalegi.auth.cognito.CognitoException;
import it.vitalegi.auth.cognito.TokenVerifier;
import it.vitalegi.auth.cognito.Tokens;
import it.vitalegi.auth.config.AppProfile;
import it.vitalegi.auth.config.AuthConfig;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import static java.lang.System.Logger.Level.WARNING;

/** HTTP endpoints. Handlers run on a virtual thread, so they call Cognito sequentially. */
public class AuthHandlers {

    private static final System.Logger log = System.getLogger(AuthHandlers.class.getName());
    private static final String APP_KEY = "app";
    private static final int MAX_PARAM_LENGTH = 4096;

    private final AuthConfig config;
    private final Map<String, AppProfile> profilesByHost;
    private final CognitoClient cognito;
    private final TokenVerifier tokens;

    public AuthHandlers(AuthConfig config, CognitoClient cognito, TokenVerifier tokens) {
        this.config = config;
        this.profilesByHost = config.profilesByHost();
        this.cognito = cognito;
        this.tokens = tokens;
    }

    /**
     * Selects the app profile from the {@code Host} header, rejects cross-origin requests
     * and disables caching. Runs before every endpoint.
     */
    public void preamble(RoutingContext ctx) {
        ctx.response().putHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        HostAndPort authority = ctx.request().authority();
        AppProfile app = authority == null ? null : profilesByHost.get(authority.host().toLowerCase(Locale.ROOT));
        if (app == null) {
            error(ctx, 404, "unknown_app");
            return;
        }
        if (!sameOrigin(ctx)) {
            error(ctx, 403, "cross_origin");
            return;
        }
        ctx.put(APP_KEY, app);
        ctx.next();
    }

    /**
     * Public signing keys of the pool of an app, for its backend: the app is in the path because the backend
     * calls this service by its internal name, not by the host of the app.
     */
    public void jwks(RoutingContext ctx) {
        ctx.response().putHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        String name = ctx.pathParam("app");
        Optional<AppProfile> app = config.apps().stream().filter(a -> a.name().equals(name)).findFirst();
        if (app.isEmpty()) {
            error(ctx, 404, "unknown_app");
            return;
        }
        try {
            json(ctx, 200, tokens.jwks(app.get()));
        } catch (CognitoException e) {
            log.log(WARNING, "{0}: {1}", name, e.getMessage());
            error(ctx, 502, "cognito_unavailable");
        }
    }

    /** Public settings the frontend needs to start the PKCE flow. */
    public void config(RoutingContext ctx) {
        AppProfile app = ctx.get(APP_KEY);
        json(ctx, 200, new JsonObject()
                .put("client_id", app.clientId())
                .put("authorize_url", app.authorizeEndpoint())
                .put("redirect_uri", app.redirectUri())
                .put("scopes", new JsonArray(app.scopes())));
    }

    /** Body: {@code {"code": "...", "code_verifier": "..."}}. */
    public void callback(RoutingContext ctx) {
        AppProfile app = ctx.get(APP_KEY);
        JsonObject body = jsonBody(ctx);
        String code = param(body, "code");
        String verifier = param(body, "code_verifier");
        if (code == null || verifier == null) {
            error(ctx, 400, "invalid_request");
            return;
        }
        Tokens tokens;
        try {
            tokens = cognito.exchangeCode(app, code, verifier);
        } catch (CognitoException e) {
            cognitoError(ctx, app, e, 400);
            return;
        }
        setSessionCookies(ctx, tokens);
        json(ctx, 200, tokens.toPublicJson());
    }

    public void refresh(RoutingContext ctx) {
        AppProfile app = ctx.get(APP_KEY);
        Optional<String> refreshToken = refreshToken(ctx);
        if (refreshToken.isEmpty()) {
            error(ctx, 401, "no_session");
            return;
        }
        Tokens tokens;
        try {
            tokens = cognito.refresh(app, refreshToken.get());
        } catch (CognitoException e) {
            if (e.rejected()) {
                // expired or revoked: the session is over
                clearSessionCookies(ctx);
            }
            cognitoError(ctx, app, e, 401);
            return;
        }
        setSessionCookies(ctx, tokens);
        json(ctx, 200, tokens.toPublicJson());
    }

    /**
     * Revokes the refresh token, deletes the cookie and sends the browser to the Hosted UI logout,
     * which ends the SSO session. GET answers with a redirect (to be used as a navigation),
     * POST answers with the URL to navigate to.
     */
    public void logout(RoutingContext ctx) {
        AppProfile app = ctx.get(APP_KEY);
        refreshToken(ctx).ifPresent(rt -> {
            try {
                cognito.revoke(app, rt);
            } catch (CognitoException e) {
                // the cookie is deleted anyway; the token expires on its own
                log.log(WARNING, "revoke failed for {0}: {1}", app.name(), e.getMessage());
            }
        });
        clearSessionCookies(ctx);
        String logoutUrl = app.logoutEndpoint()
                + "?client_id=" + urlEncode(app.clientId())
                + "&logout_uri=" + urlEncode(app.logoutUri());
        if (ctx.request().method() == HttpMethod.GET) {
            ctx.response().setStatusCode(302).putHeader(HttpHeaders.LOCATION, logoutUrl).end();
        } else {
            json(ctx, 200, new JsonObject().put("logout_url", logoutUrl));
        }
    }

    /**
     * User data. The request is authenticated by the access token ({@code Authorization: Bearer}); the
     * data come from the id token cookie, which must belong to the same user and app.
     */
    public void me(RoutingContext ctx) {
        AppProfile app = ctx.get(APP_KEY);
        String authorization = ctx.request().getHeader(HttpHeaders.AUTHORIZATION);
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            error(ctx, 401, "missing_token");
            return;
        }
        Cookie idCookie = ctx.request().getCookie(config.idCookieName());
        Optional<JsonObject> access;
        Optional<JsonObject> id;
        try {
            access = tokens.verifyAccessToken(app, authorization.substring(7).trim());
            if (access.isEmpty()) {
                error(ctx, 401, "invalid_token");
                return;
            }
            if (idCookie == null || idCookie.getValue().isBlank()) {
                error(ctx, 401, "missing_id_token");
                return;
            }
            id = tokens.verifyIdToken(app, idCookie.getValue())
                    .filter(claims -> Objects.equals(claims.getString("sub"), access.get().getString("sub")));
        } catch (CognitoException e) {
            cognitoError(ctx, app, e, 502);
            return;
        }
        if (id.isEmpty()) {
            error(ctx, 401, "invalid_id_token");
            return;
        }
        JsonObject c = id.get();
        json(ctx, 200, new JsonObject()
                .put("sub", c.getString("sub"))
                .put("username", c.getString("cognito:username"))
                .put("email", c.getString("email"))
                .put("email_verified", c.getValue("email_verified"))
                .put("name", c.getString("name"))
                .put("groups", c.getJsonArray("cognito:groups", new JsonArray())));
    }

    public void failure(RoutingContext ctx) {
        Throwable failure = ctx.failure();
        if (failure != null) {
            log.log(WARNING, "request " + ctx.request().method() + " " + ctx.request().path() + " failed", failure);
        }
        if (!ctx.response().ended()) {
            int status = ctx.statusCode() >= 400 ? ctx.statusCode() : 500;
            error(ctx, status, status == 500 ? "server_error" : "request_error");
        }
    }

    private Optional<String> refreshToken(RoutingContext ctx) {
        Cookie cookie = ctx.request().getCookie(config.refreshCookieName());
        return Optional.ofNullable(cookie).map(Cookie::getValue).filter(v -> !v.isBlank());
    }

    /** Id token cookie, renewed at every refresh; refresh token cookie only when Cognito issues one. */
    private void setSessionCookies(RoutingContext ctx, Tokens tokens) {
        ctx.response().addCookie(cookie(config.idCookieName(), tokens.idToken(),
                tokens.idTokenLifetimeSeconds(Instant.now())));
        tokens.refreshToken().ifPresent(rt -> ctx.response().addCookie(
                cookie(config.refreshCookieName(), rt, config.cookieMaxAge().toSeconds())));
    }

    private void clearSessionCookies(RoutingContext ctx) {
        ctx.response().addCookie(cookie(config.refreshCookieName(), "", 0));
        ctx.response().addCookie(cookie(config.idCookieName(), "", 0));
    }

    private Cookie cookie(String name, String value, long maxAgeSeconds) {
        return Cookie.cookie(name, value)
                .setPath(config.cookiePath())
                .setHttpOnly(true)
                .setSecure(true)
                .setSameSite(CookieSameSite.STRICT)
                .setMaxAge(maxAgeSeconds);
    }

    /**
     * Same-origin check, on top of SameSite=Strict: when the browser sends {@code Origin}
     * its host name must match {@code Host}; when it sends {@code Sec-Fetch-Site} it must not be cross-site.
     */
    private static boolean sameOrigin(RoutingContext ctx) {
        String fetchSite = ctx.request().getHeader("Sec-Fetch-Site");
        if ("cross-site".equalsIgnoreCase(fetchSite)) {
            return false;
        }
        String origin = ctx.request().getHeader(HttpHeaders.ORIGIN);
        if (origin == null) {
            return true;
        }
        HostAndPort authority = ctx.request().authority();
        try {
            String originHost = URI.create(origin).getHost();
            return authority != null && originHost != null && originHost.equalsIgnoreCase(authority.host());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static JsonObject jsonBody(RoutingContext ctx) {
        try {
            JsonObject body = ctx.body().asJsonObject();
            return body == null ? new JsonObject() : body;
        } catch (RuntimeException e) {
            return new JsonObject();
        }
    }

    private static String param(JsonObject body, String name) {
        Object value = body.getValue(name);
        if (value instanceof String s && !s.isBlank() && s.length() <= MAX_PARAM_LENGTH) {
            return s;
        }
        return null;
    }

    private static void cognitoError(RoutingContext ctx, AppProfile app, CognitoException e, int statusWhenRejected) {
        log.log(WARNING, "{0}: {1}", app.name(), e.getMessage());
        if (e.rejected()) {
            error(ctx, statusWhenRejected, e.error());
        } else {
            error(ctx, 502, "cognito_unavailable");
        }
    }

    private static void error(RoutingContext ctx, int status, String error) {
        json(ctx, status, new JsonObject().put("error", error));
    }

    private static void json(RoutingContext ctx, int status, JsonObject body) {
        ctx.response()
                .setStatusCode(status)
                .putHeader(HttpHeaders.CONTENT_TYPE, "application/json")
                .end(body.encode());
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
