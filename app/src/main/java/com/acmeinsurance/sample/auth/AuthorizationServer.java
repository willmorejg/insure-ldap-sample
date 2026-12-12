package com.acmeinsurance.sample.auth;

import static com.acmeinsurance.sample.Constants.ERROR_INVALID_METADATA;
import static com.acmeinsurance.sample.Constants.ERROR_SERVER_ERROR;
import static com.acmeinsurance.sample.Constants.GRANT_TYPE_AUTHORIZATION_CODE;
import static com.acmeinsurance.sample.Constants.GRANT_TYPE_REFRESH_TOKEN;
import static com.acmeinsurance.sample.Constants.HEADER_TRACEPARENT;
import static com.acmeinsurance.sample.Constants.JSON_ACCESS_TOKEN;
import static com.acmeinsurance.sample.Constants.JSON_ERROR;
import static com.acmeinsurance.sample.Constants.JSON_ERROR_DESCRIPTION;
import static com.acmeinsurance.sample.Constants.JSON_EXPIRES_IN;
import static com.acmeinsurance.sample.Constants.JSON_REFRESH_TOKEN;
import static com.acmeinsurance.sample.Constants.META_AUTHORIZATION_ENDPOINT;
import static com.acmeinsurance.sample.Constants.META_END_SESSION_ENDPOINT;
import static com.acmeinsurance.sample.Constants.META_ISSUER;
import static com.acmeinsurance.sample.Constants.META_JWKS_URI;
import static com.acmeinsurance.sample.Constants.META_TOKEN_ENDPOINT;
import static com.acmeinsurance.sample.Constants.OIDC_DISCOVERY;
import static com.acmeinsurance.sample.Constants.PARAM_CLIENT_ID;
import static com.acmeinsurance.sample.Constants.PARAM_CODE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_CHALLENGE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_CHALLENGE_METHOD;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_VERIFIER;
import static com.acmeinsurance.sample.Constants.PARAM_GRANT_TYPE;
import static com.acmeinsurance.sample.Constants.PARAM_REDIRECT_URI;
import static com.acmeinsurance.sample.Constants.PARAM_REFRESH_TOKEN;
import static com.acmeinsurance.sample.Constants.PARAM_SCOPE;
import static com.acmeinsurance.sample.Constants.PARAM_RESPONSE_TYPE;
import static com.acmeinsurance.sample.Constants.PARAM_STATE;
import static com.acmeinsurance.sample.Constants.PKCE_METHOD_S256;
import static com.acmeinsurance.sample.Constants.RESPONSE_TYPE_CODE;
import static com.acmeinsurance.sample.Constants.SCHEME_BASIC;
import static com.acmeinsurance.sample.Constants.WELL_KNOWN_METADATA;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import com.acmeinsurance.sample.SampleConfig;
import com.acmeinsurance.sample.log.HttpExchange;
import com.acmeinsurance.sample.log.TraceIds;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;

/**
 * The app's side of OAuth 2.0 with the token service: where to send the browser, and the back-channel calls
 * that turn a code (or a refresh token) into tokens. The app is a confidential client: it authenticates to the
 * token endpoint with its secret (HTTP Basic), so the token service also issues it refresh tokens.
 */
@ApplicationScoped
public class AuthorizationServer {

    /** The endpoints, read once from the token service's RFC 8414 metadata. */
    public record Metadata(String issuer, String authorizationEndpoint, String tokenEndpoint, String jwksUri,
                           String endSessionEndpoint) {
    }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final String ENTRA_BASE_SCOPES = "openid offline_access ";
    private static final String API_URI_PREFIX = "api://";
    private static final String API_SCOPE = "/access";
    private static final String POST_LOGOUT_REDIRECT_URI = "post_logout_redirect_uri";

    private final SampleConfig cfg;
    private final ObjectMapper json;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private final AtomicReference<Metadata> metadata = new AtomicReference<>();

    public AuthorizationServer(final SampleConfig cfg, final ObjectMapper json) {
        this.cfg = cfg;
        this.json = json;
    }

    /**
     * The token service's endpoints. Read on first use rather than at startup, so the app starts while the
     * token service is down. The issuer must be the configured server URL (RFC 8414 section 3.3): tokens are
     * later checked against it.
     */
    public Metadata metadata() throws OAuthException {
        Metadata m = metadata.get();
        if (m == null) {
            final JsonNode doc = get(cfg.entraSignIn() ? cfg.signInService() + OIDC_DISCOVERY
                    : cfg.auth().serverUrl() + WELL_KNOWN_METADATA);
            m = new Metadata(doc.path(META_ISSUER).asText(), doc.path(META_AUTHORIZATION_ENDPOINT).asText(),
                    doc.path(META_TOKEN_ENDPOINT).asText(), doc.path(META_JWKS_URI).asText(),
                    doc.path(META_END_SESSION_ENDPOINT).asText());
            // Entra's issuer (https://{tenant}.ciamlogin.com/{tenant}/v2.0) differs from its authority's address.
            if (!cfg.entraSignIn() && !cfg.auth().serverUrl().equals(m.issuer())) {
                throw new OAuthException(ERROR_INVALID_METADATA, "The token service names its issuer "
                        + m.issuer() + ", not " + cfg.auth().serverUrl() + ".");
            }
            metadata.set(m);
        }
        return m;
    }

    /**
     * Step 1: where to send the browser. The state ties the answer to this browser's session (CSRF), and the
     * PKCE challenge ties the code to the verifier this app keeps.
     */
    public URI authorizationUrl(final String state, final String codeChallenge) throws OAuthException {
        final Map<String, String> q = new LinkedHashMap<>();
        q.put(PARAM_RESPONSE_TYPE, RESPONSE_TYPE_CODE);
        q.put(PARAM_CLIENT_ID, cfg.clientId());
        q.put(PARAM_REDIRECT_URI, cfg.redirectUri());
        if (cfg.entraSignIn()) {
            q.put(PARAM_SCOPE, entraScope());
        }
        q.put(PARAM_STATE, state);
        q.put(PARAM_CODE_CHALLENGE, codeChallenge);
        q.put(PARAM_CODE_CHALLENGE_METHOD, PKCE_METHOD_S256);
        return URI.create(metadata().authorizationEndpoint() + "?" + encode(q));
    }

    /**
     * Where to send the browser to sign out of Entra too: it keeps its own session in the browser, so otherwise the
     * next sign-in goes straight through. It comes back only to an address registered for the app: the redirect URI.
     * Empty with the token service, which keeps no session.
     */
    public Optional<URI> signOutUrl() throws OAuthException {
        return cfg.entraSignIn() ? Optional.of(URI.create(metadata().endSessionEndpoint() + "?"
                + encode(Map.of(POST_LOGOUT_REDIRECT_URI, cfg.redirectUri())))) : Optional.empty();
    }

    /** Step 2: redeems the code from the redirect, with the PKCE verifier and the exact same redirect URI. */
    public Tokens redeem(final String code, final String codeVerifier) throws OAuthException {
        final Map<String, String> form = new LinkedHashMap<>();
        form.put(PARAM_GRANT_TYPE, GRANT_TYPE_AUTHORIZATION_CODE);
        form.put(PARAM_CODE, code);
        form.put(PARAM_REDIRECT_URI, cfg.redirectUri());
        form.put(PARAM_CODE_VERIFIER, codeVerifier);
        return tokenRequest(form, null);
    }

    /**
     * A new access token for the same session. The token service re-reads the member, so a policy added or
     * removed in the directory shows in the new token. It refuses when the member was locked or deactivated,
     * or changed or had their password reset since signing in. Each refresh returns a new refresh token.
     */
    public Tokens refresh(final String refreshToken) throws OAuthException {
        final Map<String, String> form = new LinkedHashMap<>();
        form.put(PARAM_GRANT_TYPE, GRANT_TYPE_REFRESH_TOKEN);
        form.put(PARAM_REFRESH_TOKEN, refreshToken);
        return tokenRequest(form, refreshToken);
    }

    /** OpenID Connect, a refresh token, and acme-insurance-api's access scope (its token carries the roles). */
    private String entraScope() {
        return ENTRA_BASE_SCOPES + API_URI_PREFIX + cfg.audience() + API_SCOPE;
    }

    private Tokens tokenRequest(final Map<String, String> grant, final String previousRefresh) throws OAuthException {
        final Map<String, String> form = new LinkedHashMap<>(grant);
        if (cfg.entraSignIn()) {
            form.put(PARAM_SCOPE, entraScope());
        }
        final HttpRequest req = request(metadata().tokenEndpoint())
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED)
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON)
                .header(HttpHeaders.AUTHORIZATION, basic(cfg.clientId(), cfg.clientSecret()))
                .POST(HttpRequest.BodyPublishers.ofString(encode(form)))
                .build();
        final HttpResponse<String> res = send(req);
        final JsonNode body = parse(res.body());
        if (res.statusCode() != 200) {
            throw new OAuthException(body.path(JSON_ERROR).asText(ERROR_SERVER_ERROR),
                    body.path(JSON_ERROR_DESCRIPTION).asText("The token service answered " + res.statusCode() + "."));
        }
        final String access = body.path(JSON_ACCESS_TOKEN).asText(null);
        if (access == null) {
            throw new OAuthException(ERROR_SERVER_ERROR, "The token service returned no access token.");
        }
        final String refresh = body.path(JSON_REFRESH_TOKEN).asText(previousRefresh);
        return new Tokens(access, refresh, Instant.now().plusSeconds(body.path(JSON_EXPIRES_IN).asLong(0)));
    }

    private JsonNode get(final String url) throws OAuthException {
        final HttpRequest req = request(url).header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON).GET().build();
        final HttpResponse<String> res = send(req);
        if (res.statusCode() != 200) {
            throw new OAuthException(ERROR_SERVER_ERROR, url + " answered " + res.statusCode() + ".");
        }
        return parse(res.body());
    }

    /**
     * A request to the token service. While a browser's request is being answered, it carries that request's trace
     * ID (W3C traceparent), so the token service's log lines for the call share the ID with this app's.
     */
    private static HttpRequest.Builder request(final String url) {
        final HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT);
        HttpExchange.current().ifPresent(ex -> b.header(HEADER_TRACEPARENT, TraceIds.traceparent(ex.traceId())));
        return b;
    }

    private HttpResponse<String> send(final HttpRequest req) throws OAuthException {
        try {
            return http.send(req, HttpResponse.BodyHandlers.ofString());
        } catch (final IOException e) {
            throw new OAuthException("The token service at " + req.uri().getHost() + ":" + req.uri().getPort()
                    + " could not be reached.", e);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OAuthException("Interrupted while calling the token service.", e);
        }
    }

    private JsonNode parse(final String body) throws OAuthException {
        try {
            return json.readTree(body == null || body.isBlank() ? "{}" : body);
        } catch (final IOException e) {
            throw new OAuthException("The token service did not answer with JSON.", e);
        }
    }

    /** client_secret_basic (RFC 6749 section 2.3.1): both parts form-encoded, then base64. */
    private static String basic(final String id, final String secret) {
        final String pair = form(id) + ":" + form(secret);
        return SCHEME_BASIC + " " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(final Map<String, String> params) {
        return params.entrySet().stream().map(e -> form(e.getKey()) + "=" + form(e.getValue()))
                .collect(Collectors.joining("&"));
    }

    private static String form(final String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
