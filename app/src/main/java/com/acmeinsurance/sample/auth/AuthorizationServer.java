package com.acmeinsurance.sample.auth;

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
import java.util.stream.Collectors;

import com.acmeinsurance.sample.SampleConfig;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * The app's side of OAuth 2.0 with the token service: where to send the browser, and the back-channel calls
 * that turn a code (or a refresh token) into tokens. The app is a confidential client: it authenticates to the
 * token endpoint with its secret (HTTP Basic), so the token service also issues it refresh tokens.
 */
@ApplicationScoped
public class AuthorizationServer {

    /** The endpoints, read once from the token service's RFC 8414 metadata. */
    public record Metadata(String issuer, String authorizationEndpoint, String tokenEndpoint, String jwksUri) {
    }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final String FORM = "application/x-www-form-urlencoded";

    private final SampleConfig cfg;
    private final ObjectMapper json;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private volatile Metadata metadata;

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
        Metadata m = metadata;
        if (m == null) {
            final JsonNode doc = get(cfg.auth().serverUrl() + "/.well-known/oauth-authorization-server");
            m = new Metadata(doc.path("issuer").asText(), doc.path("authorization_endpoint").asText(),
                    doc.path("token_endpoint").asText(), doc.path("jwks_uri").asText());
            if (!cfg.auth().serverUrl().equals(m.issuer())) {
                throw new OAuthException("invalid_metadata", "The token service names its issuer " + m.issuer()
                        + ", not " + cfg.auth().serverUrl() + ".");
            }
            metadata = m;
        }
        return m;
    }

    /**
     * Step 1: where to send the browser. The state ties the answer to this browser's session (CSRF), and the
     * PKCE challenge ties the code to the verifier this app keeps.
     */
    public URI authorizationUrl(final String state, final String codeChallenge) throws OAuthException {
        final Map<String, String> q = new LinkedHashMap<>();
        q.put("response_type", "code");
        q.put("client_id", cfg.auth().clientId());
        q.put("redirect_uri", cfg.redirectUri());
        q.put("state", state);
        q.put("code_challenge", codeChallenge);
        q.put("code_challenge_method", Pkce.METHOD);
        return URI.create(metadata().authorizationEndpoint() + "?" + encode(q));
    }

    /** Step 2: redeems the code from the redirect, with the PKCE verifier and the exact same redirect URI. */
    public Tokens redeem(final String code, final String codeVerifier) throws OAuthException {
        final Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", cfg.redirectUri());
        form.put("code_verifier", codeVerifier);
        return tokenRequest(form, null);
    }

    /**
     * A new access token for the same session. The token service re-reads the member, so a policy added or
     * removed in the directory shows in the new token. It refuses when the member was locked or deactivated,
     * or changed or had their password reset since signing in. Each refresh returns a new refresh token.
     */
    public Tokens refresh(final String refreshToken) throws OAuthException {
        final Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", refreshToken);
        return tokenRequest(form, refreshToken);
    }

    private Tokens tokenRequest(final Map<String, String> form, final String previousRefresh) throws OAuthException {
        final HttpRequest req = HttpRequest.newBuilder(URI.create(metadata().tokenEndpoint()))
                .timeout(TIMEOUT)
                .header("Content-Type", FORM)
                .header("Accept", "application/json")
                .header("Authorization", basic(cfg.auth().clientId(), cfg.auth().clientSecret()))
                .POST(HttpRequest.BodyPublishers.ofString(encode(form)))
                .build();
        final HttpResponse<String> res = send(req);
        final JsonNode body = parse(res.body());
        if (res.statusCode() != 200) {
            throw new OAuthException(body.path("error").asText("server_error"),
                    body.path("error_description").asText("The token service answered " + res.statusCode() + "."));
        }
        final String access = body.path("access_token").asText(null);
        if (access == null) {
            throw new OAuthException("server_error", "The token service returned no access token.");
        }
        final String refresh = body.path("refresh_token").asText(previousRefresh);
        return new Tokens(access, refresh, Instant.now().plusSeconds(body.path("expires_in").asLong(0)));
    }

    private JsonNode get(final String url) throws OAuthException {
        final HttpRequest req = HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT)
                .header("Accept", "application/json").GET().build();
        final HttpResponse<String> res = send(req);
        if (res.statusCode() != 200) {
            throw new OAuthException("server_error", url + " answered " + res.statusCode() + ".");
        }
        return parse(res.body());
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
        return "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(final Map<String, String> params) {
        return params.entrySet().stream().map(e -> form(e.getKey()) + "=" + form(e.getValue()))
                .collect(Collectors.joining("&"));
    }

    private static String form(final String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
