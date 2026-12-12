package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.ADDRESS_FORMATTED;
import static com.acmeinsurance.sample.Constants.ADDRESS_LOCALITY;
import static com.acmeinsurance.sample.Constants.ADDRESS_POSTAL_CODE;
import static com.acmeinsurance.sample.Constants.ADDRESS_REGION;
import static com.acmeinsurance.sample.Constants.ADDRESS_STREET;
import static com.acmeinsurance.sample.Constants.CLAIM_ADDRESS;
import static com.acmeinsurance.sample.Constants.CONFIG_PREFIX;
import static com.acmeinsurance.sample.Constants.CLAIM_CLIENT_ID;
import static com.acmeinsurance.sample.Constants.CLAIM_NAME;
import static com.acmeinsurance.sample.Constants.CLAIM_PHONE_NUMBER;
import static com.acmeinsurance.sample.Constants.CLAIM_POLICIES;
import static com.acmeinsurance.sample.Constants.CLAIM_PREFERRED_USERNAME;
import static com.acmeinsurance.sample.Constants.CLAIM_USER_TYPE;
import static com.acmeinsurance.sample.Constants.GRANT_TYPE_AUTHORIZATION_CODE;
import static com.acmeinsurance.sample.Constants.GRANT_TYPE_REFRESH_TOKEN;
import static com.acmeinsurance.sample.Constants.HEADER_TRACEPARENT;
import static com.acmeinsurance.sample.Constants.JSON_ACCESS_TOKEN;
import static com.acmeinsurance.sample.Constants.JSON_ERROR;
import static com.acmeinsurance.sample.Constants.JSON_EXPIRES_IN;
import static com.acmeinsurance.sample.Constants.JSON_REFRESH_TOKEN;
import static com.acmeinsurance.sample.Constants.JSON_TOKEN_TYPE;
import static com.acmeinsurance.sample.Constants.META_AUTHORIZATION_ENDPOINT;
import static com.acmeinsurance.sample.Constants.META_END_SESSION_ENDPOINT;
import static com.acmeinsurance.sample.Constants.META_ISSUER;
import static com.acmeinsurance.sample.Constants.META_JWKS_URI;
import static com.acmeinsurance.sample.Constants.META_TOKEN_ENDPOINT;
import static com.acmeinsurance.sample.Constants.OIDC_DISCOVERY;
import static com.acmeinsurance.sample.Constants.PARAM_CODE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_VERIFIER;
import static com.acmeinsurance.sample.Constants.PARAM_GRANT_TYPE;
import static com.acmeinsurance.sample.Constants.PARAM_REDIRECT_URI;
import static com.acmeinsurance.sample.Constants.PARAM_REFRESH_TOKEN;
import static com.acmeinsurance.sample.Constants.SCHEME_BASIC;
import static com.acmeinsurance.sample.Constants.SCHEME_BEARER;
import static com.acmeinsurance.sample.Constants.TOKEN_TYPE_ACCESS;
import static com.acmeinsurance.sample.Constants.WELL_KNOWN_METADATA;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwk.RsaJwkGenerator;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwx.HeaderParameterNames;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.lang.JoseException;

import com.acmeinsurance.sample.auth.Pkce;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;

/**
 * A stand-in for the Acme Insurance token service: RFC 8414 metadata, a JWKS, and a token endpoint that checks
 * the client secret, the redirect URI and the PKCE verifier as the real one does. Tests decide who signs in
 * with {@link #issueCode}, and can sign any token they like with {@link #sign}.
 */
public final class FakeTokenService implements QuarkusTestResourceLifecycleManager {

    public static final String CLIENT_ID = "insure-sample";
    public static final String CLIENT_SECRET = "test-only-sample-secret-0123456789abcdef";
    public static final String REDIRECT_URI = "http://localhost:8086/callback";
    public static final String AUDIENCE = "acmeinsurance";
    /** The token service's endpoints, which the app learns from its metadata. */
    public static final String AUTHORIZE_PATH = "/oauth2/authorize";
    public static final String TOKEN_PATH = "/oauth2/token";
    public static final String JWKS_PATH = "/oauth2/jwks";
    /** A tenant of Entra ID on the same server: only its discovery document. */
    public static final String ENTRA_PATH = "/tenant";
    public static final String ENTRA_LOGOUT_PATH = ENTRA_PATH + "/oauth2/v2.0/logout";
    private static final String INVALID_CLIENT = "invalid_client";
    private static final String INVALID_GRANT = "invalid_grant";
    private static final String UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type";

    private static HttpServer server;
    private static String issuer;
    private static RsaJsonWebKey key;
    private static final Map<String, Grant> CODES = new ConcurrentHashMap<>();
    private static final Map<String, JwtClaims> REFRESH = new ConcurrentHashMap<>();
    private static final AtomicInteger REFRESHES = new AtomicInteger();
    private static final ObjectMapper JSON = new ObjectMapper();
    /** Lifetime of the access tokens the token endpoint issues; tests shorten it to force a refresh. */
    private static volatile int accessSeconds = 900;
    /** When set, the token endpoint refuses refresh tokens (as for a locked member). */
    private static volatile boolean refuseRefresh;
    /** The traceparent header of the last token request (the app sends its request's trace ID on). */
    private static final AtomicReference<String> LAST_TRACEPARENT = new AtomicReference<>();

    private record Grant(String challenge, JwtClaims claims) {
    }

    @Override
    public Map<String, String> start() {
        try {
            key = RsaJwkGenerator.generateJwk(2048);
            key.setKeyId("test-key-1");
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            issuer = "http://127.0.0.1:" + server.getAddress().getPort();
            server.createContext(WELL_KNOWN_METADATA, this::metadata);
            server.createContext(ENTRA_PATH + OIDC_DISCOVERY, this::discovery);
            server.createContext(JWKS_PATH, this::jwks);
            server.createContext(TOKEN_PATH, this::token);
            server.start();
        } catch (final IOException | JoseException e) {
            throw new IllegalStateException(e);
        }
        return Map.of(CONFIG_PREFIX + ".auth.server-url", issuer, CONFIG_PREFIX + ".auth.audience", AUDIENCE,
                CONFIG_PREFIX + ".entra.authority", issuer + ENTRA_PATH);
    }

    @Override
    public void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    public static String issuer() {
        return issuer;
    }

    /** As if the member had signed in on the login page for the given PKCE challenge: the code to redirect with. */
    public static String issueCode(final String codeChallenge, final JwtClaims claims) {
        final String code = Pkce.random(16);
        CODES.put(code, new Grant(codeChallenge, claims));
        return code;
    }

    /** Claims as the token service issues them for a user of this type, valid for 15 minutes. */
    public static JwtClaims claims(final String uid, final String userType, final List<String> policies) {
        final JwtClaims c = new JwtClaims();
        c.setIssuer(issuer);
        c.setAudience(AUDIENCE);
        c.setSubject("uuid-" + uid);
        c.setIssuedAtToNow();
        c.setExpirationTimeMinutesInTheFuture(15);
        c.setGeneratedJwtId();
        c.setClaim(CLAIM_CLIENT_ID, CLIENT_ID);
        c.setClaim(CLAIM_PREFERRED_USERNAME, uid);
        c.setClaim(CLAIM_NAME, uid + " (test)");
        c.setClaim(CLAIM_USER_TYPE, userType);
        if (policies != null) {
            c.setStringListClaim(CLAIM_POLICIES, policies);
        }
        return c;
    }

    /** Adds the contact claims the token service gives members: phone_number and an OIDC address. */
    public static JwtClaims withContact(final JwtClaims c) {
        c.setClaim(CLAIM_PHONE_NUMBER, "+1 614 555 0100");
        c.setClaim(CLAIM_ADDRESS, Map.of(
                ADDRESS_FORMATTED, "12 Elm Street\nApt 4B\nColumbus, OH 43215-1234",
                ADDRESS_STREET, "12 Elm Street\nApt 4B",
                ADDRESS_LOCALITY, "Columbus", ADDRESS_REGION, "OH", ADDRESS_POSTAL_CODE, "43215-1234"));
        return c;
    }

    /** Signs claims with the published key (or another key, to test a forged token). */
    public static String sign(final JwtClaims claims, final String type, final RsaJsonWebKey with) {
        try {
            final JsonWebSignature jws = new JsonWebSignature();
            jws.setPayload(claims.toJson());
            jws.setKey(with.getPrivateKey());
            jws.setKeyIdHeaderValue(with.getKeyId());
            jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
            jws.setHeader(HeaderParameterNames.TYPE, type);
            return jws.getCompactSerialization();
        } catch (final JoseException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sign(final JwtClaims claims) {
        return sign(claims, TOKEN_TYPE_ACCESS);
    }

    /** Signs with the published key but the given typ header. */
    public static String sign(final JwtClaims claims, final String type) {
        return sign(claims, type, key);
    }

    public static void accessSeconds(final int seconds) {
        accessSeconds = seconds;
    }

    public static void refuseRefresh(final boolean refuse) {
        refuseRefresh = refuse;
    }

    public static String lastTraceparent() {
        return LAST_TRACEPARENT.get();
    }

    public static int refreshes() {
        return REFRESHES.get();
    }

    private void metadata(final HttpExchange x) throws IOException {
        send(x, 200, json(Map.of(META_ISSUER, issuer, META_AUTHORIZATION_ENDPOINT, issuer + AUTHORIZE_PATH,
                META_TOKEN_ENDPOINT, issuer + TOKEN_PATH, META_JWKS_URI, issuer + JWKS_PATH)));
    }

    private void discovery(final HttpExchange x) throws IOException {
        send(x, 200, json(Map.of(META_ISSUER, issuer + ENTRA_PATH + "/v2.0",
                META_END_SESSION_ENDPOINT, issuer + ENTRA_LOGOUT_PATH)));
    }

    private void jwks(final HttpExchange x) throws IOException {
        send(x, 200, new JsonWebKeySet(key).toJson());
    }

    private void token(final HttpExchange x) throws IOException {
        LAST_TRACEPARENT.set(x.getRequestHeaders().getFirst(HEADER_TRACEPARENT));
        final String expected = SCHEME_BASIC + " " + Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        if (!expected.equals(x.getRequestHeaders().getFirst(HttpHeaders.AUTHORIZATION))) {
            send(x, 401, json(Map.of(JSON_ERROR, INVALID_CLIENT)));
            return;
        }
        final Map<String, String> form = form(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        final JwtClaims claims;
        if (GRANT_TYPE_AUTHORIZATION_CODE.equals(form.get(PARAM_GRANT_TYPE))) {
            final Grant g = CODES.remove(form.getOrDefault(PARAM_CODE, ""));
            if (g == null || !REDIRECT_URI.equals(form.get(PARAM_REDIRECT_URI))
                    || !g.challenge().equals(Pkce.challenge(form.getOrDefault(PARAM_CODE_VERIFIER, "")))) {
                send(x, 400, json(Map.of(JSON_ERROR, INVALID_GRANT)));
                return;
            }
            claims = g.claims();
        } else if (GRANT_TYPE_REFRESH_TOKEN.equals(form.get(PARAM_GRANT_TYPE))) {
            final JwtClaims c = REFRESH.remove(form.getOrDefault(PARAM_REFRESH_TOKEN, ""));
            if (c == null || refuseRefresh) {
                send(x, 400, json(Map.of(JSON_ERROR, INVALID_GRANT)));
                return;
            }
            REFRESHES.incrementAndGet();
            claims = c;
        } else {
            send(x, 400, json(Map.of(JSON_ERROR, UNSUPPORTED_GRANT_TYPE)));
            return;
        }
        claims.setExpirationTimeMinutesInTheFuture(accessSeconds / 60f);
        final String refresh = Pkce.random(24);
        REFRESH.put(refresh, claims);
        send(x, 200, json(Map.of(JSON_ACCESS_TOKEN, sign(claims), JSON_TOKEN_TYPE, SCHEME_BEARER,
                JSON_EXPIRES_IN, accessSeconds, JSON_REFRESH_TOKEN, refresh)));
    }

    private static String json(final Map<String, ?> body) {
        try {
            return JSON.writeValueAsString(body);
        } catch (final JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, String> form(final String body) {
        final Map<String, String> m = new HashMap<>();
        for (final String pair : body.split("&")) {
            final int eq = pair.indexOf('=');
            if (eq > 0) {
                m.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return m;
    }

    private static void send(final HttpExchange x, final int status, final String body) throws IOException {
        final byte[] b = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON);
        x.sendResponseHeaders(status, b.length);
        try (OutputStream out = x.getResponseBody()) {
            out.write(b);
        }
    }
}
