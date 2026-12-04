package com.acmeinsurance.sample;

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

import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwk.RsaJwkGenerator;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.lang.JoseException;

import com.acmeinsurance.sample.auth.Pkce;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;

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

    private static HttpServer server;
    private static String issuer;
    private static RsaJsonWebKey key;
    private static final Map<String, Grant> CODES = new ConcurrentHashMap<>();
    private static final Map<String, JwtClaims> REFRESH = new ConcurrentHashMap<>();
    private static final AtomicInteger REFRESHES = new AtomicInteger();
    /** Lifetime of the access tokens the token endpoint issues; tests shorten it to force a refresh. */
    private static volatile int accessSeconds = 900;
    /** When set, the token endpoint refuses refresh tokens (as for a locked member). */
    private static volatile boolean refuseRefresh;

    private record Grant(String challenge, JwtClaims claims) {
    }

    @Override
    public Map<String, String> start() {
        try {
            key = RsaJwkGenerator.generateJwk(2048);
            key.setKeyId("test-key-1");
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            issuer = "http://127.0.0.1:" + server.getAddress().getPort();
            server.createContext("/.well-known/oauth-authorization-server", this::metadata);
            server.createContext("/oauth2/jwks", this::jwks);
            server.createContext("/oauth2/token", this::token);
            server.start();
        } catch (final IOException | JoseException e) {
            throw new IllegalStateException(e);
        }
        return Map.of("sample.auth.server-url", issuer, "sample.auth.audience", AUDIENCE);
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
        c.setClaim("client_id", CLIENT_ID);
        c.setClaim("preferred_username", uid);
        c.setClaim("name", uid + " (test)");
        c.setClaim("user_type", userType);
        if (policies != null) {
            c.setStringListClaim("policies", policies);
        }
        return c;
    }

    /** Adds the contact claims the token service gives members: phone_number and an OIDC address. */
    public static JwtClaims withContact(final JwtClaims c) {
        c.setClaim("phone_number", "+1 614 555 0100");
        c.setClaim("address", Map.of(
                "formatted", "12 Elm Street\nApt 4B\nColumbus, OH 43215-1234",
                "street_address", "12 Elm Street\nApt 4B",
                "locality", "Columbus", "region", "OH", "postal_code", "43215-1234"));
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
            jws.setHeader("typ", type);
            return jws.getCompactSerialization();
        } catch (final JoseException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sign(final JwtClaims claims) {
        return sign(claims, "at+jwt");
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

    public static int refreshes() {
        return REFRESHES.get();
    }

    private void metadata(final HttpExchange x) throws IOException {
        send(x, 200, "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\"" + issuer + "/oauth2/authorize\","
                + "\"token_endpoint\":\"" + issuer + "/oauth2/token\",\"jwks_uri\":\"" + issuer + "/oauth2/jwks\"}");
    }

    private void jwks(final HttpExchange x) throws IOException {
        send(x, 200, new JsonWebKeySet(key).toJson());
    }

    private void token(final HttpExchange x) throws IOException {
        final String expected = "Basic " + Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        if (!expected.equals(x.getRequestHeaders().getFirst("Authorization"))) {
            send(x, 401, "{\"error\":\"invalid_client\"}");
            return;
        }
        final Map<String, String> form = form(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        final JwtClaims claims;
        if ("authorization_code".equals(form.get("grant_type"))) {
            final Grant g = CODES.remove(form.getOrDefault("code", ""));
            if (g == null || !REDIRECT_URI.equals(form.get("redirect_uri"))
                    || !g.challenge().equals(Pkce.challenge(form.getOrDefault("code_verifier", "")))) {
                send(x, 400, "{\"error\":\"invalid_grant\"}");
                return;
            }
            claims = g.claims();
        } else if ("refresh_token".equals(form.get("grant_type"))) {
            final JwtClaims c = REFRESH.remove(form.getOrDefault("refresh_token", ""));
            if (c == null || refuseRefresh) {
                send(x, 400, "{\"error\":\"invalid_grant\"}");
                return;
            }
            REFRESHES.incrementAndGet();
            claims = c;
        } else {
            send(x, 400, "{\"error\":\"unsupported_grant_type\"}");
            return;
        }
        claims.setExpirationTimeMinutesInTheFuture(accessSeconds / 60f);
        final String refresh = Pkce.random(24);
        REFRESH.put(refresh, claims);
        send(x, 200, "{\"access_token\":\"" + sign(claims) + "\",\"token_type\":\"Bearer\",\"expires_in\":"
                + accessSeconds + ",\"refresh_token\":\"" + refresh + "\"}");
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
        x.getResponseHeaders().set("Content-Type", "application/json");
        x.sendResponseHeaders(status, b.length);
        try (OutputStream out = x.getResponseBody()) {
            out.write(b);
        }
    }
}
