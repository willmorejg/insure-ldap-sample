package com.acmeinsurance.sample.auth;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;

import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwk.HttpsJwks;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.MalformedClaimException;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumer;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.keys.resolvers.HttpsJwksVerificationKeyResolver;

import com.acmeinsurance.sample.SampleConfig;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * Checks an access token before the app believes anything in it. A JWT is only base64: anyone can make one,
 * so every check below matters.
 * <ul>
 * <li>signature: RS256 only, by a key the token service publishes at its jwks_uri (found by the token's kid;
 * an unknown kid makes the resolver re-read the keys, so a key rotation needs no restart). Never "none", never
 * HMAC with the public key as secret.</li>
 * <li>typ at+jwt (RFC 9068): an access token, not a refresh token signed by the same key.</li>
 * <li>iss: the token service; aud: Acme Insurance's APIs; exp: not expired (30 s clock skew).</li>
 * </ul>
 */
@ApplicationScoped
public class AccessTokenVerifier {

    static final String ACCESS_TOKEN_TYPE = "at+jwt";
    private static final int CLOCK_SKEW_SECONDS = 30;

    private final AuthorizationServer server;
    private final SampleConfig cfg;
    private volatile JwtConsumer consumer;

    public AccessTokenVerifier(final AuthorizationServer server, final SampleConfig cfg) {
        this.server = server;
        this.cfg = cfg;
    }

    public Member verify(final String token) throws InvalidTokenException {
        try {
            return member(consumer().processToClaims(token));
        } catch (final InvalidJwtException | MalformedClaimException e) {
            throw new InvalidTokenException(e.getMessage(), e);
        } catch (final OAuthException e) {
            throw new InvalidTokenException("The token service's keys could not be read: " + e.getMessage(), e);
        }
    }

    private JwtConsumer consumer() throws OAuthException {
        JwtConsumer c = consumer;
        if (c == null) {
            final AuthorizationServer.Metadata md = server.metadata();
            c = new JwtConsumerBuilder()
                    .setVerificationKeyResolver(new HttpsJwksVerificationKeyResolver(new HttpsJwks(md.jwksUri())))
                    .setJwsAlgorithmConstraints(AlgorithmConstraints.ConstraintType.PERMIT,
                            AlgorithmIdentifiers.RSA_USING_SHA256)
                    .setExpectedType(true, ACCESS_TOKEN_TYPE)
                    .setExpectedIssuer(md.issuer())
                    .setExpectedAudience(cfg.auth().audience())
                    .setRequireExpirationTime()
                    .setRequireSubject()
                    .setAllowedClockSkewInSeconds(CLOCK_SKEW_SECONDS)
                    .build();
            consumer = c;
        }
        return c;
    }

    private static Member member(final JwtClaims c) throws MalformedClaimException {
        final List<String> policies = c.hasClaim("policies") ? c.getStringListClaimValue("policies") : null;
        return new Member(c.getSubject(), c.getStringClaimValue("preferred_username"),
                c.getStringClaimValue("name"), c.getStringClaimValue("email"), c.getStringClaimValue("user_type"),
                policies == null ? null : List.copyOf(policies),
                Instant.ofEpochSecond(c.getExpirationTime().getValue()),
                Collections.unmodifiableMap(new LinkedHashMap<>(c.getClaimsMap())));
    }
}
