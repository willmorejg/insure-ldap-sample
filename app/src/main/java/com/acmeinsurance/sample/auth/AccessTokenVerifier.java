package com.acmeinsurance.sample.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwk.HttpsJwks;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.MalformedClaimException;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumer;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.keys.resolvers.HttpsJwksVerificationKeyResolver;

import static com.acmeinsurance.sample.Constants.ADDRESS_FORMATTED;
import static com.acmeinsurance.sample.Constants.ADDRESS_LOCALITY;
import static com.acmeinsurance.sample.Constants.ADDRESS_POSTAL_CODE;
import static com.acmeinsurance.sample.Constants.ADDRESS_REGION;
import static com.acmeinsurance.sample.Constants.ADDRESS_STREET;
import static com.acmeinsurance.sample.Constants.CLAIM_ADDRESS;
import static com.acmeinsurance.sample.Constants.CLAIM_ADDRESS_LINE2;
import static com.acmeinsurance.sample.Constants.CLAIM_EMAIL;
import static com.acmeinsurance.sample.Constants.CLAIM_FEATURES;
import static com.acmeinsurance.sample.Constants.CLAIM_NAME;
import static com.acmeinsurance.sample.Constants.CLAIM_PHONE_NUMBER;
import static com.acmeinsurance.sample.Constants.CLAIM_POLICIES;
import static com.acmeinsurance.sample.Constants.CLAIM_PREFERRED_USERNAME;
import static com.acmeinsurance.sample.Constants.CLAIM_ROLES;
import static com.acmeinsurance.sample.Constants.CLAIM_UID;
import static com.acmeinsurance.sample.Constants.CLAIM_USER_TYPE;
import static com.acmeinsurance.sample.Constants.TOKEN_TYPE_ACCESS;
import static com.acmeinsurance.sample.Constants.TOKEN_TYPE_JWT;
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

    private static final int CLOCK_SKEW_SECONDS = 30;
    private static final String API_URI_PREFIX = "api://";

    private final AuthorizationServer server;
    private final SampleConfig cfg;
    private final AtomicReference<JwtConsumer> consumer = new AtomicReference<>();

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
        JwtConsumer c = consumer.get();
        if (c == null) {
            final AuthorizationServer.Metadata md = server.metadata();
            c = new JwtConsumerBuilder()
                    .setVerificationKeyResolver(new HttpsJwksVerificationKeyResolver(new HttpsJwks(md.jwksUri())))
                    .setJwsAlgorithmConstraints(AlgorithmConstraints.ConstraintType.PERMIT,
                            AlgorithmIdentifiers.RSA_USING_SHA256)
                    .setExpectedType(true, cfg.entraSignIn() ? TOKEN_TYPE_JWT : TOKEN_TYPE_ACCESS)
                    .setExpectedIssuer(md.issuer())
                    .setExpectedAudience(cfg.audience(), API_URI_PREFIX + cfg.audience())
                    .setRequireExpirationTime()
                    .setRequireSubject()
                    .setAllowedClockSkewInSeconds(CLOCK_SKEW_SECONDS)
                    .build();
            consumer.set(c);
        }
        return c;
    }

    /**
     * Who signed in, from either kind of token: the token service's (preferred_username, features, address object)
     * or Entra's (uid, roles, flat address claims from the claims-mapping policy; policies may be one string).
     */
    static Member member(final JwtClaims c) throws MalformedClaimException {
        final String username = c.getStringClaimValue(c.hasClaim(CLAIM_UID) ? CLAIM_UID : CLAIM_PREFERRED_USERNAME);
        return new Member(c.getSubject(), username,
                c.getStringClaimValue(CLAIM_NAME), c.getStringClaimValue(CLAIM_EMAIL),
                c.getStringClaimValue(CLAIM_USER_TYPE), strings(c, CLAIM_POLICIES).orElse(null),
                features(c).orElse(null),
                c.getStringClaimValue(CLAIM_PHONE_NUMBER), address(c),
                Instant.ofEpochSecond(c.getExpirationTime().getValue()),
                Collections.unmodifiableMap(new LinkedHashMap<>(c.getClaimsMap())));
    }

    /** A claim holding a list of strings or a single string; empty when the token has no such claim. */
    private static Optional<List<String>> strings(final JwtClaims c, final String name)
            throws MalformedClaimException {
        if (!c.hasClaim(name)) {
            return Optional.empty();
        }
        if (c.getClaimValue(name) instanceof final String one) {
            return Optional.of(one.isBlank() ? List.of() : List.of(one));
        }
        return Optional.of(List.copyOf(c.getStringListClaimValue(name)));
    }

    /**
     * The features: the token service's features claim (an object of feature names, each with a list of permission
     * names), or Entra's roles claim. Empty when the token has neither.
     */
    private static Optional<Map<String, List<String>>> features(final JwtClaims c) throws MalformedClaimException {
        if (!c.hasClaim(CLAIM_FEATURES)) {
            return strings(c, CLAIM_ROLES).map(AccessTokenVerifier::fromRoles);
        }
        if (!(c.getClaimValue(CLAIM_FEATURES) instanceof final Map<?, ?> f)) {
            throw new MalformedClaimException("The features claim is not an object.");
        }
        final Map<String, List<String>> out = new LinkedHashMap<>();
        for (final Map.Entry<?, ?> e : f.entrySet()) {
            if (!(e.getKey() instanceof final String name) || !(e.getValue() instanceof final List<?> perms)
                    || !perms.stream().allMatch(String.class::isInstance)) {
                throw new MalformedClaimException("The features claim is not feature names with permission lists.");
            }
            out.put(name, perms.stream().map(String.class::cast).toList());
        }
        return Optional.of(Collections.unmodifiableMap(out));
    }

    /** Entra's roles, each feature.permission or the feature alone, as features with their permissions. */
    private static Map<String, List<String>> fromRoles(final List<String> roles) {
        final Map<String, List<String>> out = new LinkedHashMap<>();
        for (final String r : roles) {
            final int dot = r.indexOf('.');
            final List<String> perms = out.computeIfAbsent(dot < 0 ? r : r.substring(0, dot),
                    k -> new ArrayList<>());
            if (dot >= 0) {
                perms.add(r.substring(dot + 1));
            }
        }
        out.replaceAll((k, v) -> List.copyOf(v));
        return Collections.unmodifiableMap(out);
    }

    /**
     * The address claim: a JSON object of strings, each member optional. Entra's tokens carry the parts as separate
     * claims instead (street_address, address_line2, locality, region, postal_code).
     */
    private static Member.Address address(final JwtClaims c) throws MalformedClaimException {
        if (!(c.getClaimValue(CLAIM_ADDRESS) instanceof final Map<?, ?> a)) {
            if (c.hasClaim(CLAIM_ADDRESS)) {
                throw new MalformedClaimException("The address claim is not an object.");
            }
            return flatAddress(c);
        }
        return new Member.Address(lines(a.get(ADDRESS_STREET)), text(a.get(ADDRESS_LOCALITY)),
                text(a.get(ADDRESS_REGION)), text(a.get(ADDRESS_POSTAL_CODE)), lines(a.get(ADDRESS_FORMATTED)));
    }

    private static Member.Address flatAddress(final JwtClaims c) {
        final List<String> street = new ArrayList<>();
        lines(c.getClaimValue(ADDRESS_STREET)).forEach(street::add);
        lines(c.getClaimValue(CLAIM_ADDRESS_LINE2)).forEach(street::add);
        final String city = text(c.getClaimValue(ADDRESS_LOCALITY));
        final String region = text(c.getClaimValue(ADDRESS_REGION));
        final String zip = text(c.getClaimValue(ADDRESS_POSTAL_CODE));
        if (street.isEmpty() && city == null && region == null && zip == null) {
            return null;
        }
        final List<String> formatted = new java.util.ArrayList<>(street);
        final String last = String.join(" ", Stream.of(city == null ? null : city + ",", region, zip)
                .filter(Objects::nonNull).toList()).replaceAll(",$", "");
        if (!last.isBlank()) {
            formatted.add(last);
        }
        return new Member.Address(List.copyOf(street), city, region, zip, List.copyOf(formatted));
    }

    private static List<String> lines(final Object v) {
        final String s = text(v);
        return s == null ? List.of() : s.lines().filter(l -> !l.isBlank()).toList();
    }

    private static String text(final Object v) {
        return v instanceof final String s && !s.isBlank() ? s : null;
    }
}
