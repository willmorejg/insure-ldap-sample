package com.acmeinsurance.sample.auth;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Who signed in, read from a verified access token. Nothing here comes from the app's own records: the token
 * service put it in the token, and the signature shows it has not been changed since.
 *
 * @param subject   sub: the directory entry's entryUUID, stable across renames
 * @param username  preferred_username (uid)
 * @param userType  user_type: member, agent, internal or other
 * @param policies  the policies claim; null when the token has none (agents and internal users)
 * @param features  the features claim, feature name to its permissions; null when the token has none (members)
 * @param phone     phone_number; null when the token has none
 * @param address   the address claim (OpenID Connect); null when the token has none
 * @param expiresAt exp
 * @param claims    every claim, for the token page
 */
public record Member(String subject, String username, String name, String email, String userType,
                     List<String> policies, Map<String, List<String>> features, String phone, Address address,
                     Instant expiresAt, Map<String, Object> claims) {

    /**
     * The mailing address, as the token service sends it (OpenID Connect Core, section 5.1.2): street_address
     * holds line 1 and line 2 separated by a newline; formatted is the whole address, ready to print.
     */
    public record Address(List<String> lines, String locality, String region, String postalCode,
                          List<String> formatted) {
    }

    /**
     * Authorization, part 1: the token service puts a policies claim only in tokens of user types that hold
     * policies (member and other). Without it, this app has nothing to show.
     */
    public boolean holdsPolicies() {
        return policies != null;
    }

    /**
     * A feature from the directory (acmeFeatureDN), held whole or through one of its permissions. Members never
     * have one: the token service adds the features claim only for agents, internal and other users.
     */
    public boolean hasFeature(final String feature) {
        return features != null && features.containsKey(feature);
    }

    /** Authorization, part 2: one policy, by its number. */
    public boolean holds(final String policyNumber) {
        return policies != null && policies.stream().anyMatch(p -> p.equalsIgnoreCase(policyNumber));
    }
}
