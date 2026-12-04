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
 * @param expiresAt exp
 * @param claims    every claim, for the token page
 */
public record Member(String subject, String username, String name, String email, String userType,
                     List<String> policies, Instant expiresAt, Map<String, Object> claims) {

    /**
     * Authorization, part 1: the token service puts a policies claim only in tokens of user types that hold
     * policies (member and other). Without it, this app has nothing to show.
     */
    public boolean holdsPolicies() {
        return policies != null;
    }

    /** Authorization, part 2: one policy, by its number. */
    public boolean holds(final String policyNumber) {
        return policies != null && policies.stream().anyMatch(p -> p.equalsIgnoreCase(policyNumber));
    }
}
