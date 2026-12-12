package com.acmeinsurance.sample.auth;

import static com.acmeinsurance.sample.Constants.ADDRESS_LOCALITY;
import static com.acmeinsurance.sample.Constants.ADDRESS_POSTAL_CODE;
import static com.acmeinsurance.sample.Constants.ADDRESS_REGION;
import static com.acmeinsurance.sample.Constants.ADDRESS_STREET;
import static com.acmeinsurance.sample.Constants.CLAIM_ADDRESS_LINE2;
import static com.acmeinsurance.sample.Constants.CLAIM_NAME;
import static com.acmeinsurance.sample.Constants.CLAIM_PHONE_NUMBER;
import static com.acmeinsurance.sample.Constants.CLAIM_POLICIES;
import static com.acmeinsurance.sample.Constants.CLAIM_PREFERRED_USERNAME;
import static com.acmeinsurance.sample.Constants.CLAIM_ROLES;
import static com.acmeinsurance.sample.Constants.CLAIM_UID;
import static com.acmeinsurance.sample.Constants.CLAIM_USER_TYPE;
import static com.acmeinsurance.sample.Constants.FEATURE_TESTER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.MalformedClaimException;
import org.junit.jupiter.api.Test;

/** The member as Entra's access tokens describe them: claims from the acme-insurance-claims mapping policy. */
class EntraClaimsTest {

    private static JwtClaims entra() {
        final JwtClaims c = new JwtClaims();
        c.setSubject("entra-object-id");
        c.setExpirationTimeMinutesInTheFuture(60);
        c.setClaim(CLAIM_PREFERRED_USERNAME, "jordan.lee@example.com");
        c.setClaim(CLAIM_UID, "m300101");
        c.setClaim(CLAIM_NAME, "Jordan Lee");
        c.setClaim(CLAIM_USER_TYPE, "member");
        c.setClaim(CLAIM_PHONE_NUMBER, "+1 937 555 0144");
        c.setClaim(ADDRESS_STREET, "88 Oak Avenue");
        c.setClaim(CLAIM_ADDRESS_LINE2, "Apt 2");
        c.setClaim(ADDRESS_LOCALITY, "Dayton");
        c.setClaim(ADDRESS_REGION, "OH");
        c.setClaim(ADDRESS_POSTAL_CODE, "45402");
        return c;
    }

    @Test
    void readsTheUidPoliciesAndAFlatAddress() throws MalformedClaimException {
        final JwtClaims c = entra();
        c.setStringListClaim(CLAIM_POLICIES, "HO-2026-000311", "PA-2026-000312");
        final Member m = AccessTokenVerifier.member(c);
        assertEquals("m300101", m.username());
        assertTrue(m.holds("ho-2026-000311"));
        assertEquals(List.of("88 Oak Avenue", "Apt 2"), m.address().lines());
        assertEquals(List.of("88 Oak Avenue", "Apt 2", "Dayton, OH 45402"), m.address().formatted());
        assertEquals("+1 937 555 0144", m.phone());
        assertFalse(m.hasFeature(FEATURE_TESTER));
    }

    @Test
    void aSinglePolicyMayComeAsAStringAndRolesAreFeatures() throws MalformedClaimException {
        final JwtClaims c = entra();
        c.setClaim(CLAIM_POLICIES, "HO-2026-000311");
        c.setStringListClaim(CLAIM_ROLES, FEATURE_TESTER, "quoting.read-quotes", "quoting.write-quotes");
        final Member m = AccessTokenVerifier.member(c);
        assertEquals(List.of("HO-2026-000311"), m.policies());
        assertTrue(m.hasFeature(FEATURE_TESTER));
        assertEquals(Map.of(FEATURE_TESTER, List.of(), "quoting", List.of("read-quotes", "write-quotes")),
                m.features());
    }

    @Test
    void withoutPoliciesOrAddressClaimsThereIsNeither() throws MalformedClaimException {
        final JwtClaims c = new JwtClaims();
        c.setSubject("s");
        c.setExpirationTimeMinutesInTheFuture(5);
        c.setClaim(CLAIM_PREFERRED_USERNAME, "staff@example.com");
        final Member m = AccessTokenVerifier.member(c);
        assertEquals("staff@example.com", m.username());
        assertNull(m.policies());
        assertNull(m.address());
        assertNull(m.features());
    }
}
