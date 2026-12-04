package com.acmeinsurance.sample;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import com.acmeinsurance.sample.auth.Pkce;

class PkceTest {

    @Test
    void matchesTheExampleInRfc7636AppendixB() {
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                Pkce.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    @Test
    void verifiersAreLongEnoughAndUrlSafe() {
        final String v = Pkce.newVerifier();
        assertEquals(43, v.length());
        assertTrue(v.matches("[A-Za-z0-9_-]+"));
        assertNotEquals(v, Pkce.newVerifier());
    }
}
