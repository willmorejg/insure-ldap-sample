package com.acmeinsurance.sample.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Proof Key for Code Exchange (RFC 7636). The app keeps the verifier and sends only its SHA-256 hash (the
 * challenge) to the authorization endpoint. Redeeming the code needs the verifier, so a code stolen from the
 * redirect is useless without it. The token service accepts only S256.
 */
public final class Pkce {

    public static final String METHOD = "S256";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private Pkce() {
    }

    /** 32 random bytes, base64url: 43 characters, within the 43 to 128 the RFC allows. */
    public static String newVerifier() {
        return random(32);
    }

    /** BASE64URL(SHA-256(ASCII(verifier))). */
    public static String challenge(final String verifier) {
        try {
            final byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return BASE64URL.encodeToString(hash);
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** A random URL-safe string, for state values and session IDs too. */
    public static String random(final int bytes) {
        final byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return BASE64URL.encodeToString(b);
    }
}
