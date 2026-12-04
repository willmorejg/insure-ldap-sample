package com.acmeinsurance.sample.auth;

import java.time.Instant;

/**
 * What the token endpoint returned. The app keeps these on the server; the browser only ever holds a session
 * cookie.
 *
 * @param accessToken  the JWT to verify and read claims from (15 minutes)
 * @param refreshToken for a new access token without signing in again; null when none was issued
 * @param expiresAt    when the access token expires, from expires_in
 */
public record Tokens(String accessToken, String refreshToken, Instant expiresAt) {

    @Override
    public String toString() {
        return "Tokens[expiresAt=" + expiresAt + "]"; // never log a token
    }
}
