package com.acmeinsurance.sample.web;

import java.time.Instant;

import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.auth.Tokens;

/**
 * One browser's session, held in memory on the server. The browser has only its random ID, in an HttpOnly
 * cookie, so script on a page can never read a token (the backend-for-frontend pattern).
 */
final class WebSession {

    /** A sign-in in progress: what the callback must match (state) and prove (the PKCE verifier). */
    record PendingSignIn(String state, String codeVerifier, Instant started) {
    }

    /** A completed sign-in: the tokens and who they say signed in. */
    record SignedIn(Tokens tokens, Member member) {
    }

    private final String id;
    private volatile PendingSignIn pending;
    private volatile SignedIn signedIn;
    private volatile Instant lastSeen = Instant.now();

    WebSession(final String id) {
        this.id = id;
    }

    String id() {
        return id;
    }

    PendingSignIn pending() {
        return pending;
    }

    void pending(final PendingSignIn p) {
        pending = p;
    }

    SignedIn signedIn() {
        return signedIn;
    }

    void signedIn(final SignedIn s) {
        signedIn = s;
    }

    Instant lastSeen() {
        return lastSeen;
    }

    void touch() {
        lastSeen = Instant.now();
    }
}
