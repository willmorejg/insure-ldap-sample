package com.acmeinsurance.sample.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.auth.Pkce;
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
    /** Sent with every form that changes policies, and checked: a second guard beside SameSite=Lax. */
    private final String csrf = Pkce.random(32);
    private final AtomicReference<PendingSignIn> pending = new AtomicReference<>();
    private final AtomicReference<SignedIn> signedIn = new AtomicReference<>();
    private volatile Instant lastSeen = Instant.now();

    WebSession(final String id) {
        this.id = id;
    }

    String id() {
        return id;
    }

    String csrf() {
        return csrf;
    }

    /** True when a form carried this session's CSRF token (compared in constant time). */
    boolean csrfMatches(final String sent) {
        return sent != null && MessageDigest.isEqual(csrf.getBytes(StandardCharsets.US_ASCII),
                sent.getBytes(StandardCharsets.US_ASCII));
    }

    PendingSignIn pending() {
        return pending.get();
    }

    void pending(final PendingSignIn p) {
        pending.set(p);
    }

    SignedIn signedIn() {
        return signedIn.get();
    }

    void signedIn(final SignedIn s) {
        signedIn.set(s);
    }

    Instant lastSeen() {
        return lastSeen;
    }

    void touch() {
        lastSeen = Instant.now();
    }
}
