package com.acmeinsurance.sample.web;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import org.jboss.logging.Logger;

import com.acmeinsurance.sample.auth.AccessTokenVerifier;
import com.acmeinsurance.sample.auth.AuthorizationServer;
import com.acmeinsurance.sample.auth.InvalidTokenException;
import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.auth.OAuthException;
import com.acmeinsurance.sample.auth.Pkce;
import com.acmeinsurance.sample.auth.Tokens;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * The authorization code flow with PKCE, from this app's side:
 * <ol>
 * <li>{@link #start}: remember a random state and PKCE verifier in the session, and send the browser to the
 * token service's login page with the state and the verifier's hash.</li>
 * <li>The member signs in there. This app never sees the password.</li>
 * <li>{@link #finish}: the browser comes back to /callback with a code and the state. Check the state, redeem
 * the code with the verifier and the client secret, and verify the access token.</li>
 * <li>{@link #member}: on each page, use the token, refreshing it shortly before it expires.</li>
 * </ol>
 */
@ApplicationScoped
public class SignIn {

    /** Refresh this long before the access token expires, so a page never uses one that is about to lapse. */
    private static final Duration REFRESH_EARLY = Duration.ofSeconds(60);
    /** The token service forgets a login page after 10 minutes; so does this app. */
    private static final Duration PENDING_LIMIT = Duration.ofMinutes(10);
    private static final Logger LOG = Logger.getLogger(SignIn.class);

    private final AuthorizationServer server;
    private final AccessTokenVerifier verifier;

    public SignIn(final AuthorizationServer server, final AccessTokenVerifier verifier) {
        this.server = server;
        this.verifier = verifier;
    }

    URI start(final WebSession session) throws OAuthException {
        final String state = Pkce.random(16);
        final String codeVerifier = Pkce.newVerifier();
        session.pending(new WebSession.PendingSignIn(state, codeVerifier, Instant.now()));
        return server.authorizationUrl(state, Pkce.challenge(codeVerifier));
    }

    /** Completes the sign-in; the message of a {@link SignInException} is fit to show the member. */
    Member finish(final WebSession session, final String code, final String state) throws SignInException {
        final WebSession.PendingSignIn pending = session.pending();
        session.pending(null); // one use, whatever happens next
        if (pending == null || state == null || !sameText(pending.state(), state)
                || pending.started().isBefore(Instant.now().minus(PENDING_LIMIT))) {
            // Not the sign-in this browser started: a forged or replayed redirect, or an old tab.
            throw new SignInException("This sign-in was not started here, or took too long. Please sign in again.");
        }
        if (code == null || code.isBlank()) {
            throw new SignInException("The token service sent no code. Please sign in again.");
        }
        try {
            final Tokens tokens = server.redeem(code, pending.codeVerifier());
            final Member member = verifier.verify(tokens.accessToken());
            session.signedIn(new WebSession.SignedIn(tokens, member));
            LOG.infof("%s signed in (%s)", member.username(), member.userType());
            return member;
        } catch (final OAuthException e) {
            throw new SignInException("The token service refused the sign-in"
                    + (e.error() == null ? "" : " (" + e.error() + ")") + ": " + e.getMessage(), e);
        } catch (final InvalidTokenException e) {
            throw new SignInException("The access token did not verify: " + e.getMessage(), e);
        }
    }

    /**
     * The signed-in member, with an access token valid for at least another minute; empty when not signed in,
     * or when a refresh was refused (locked, deactivated, password changed or reset): sign in again then.
     */
    Optional<Member> member(final WebSession session) {
        final WebSession.SignedIn current = session.signedIn();
        if (current == null) {
            return Optional.empty();
        }
        if (Instant.now().plus(REFRESH_EARLY).isBefore(current.tokens().expiresAt())) {
            return Optional.of(current.member());
        }
        if (current.tokens().refreshToken() == null) {
            session.signedIn(null);
            return Optional.empty();
        }
        try {
            final Tokens tokens = server.refresh(current.tokens().refreshToken());
            final Member member = verifier.verify(tokens.accessToken());
            session.signedIn(new WebSession.SignedIn(tokens, member));
            return Optional.of(member);
        } catch (final OAuthException | InvalidTokenException e) {
            LOG.infof("%s must sign in again: %s", current.member().username(), e.getMessage());
            session.signedIn(null);
            return Optional.empty();
        }
    }

    /** Where the browser goes after signing out here: Entra's sign-out page, or empty when there is nothing to end. */
    Optional<URI> signOutUrl() {
        try {
            return server.signOutUrl();
        } catch (final OAuthException e) {
            LOG.warnf("signed out here, but not of Entra: %s", e.getMessage());
            return Optional.empty();
        }
    }

    /** Constant-time comparison, so response timing does not reveal how much of a guessed state matched. */
    private static boolean sameText(final String a, final String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    /** A sign-in that could not be completed. */
    static final class SignInException extends Exception {

        private static final long serialVersionUID = 1L;

        SignInException(final String message) {
            super(message);
        }

        SignInException(final String message, final Throwable cause) {
            super(message, cause);
        }
    }
}
