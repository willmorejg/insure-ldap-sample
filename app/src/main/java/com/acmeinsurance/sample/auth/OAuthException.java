package com.acmeinsurance.sample.auth;

/** The token service refused a request, or could not be reached. error is the OAuth error code, if any. */
public final class OAuthException extends Exception {

    private static final long serialVersionUID = 1L;
    private final String error;

    public OAuthException(final String error, final String message) {
        super(message);
        this.error = error;
    }

    public OAuthException(final String message, final Throwable cause) {
        super(message, cause);
        this.error = null;
    }

    public String error() {
        return error;
    }
}
