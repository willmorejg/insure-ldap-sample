package com.acmeinsurance.sample.auth;

/** An access token that failed verification: bad signature, wrong issuer, audience or type, or expired. */
public final class InvalidTokenException extends Exception {

    private static final long serialVersionUID = 1L;

    public InvalidTokenException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
