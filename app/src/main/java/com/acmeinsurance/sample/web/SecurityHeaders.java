package com.acmeinsurance.sample.web;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.ext.Provider;

/** Headers for every page and API answer. */
@Provider
public final class SecurityHeaders implements ContainerResponseFilter {

    /** Only this app's own stylesheet; no script at all, and never framed. */
    private static final String CSP = "default-src 'none'; style-src 'self'; img-src 'self'; "
            + "form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    @Override
    public void filter(final ContainerRequestContext req, final ContainerResponseContext res) {
        final MultivaluedMap<String, Object> h = res.getHeaders();
        h.putSingle("Content-Security-Policy", CSP);
        h.putSingle("X-Content-Type-Options", "nosniff");
        // The callback URL carries the code: never send it on in a Referer.
        h.putSingle("Referrer-Policy", "no-referrer");
        // Policies and claims are personal: no caching anywhere.
        h.putSingle("Cache-Control", "no-store");
    }
}
