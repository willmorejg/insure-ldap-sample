package com.acmeinsurance.sample.web;

import static com.acmeinsurance.sample.Constants.HEADER_CONTENT_TYPE_OPTIONS;
import static com.acmeinsurance.sample.Constants.HEADER_CSP;
import static com.acmeinsurance.sample.Constants.HEADER_REFERRER_POLICY;
import static com.acmeinsurance.sample.Constants.NOSNIFF;
import static com.acmeinsurance.sample.Constants.NO_REFERRER;
import static com.acmeinsurance.sample.Constants.NO_STORE;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.HttpHeaders;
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
        h.putSingle(HEADER_CSP, CSP);
        h.putSingle(HEADER_CONTENT_TYPE_OPTIONS, NOSNIFF);
        // The callback URL carries the code: never send it on in a Referer.
        h.putSingle(HEADER_REFERRER_POLICY, NO_REFERRER);
        // Policies and claims are personal: no caching anywhere.
        h.putSingle(HttpHeaders.CACHE_CONTROL, NO_STORE);
    }
}
