package com.acmeinsurance.sample.web;

import java.util.LinkedHashMap;
import java.util.Map;

import com.acmeinsurance.sample.auth.AccessTokenVerifier;
import com.acmeinsurance.sample.auth.InvalidTokenException;
import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.policy.Policy;
import com.acmeinsurance.sample.policy.PolicyService;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

/**
 * The same policies as a resource server would serve them: stateless, no session, an access token on every
 * request (RFC 6750). Any client of the token service with a member's token can call it, for example
 * <pre>curl -H "Authorization: Bearer $TOKEN" http://localhost:8086/api/policies</pre>
 * 401 when the token is missing or does not verify, 403 when it verifies but does not grant the policy.
 */
@Path("/api/policies")
@Produces(MediaType.APPLICATION_JSON)
public final class PolicyApi {

    private static final String BEARER = "Bearer ";
    private static final String REALM = "Bearer realm=\"insure-sample\"";

    private final AccessTokenVerifier verifier;
    private final PolicyService policies;

    public PolicyApi(final AccessTokenVerifier verifier, final PolicyService policies) {
        this.verifier = verifier;
        this.policies = policies;
    }

    @GET
    public Response list(@HeaderParam(HttpHeaders.AUTHORIZATION) final String authorization) {
        try {
            final Member m = authenticate(authorization);
            if (!m.holdsPolicies()) {
                return insufficientScope("The token has no policies claim.");
            }
            final PolicyService.Held held = policies.heldBy(m);
            final Map<String, Object> body = new LinkedHashMap<>();
            body.put("member", m.username());
            body.put("policies", held.policies());
            body.put("withoutDetails", held.withoutDetails());
            return Response.ok(body).build();
        } catch (final Unauthorized e) {
            return e.response();
        }
    }

    @GET
    @Path("{number}")
    public Response one(@HeaderParam(HttpHeaders.AUTHORIZATION) final String authorization,
                        @PathParam("number") final String number) {
        try {
            final PolicyService.Lookup found = policies.lookup(authenticate(authorization), number);
            if (found.policy().isPresent()) {
                final Policy p = found.policy().get();
                return Response.ok(p).build();
            }
            return switch (found.refusal()) {
                case NOT_A_POLICYHOLDER -> insufficientScope("The token has no policies claim.");
                case NOT_HELD -> insufficientScope("Policy " + number + " is not in the token's policies claim.");
                case UNKNOWN -> Response.status(Response.Status.NOT_FOUND)
                        .entity(error("not_found", "No details for policy " + number + ".")).build();
            };
        } catch (final Unauthorized e) {
            return e.response();
        }
    }

    private Member authenticate(final String authorization) throws Unauthorized {
        if (authorization == null || !authorization.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            // No credentials at all: RFC 6750 section 3.1 says to send no error code.
            throw new Unauthorized(REALM, error("invalid_request", "An access token is required."));
        }
        try {
            return verifier.verify(authorization.substring(BEARER.length()).trim());
        } catch (final InvalidTokenException e) {
            final String description = "The access token is not valid.";
            throw new Unauthorized(REALM + ", error=\"invalid_token\", error_description=\"" + description + "\"",
                    error("invalid_token", description));
        }
    }

    private static Response insufficientScope(final String description) {
        return Response.status(Response.Status.FORBIDDEN)
                .header(HttpHeaders.WWW_AUTHENTICATE, REALM + ", error=\"insufficient_scope\"")
                .entity(error("insufficient_scope", description)).build();
    }

    private static Map<String, String> error(final String code, final String description) {
        return Map.of("error", code, "error_description", description);
    }

    /** A 401 with its WWW-Authenticate challenge. */
    private static final class Unauthorized extends Exception {

        private static final long serialVersionUID = 1L;
        private final transient Response response;

        Unauthorized(final String challenge, final Map<String, String> body) {
            super(body.get("error"), null, false, false);
            this.response = Response.status(Response.Status.UNAUTHORIZED)
                    .header(HttpHeaders.WWW_AUTHENTICATE, challenge).entity(body).build();
        }

        Response response() {
            return response;
        }
    }
}
