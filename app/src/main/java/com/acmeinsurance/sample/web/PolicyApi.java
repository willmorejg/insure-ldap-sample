package com.acmeinsurance.sample.web;

import static com.acmeinsurance.sample.Constants.ERROR_INSUFFICIENT_SCOPE;
import static com.acmeinsurance.sample.Constants.ERROR_INVALID_REQUEST;
import static com.acmeinsurance.sample.Constants.ERROR_INVALID_TOKEN;
import static com.acmeinsurance.sample.Constants.ERROR_NOT_FOUND;
import static com.acmeinsurance.sample.Constants.JSON_ERROR;
import static com.acmeinsurance.sample.Constants.JSON_ERROR_DESCRIPTION;
import static com.acmeinsurance.sample.Constants.JSON_MEMBER;
import static com.acmeinsurance.sample.Constants.JSON_POLICIES;
import static com.acmeinsurance.sample.Constants.JSON_WITHOUT_DETAILS;
import static com.acmeinsurance.sample.Constants.PATH_API_POLICIES;
import static com.acmeinsurance.sample.Constants.PATH_PARAM_NUMBER;
import static com.acmeinsurance.sample.Constants.REALM;
import static com.acmeinsurance.sample.Constants.SCHEME_BEARER;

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
@Path(PATH_API_POLICIES)
@Produces(MediaType.APPLICATION_JSON)
public final class PolicyApi {

    private static final String BEARER = SCHEME_BEARER + " ";
    /** The WWW-Authenticate challenge (RFC 6750, section 3), before any error attributes. */
    private static final String CHALLENGE = SCHEME_BEARER + " realm=\"" + REALM + "\"";
    private static final String NO_POLICIES = "The token has no policies claim.";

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
                return insufficientScope(NO_POLICIES);
            }
            final PolicyService.Held held = policies.heldBy(m);
            final Map<String, Object> body = new LinkedHashMap<>();
            body.put(JSON_MEMBER, m.username());
            body.put(JSON_POLICIES, held.policies());
            body.put(JSON_WITHOUT_DETAILS, held.withoutDetails());
            return Response.ok(body).build();
        } catch (final Unauthorized e) {
            return e.response();
        }
    }

    @GET
    @Path("{" + PATH_PARAM_NUMBER + "}")
    public Response one(@HeaderParam(HttpHeaders.AUTHORIZATION) final String authorization,
                        @PathParam(PATH_PARAM_NUMBER) final String number) {
        try {
            final PolicyService.Lookup found = policies.lookup(authenticate(authorization), number);
            if (found.policy().isPresent()) {
                final Policy p = found.policy().get();
                return Response.ok(p).build();
            }
            return switch (found.refusal()) {
                case NOT_A_POLICYHOLDER -> insufficientScope(NO_POLICIES);
                case NOT_HELD -> insufficientScope("Policy " + number + " is not in the token's policies claim.");
                case UNKNOWN -> Response.status(Response.Status.NOT_FOUND)
                        .entity(error(ERROR_NOT_FOUND, "No details for policy " + number + ".")).build();
            };
        } catch (final Unauthorized e) {
            return e.response();
        }
    }

    private Member authenticate(final String authorization) throws Unauthorized {
        if (authorization == null || !authorization.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            // No credentials at all: RFC 6750 section 3.1 says to send no error code.
            throw new Unauthorized(CHALLENGE, error(ERROR_INVALID_REQUEST, "An access token is required."));
        }
        try {
            return verifier.verify(authorization.substring(BEARER.length()).trim());
        } catch (final InvalidTokenException _) {
            final String description = "The access token is not valid.";
            throw new Unauthorized(challenge(ERROR_INVALID_TOKEN) + ", " + JSON_ERROR_DESCRIPTION + "=\"" + description
                    + "\"", error(ERROR_INVALID_TOKEN, description));
        }
    }

    private static Response insufficientScope(final String description) {
        return Response.status(Response.Status.FORBIDDEN)
                .header(HttpHeaders.WWW_AUTHENTICATE, challenge(ERROR_INSUFFICIENT_SCOPE))
                .entity(error(ERROR_INSUFFICIENT_SCOPE, description)).build();
    }

    /** The challenge with an error code: Bearer realm="insure-sample", error="invalid_token". */
    private static String challenge(final String error) {
        return CHALLENGE + ", " + JSON_ERROR + "=\"" + error + "\"";
    }

    private static Map<String, String> error(final String code, final String description) {
        return Map.of(JSON_ERROR, code, JSON_ERROR_DESCRIPTION, description);
    }

    /** A 401 with its WWW-Authenticate challenge. */
    private static final class Unauthorized extends Exception {

        private static final long serialVersionUID = 1L;
        private final transient Response response;

        Unauthorized(final String challenge, final Map<String, String> body) {
            super(body.get(JSON_ERROR), null, false, false);
            this.response = Response.status(Response.Status.UNAUTHORIZED)
                    .header(HttpHeaders.WWW_AUTHENTICATE, challenge).entity(body).build();
        }

        Response response() {
            return response;
        }
    }
}
