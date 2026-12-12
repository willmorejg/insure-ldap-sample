package com.acmeinsurance.sample.web;

import static com.acmeinsurance.sample.Constants.CLAIM_AUTH_TIME;
import static com.acmeinsurance.sample.Constants.CLAIM_EXPIRES;
import static com.acmeinsurance.sample.Constants.CLAIM_ISSUED_AT;
import static com.acmeinsurance.sample.Constants.CLAIM_NOT_BEFORE;
import static com.acmeinsurance.sample.Constants.COOKIE_SESSION;
import static com.acmeinsurance.sample.Constants.PARAM_CODE;
import static com.acmeinsurance.sample.Constants.PARAM_ERROR;
import static com.acmeinsurance.sample.Constants.PARAM_ERROR_DESCRIPTION;
import static com.acmeinsurance.sample.Constants.PARAM_STATE;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_LOGIN;
import static com.acmeinsurance.sample.Constants.PATH_LOGOUT;
import static com.acmeinsurance.sample.Constants.PATH_MANAGE;
import static com.acmeinsurance.sample.Constants.PATH_PARAM_NUMBER;
import static com.acmeinsurance.sample.Constants.PATH_POLICIES;
import static com.acmeinsurance.sample.Constants.PATH_POLICY;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;
import static com.acmeinsurance.sample.Constants.PATH_TOKEN;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.acmeinsurance.sample.SampleConfig;
import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.auth.OAuthException;
import com.acmeinsurance.sample.policy.PolicyService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.quarkus.qute.TemplateInstance;
import jakarta.ws.rs.CookieParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;

/** The member portal's pages. Every page past the home page needs a signed-in member. */
@Path(PATH_ROOT)
@Produces(MediaType.TEXT_HTML)
public final class Pages {

    private static final URI HOME_PAGE = URI.create(PATH_ROOT);
    private static final URI POLICIES_PAGE = URI.create(PATH_ROOT + PATH_POLICIES);
    private static final URI MANAGE_PAGE = URI.create(PATH_ROOT + PATH_MANAGE);
    /** NumericDate claims (seconds since 1970), shown with a readable time too. */
    private static final Set<String> TIME_CLAIMS =
            Set.of(CLAIM_ISSUED_AT, CLAIM_NOT_BEFORE, CLAIM_EXPIRES, CLAIM_AUTH_TIME);
    private static final String HTTPS = "https:";
    private static final String NOT_COMPLETED = "Sign-in was not completed";
    private static final DateTimeFormatter UTC =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss 'UTC'", Locale.ROOT).withZone(ZoneOffset.UTC);

    private final SignIn signIn;
    private final WebSessions sessions;
    private final PolicyService policies;
    private final SampleConfig cfg;
    private final ObjectMapper json;

    public Pages(final SignIn signIn, final WebSessions sessions, final PolicyService policies,
                 final SampleConfig cfg, final ObjectMapper json) {
        this.signIn = signIn;
        this.sessions = sessions;
        this.policies = policies;
        this.cfg = cfg;
        this.json = json;
    }

    @GET
    public Response home(@CookieParam(COOKIE_SESSION) final String sid) {
        if (member(sid).isPresent()) {
            return Response.seeOther(POLICIES_PAGE).build();
        }
        return Response.ok(Templates.home(cfg.signInService())).build();
    }

    /** Starts the sign-in: a session for this browser, then off to the token service's login page. */
    @GET
    @Path(PATH_LOGIN)
    public Response login(@CookieParam(COOKIE_SESSION) final String sid) {
        final WebSession session = sessions.find(sid).orElseGet(sessions::create);
        try {
            return Response.seeOther(signIn.start(session)).cookie(cookie(session.id())).build();
        } catch (final OAuthException e) {
            return problem(Response.Status.SERVICE_UNAVAILABLE, null, "The token service is not available",
                    e.getMessage(), false);
        }
    }

    /**
     * Where the token service sends the browser back, with a code (or an error) and the state. With none of them,
     * Entra has finished signing the member out.
     */
    @GET
    @Path(PATH_CALLBACK)
    public Response callback(@CookieParam(COOKIE_SESSION) final String sid, @QueryParam(PARAM_CODE) final String code,
                             @QueryParam(PARAM_STATE) final String state, @QueryParam(PARAM_ERROR) final String error,
                             @QueryParam(PARAM_ERROR_DESCRIPTION) final String description) {
        if (code == null && state == null && error == null) {
            return Response.seeOther(HOME_PAGE).build();
        }
        final Optional<WebSession> session = sessions.find(sid);
        if (error != null) {
            session.ifPresent(s -> s.pending(null));
            return problem(Response.Status.BAD_REQUEST, null, NOT_COMPLETED,
                    "The token service answered " + error + (description == null ? "." : ": " + description), true);
        }
        if (session.isEmpty()) {
            return problem(Response.Status.BAD_REQUEST, null, NOT_COMPLETED,
                    "This browser has no sign-in in progress here (cookies blocked, or the app restarted).", true);
        }
        try {
            signIn.finish(session.get(), code, state);
            return Response.seeOther(POLICIES_PAGE).build();
        } catch (final SignIn.SignInException e) {
            return problem(Response.Status.BAD_REQUEST, null, NOT_COMPLETED, e.getMessage(), true);
        }
    }

    @GET
    @Path(PATH_POLICIES)
    public Response list(@CookieParam(COOKIE_SESSION) final String sid) {
        final Optional<Member> m = member(sid);
        if (m.isEmpty()) {
            return Response.seeOther(HOME_PAGE).build();
        }
        if (!m.get().holdsPolicies()) {
            // A tester who holds no policies (an internal user) has only the maintenance pages.
            return policies.canMaintain(m.get()) ? Response.seeOther(MANAGE_PAGE).build() : notAPolicyholder(m.get());
        }
        return Response.ok(Templates.policies(m.get(), policies.heldBy(m.get()))).build();
    }

    @GET
    @Path(PATH_POLICY)
    public Response one(@CookieParam(COOKIE_SESSION) final String sid,
                        @PathParam(PATH_PARAM_NUMBER) final String number) {
        final Optional<Member> m = member(sid);
        if (m.isEmpty()) {
            return Response.seeOther(HOME_PAGE).build();
        }
        final PolicyService.Lookup found = policies.lookup(m.get(), number);
        if (found.policy().isPresent()) {
            return Response.ok(Templates.policy(m.get(), found.policy().get())).build();
        }
        return switch (found.refusal()) {
            case NOT_A_POLICYHOLDER -> notAPolicyholder(m.get());
            case NOT_HELD -> problem(Response.Status.FORBIDDEN, m.get(), "Not one of your policies",
                    "Policy " + number + " is not in the policies claim of your access token, so this app will not "
                            + "show it.", false);
            case UNKNOWN -> problem(Response.Status.NOT_FOUND, m.get(), "No details on file",
                    "Your token lists policy " + number + ", but this sample has no details for it.", false);
        };
    }

    /** What the access token says, claim by claim: the point of the demo. */
    @GET
    @Path(PATH_TOKEN)
    public Response token(@CookieParam(COOKIE_SESSION) final String sid) {
        final Optional<WebSession> session = sessions.find(sid);
        final Optional<Member> m = session.flatMap(signIn::member);
        if (m.isEmpty()) {
            return Response.seeOther(HOME_PAGE).build();
        }
        final String jwt = session.get().signedIn().tokens().accessToken();
        final long left = Math.max(0, Duration.between(Instant.now(), m.get().expiresAt()).toSeconds());
        return Response.ok(Templates.token(m.get(), header(jwt), claims(m.get()), left)).build();
    }

    /**
     * Forgets the tokens here. The token service keeps no sign-in session of its own, so that is all it takes; Entra
     * does, so the browser goes there next.
     */
    @POST
    @Path(PATH_LOGOUT)
    public Response logout(@CookieParam(COOKIE_SESSION) final String sid) {
        sessions.remove(sid);
        return Response.seeOther(signIn.signOutUrl().orElse(HOME_PAGE)).cookie(expired()).build();
    }

    private Optional<Member> member(final String sid) {
        return sessions.find(sid).flatMap(signIn::member);
    }

    private Response notAPolicyholder(final Member m) {
        return problem(Response.Status.FORBIDDEN, m, "This app is for policyholders",
                "You are signed in as " + m.username() + " (" + m.userType() + "). Your access token has no "
                        + "policies claim: the token service adds one only for members and other users.", false);
    }

    private static Response problem(final Response.Status status, final Member m, final String title,
                                    final String message, final boolean signInAgain) {
        final TemplateInstance page = Templates.problem(m, title, message, signInAgain);
        return Response.status(status).entity(page).build();
    }

    private String header(final String jwt) {
        final String encoded = jwt.substring(0, jwt.indexOf('.'));
        return pretty(new String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8));
    }

    private List<Templates.Claim> claims(final Member m) {
        final List<Templates.Claim> out = new ArrayList<>();
        for (final Map.Entry<String, Object> c : m.claims().entrySet()) {
            out.add(new Templates.Claim(c.getKey(), value(c.getKey(), c.getValue()), ClaimNotes.about(c.getKey())));
        }
        return out;
    }

    private String value(final String name, final Object v) {
        if (TIME_CLAIMS.contains(name) && v instanceof final Number n) {
            return n + " (" + UTC.format(Instant.ofEpochSecond(n.longValue())) + ")";
        }
        if (v instanceof final String s) {
            return s;
        }
        try {
            return json.writeValueAsString(v);
        } catch (final JsonProcessingException _) {
            return String.valueOf(v);
        }
    }

    private String pretty(final String raw) {
        try {
            return json.writerWithDefaultPrettyPrinter().writeValueAsString(json.readTree(raw));
        } catch (final JsonProcessingException _) {
            return raw;
        }
    }

    private NewCookie cookie(final String id) {
        return base(id).build();
    }

    private NewCookie expired() {
        return base("").maxAge(0).build();
    }

    /** HttpOnly (no script can read it), SameSite=Lax (not sent on cross-site posts), Secure over https. */
    private NewCookie.Builder base(final String value) {
        return new NewCookie.Builder(COOKIE_SESSION).value(value).path(PATH_ROOT).httpOnly(true)
                .sameSite(NewCookie.SameSite.LAX).secure(cfg.publicUrl().startsWith(HTTPS));
    }
}
