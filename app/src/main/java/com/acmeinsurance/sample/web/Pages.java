package com.acmeinsurance.sample.web;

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
@Path("/")
@Produces(MediaType.TEXT_HTML)
public final class Pages {

    static final String COOKIE = "insure_sample";
    private static final URI HOME = URI.create("/");
    private static final URI POLICIES = URI.create("/policies");
    /** NumericDate claims (seconds since 1970), shown with a readable time too. */
    private static final Set<String> TIME_CLAIMS = Set.of("iat", "nbf", "exp", "auth_time");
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
    public Response home(@CookieParam(COOKIE) final String sid) {
        if (member(sid).isPresent()) {
            return Response.seeOther(POLICIES).build();
        }
        return Response.ok(Templates.home(cfg.auth().serverUrl())).build();
    }

    /** Starts the sign-in: a session for this browser, then off to the token service's login page. */
    @GET
    @Path("login")
    public Response login(@CookieParam(COOKIE) final String sid) {
        final WebSession session = sessions.find(sid).orElseGet(sessions::create);
        try {
            return Response.seeOther(signIn.start(session)).cookie(cookie(session.id())).build();
        } catch (final OAuthException e) {
            return problem(Response.Status.SERVICE_UNAVAILABLE, null, "The token service is not available",
                    e.getMessage(), false);
        }
    }

    /** Where the token service sends the browser back, with a code (or an error) and the state. */
    @GET
    @Path("callback")
    public Response callback(@CookieParam(COOKIE) final String sid, @QueryParam("code") final String code,
                             @QueryParam("state") final String state, @QueryParam("error") final String error,
                             @QueryParam("error_description") final String description) {
        final Optional<WebSession> session = sessions.find(sid);
        if (error != null) {
            session.ifPresent(s -> s.pending(null));
            return problem(Response.Status.BAD_REQUEST, null, "Sign-in was not completed",
                    "The token service answered " + error + (description == null ? "." : ": " + description), true);
        }
        if (session.isEmpty()) {
            return problem(Response.Status.BAD_REQUEST, null, "Sign-in was not completed",
                    "This browser has no sign-in in progress here (cookies blocked, or the app restarted).", true);
        }
        try {
            signIn.finish(session.get(), code, state);
            return Response.seeOther(POLICIES).build();
        } catch (final SignIn.SignInException e) {
            return problem(Response.Status.BAD_REQUEST, null, "Sign-in was not completed", e.getMessage(), true);
        }
    }

    @GET
    @Path("policies")
    public Response list(@CookieParam(COOKIE) final String sid) {
        final Optional<Member> m = member(sid);
        if (m.isEmpty()) {
            return Response.seeOther(HOME).build();
        }
        if (!m.get().holdsPolicies()) {
            return notAPolicyholder(m.get());
        }
        return Response.ok(Templates.policies(m.get(), policies.heldBy(m.get()))).build();
    }

    @GET
    @Path("policies/{number}")
    public Response one(@CookieParam(COOKIE) final String sid, @PathParam("number") final String number) {
        final Optional<Member> m = member(sid);
        if (m.isEmpty()) {
            return Response.seeOther(HOME).build();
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
    @Path("token")
    public Response token(@CookieParam(COOKIE) final String sid) {
        final Optional<WebSession> session = sessions.find(sid);
        final Optional<Member> m = session.flatMap(signIn::member);
        if (m.isEmpty()) {
            return Response.seeOther(HOME).build();
        }
        final String jwt = session.get().signedIn().tokens().accessToken();
        final long left = Math.max(0, Duration.between(Instant.now(), m.get().expiresAt()).toSeconds());
        return Response.ok(Templates.token(m.get(), header(jwt), claims(m.get()), left)).build();
    }

    /** Forgets the tokens here. The token service keeps no sign-in session of its own, so that is all it takes. */
    @POST
    @Path("logout")
    public Response logout(@CookieParam(COOKIE) final String sid) {
        sessions.remove(sid);
        return Response.seeOther(HOME).cookie(expired()).build();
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
        } catch (final JsonProcessingException e) {
            return String.valueOf(v);
        }
    }

    private String pretty(final String raw) {
        try {
            return json.writerWithDefaultPrettyPrinter().writeValueAsString(json.readTree(raw));
        } catch (final JsonProcessingException e) {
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
        return new NewCookie.Builder(COOKIE).value(value).path("/").httpOnly(true)
                .sameSite(NewCookie.SameSite.LAX).secure(cfg.publicUrl().startsWith("https:"));
    }
}
