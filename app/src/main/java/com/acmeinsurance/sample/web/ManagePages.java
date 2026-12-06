package com.acmeinsurance.sample.web;

import static com.acmeinsurance.sample.Constants.COOKIE_SESSION;
import static com.acmeinsurance.sample.Constants.FEATURE_TESTER;
import static com.acmeinsurance.sample.Constants.FORM_CSRF;
import static com.acmeinsurance.sample.Constants.PATH_DELETE;
import static com.acmeinsurance.sample.Constants.PATH_MANAGE;
import static com.acmeinsurance.sample.Constants.PATH_NEW;
import static com.acmeinsurance.sample.Constants.PATH_PARAM_NUMBER;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

import org.jboss.resteasy.reactive.server.ServerExceptionMapper;

import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.policy.Policy;
import com.acmeinsurance.sample.policy.PolicyCatalog;
import com.acmeinsurance.sample.policy.PolicyService;

import jakarta.ws.rs.BeanParam;
import jakarta.ws.rs.CookieParam;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;

/**
 * Policy maintenance for testers: list, add, change and delete the policies in the database. Every request needs a
 * signed-in user whose access token has the tester feature (PolicyService decides), and every change a form with
 * the session's CSRF token. After a change the browser is sent back to the list (post, redirect, get).
 */
@Path(PATH_ROOT + PATH_MANAGE)
@Produces(MediaType.TEXT_HTML)
public final class ManagePages {

    private static final String LIST = PATH_ROOT + PATH_MANAGE;
    private static final String ONE = "{" + PATH_PARAM_NUMBER + "}";
    private static final String PARAM_DONE = "done";
    private static final String PARAM_NUMBER = "number";
    /** What the list page may say about the last change; anything else in the query is ignored. */
    private static final Pattern SAFE_NUMBER = Pattern.compile("[A-Za-z0-9-]{1,32}");
    private static final URI HOME_PAGE = URI.create(PATH_ROOT);

    /** The change just made, for the notice on the list page. */
    private enum Done {
        ADDED, CHANGED, DELETED;

        static Optional<Done> parse(final String s) {
            for (final Done d : values()) {
                if (d.name().equalsIgnoreCase(s)) {
                    return Optional.of(d);
                }
            }
            return Optional.empty();
        }

        String query() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /** A signed-in tester and their browser session. */
    private record Tester(WebSession session, Member member) {
    }

    private final SignIn signIn;
    private final WebSessions sessions;
    private final PolicyService policies;

    public ManagePages(final SignIn signIn, final WebSessions sessions, final PolicyService policies) {
        this.signIn = signIn;
        this.sessions = sessions;
        this.policies = policies;
    }

    @GET
    public Response list(@CookieParam(COOKIE_SESSION) final String sid, @QueryParam(PARAM_DONE) final String done,
                         @QueryParam(PARAM_NUMBER) final String number) throws PolicyService.NotATester {
        final Tester t = tester(sid);
        final String notice = number == null || !SAFE_NUMBER.matcher(number).matches() ? null
                : Done.parse(done).map(d -> "Policy " + number + " " + d.query() + ".").orElse(null);
        return Response.ok(Templates.manage(t.member(), policies.all(t.member()), notice)).build();
    }

    @GET
    @Path(PATH_NEW)
    public Response newForm(@CookieParam(COOKIE_SESSION) final String sid) {
        final Tester t = tester(sid);
        return form(Response.Status.OK, t, PolicyForm.blank(), List.of(), true);
    }

    @POST
    @Path(PATH_NEW)
    public Response create(@CookieParam(COOKIE_SESSION) final String sid, @BeanParam final PolicyForm form)
            throws PolicyService.NotATester {
        final Tester t = tester(sid);
        csrf(t, form.csrf());
        final PolicyForm.Checked checked = form.check(null);
        if (!checked.errors().isEmpty()) {
            return form(Response.Status.BAD_REQUEST, t, form, checked.errors(), true);
        }
        if (!policies.create(t.member(), checked.policy())) {
            return form(Response.Status.CONFLICT, t, form,
                    List.of("Policy number: " + checked.policy().number() + " is already on file."), true);
        }
        return backToList(Done.ADDED, checked.policy().number());
    }

    @GET
    @Path(ONE)
    public Response edit(@CookieParam(COOKIE_SESSION) final String sid,
                         @PathParam(PATH_PARAM_NUMBER) final String number) throws PolicyService.NotATester {
        final Tester t = tester(sid);
        final Policy p = existing(t, number);
        return form(Response.Status.OK, t, PolicyForm.of(p), List.of(), false);
    }

    @POST
    @Path(ONE)
    public Response update(@CookieParam(COOKIE_SESSION) final String sid,
                           @PathParam(PATH_PARAM_NUMBER) final String number, @BeanParam final PolicyForm form)
            throws PolicyService.NotATester {
        final Tester t = tester(sid);
        csrf(t, form.csrf());
        final Policy current = existing(t, number);
        form.number = current.number();
        final PolicyForm.Checked checked = form.check(current.number());
        if (!checked.errors().isEmpty()) {
            return form(Response.Status.BAD_REQUEST, t, form, checked.errors(), false);
        }
        if (!policies.update(t.member(), checked.policy())) {
            throw gone(t, number);
        }
        return backToList(Done.CHANGED, current.number());
    }

    @GET
    @Path(ONE + PATH_ROOT + PATH_DELETE)
    public Response confirmDelete(@CookieParam(COOKIE_SESSION) final String sid,
                                  @PathParam(PATH_PARAM_NUMBER) final String number) throws PolicyService.NotATester {
        final Tester t = tester(sid);
        final Policy p = existing(t, number);
        return Response.ok(Templates.policyDelete(t.member(), p, t.session().csrf())).build();
    }

    @POST
    @Path(ONE + PATH_ROOT + PATH_DELETE)
    public Response delete(@CookieParam(COOKIE_SESSION) final String sid,
                           @PathParam(PATH_PARAM_NUMBER) final String number, @FormParam(FORM_CSRF) final String csrf)
            throws PolicyService.NotATester {
        final Tester t = tester(sid);
        csrf(t, csrf);
        final Policy p = existing(t, number);
        if (!policies.delete(t.member(), p.number())) {
            throw gone(t, number);
        }
        return backToList(Done.DELETED, p.number());
    }

    /** The database failed: a page that says so, rather than a stack trace. */
    @ServerExceptionMapper
    public Response storeFailed(final PolicyCatalog.PolicyStoreException e) {
        return problem(Response.Status.INTERNAL_SERVER_ERROR, null, "The policies could not be read or saved",
                e.getMessage() + ". Try again; the server log has the details.");
    }

    /** Not a tester (or no longer one, after a refresh): a 403 page that says why. */
    @ServerExceptionMapper
    public Response notATester(final PolicyService.NotATester e) {
        return problem(Response.Status.FORBIDDEN, null, "For testers only", e.getMessage() + ".");
    }

    /**
     * The signed-in tester. Anyone else gets an answer instead: the home page when not signed in, 403 without the
     * tester feature.
     */
    private Tester tester(final String sid) {
        final Optional<WebSession> session = sessions.find(sid);
        final Optional<Member> m = session.flatMap(signIn::member);
        if (m.isEmpty()) {
            throw new WebApplicationException(Response.seeOther(HOME_PAGE).build());
        }
        if (!policies.canMaintain(m.get())) {
            throw new WebApplicationException(problem(Response.Status.FORBIDDEN, m.get(), "For testers only",
                    "You are signed in as " + m.get().username() + ". Adding, changing and deleting policies needs "
                            + "the " + FEATURE_TESTER + " feature in your access token's features claim "
                            + "(acmeFeatureDN on your directory entry). Once it is granted, sign out and in again."));
        }
        return new Tester(session.get(), m.get());
    }

    private static void csrf(final Tester t, final String sent) {
        if (!t.session().csrfMatches(sent)) {
            throw new WebApplicationException(problem(Response.Status.FORBIDDEN, t.member(), "The form has expired",
                    "This form was not sent from this browser's current session. Open the page again and resend it."));
        }
    }

    private Policy existing(final Tester t, final String number) throws PolicyService.NotATester {
        return policies.find(t.member(), number).orElseThrow(() -> gone(t, number));
    }

    private static WebApplicationException gone(final Tester t, final String number) {
        return new WebApplicationException(problem(Response.Status.NOT_FOUND, t.member(), "No such policy",
                "There is no policy " + number + " on file. It may have just been deleted."));
    }

    private static Response form(final Response.Status status, final Tester t, final PolicyForm form,
                                 final List<String> errors, final boolean creating) {
        return Response.status(status)
                .entity(Templates.policyForm(t.member(), form, errors, creating, t.session().csrf())).build();
    }

    private static Response backToList(final Done done, final String number) {
        return Response.seeOther(UriBuilder.fromPath(LIST).queryParam(PARAM_DONE, done.query())
                .queryParam(PARAM_NUMBER, number).build()).build();
    }

    private static Response problem(final Response.Status status, final Member m, final String title,
                                    final String message) {
        return Response.status(status).entity(Templates.problem(m, title, message, false)).build();
    }
}
