package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.COOKIE_SESSION;
import static com.acmeinsurance.sample.Constants.HEADER_REFERRER_POLICY;
import static com.acmeinsurance.sample.Constants.NO_REFERRER;
import static com.acmeinsurance.sample.Constants.PARAM_CLIENT_ID;
import static com.acmeinsurance.sample.Constants.PARAM_CODE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_CHALLENGE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_CHALLENGE_METHOD;
import static com.acmeinsurance.sample.Constants.PARAM_ERROR;
import static com.acmeinsurance.sample.Constants.PARAM_REDIRECT_URI;
import static com.acmeinsurance.sample.Constants.PARAM_RESPONSE_TYPE;
import static com.acmeinsurance.sample.Constants.PARAM_STATE;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_LOGIN;
import static com.acmeinsurance.sample.Constants.PATH_LOGOUT;
import static com.acmeinsurance.sample.Constants.PATH_POLICIES;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;
import static com.acmeinsurance.sample.Constants.PATH_TOKEN;
import static com.acmeinsurance.sample.Constants.PKCE_METHOD_S256;
import static com.acmeinsurance.sample.Constants.RESPONSE_TYPE_CODE;
import static com.acmeinsurance.sample.Constants.TOKEN_TYPE_ACCESS;
import static com.acmeinsurance.sample.Constants.USER_TYPE_AGENT;
import static com.acmeinsurance.sample.Constants.USER_TYPE_MEMBER;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.jose4j.jwt.JwtClaims;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import jakarta.ws.rs.core.HttpHeaders;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;

@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
class SignInFlowTest {

    private static final String PAGE_POLICIES = PATH_ROOT + PATH_POLICIES;
    private static final List<String> DANA = List.of("HO-2026-000101", "PA-2026-000102");

    /** The browser's view of /login: where it is sent, and its session cookie. */
    private record Started(String cookie, Map<String, String> query, URI location) {
    }

    @AfterEach
    void reset() {
        FakeTokenService.accessSeconds(900);
        FakeTokenService.refuseRefresh(false);
    }

    @Test
    void loginSendsTheBrowserToTheTokenServiceWithStateAndPkce() {
        final Started s = start();
        assertEquals(FakeTokenService.issuer() + FakeTokenService.AUTHORIZE_PATH,
                s.location().getScheme() + "://" + s.location().getAuthority() + s.location().getPath());
        assertEquals(RESPONSE_TYPE_CODE, s.query().get(PARAM_RESPONSE_TYPE));
        assertEquals(FakeTokenService.CLIENT_ID, s.query().get(PARAM_CLIENT_ID));
        assertEquals(FakeTokenService.REDIRECT_URI, s.query().get(PARAM_REDIRECT_URI));
        assertEquals(PKCE_METHOD_S256, s.query().get(PARAM_CODE_CHALLENGE_METHOD));
        assertEquals(43, s.query().get(PARAM_CODE_CHALLENGE).length());
        assertTrue(s.query().get(PARAM_STATE).length() >= 16);
    }

    @Test
    void aMemberSeesTheirOwnPoliciesAndNoOneElses() {
        final String cookie = signIn(FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(200)
                .body(containsString("HO-2026-000101"), containsString("PA-2026-000102"),
                        not(containsString("PA-2026-000201")), containsString("demo.member1 (test)"));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES + "/PA-2026-000102").then().statusCode(200)
                .body(containsString("Personal auto"), containsString("Collision"));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES + "/pa-2026-000102").then().statusCode(200);
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES + "/PA-2026-000201").then().statusCode(403)
                .body(containsString("Not one of your policies"), not(containsString("Riley")));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES + "/NO-SUCH-1").then().statusCode(403);
        given().cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_TOKEN).then().statusCode(200)
                .body(containsString(TOKEN_TYPE_ACCESS), containsString("test-key-1"),
                        containsString("HO-2026-000101"));
    }

    @Test
    void theMembersContactDetailsComeFromTheToken() {
        final String cookie = signIn(FakeTokenService.withContact(
                FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA)));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(200)
                .body(containsString("My contact details"),
                        containsString("<address>12 Elm Street<br>Apt 4B<br>Columbus, OH 43215-1234</address>"),
                        containsString("+1 614 555 0100"));
        given().cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_TOKEN).then().statusCode(200)
                .body(containsString("street_address"), containsString("Mailing address (OpenID Connect"));
    }

    @Test
    void withoutContactClaimsThePageSaysSo() {
        final String cookie =
                signIn(FakeTokenService.claims("demo.member2", USER_TYPE_MEMBER, List.of("PA-2026-000201")));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(200)
                .body(containsString("None on file."), not(containsString("<address>")));
    }

    @Test
    void aHeldPolicyWithoutDetailsIsListedButNotShown() {
        final String cookie = signIn(FakeTokenService.claims("m1", USER_TYPE_MEMBER, List.of("ZZ-1", "FM-0045678")));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(200)
                .body(containsString("FM-0045678"), containsString("ZZ-1"), containsString("no details"));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES + "/ZZ-1").then().statusCode(404);
    }

    @Test
    void anAgentHasNoPoliciesClaimAndIsTurnedAway() {
        final String cookie = signIn(FakeTokenService.claims("sample.agent", USER_TYPE_AGENT, null));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(403)
                .body(containsString("This app is for policyholders"), containsString("(agent)"));
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES + "/HO-2026-000101").then().statusCode(403);
    }

    @Test
    void theCallbackNeedsTheStateThisBrowserWasGiven() {
        final Started s = start();
        final String code = FakeTokenService.issueCode(s.query().get(PARAM_CODE_CHALLENGE),
                FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA));
        callback(s.cookie(), code, "forged-state").then().statusCode(400)
                .body(containsString("not started here"));
        // The pending sign-in is used up by any answer, so the real state no longer works either.
        callback(s.cookie(), code, s.query().get(PARAM_STATE)).then().statusCode(400);
        // Without the session cookie there is nothing to match.
        given().redirects().follow(false).queryParam(PARAM_CODE, code)
                .queryParam(PARAM_STATE, s.query().get(PARAM_STATE))
                .get(PATH_ROOT + PATH_CALLBACK).then().statusCode(400);
    }

    @Test
    void aCodeIssuedForAnotherChallengeIsRefusedByTheTokenService() {
        final Started s = start();
        final String code = FakeTokenService.issueCode("some-other-challenge",
                FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA));
        callback(s.cookie(), code, s.query().get(PARAM_STATE)).then().statusCode(400)
                .body(containsString("refused the sign-in"), containsString("invalid_grant"));
    }

    @Test
    void anErrorFromTheTokenServiceIsShown() {
        final Started s = start();
        given().redirects().follow(false).cookie(COOKIE_SESSION, s.cookie()).queryParam(PARAM_ERROR, "access_denied")
                .queryParam(PARAM_STATE, s.query().get(PARAM_STATE)).get(PATH_ROOT + PATH_CALLBACK)
                .then().statusCode(400).body(containsString("access_denied"));
    }

    @Test
    void pagesNeedASignIn() {
        given().redirects().follow(false).get(PAGE_POLICIES).then().statusCode(303)
                .header(HttpHeaders.LOCATION, endsWith(PATH_ROOT));
        given().redirects().follow(false).get(PATH_ROOT + PATH_TOKEN).then().statusCode(303);
        given().get("/").then().statusCode(200).body(containsString("Sign in with Acme Insurance"))
                .header("Content-Security-Policy", containsString("default-src 'none'"))
                .header(HEADER_REFERRER_POLICY, NO_REFERRER);
    }

    @Test
    void signingOutForgetsTheSession() {
        final String cookie = signIn(FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA));
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).post(PATH_ROOT + PATH_LOGOUT).then()
                .statusCode(303);
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(303);
    }

    @Test
    void anAccessTokenAboutToExpireIsRefreshedAndARefusedRefreshEndsTheSession() {
        FakeTokenService.accessSeconds(30); // inside the minute before expiry: every page refreshes
        final String cookie = signIn(FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA));
        final int before = FakeTokenService.refreshes();
        given().cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(200)
                .body(containsString("HO-2026-000101"));
        assertEquals(before + 1, FakeTokenService.refreshes());

        FakeTokenService.refuseRefresh(true); // as for a member locked since signing in
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).get(PAGE_POLICIES).then().statusCode(303);
    }

    private static Started start() {
        final Response r = given().redirects().follow(false).get(PATH_ROOT + PATH_LOGIN);
        assertEquals(303, r.statusCode());
        final String cookie = r.getCookie(COOKIE_SESSION);
        assertNotNull(cookie);
        final URI location = URI.create(r.header(HttpHeaders.LOCATION));
        return new Started(cookie, query(location.getRawQuery()), location);
    }

    private static String signIn(final JwtClaims claims) {
        final Started s = start();
        final String code = FakeTokenService.issueCode(s.query().get(PARAM_CODE_CHALLENGE), claims);
        callback(s.cookie(), code, s.query().get(PARAM_STATE)).then().statusCode(303)
                .header(HttpHeaders.LOCATION, endsWith(PAGE_POLICIES));
        return s.cookie();
    }

    private static Response callback(final String cookie, final String code, final String state) {
        return given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).queryParam(PARAM_CODE, code)
                .queryParam(PARAM_STATE, state).get(PATH_ROOT + PATH_CALLBACK);
    }

    private static Map<String, String> query(final String raw) {
        final Map<String, String> m = new HashMap<>();
        for (final String pair : raw.split("&")) {
            final int eq = pair.indexOf('=');
            m.put(pair.substring(0, eq), URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return m;
    }
}
