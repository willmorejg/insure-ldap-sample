package com.acmeinsurance.sample;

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

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;

@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
class SignInFlowTest {

    private static final String COOKIE = "insure_sample";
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
        assertEquals(FakeTokenService.issuer() + "/oauth2/authorize",
                s.location().getScheme() + "://" + s.location().getAuthority() + s.location().getPath());
        assertEquals("code", s.query().get("response_type"));
        assertEquals(FakeTokenService.CLIENT_ID, s.query().get("client_id"));
        assertEquals(FakeTokenService.REDIRECT_URI, s.query().get("redirect_uri"));
        assertEquals("S256", s.query().get("code_challenge_method"));
        assertEquals(43, s.query().get("code_challenge").length());
        assertTrue(s.query().get("state").length() >= 16);
    }

    @Test
    void aMemberSeesTheirOwnPoliciesAndNoOneElses() {
        final String cookie = signIn(FakeTokenService.claims("demo.member1", "member", DANA));
        given().cookie(COOKIE, cookie).get("/policies").then().statusCode(200)
                .body(containsString("HO-2026-000101"), containsString("PA-2026-000102"),
                        not(containsString("PA-2026-000201")), containsString("demo.member1 (test)"));
        given().cookie(COOKIE, cookie).get("/policies/PA-2026-000102").then().statusCode(200)
                .body(containsString("Personal auto"), containsString("Collision"));
        given().cookie(COOKIE, cookie).get("/policies/pa-2026-000102").then().statusCode(200);
        given().cookie(COOKIE, cookie).get("/policies/PA-2026-000201").then().statusCode(403)
                .body(containsString("Not one of your policies"), not(containsString("Riley")));
        given().cookie(COOKIE, cookie).get("/policies/NO-SUCH-1").then().statusCode(403);
        given().cookie(COOKIE, cookie).get("/token").then().statusCode(200)
                .body(containsString("at+jwt"), containsString("test-key-1"), containsString("HO-2026-000101"));
    }

    @Test
    void theMembersContactDetailsComeFromTheToken() {
        final String cookie = signIn(FakeTokenService.withContact(
                FakeTokenService.claims("demo.member1", "member", DANA)));
        given().cookie(COOKIE, cookie).get("/policies").then().statusCode(200)
                .body(containsString("My contact details"),
                        containsString("<address>12 Elm Street<br>Apt 4B<br>Columbus, OH 43215-1234</address>"),
                        containsString("+1 614 555 0100"));
        given().cookie(COOKIE, cookie).get("/token").then().statusCode(200)
                .body(containsString("street_address"), containsString("Mailing address (OpenID Connect"));
    }

    @Test
    void withoutContactClaimsThePageSaysSo() {
        final String cookie = signIn(FakeTokenService.claims("demo.member2", "member", List.of("PA-2026-000201")));
        given().cookie(COOKIE, cookie).get("/policies").then().statusCode(200)
                .body(containsString("None on file."), not(containsString("<address>")));
    }

    @Test
    void aHeldPolicyWithoutDetailsIsListedButNotShown() {
        final String cookie = signIn(FakeTokenService.claims("m1", "member", List.of("ZZ-1", "FM-0045678")));
        given().cookie(COOKIE, cookie).get("/policies").then().statusCode(200)
                .body(containsString("FM-0045678"), containsString("ZZ-1"), containsString("no details"));
        given().cookie(COOKIE, cookie).get("/policies/ZZ-1").then().statusCode(404);
    }

    @Test
    void anAgentHasNoPoliciesClaimAndIsTurnedAway() {
        final String cookie = signIn(FakeTokenService.claims("sample.agent", "agent", null));
        given().cookie(COOKIE, cookie).get("/policies").then().statusCode(403)
                .body(containsString("This app is for policyholders"), containsString("(agent)"));
        given().cookie(COOKIE, cookie).get("/policies/HO-2026-000101").then().statusCode(403);
    }

    @Test
    void theCallbackNeedsTheStateThisBrowserWasGiven() {
        final Started s = start();
        final String code = FakeTokenService.issueCode(s.query().get("code_challenge"),
                FakeTokenService.claims("demo.member1", "member", DANA));
        callback(s.cookie(), code, "forged-state").then().statusCode(400)
                .body(containsString("not started here"));
        // The pending sign-in is used up by any answer, so the real state no longer works either.
        callback(s.cookie(), code, s.query().get("state")).then().statusCode(400);
        // Without the session cookie there is nothing to match.
        given().redirects().follow(false).queryParam("code", code).queryParam("state", s.query().get("state"))
                .get("/callback").then().statusCode(400);
    }

    @Test
    void aCodeIssuedForAnotherChallengeIsRefusedByTheTokenService() {
        final Started s = start();
        final String code = FakeTokenService.issueCode("some-other-challenge",
                FakeTokenService.claims("demo.member1", "member", DANA));
        callback(s.cookie(), code, s.query().get("state")).then().statusCode(400)
                .body(containsString("refused the sign-in"), containsString("invalid_grant"));
    }

    @Test
    void anErrorFromTheTokenServiceIsShown() {
        final Started s = start();
        given().redirects().follow(false).cookie(COOKIE, s.cookie()).queryParam("error", "access_denied")
                .queryParam("state", s.query().get("state")).get("/callback")
                .then().statusCode(400).body(containsString("access_denied"));
    }

    @Test
    void pagesNeedASignIn() {
        given().redirects().follow(false).get("/policies").then().statusCode(303)
                .header("Location", endsWith("/"));
        given().redirects().follow(false).get("/token").then().statusCode(303);
        given().get("/").then().statusCode(200).body(containsString("Sign in with Acme Insurance"))
                .header("Content-Security-Policy", containsString("default-src 'none'"))
                .header("Referrer-Policy", "no-referrer");
    }

    @Test
    void signingOutForgetsTheSession() {
        final String cookie = signIn(FakeTokenService.claims("demo.member1", "member", DANA));
        given().redirects().follow(false).cookie(COOKIE, cookie).post("/logout").then().statusCode(303);
        given().redirects().follow(false).cookie(COOKIE, cookie).get("/policies").then().statusCode(303);
    }

    @Test
    void anAccessTokenAboutToExpireIsRefreshedAndARefusedRefreshEndsTheSession() {
        FakeTokenService.accessSeconds(30); // inside the minute before expiry: every page refreshes
        final String cookie = signIn(FakeTokenService.claims("demo.member1", "member", DANA));
        final int before = FakeTokenService.refreshes();
        given().cookie(COOKIE, cookie).get("/policies").then().statusCode(200)
                .body(containsString("HO-2026-000101"));
        assertEquals(before + 1, FakeTokenService.refreshes());

        FakeTokenService.refuseRefresh(true); // as for a member locked since signing in
        given().redirects().follow(false).cookie(COOKIE, cookie).get("/policies").then().statusCode(303);
    }

    private static Started start() {
        final Response r = given().redirects().follow(false).get("/login");
        assertEquals(303, r.statusCode());
        final String cookie = r.getCookie(COOKIE);
        assertNotNull(cookie);
        final URI location = URI.create(r.header("Location"));
        return new Started(cookie, query(location.getRawQuery()), location);
    }

    private static String signIn(final JwtClaims claims) {
        final Started s = start();
        final String code = FakeTokenService.issueCode(s.query().get("code_challenge"), claims);
        callback(s.cookie(), code, s.query().get("state")).then().statusCode(303)
                .header("Location", endsWith("/policies"));
        return s.cookie();
    }

    private static Response callback(final String cookie, final String code, final String state) {
        return given().redirects().follow(false).cookie(COOKIE, cookie).queryParam("code", code)
                .queryParam("state", state).get("/callback");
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
