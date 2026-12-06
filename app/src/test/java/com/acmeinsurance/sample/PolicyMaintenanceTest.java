package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.CLAIM_FEATURES;
import static com.acmeinsurance.sample.Constants.COOKIE_SESSION;
import static com.acmeinsurance.sample.Constants.FEATURE_TESTER;
import static com.acmeinsurance.sample.Constants.FORM_COVERAGE_DEDUCTIBLE;
import static com.acmeinsurance.sample.Constants.FORM_COVERAGE_LIMIT;
import static com.acmeinsurance.sample.Constants.FORM_COVERAGE_NAME;
import static com.acmeinsurance.sample.Constants.FORM_CSRF;
import static com.acmeinsurance.sample.Constants.FORM_EFFECTIVE;
import static com.acmeinsurance.sample.Constants.FORM_EXPIRES;
import static com.acmeinsurance.sample.Constants.FORM_INSURED;
import static com.acmeinsurance.sample.Constants.FORM_NUMBER;
import static com.acmeinsurance.sample.Constants.FORM_PREMIUM;
import static com.acmeinsurance.sample.Constants.FORM_PRODUCT;
import static com.acmeinsurance.sample.Constants.FORM_STATUS;
import static com.acmeinsurance.sample.Constants.PARAM_CODE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_CHALLENGE;
import static com.acmeinsurance.sample.Constants.PARAM_STATE;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_DELETE;
import static com.acmeinsurance.sample.Constants.PATH_LOGIN;
import static com.acmeinsurance.sample.Constants.PATH_MANAGE;
import static com.acmeinsurance.sample.Constants.PATH_NEW;
import static com.acmeinsurance.sample.Constants.PATH_POLICIES;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;
import static com.acmeinsurance.sample.Constants.USER_TYPE_MEMBER;
import static com.acmeinsurance.sample.Constants.USER_TYPE_OTHER;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jose4j.jwt.JwtClaims;
import org.junit.jupiter.api.Test;

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.ws.rs.core.HttpHeaders;

/** Policy maintenance (/manage): the tester rule, the CSRF check, the form's checks, and changes members see. */
@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
class PolicyMaintenanceTest {

    private static final String MANAGE = PATH_ROOT + PATH_MANAGE;
    private static final String NEW = MANAGE + PATH_ROOT + PATH_NEW;
    private static final Pattern CSRF = Pattern.compile("name=\"" + FORM_CSRF + "\" value=\"([^\"]+)\"");

    @Test
    void onlyTestersGetIn() {
        given().redirects().follow(false).get(MANAGE).then().statusCode(303)
                .header(HttpHeaders.LOCATION, endsWith(PATH_ROOT));
        final String member = signIn(FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER,
                List.of("HO-2026-000101")));
        given().cookie(COOKIE_SESSION, member).get(MANAGE).then().statusCode(403)
                .body(containsString("For testers only"), containsString(FEATURE_TESTER));
        given().cookie(COOKIE_SESSION, member).get(PATH_ROOT + PATH_POLICIES).then().statusCode(200)
                .body(not(containsString("Manage policies")));
        // A features claim without tester is not enough either.
        final String agent = signIn(withFeatures(FakeTokenService.claims("sample.other", USER_TYPE_OTHER, List.of()),
                Map.of("quoting", List.of("read-quotes"))));
        given().cookie(COOKIE_SESSION, agent).get(NEW).then().statusCode(403);
    }

    @Test
    void aTesterAddsChangesAndDeletesAPolicyAndAMemberViewShowsIt() {
        final String number = "TS-2026-000001";
        final String cookie = signIn(tester(List.of(number)));
        given().cookie(COOKIE_SESSION, cookie).get(MANAGE).then().statusCode(200)
                .body(containsString("HO-2026-000101"), containsString("PA-2026-000201"), not(containsString(number)));
        given().cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_POLICIES).then().statusCode(200)
                .body(containsString("Manage policies"));

        // Added, with the number in capitals and the empty coverage row skipped.
        post(cookie, NEW, policy("ts-2026-000001", "1,500.5").formParam(FORM_COVERAGE_NAME, "Dwelling", "")
                .formParam(FORM_COVERAGE_LIMIT, "$250,000", "").formParam(FORM_COVERAGE_DEDUCTIBLE, "$500", ""))
                .then().statusCode(303).header(HttpHeaders.LOCATION, endsWith(MANAGE + "?done=added&number=" + number));
        given().cookie(COOKIE_SESSION, cookie).get(MANAGE + "?done=added&number=" + number).then().statusCode(200)
                .body(containsString("Policy " + number + " added."));
        given().cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_POLICIES + PATH_ROOT + number).then()
                .statusCode(200).body(containsString("Test product"), containsString("$1,500.50"),
                        containsString("$250,000"));

        // Changed: a new premium, and the coverage replaced by two others.
        final String one = MANAGE + PATH_ROOT + number;
        given().cookie(COOKIE_SESSION, cookie).get(one).then().statusCode(200).body(containsString("1500.50"));
        post(cookie, one, policy(null, "99").formParam(FORM_COVERAGE_NAME, "Collision", "Comprehensive")
                .formParam(FORM_COVERAGE_LIMIT, "ACV", "ACV").formParam(FORM_COVERAGE_DEDUCTIBLE, "$1,000", "None"))
                .then().statusCode(303).header(HttpHeaders.LOCATION, endsWith("done=changed&number=" + number));
        given().cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_POLICIES + PATH_ROOT + number).then()
                .statusCode(200).body(allOf(containsString("$99.00"), containsString("Comprehensive"),
                        not(containsString("Dwelling"))));

        // Deleted, after the confirmation page.
        final String delete = one + PATH_ROOT + PATH_DELETE;
        given().cookie(COOKIE_SESSION, cookie).get(delete).then().statusCode(200)
                .body(containsString("cannot be undone"));
        post(cookie, delete, given()).then().statusCode(303)
                .header(HttpHeaders.LOCATION, endsWith("done=deleted&number=" + number));
        given().cookie(COOKIE_SESSION, cookie).get(one).then().statusCode(404);
        given().cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_POLICIES + PATH_ROOT + number).then()
                .statusCode(404);
    }

    @Test
    void aFormWithMistakesComesBackWithWhatWasTypedAndNothingIsSaved() {
        final String cookie = signIn(tester(List.of()));
        post(cookie, NEW, given().formParam(FORM_NUMBER, "NEW").formParam(FORM_PRODUCT, "Boat")
                .formParam(FORM_INSURED, "").formParam(FORM_STATUS, "In force").formParam(FORM_EFFECTIVE, "2026-05-01")
                .formParam(FORM_EXPIRES, "2026-04-01").formParam(FORM_PREMIUM, "12.345")
                .formParam(FORM_COVERAGE_NAME, "Hull").formParam(FORM_COVERAGE_LIMIT, "")
                .formParam(FORM_COVERAGE_DEDUCTIBLE, "")).then().statusCode(400)
                .body(containsString("Policy number: 2 to 32"), containsString("Insured: required."),
                        containsString("Expiry date: must be after"), containsString("at most two decimals"),
                        containsString("Coverage 1: needs a name"), containsString("value=\"Boat\""),
                        containsString("value=\"Hull\""));
        given().cookie(COOKIE_SESSION, cookie).get(MANAGE).then().body(not(containsString("Boat")));
    }

    @Test
    void aNumberAlreadyOnFileIsRefused() {
        final String cookie = signIn(tester(List.of()));
        post(cookie, NEW, policy("ho-2026-000101", "1")).then().statusCode(409)
                .body(containsString("HO-2026-000101 is already on file"));
        given().cookie(COOKIE_SESSION, cookie).get(MANAGE + PATH_ROOT + "HO-2026-000101").then().statusCode(200)
                .body(containsString("Dana Member"));
    }

    @Test
    void aChangeWithoutTheSessionsCsrfTokenIsRefused() {
        final String cookie = signIn(tester(List.of()));
        final String delete = MANAGE + PATH_ROOT + "PA-2026-000201" + PATH_ROOT + PATH_DELETE;
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).formParam(FORM_CSRF, "forged").post(delete)
                .then().statusCode(403).body(containsString("The form has expired"));
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie)
                .contentType("application/x-www-form-urlencoded")
                .post(NEW).then().statusCode(403);
        given().cookie(COOKIE_SESSION, cookie).get(MANAGE + PATH_ROOT + "PA-2026-000201").then().statusCode(200);
    }

    @Test
    void aTesterWithNoPoliciesClaimIsSentToTheMaintenancePages() {
        final String cookie = signIn(withFeatures(FakeTokenService.claims("demo.internal", "internal", null),
                Map.of(FEATURE_TESTER, List.of())));
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).get(PATH_ROOT + PATH_POLICIES).then()
                .statusCode(303).header(HttpHeaders.LOCATION, endsWith(MANAGE));
    }

    private static JwtClaims tester(final List<String> policies) {
        return withFeatures(FakeTokenService.claims("demo.tester", USER_TYPE_OTHER, policies),
                Map.of(FEATURE_TESTER, List.of()));
    }

    private static JwtClaims withFeatures(final JwtClaims c, final Map<String, List<String>> features) {
        c.setClaim(CLAIM_FEATURES, features);
        return c;
    }

    /** Every field but the coverages; number null for a change (the number comes from the URL). */
    private static RequestSpecification policy(final String number, final String premium) {
        final RequestSpecification r = given().formParam(FORM_PRODUCT, "Test product")
                .formParam(FORM_INSURED, "Tess Tester").formParam(FORM_STATUS, "In force")
                .formParam(FORM_EFFECTIVE, "2026-06-01").formParam(FORM_EXPIRES, "2027-06-01")
                .formParam(FORM_PREMIUM, premium);
        return number == null ? r : r.formParam(FORM_NUMBER, number);
    }

    /** Posts a form with the CSRF token of the page that shows it (the new-policy form serves for every page). */
    private static Response post(final String cookie, final String path, final RequestSpecification form) {
        final String page = given().cookie(COOKIE_SESSION, cookie).get(NEW).then().statusCode(200).extract().asString();
        final Matcher m = CSRF.matcher(page);
        if (!m.find()) {
            throw new AssertionError("no CSRF token on " + NEW);
        }
        return form.redirects().follow(false).cookie(COOKIE_SESSION, cookie).formParam(FORM_CSRF, m.group(1))
                .post(path);
    }

    private static String signIn(final JwtClaims claims) {
        final Response login = given().redirects().follow(false).get(PATH_ROOT + PATH_LOGIN);
        final String cookie = login.getCookie(COOKIE_SESSION);
        assertNotNull(cookie);
        final Map<String, String> q = query(URI.create(login.header(HttpHeaders.LOCATION)).getRawQuery());
        final String code = FakeTokenService.issueCode(q.get(PARAM_CODE_CHALLENGE), claims);
        given().redirects().follow(false).cookie(COOKIE_SESSION, cookie).queryParam(PARAM_CODE, code)
                .queryParam(PARAM_STATE, q.get(PARAM_STATE)).get(PATH_ROOT + PATH_CALLBACK).then().statusCode(303);
        return cookie;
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
