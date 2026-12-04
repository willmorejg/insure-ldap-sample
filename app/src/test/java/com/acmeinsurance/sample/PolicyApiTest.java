package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.CLAIM_ADDRESS;
import static com.acmeinsurance.sample.Constants.ERROR_INSUFFICIENT_SCOPE;
import static com.acmeinsurance.sample.Constants.ERROR_INVALID_REQUEST;
import static com.acmeinsurance.sample.Constants.ERROR_INVALID_TOKEN;
import static com.acmeinsurance.sample.Constants.JSON_ERROR;
import static com.acmeinsurance.sample.Constants.JSON_MEMBER;
import static com.acmeinsurance.sample.Constants.JSON_POLICIES;
import static com.acmeinsurance.sample.Constants.PATH_API_POLICIES;
import static com.acmeinsurance.sample.Constants.REALM;
import static com.acmeinsurance.sample.Constants.SCHEME_BEARER;
import static com.acmeinsurance.sample.Constants.TOKEN_TYPE_ACCESS;
import static com.acmeinsurance.sample.Constants.USER_TYPE_AGENT;
import static com.acmeinsurance.sample.Constants.USER_TYPE_MEMBER;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwk.RsaJwkGenerator;
import org.jose4j.jwt.JwtClaims;
import org.junit.jupiter.api.Test;

import jakarta.ws.rs.core.HttpHeaders;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.specification.RequestSpecification;

@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
class PolicyApiTest {

    private static final List<String> DANA = List.of("HO-2026-000101", "PA-2026-000102");

    @Test
    void withoutATokenItAsksForOne() {
        given().get(PATH_API_POLICIES).then().statusCode(401)
                .header(HttpHeaders.WWW_AUTHENTICATE, SCHEME_BEARER + " realm=\"" + REALM + "\"")
                .body(JSON_ERROR, equalTo(ERROR_INVALID_REQUEST));
    }

    @Test
    void aMembersTokenListsTheirPolicies() {
        bearer(FakeTokenService.sign(dana())).get(PATH_API_POLICIES).then().statusCode(200)
                .body(JSON_MEMBER, equalTo("demo.member1"))
                .body(JSON_POLICIES + ".number", contains("HO-2026-000101", "PA-2026-000102"))
                .body(JSON_POLICIES + "[0].coverages[0].name", equalTo("Dwelling"));
        bearer(FakeTokenService.sign(dana())).get(PATH_API_POLICIES + "/PA-2026-000102").then().statusCode(200)
                .body("insured", equalTo("Dana Member"));
    }

    @Test
    void aValidTokenDoesNotOpenAnotherMembersPolicy() {
        bearer(FakeTokenService.sign(dana())).get(PATH_API_POLICIES + "/PA-2026-000201").then().statusCode(403)
                .header(HttpHeaders.WWW_AUTHENTICATE,
                        containsString(JSON_ERROR + "=\"" + ERROR_INSUFFICIENT_SCOPE + "\""));
    }

    @Test
    void anAgentsTokenHasNoPoliciesClaim() {
        bearer(FakeTokenService.sign(FakeTokenService.claims("sample.agent", USER_TYPE_AGENT, null)))
                .get(PATH_API_POLICIES).then().statusCode(403).body(JSON_ERROR, equalTo(ERROR_INSUFFICIENT_SCOPE));
    }

    @Test
    void aTokenSignedWithAnotherKeyIsRefused() throws Exception {
        final RsaJsonWebKey other = RsaJwkGenerator.generateJwk(2048);
        other.setKeyId("test-key-1"); // even with the right kid
        refused(FakeTokenService.sign(dana(), TOKEN_TYPE_ACCESS, other));
    }

    @Test
    void anUnsignedTokenIsRefused() {
        final Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        final String header =
                b64.encodeToString("{\"alg\":\"none\",\"typ\":\"at+jwt\"}".getBytes(StandardCharsets.UTF_8));
        final String payload = b64.encodeToString(dana().toJson().getBytes(StandardCharsets.UTF_8));
        refused(header + "." + payload + ".");
    }

    @Test
    void aRefreshTokenIsNotAnAccessToken() {
        refused(FakeTokenService.sign(dana(), "refresh+jwt"));
    }

    @Test
    void theIssuerAudienceAndExpiryAreChecked() {
        final JwtClaims otherIssuer = dana();
        otherIssuer.setIssuer("http://evil.example");
        refused(FakeTokenService.sign(otherIssuer));

        final JwtClaims otherAudience = dana();
        otherAudience.setAudience("some-other-api");
        refused(FakeTokenService.sign(otherAudience));

        final JwtClaims expired = dana();
        expired.setExpirationTimeMinutesInTheFuture(-5);
        refused(FakeTokenService.sign(expired));
    }

    @Test
    void anAddressClaimThatIsNotAnObjectIsRefused() {
        final JwtClaims c = dana();
        c.setClaim(CLAIM_ADDRESS, "12 Elm Street");
        refused(FakeTokenService.sign(c));
    }

    @Test
    void garbageIsRefused() {
        refused("not-a-jwt");
    }

    private static void refused(final String token) {
        bearer(token).get(PATH_API_POLICIES).then().statusCode(401)
                .header(HttpHeaders.WWW_AUTHENTICATE, containsString(JSON_ERROR + "=\"" + ERROR_INVALID_TOKEN + "\""))
                .body(JSON_ERROR, equalTo(ERROR_INVALID_TOKEN));
    }

    private static JwtClaims dana() {
        return FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, DANA);
    }

    private static RequestSpecification bearer(final String token) {
        return given().header(HttpHeaders.AUTHORIZATION, SCHEME_BEARER + " " + token);
    }
}
