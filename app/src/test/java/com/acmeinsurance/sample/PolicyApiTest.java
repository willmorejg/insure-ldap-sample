package com.acmeinsurance.sample;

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

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.specification.RequestSpecification;

@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
class PolicyApiTest {

    private static final List<String> DANA = List.of("HO-2026-000101", "PA-2026-000102");

    @Test
    void withoutATokenItAsksForOne() {
        given().get("/api/policies").then().statusCode(401)
                .header("WWW-Authenticate", "Bearer realm=\"insure-sample\"")
                .body("error", equalTo("invalid_request"));
    }

    @Test
    void aMembersTokenListsTheirPolicies() {
        bearer(FakeTokenService.sign(dana())).get("/api/policies").then().statusCode(200)
                .body("member", equalTo("demo.member1"))
                .body("policies.number", contains("HO-2026-000101", "PA-2026-000102"))
                .body("policies[0].coverages[0].name", equalTo("Dwelling"));
        bearer(FakeTokenService.sign(dana())).get("/api/policies/PA-2026-000102").then().statusCode(200)
                .body("insured", equalTo("Dana Member"));
    }

    @Test
    void aValidTokenDoesNotOpenAnotherMembersPolicy() {
        bearer(FakeTokenService.sign(dana())).get("/api/policies/PA-2026-000201").then().statusCode(403)
                .header("WWW-Authenticate", containsString("error=\"insufficient_scope\""));
    }

    @Test
    void anAgentsTokenHasNoPoliciesClaim() {
        bearer(FakeTokenService.sign(FakeTokenService.claims("sample.agent", "agent", null)))
                .get("/api/policies").then().statusCode(403).body("error", equalTo("insufficient_scope"));
    }

    @Test
    void aTokenSignedWithAnotherKeyIsRefused() throws Exception {
        final RsaJsonWebKey other = RsaJwkGenerator.generateJwk(2048);
        other.setKeyId("test-key-1"); // even with the right kid
        refused(FakeTokenService.sign(dana(), "at+jwt", other));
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
        c.setClaim("address", "12 Elm Street");
        refused(FakeTokenService.sign(c));
    }

    @Test
    void garbageIsRefused() {
        refused("not-a-jwt");
    }

    private static void refused(final String token) {
        bearer(token).get("/api/policies").then().statusCode(401)
                .header("WWW-Authenticate", containsString("error=\"invalid_token\""))
                .body("error", equalTo("invalid_token"));
    }

    private static JwtClaims dana() {
        return FakeTokenService.claims("demo.member1", "member", DANA);
    }

    private static RequestSpecification bearer(final String token) {
        return given().header("Authorization", "Bearer " + token);
    }
}
