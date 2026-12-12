package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.CONFIG_PREFIX;
import static com.acmeinsurance.sample.Constants.HEADER_CSP;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_LOGOUT;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.endsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.util.Map;

import org.junit.jupiter.api.Test;

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.ws.rs.core.HttpHeaders;

/** SAMPLE_AUTH=entra: Entra keeps a session in the browser, so signing out has to go there too. */
@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
@TestProfile(EntraSignOutTest.ViaEntra.class)
class EntraSignOutTest {

    public static final class ViaEntra implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(CONFIG_PREFIX + ".auth.provider", "entra");
        }
    }

    @Test
    void signingOutGoesOnToEntraAndTheFormMayFollow() {
        final URI next = URI.create(given().redirects().follow(false).post(PATH_ROOT + PATH_LOGOUT).then()
                .statusCode(303).header(HEADER_CSP, endsWith("form-action 'self' " + FakeTokenService.issuer()))
                .extract().header(HttpHeaders.LOCATION));
        assertEquals(FakeTokenService.ENTRA_LOGOUT_PATH, next.getPath());
        assertEquals("post_logout_redirect_uri=" + FakeTokenService.REDIRECT_URI, next.getQuery());
    }

    @Test
    void comingBackFromEntrasSignOutShowsTheHomePage() {
        given().redirects().follow(false).get(PATH_ROOT + PATH_CALLBACK).then().statusCode(303)
                .header(HttpHeaders.LOCATION, endsWith(PATH_ROOT));
    }
}
