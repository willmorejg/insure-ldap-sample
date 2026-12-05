package com.acmeinsurance.sample.log;

import static com.acmeinsurance.sample.Constants.COOKIE_SESSION;
import static com.acmeinsurance.sample.Constants.HEADER_FORWARDED_FOR;
import static com.acmeinsurance.sample.Constants.HEADER_TRACE_ID;
import static com.acmeinsurance.sample.Constants.PARAM_CODE;
import static com.acmeinsurance.sample.Constants.PARAM_CODE_CHALLENGE;
import static com.acmeinsurance.sample.Constants.PARAM_STATE;
import static com.acmeinsurance.sample.Constants.PATH_API_POLICIES;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_LOGIN;
import static com.acmeinsurance.sample.Constants.PATH_LOGOUT;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;
import static com.acmeinsurance.sample.Constants.USER_TYPE_MEMBER;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.hamcrest.Matchers;
import org.jboss.logmanager.ExtLogRecord;
import org.jboss.logmanager.formatters.PatternFormatter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.acmeinsurance.sample.FakeTokenService;

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.ws.rs.core.HttpHeaders;

/** The request log against the running app, with the fake token service. */
@QuarkusTest
@QuarkusTestResource(FakeTokenService.class)
class HttpLogTest {

    /** The message alone, formatted as the console handler formats it. */
    private static final PatternFormatter MESSAGE = new PatternFormatter("%s");

    private final List<ExtLogRecord> records = new CopyOnWriteArrayList<>();
    /** Released once per record, so a test can wait for the next one. */
    private final Semaphore published = new Semaphore(0);
    private final Handler capture = new Handler() {
        @Override
        public void publish(final LogRecord r) {
            final ExtLogRecord e = (ExtLogRecord) r;
            e.copyMdc();
            records.add(e);
            published.release();
        }

        @Override
        public void flush() {
            // nothing buffered
        }

        @Override
        public void close() {
            // nothing to release
        }
    };

    @BeforeEach
    void attach() {
        Logger.getLogger("").addHandler(capture);
    }

    @AfterEach
    void detach() {
        Logger.getLogger("").removeHandler(capture);
    }

    /** The request log's two lines for a trace ID; the response line can come after the client has the answer. */
    private List<String> http(final String traceId) throws InterruptedException {
        final long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        List<String> lines;
        do {
            lines = records.stream().filter(r -> HttpLog.class.getName().equals(r.getLoggerName()))
                    .filter(r -> traceId.equals(r.getMdc(HttpLog.MDC_TRACE_ID))).map(MESSAGE::format).toList();
            if (lines.size() >= 2) {
                break;
            }
            published.tryAcquire(Math.max(0, until - System.nanoTime()), TimeUnit.NANOSECONDS);
        } while (System.nanoTime() < until);
        return lines;
    }

    @Test
    void theCallbacksCodeIsMaskedAndTheTraceIdReachesTheTokenService() throws InterruptedException {
        final Response login = given().redirects().follow(false).get(PATH_ROOT + PATH_LOGIN);
        final String cookie = login.getCookie(COOKIE_SESSION);
        final String query = URI.create(login.header(HttpHeaders.LOCATION)).getRawQuery();
        final String challenge = param(query, PARAM_CODE_CHALLENGE);
        final String state = param(query, PARAM_STATE);
        final String code = FakeTokenService.issueCode(challenge,
                FakeTokenService.claims("demo.member1", USER_TYPE_MEMBER, List.of("HO-2026-000101")));

        final Response r = given().redirects().follow(false).cookie(COOKIE_SESSION, cookie)
                .header(HEADER_FORWARDED_FOR, "198.51.100.23").queryParam(PARAM_CODE, code)
                .queryParam(PARAM_STATE, state).get(PATH_ROOT + PATH_CALLBACK);
        r.then().statusCode(303);
        final String traceId = r.header(HEADER_TRACE_ID);
        assertNotNull(traceId);

        final List<String> lines = http(traceId);
        assertEquals(2, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("--> GET /callback?code=****&state=" + state
                + " client=198.51.100.23 (via 127.0.0.1)"), lines.get(0));
        assertFalse(lines.get(0).contains(code), lines.get(0));
        assertTrue(lines.get(1).startsWith("<-- 303 GET /callback?code=****"), lines.get(1));
        // The token request carried the same trace ID.
        assertTrue(FakeTokenService.lastTraceparent().startsWith("00-" + traceId + "-"),
                FakeTokenService.lastTraceparent());
    }

    @Test
    void anApiErrorIsLoggedWithItsBodyAndMessage() throws InterruptedException {
        final Response r = given().header(HttpHeaders.AUTHORIZATION, "Bearer eyJhbGciOiJub25lIn0.e30.x")
                .get(PATH_API_POLICIES);
        r.then().statusCode(401);
        final List<String> lines = http(r.header(HEADER_TRACE_ID));
        assertEquals("--> GET /api/policies client=127.0.0.1", lines.get(0));
        assertTrue(lines.get(1).startsWith("<-- 401 GET /api/policies "), lines.get(1));
        // Map.of: the field order changes between JVM runs.
        assertTrue(lines.get(1).contains(" body={") && lines.get(1).contains("\"error\":\"invalid_token\""),
                lines.get(1));
        assertTrue(lines.get(1).contains(" message="), lines.get(1));
        assertFalse(String.join("\n", lines).contains("eyJhbGciOiJub25lIn0"));
    }

    @Test
    void formBodiesAreMaskedAndPagesOnlyDescribed() throws InterruptedException {
        final Response r = given().redirects().follow(false).formParam("note", "bye")
                .formParam("password", "hunter2").post(PATH_ROOT + PATH_LOGOUT);
        r.then().statusCode(303);
        final List<String> lines = http(r.header(HEADER_TRACE_ID));
        assertEquals("--> POST /logout client=127.0.0.1 body=note=bye&password=****", lines.get(0));

        final Response home = given().get(PATH_ROOT);
        home.then().statusCode(200);
        final String page = http(home.header(HEADER_TRACE_ID)).get(1);
        assertTrue(page.matches("<-- 200 GET / \\d+ ms body=\\[html page, \\d+ bytes]"), page);
    }

    @Test
    void theStylesheetIsNotLogged() {
        given().get("/style.css").then().statusCode(200).header(HEADER_TRACE_ID, Matchers.nullValue());
    }

    private static String param(final String rawQuery, final String name) {
        for (final String pair : rawQuery.split("&")) {
            if (pair.startsWith(name + "=")) {
                return URLDecoder.decode(pair.substring(name.length() + 1), StandardCharsets.UTF_8);
            }
        }
        throw new AssertionError(name + " not in " + rawQuery);
    }
}
