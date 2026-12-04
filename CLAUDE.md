# CLAUDE.md — insure-ldap-sample

A sample member portal for the Acme Insurance token service in `../sf-ldap-sync` (README.md explains it). Kept
apart from sf-ldap-sync on purpose: its own build, image and compose file; at run time it needs only that
stack's token service on http://localhost:8080 and the entries `scripts/setup-ldap.sh` adds.

## State (2026-12-04)
- `app/`: Quarkus 3.40.1, Java 25, Gradle 9.9.1 wrapper (Groovy DSL). Build with
  `JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew build`: 21 tests against `FakeTokenService`.
- Run end to end on 2026-12-04 against the live sf-ldap-sync stack: sign-in as both demo members in headless
  Chromium (desktop and 390px), 403 on the other member's policy, token page, sign-out; `/api/policies` with a
  real token from `demo-app` (200, 403 `insufficient_scope`, 401 `invalid_token`).

## Rules
- The app trusts only verified access tokens: RS256 from the JWKS, `typ at+jwt`, `iss` = `AUTH_SERVER_URL`,
  `aud`, `exp`. It never reads the directory.
- Authorization is one rule in `PolicyService`: a policy number must be in the `policies` claim. Check that
  before the catalog, so a refusal does not reveal whether a policy exists.
- Tokens never reach the browser: server-side sessions, an HttpOnly SameSite=Lax cookie, no script on any page
  (the CSP forbids it).
- Secrets live in `.env` only (never committed, never printed). `setup-ldap.sh` passes them on stdin or through
  the environment; slapd hashes them (Argon2).
- The client's redirect URI (`ldap/insure-sample-client.ldif`) must equal `SAMPLE_PUBLIC_URL` + `/callback`.

## Conventions
As in sf-ldap-sync: `final` wherever allowed (not on `@ApplicationScoped` beans), constructor injection, no
`@Inject` fields, lines within 120 characters, nginx rather than Apache if a proxy is ever needed.
