# CLAUDE.md — insure-ldap-sample

A sample member portal that signs people in through Microsoft Entra ID (`SAMPLE_AUTH=entra`), set up by
`../sf-ldap-sync` (README.md explains it). It can still use that project's token service on OpenLDAP
(`SAMPLE_AUTH=token-service`, the code's default until OpenLDAP is retired). Kept apart from sf-ldap-sync on purpose: its
own build, image and compose file. At run time it needs the tenant `entra/setup.sh` prepared, or that stack's token
service on http://localhost:8080 and the entries `scripts/setup-ldap.sh` adds.

## State (2026-12-12)
- `app/`: Quarkus 3.40.1, Java 25, Gradle 9.9.1 wrapper (Groovy DSL). Build with
  `JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew build`: 46 tests against `FakeTokenService`.
- Run end to end on 2026-12-04 against the live sf-ldap-sync stack on OpenLDAP: sign-in as both demo members in headless
  Chromium (desktop and 390px), 403 on the other member's policy, token page, sign-out; `/api/policies` with a
  real token from `demo-app` (200, 403 `insufficient_scope`, 401 `invalid_token`).
- Contact details (2026-12-04): the policies page shows the `phone_number` and OIDC `address` claims, which the
  token service adds for members and "other" users (`auth.claims.contact-for` there). The demo members carry a
  phone and a mailing address; needs sf-ldap-sync's `2026-12-04-add-mailing-address.sh` on older servers.

- Logging (2026-12-05, branch `feat/logging`): `log/HttpLog` logs each request and its response with a trace ID
  (MDC `traceId`, header `X-Trace-Id`, kept from a valid `traceparent`), the client address (`X-Forwarded-For`
  first, with the peer beside it), URL, masked body and error message. `LOG_JSON=true` makes every line JSON.
  `AuthorizationServer` sends the trace ID to the token service as `traceparent`. Same design and masking rules as
  sf-ldap-sync's `common/log`; keep the two copies in step. Run against the live stack on 2026-12-05.

- Policy maintenance (2026-12-06, branch `feat/policy-maintenance`): `/manage` (`web/ManagePages`,
  `web/PolicyForm`) lists, adds, changes and deletes policies for users with the `tester` feature. The policies
  moved from `policies.json` to SQLite (seeded from it on first start). `ldap/tester-feature.ldif` and
  `demo-tester.ldif` (an "other" user) are added by `setup-ldap.sh`. 41 tests.

- SonarCloud (project `willmorejg_insure-ldap-sample`) analyses `app/` from `.github/workflows/scan.yml` on pushes
  to main and on pull requests (`./gradlew build sonar`, `SONAR_TOKEN` secret). Coverage as in sf-ldap-sync:
  `quarkus-jacoco` records the @QuarkusTest classes, Gradle's agent skips `*QuarkusClassLoader`, and
  `jacocoTestReport` merges both. 90.0% of lines locally (2026-12-04).

- Entra sign-in (2026-12-11, merged to main 2026-12-12; a member signed in for real on 2026-12-12): `SAMPLE_AUTH=entra` (`sample.auth.provider`) makes Entra ID
  the sign-in service: OIDC discovery at `ENTRA_AUTHORITY`/v2.0/.well-known/openid-configuration, scope
  `openid offline_access api://{api}/access`, tokens of typ `JWT` for acme-insurance-api. `AccessTokenVerifier.member`
  reads both token kinds (uid or preferred_username; features or roles; address object or flat claims; policies a
  list or one string). `EntraClaimsTest` covers the Entra shapes. Sign-out goes on to Entra's `end_session_endpoint`
  and comes back to `/callback` with no parameters; the CSP's `form-action` names Entra's origin, or Chrome blocks the
  form's redirect (`EntraSignOutTest`).

## Rules
- The app trusts only verified access tokens: RS256 from the JWKS, `typ at+jwt`, `iss` = `AUTH_SERVER_URL`,
  `aud`, `exp` (with Entra: typ `JWT`, the issuer from Entra's discovery document, `aud` acme-insurance-api). It never reads the directory.
- Authorization lives in `PolicyService`, and nowhere else: a policy number must be in the `policies` claim (check
  that before the catalog, so a refusal does not reveal whether a policy exists); maintenance needs the `tester`
  feature in the `features` claim, or Entra's `roles` (`canMaintain`, checked again in every maintenance method). One level: no
  read-only tester. Members never get `features` (sf-ldap-sync `auth.claims.features-for`), so testers are other,
  internal or agent users.
- The policies are in SQLite (`policy/PolicyDatabase`, `SAMPLE_DB_PATH`). `policies.json` only seeds a new
  database, once (`PRAGMA user_version`); never re-seed an existing one, or deleted policies come back. A schema
  change bumps the version and migrates. Writes go through `PolicyCatalog`'s synchronized methods, one transaction
  each.
- Every form that changes data carries the session's CSRF token (`WebSession.csrf`), checked before anything
  else; pages stay script-free.
- Tokens never reach the browser: server-side sessions, an HttpOnly SameSite=Lax cookie, no script on any page
  (the CSP forbids it).
- Secrets live in `.env` only (never committed, never printed). `setup-ldap.sh` passes them on stdin or through
  the environment; slapd hashes them (Argon2).
- On Azure (2026-12-13; sf-ldap-sync `docs/azure.md`; not yet run there): sf-ldap-sync's `azure/main.bicep` runs the image that
  `.github/workflows/image.yml` publishes from `main`. A new required setting must be added to that template too.
- The client's redirect URI (`ldap/insure-sample-client.ldif`) must equal `SAMPLE_PUBLIC_URL` + `/callback`.
- The request log never writes headers, and masks before it cuts a body to length. A new field that holds a
  secret needs a name the masking rules catch (password, secret, ...token) or an entry in `http-log.masked-keys`.
  Nothing may read a request body ahead of Quarkus REST, which pauses every request (an HTTP/2 request refuses once
  read): `RestCapture` gets form fields after Quarkus REST parsed them (`@WithFormRead`, with a
  `ResteasyReactiveContainerRequestContext` parameter) and takes `Provider<HttpLog>` (filters are built at static
  init).

## Conventions
As in sf-ldap-sync: `final` wherever allowed (not on `@ApplicationScoped` beans), constructor injection, no
`@Inject` fields, lines within 120 characters, nginx rather than Apache if a proxy is ever needed.

No hard-coded identifiers: claim names, OAuth parameters, grant types and response fields, metadata keys, error
codes, paths, cookie and header names live in `Constants` (an enum with only `INSTANCE` and `public static final
String` fields), used through static imports, in tests too. Names used by one class only may be its own
`private static final` constants. Messages, log text and test data stay literals. Unused catch variables are `_`;
fields set after construction are `AtomicReference`s, not `volatile` (Sonar S3077).
