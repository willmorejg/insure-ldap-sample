# Insure sample: a member portal signing in through Microsoft Entra ID

<center><sm><b>SonarQube:</b></sm></center>

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=willmorejg_insure-ldap-sample&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=willmorejg_insure-ldap-sample)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=willmorejg_insure-ldap-sample&metric=coverage)](https://sonarcloud.io/summary/overall?id=willmorejg_insure-ldap-sample)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=willmorejg_insure-ldap-sample&metric=sqale_rating)](https://sonarcloud.io/summary/overall?id=willmorejg_insure-ldap-sample)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=willmorejg_insure-ldap-sample&metric=reliability_rating)](https://sonarcloud.io/summary/overall?id=willmorejg_insure-ldap-sample)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=willmorejg_insure-ldap-sample&metric=security_rating)](https://sonarcloud.io/summary/overall?id=willmorejg_insure-ldap-sample)


A deliberately small app that shows how an application uses the Acme Insurance directory, Microsoft Entra ID, set up by
[`../sf-ldap-sync`](https://github.com/willmorejg/sf-ldap-sync), for **authentication** (who signed in) and **authorization** (what they may see),
with OpenID Connect, OAuth 2.0 and JWT access tokens. A member signs in and sees their insurance policies, and only theirs.

The app keeps no passwords and no user table, and it never asks the directory anything. Everything it knows about
the member comes from a signed access token:

| Concern | Where it is decided |
|---|---|
| Who may sign in | Entra: people in the tenant whose account is enabled, with a one-time code sent to their email |
| Which policies a member holds | the directory: the policy numbers on the member's record (`acmePolicyNumber`) |
| Getting that into the app | Entra copies them into the access token's `policies` claim |
| Trusting the claim | this app verifies the token's signature, type, issuer, audience and expiry |
| Showing a policy | this app: only if its number is in `policies` (`PolicyService`) |

It runs on its own (its own Gradle build, image and compose file). `SAMPLE_AUTH` picks who signs people in:

| `SAMPLE_AUTH` | Signs people in | Needs |
|---|---|---|
| `entra` | Microsoft Entra ID, with an emailed code | the tenant prepared by sf-ldap-sync's `entra/setup.sh` |
| `token-service` | sf-ldap-sync's token service, with a password from OpenLDAP | that stack running with OpenLDAP |

Entra replaces OpenLDAP and the token service, which stay until the move is finished. Until then `token-service` is
still the default when `SAMPLE_AUTH` is not set. What the app may show does not depend on the choice.

## Running it

### On Microsoft Entra ID

1. In sf-ldap-sync, prepare the tenant once (its [docs/entra.md](../sf-ldap-sync/docs/entra.md)). `entra/setup.sh`
   registers this app as insure-sample and writes the `ENTRA_*` values to this project's `.env`.
2. Here, in `.env` (`cp .env.example .env` first, if there is none): set `SAMPLE_AUTH=entra`, and any 32+ characters as
   `SAMPLE_CLIENT_SECRET`, which compose insists on although Entra does not use it.
3. Build and start the app (the image build runs the tests):
   ```bash
   podman-compose up --build -d
   ```
4. In InsureDirectory (http://localhost:8080, with `DIRECTORY=entra`), add a member with **their own email address** and
   one or more policy numbers, for example HO-2026-000101 and PA-2026-000102, which the app has details for.
5. Open http://localhost:8086/ and sign in with that address and the code Entra sends to it.

For several test people with one mailbox, use tagged addresses such as `you+member@example.com`. To try **Manage
policies**, add someone as an "other" user with the `tester` feature.

### On Azure

sf-ldap-sync's `azure/deploy.sh` puts this app and InsureDirectory on Azure Container Apps (its
[docs/azure.md](../sf-ldap-sync/docs/azure.md)). The **Container image** workflow here publishes the image it uses,
`ghcr.io/willmorejg/insure-ldap-sample`, when a change reaches `main`. Changed policies are lost there whenever the app
stops.

### On OpenLDAP

1. Start sf-ldap-sync with `DIRECTORY=ldap` (`podman-compose up -d` there). The token service must answer on http://localhost:8080.
2. Here: `cp .env.example .env` and fill in `SAMPLE_CLIENT_SECRET` (32+ characters, for example from
   `openssl rand -base64 33`) and `DEMO_MEMBER_PASSWORD` (12+ characters, mixed classes).
3. Register the app, two demo members, the `tester` feature and a demo tester in the directory, as the rootdn (reads `LDAP_ADMIN_PASSWORD` from
   `../sf-ldap-sync/.env`; nothing secret is printed or written to disk):
   ```bash
   scripts/setup-ldap.sh
   ```
   Re-running replaces them (the `tester` feature is only added when missing, so grants of it are kept);
   `scripts/setup-ldap.sh --remove` deletes them all.
4. Build and start the app (the image build runs the tests):
   ```bash
   podman-compose up --build -d
   ```
5. Open http://localhost:8086/ and sign in as `demo.member1`, `demo.member2` or `demo.tester` with
   `DEMO_MEMBER_PASSWORD`.

| Member | Policies (`acmePolicyNumber`) | Mailing address |
|---|---|---|
| `demo.member1` (Dana Member) | HO-2026-000101, PA-2026-000102 | 12 Elm Street, Apt 4B, Columbus, OH 43215-1234 |
| `demo.member2` (Riley Member) | PA-2026-000201 | 400 Vine Street, Cincinnati, OH 45202 |

Try opening the other member's policy in the address bar (http://localhost:8086/policies/PA-2026-000201 as
demo.member1, or as your own member): it answers 403. **My token** shows every claim of the access token, with what each is for.
The policy details also cover the CSV sample members of sf-ldap-sync (`m100001`, `m100002`), if they have been
loaded and given passwords.

### Maintaining the policies (testers)

The policies live in a SQLite database (`SAMPLE_DB_PATH`, the `sample-data` volume in compose). On first start
the app creates it and copies in `app/src/main/resources/policies.json`; after that the file is not read again,
so a deleted policy stays deleted across restarts. To start over, remove the volume (`podman volume rm
insure-ldap-sample_sample-data`) or the file.

Signed in as a **tester**, **Manage policies** (http://localhost:8086/manage) lists every policy, and adds,
changes and deletes them: number, product, insured, status, term, annual premium and coverages. A tester is a
user with the directory feature `tester`. The access token says so: in `roles` from Entra, in the `features` claim from
the token service. There is one level of access: a tester can read and change everything.

**On Entra**, the feature is the app role `tester`. Give it in InsureDirectory, in the person's **Features** field.
Members have no such field there, so a tester is an agent, an internal or an "other" user.

**On OpenLDAP**, the token service puts the `features` claim only in tokens of agents, internal and "other" users
(`auth.claims.features-for` in sf-ldap-sync), so grant `tester` to one of those; a member with it would not get
it in their token. `demo.tester` is an "other" user with the feature and no policies, so the app sends them
straight to **Manage policies**. A tester who also holds policies sees **My policies** too, and every change shows
up there at once. Changes are logged (`Policy TS-1 changed by demo.tester`) with the request's trace ID.

To make someone else a tester, add `acmeFeatureDN: cn=tester,ou=features,dc=acmeinsurance,dc=com` to their entry
(InsureDirectory or phpLDAPadmin; their entry needs the `acmeFeatureAccess` class).

A granted or removed feature takes effect with the person's next access token: at the next sign-in, or when the app
refreshes the token, within about 90 minutes on Entra and 15 minutes on OpenLDAP.

**My contact details** on the policies page shows the member's phone and mailing address. They too come from
the token. Entra sends `phone_number` and each part of the address as a claim of its own (`street_address`,
`address_line2`, `locality`, `region`, `postal_code`). The token service sends `phone_number` and one OpenID Connect
`address` object, for members and "other" users. The app asks the directory nothing.

To change what a member sees, change the policy numbers (or the address) on their record in InsureDirectory. The
next access token carries the change.

Without containers: `cd app && ./gradlew quarkusDev` (Java 25: `JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64`),
with the settings from `.env` exported.

## How it works

### Sign-in: authorization code with PKCE (`web/SignIn`, `auth/AuthorizationServer`)

**On Microsoft Entra ID:**

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant S as Sample :8086
    participant E as Entra

    B->>S: GET /login
    S->>E: OpenID Connect discovery (first time): endpoints, issuer, key address
    S->>S: new session, random state, PKCE verifier and challenge = S256(verifier)
    S-->>B: 303 to Entra's authorize endpoint: client_id, redirect_uri, state, code_challenge, scope (+ session cookie)
    B->>E: email address, then the one-time code Entra emailed
    E-->>B: redirect to S /callback?code&state
    B->>S: GET /callback?code&state (with the session cookie)
    S->>S: state matches this session's (one use, 10 minutes)
    S->>E: token endpoint: code, redirect_uri, code_verifier, client secret
    E-->>S: access_token (JWT, 60 to 90 min) + refresh_token
    S->>E: signing keys (first time, or for an unknown kid)
    S->>S: verify: RS256 signature, typ JWT, iss, aud acme-insurance-api, exp
    S-->>B: 303 /policies
```

**On OpenLDAP**, the same steps with the token service in Entra's place:

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant S as Sample :8086
    participant T as Token service :8080
    participant L as OpenLDAP

    B->>S: GET /login
    S->>S: new session, random state, PKCE verifier and challenge = S256(verifier)
    S-->>B: 303 to T /oauth2/authorize?client_id=insure-sample&redirect_uri&state&code_challenge (+ session cookie)
    B->>T: login page: username and password
    T->>L: bind as the member (password policy applies)
    T-->>B: 303 to S /callback?code&state
    B->>S: GET /callback?code&state (with the session cookie)
    S->>S: state matches this session's (one use, 10 minutes)
    S->>T: POST /oauth2/token: code, redirect_uri, code_verifier, client secret (HTTP Basic)
    T-->>S: access_token (JWT, 15 min) + refresh_token
    S->>T: GET /oauth2/jwks (first time, or for an unknown kid)
    S->>S: verify: RS256 signature, typ at+jwt, iss, aud, exp
    S-->>B: 303 /policies
```

- **state** stops a forged callback from signing the browser into someone else's session (CSRF).
- **PKCE** makes a stolen code useless: redeeming it needs the verifier, which never leaves this server.
- **The client secret** makes this a confidential client. (The token service gives refresh tokens only to those; public,
  browser-only clients sign in again after 15 minutes.)
- The app reads the endpoints from Entra's discovery document at `ENTRA_AUTHORITY`, or from the token service's metadata
  (`/.well-known/oauth-authorization-server`), whose issuer must be `AUTH_SERVER_URL`.

### Backend for frontend (`web/WebSessions`, `web/Pages`)

The tokens stay on the server, in an in-memory session. The browser holds only a random session ID in an
`HttpOnly`, `SameSite=Lax` cookie, so no script can read a token, and the pages run no script at all (the CSP
forbids it). Each page uses the session's access token; within a minute of its expiry the app refreshes it. A
refresh is refused for a member who has been locked or deactivated since signing in (by the token service also after a
password reset or change), and the app then asks them to sign in again.

Signing out forgets the session. Entra keeps a session of its own in the browser, so the app then goes to Entra's
sign-out page; without that, the next sign-in would go straight through. Entra sends the browser back to `/callback`
without a code, which shows the home page. The token service keeps no sign-in session.

### Verifying the JWT (`auth/AccessTokenVerifier`)

A JWT is only base64: anyone can write one. The app believes a token only after jose4j has checked:

- the **signature**: RS256 only, with a key the issuer publishes (Entra's or the token service's JWKS), picked by the token's `kid`
  (`alg: none` and HMAC tricks are refused);
- **`typ`**: `JWT` from Entra; `at+jwt` (RFC 9068) from the token service, an access token and not a refresh token signed
  by the same key;
- **`iss`** is the issuer in Entra's discovery document, or the token service;
- **`aud`** is acme-insurance-api (Entra), or `acmeinsurance` (token service);
- **`exp`** has not passed (30 s skew).

The two kinds of token name some things differently, and `AccessTokenVerifier` reads both:

| | Entra | Token service |
|---|---|---|
| User name | `uid` | `preferred_username` |
| Features | `roles`: `tester`, or `feature.permission` | `features`: an object of feature names and permissions |
| Policies | `policies`: a list, or one string | `policies`: a list |
| Address | separate claims | an `address` object |

### Authorization (`policy/PolicyService`)

One rule: a member sees a policy only when its number is in the token's `policies` claim. Only
members and "other" users hold policy numbers, so an agent or internal user who signs in is told the
app is for policyholders (403). A number not in the claim answers 403 before the catalog is consulted, so the
answer does not reveal whether someone else's policy exists. The policies database stands in for a policy system
that holds the details and knows nothing about who may see them.

A second rule covers maintenance: only someone whose token has the `tester` feature may list, add, change or delete
policies (`PolicyService.canMaintain`, checked again inside every maintenance method). Anyone else gets 403 on
`/manage`. Each form carries a per-session CSRF token as well as relying on the SameSite=Lax cookie, and the pages
still need no script: the coverages are rows of fields, with two empty rows to add more.

### The same data as an API (`web/PolicyApi`)

`/api/policies` and `/api/policies/{number}` act as a resource server (RFC 6750): no session, an access token on
every request. With Entra, that is an access token for acme-insurance-api, which an application gets by signing a
person in; there is no password grant to get one with curl. On OpenLDAP, any client of the token service with a member's
token can call them. For example, with the
sample confidential client `demo-app` of sf-ldap-sync (password grant, for trying things out):

```bash
TOKEN=$(curl -s -u "demo-app:$OAUTH_DEMO_CLIENT_SECRET" -d grant_type=password -d username=demo.member1 \
  --data-urlencode "password=$DEMO_MEMBER_PASSWORD" localhost:8080/oauth2/token | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" localhost:8086/api/policies
```

No token: 401 with `WWW-Authenticate: Bearer realm="insure-sample"`. A token that does not verify: 401
`invalid_token`. A valid token without the policy: 403 `insufficient_scope`.

## Layout

```
insure-ldap-sample/
├── app/                                  Quarkus 3.40 (Java 25, Gradle Groovy wrapper)
│   └── src/main/java/com/acmeinsurance/sample/
│       ├── SampleConfig.java             sample.* settings
│       ├── auth/                         AuthorizationServer (metadata, code and refresh grants), Pkce,
│       │                                 AccessTokenVerifier (jose4j), Member, Tokens
│       ├── log/                          HttpLog (request and response log), Masking, ClientAddress, TraceIds
│       ├── policy/                       Policy, PolicyDatabase (SQLite, seeded from policies.json),
│       │                                 PolicyCatalog (reads and writes), PolicyService (the rules)
│       └── web/                          Pages, ManagePages and PolicyForm (/manage), SignIn, WebSessions,
│                                         PolicyApi, SecurityHeaders, Templates
│   └── src/main/resources/               application.properties, policies.json, templates/ (Qute), style.css
│   └── src/test/java/                    FakeTokenService (signs real RS256 tokens), sign-in and API tests
├── ldap/                                 insure-sample-client.ldif, demo-members.ldif, demo-tester.ldif
│                                         (with placeholders), tester-feature.ldif
├── scripts/setup-ldap.sh                 OpenLDAP only: registers them in sf-ldap-sync's OpenLDAP as the rootdn
├── Containerfile, compose.yaml           host networking; the app listens on 127.0.0.1:8086
└── .env.example
```

## Configuration

| Variable | Default | |
|---|---|---|
| `SAMPLE_CLIENT_SECRET` | (none) | token service: the OAuth client secret registered by `setup-ldap.sh`. Compose requires a value with Entra too |
| `AUTH_SERVER_URL` | `http://localhost:8080` | token service: its address; must equal its issuer |
| `AUTH_AUDIENCE` | `acmeinsurance` | token service: sf-ldap-sync's `AUTH_AUDIENCE` |
| `SAMPLE_PUBLIC_URL` | `http://localhost:8086` | the redirect URI is this plus `/callback`, registered on the client |
| `SAMPLE_CLIENT_ID` | `insure-sample` | token service: the client ID |
| `SAMPLE_AUTH` | `token-service` | `entra`: people sign in through Microsoft Entra ID with an emailed one-time code, and the app trusts Entra's access tokens |
| `ENTRA_AUTHORITY`, `ENTRA_API_APP_ID`, `ENTRA_SAMPLE_CLIENT_ID`, `ENTRA_SAMPLE_CLIENT_SECRET` | (none) | Entra: written by sf-ldap-sync's `entra/setup.sh` |
| `SAMPLE_DB_PATH` | `data/policies.db` | the policies database (compose: `/app/data/policies.db` on a volume) |
| `SAMPLE_HOST`, `SAMPLE_PORT` | `127.0.0.1`, `8086` | where the app listens |
| `LOG_JSON` | `false` | `true` writes every log line as JSON, however the app is started |
| `HTTP_LOG_ENABLED` | `true` | `false` stops the request and response lines |
| `HTTP_LOG_MAX_BODY_LENGTH` | `4096` | longest body logged, in characters (after masking) |

With Entra, the redirect URI must also be listed in sf-ldap-sync's `entra/tenant.json`. The one on Azure comes from
`AZURE_SAMPLE_URL` in `.env`, which `azure/deploy.sh` writes; the app itself does not read it.

The compose file uses host networking so that, on OpenLDAP, the app calls the token service at the same `http://localhost:8080`
the browser uses, which is also the issuer in every token. On a real deployment both would be one public HTTPS
URL, and the session cookie gets `Secure` automatically when `SAMPLE_PUBLIC_URL` is `https:`.

## Logging

Every request to the app (pages and `/api/policies`; not the stylesheet) is logged at INFO as two lines, the
request and its response, that share a **trace ID**:

```
... INFO  [com.acm.sam.log.HttpLog] (vert.x-eventloop-thread-0) [7997b850...] --> GET /callback?code=****&state=3ILX... client=198.51.100.23 (via 127.0.0.1)
... INFO  [com.acm.sam.log.HttpLog] (executor-thread-1) [7997b850...] <-- 303 GET /callback?code=****&state=3ILX... 3 ms
... INFO  [com.acm.sam.log.HttpLog] (executor-thread-1) [2988dc80...] <-- 401 GET /api/policies 2 ms body={"error":"invalid_token",...} message=The access token is not valid.
```

- **Trace ID.** 32 hex digits, new for each request unless the caller sends a W3C `traceparent` header. It is in
  the MDC for every line logged while the request is answered (the `[...]` in the text format), and in the
  `X-Trace-Id` response header. The app sends it on to the sign-in service as `traceparent`; with the token
  service, sf-ldap-sync's log shows the same ID for the code redemption and refreshes.
- **Client.** The first address of `X-Forwarded-For` (or of an RFC 7239 `Forwarded` header) when a proxy sent
  one, with the connection's address beside it (`via`), since anyone who reaches the app directly can forge those
  headers; otherwise the connection's address.
- **URL, body, message.** The path and query; form bodies as Quarkus REST parsed them (the log never reads a body
  itself), cut to
  `HTTP_LOG_MAX_BODY_LENGTH`. Binary bodies (a PDF upload) and HTML pages are only described (`[html page, 2070
  bytes]`). Error responses add the JSON `error_description` or `error`, or the status's reason.
- **Masking.** JSON fields, form fields and query parameters whose names contain password, secret, apikey,
  credential, privatekey or cookie, or end in token(s), OAuth's `code` and `code_verifier`, JWTs anywhere, and the
  credentials after `Bearer` or `Basic`. `http-log.masked-keys` adds names. Headers (and so cookies and the
  Authorization header) are never logged.
- **Format.** Text by default (Quarkus's format plus `[traceId]`); `LOG_JSON=true` switches every line, the app's
  and Quarkus's own, to JSON with `traceId` and `clientIp` under `mdc`. The setting applies however the app is run:
  container, `java -jar`, `quarkusDev` or tests.

## Tests

`cd app && ./gradlew build` runs 46 tests, which need no tenant and no directory. `EntraClaimsTest` and
`EntraSignOutTest` cover Entra's token shapes and sign-out. Most run against `FakeTokenService`, a JDK HTTP server that publishes metadata
and a JWKS and checks the client secret, redirect URI and PKCE verifier as the real token service does. They
cover the redirect to the login page, state and PKCE failures, a member seeing only their policies, an agent
turned away, refresh before expiry and a refused refresh, and the API refusing forged, unsigned, expired,
wrong-issuer, wrong-audience and refresh-type tokens, and the contact details shown from the `phone_number` and
`address` claims (and an `address` claim that is not an object refused). Policy maintenance: members and users
without `tester` refused, a tester adding, changing and deleting a policy (and seeing it as a member would), a
form with mistakes shown again with what was typed, a duplicate number refused, a missing or forged CSRF token
refused, and a tester without policies sent to `/manage`. Each run starts from a new database
(`build/test-policies.db`). The request log's tests cover the
masked callback code and form password, the trace ID reaching the token service, an API error's body and message,
pages only described, the stylesheet left out, and the masking, forwarded-address and traceparent rules.

SonarCloud analyses `app/` on pushes to main and on pull requests (`.github/workflows/scan.yml`), with JaCoCo
coverage from both the plain and the `@QuarkusTest` tests (`build/reports/jacoco/test/jacocoTestReport.xml`).

## What a production app would add

Sessions in a shared store (not memory) with more than one instance, and HTTPS everywhere. A Quarkus app could
also hand the code flow and token checks to the `quarkus-oidc` extension, which works with Entra's discovery document
(the token service publishes only RFC 8414 metadata and would need explicit endpoints). This sample writes each step out
so it can be read.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
