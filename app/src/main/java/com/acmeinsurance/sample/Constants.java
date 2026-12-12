package com.acmeinsurance.sample;

/**
 * Every name the app shares with the token service, the browser or its own classes: JWT claims, OAuth 2.0
 * parameters and fields, error codes, paths, headers. Use them through static imports, never as literals.
 * Messages, log text and test data stay literals.
 */
public enum Constants {
    INSTANCE;

    // JWT claims (RFC 7519, RFC 9068, OpenID Connect Core) and the token service's own.
    public static final String CLAIM_ISSUER = "iss";
    public static final String CLAIM_AUDIENCE = "aud";
    public static final String CLAIM_SUBJECT = "sub";
    public static final String CLAIM_EXPIRES = "exp";
    public static final String CLAIM_ISSUED_AT = "iat";
    public static final String CLAIM_NOT_BEFORE = "nbf";
    public static final String CLAIM_JWT_ID = "jti";
    public static final String CLAIM_AUTH_TIME = "auth_time";
    public static final String CLAIM_CLIENT_ID = "client_id";
    public static final String CLAIM_PREFERRED_USERNAME = "preferred_username";
    public static final String CLAIM_NAME = "name";
    public static final String CLAIM_GIVEN_NAME = "given_name";
    public static final String CLAIM_FAMILY_NAME = "family_name";
    public static final String CLAIM_EMAIL = "email";
    public static final String CLAIM_PHONE_NUMBER = "phone_number";
    public static final String CLAIM_ADDRESS = "address";
    public static final String CLAIM_USER_TYPE = "user_type";
    public static final String CLAIM_POLICIES = "policies";
    public static final String CLAIM_FEATURES = "features";
    public static final String CLAIM_ACCOUNTS = "accounts";
    /** Entra ID access tokens: the app roles held (features, feature.permission). */
    public static final String CLAIM_ROLES = "roles";
    /** Entra ID access tokens: the user name (uid extension), and address line 2, from the claims-mapping policy. */
    public static final String CLAIM_UID = "uid";
    public static final String CLAIM_ADDRESS_LINE2 = "address_line2";

    // Members of the address claim (OpenID Connect Core, section 5.1.1).
    public static final String ADDRESS_FORMATTED = "formatted";
    public static final String ADDRESS_STREET = "street_address";
    public static final String ADDRESS_LOCALITY = "locality";
    public static final String ADDRESS_REGION = "region";
    public static final String ADDRESS_POSTAL_CODE = "postal_code";

    // User types (the user_type claim).
    public static final String USER_TYPE_MEMBER = "member";
    public static final String USER_TYPE_AGENT = "agent";
    public static final String USER_TYPE_OTHER = "other";

    // ---- features (the features claim: feature name to its permissions)
    /** Lets a user add, change and delete policies (/manage). A feature with no permissions. */
    public static final String FEATURE_TESTER = "tester";

    // OAuth 2.0 request parameters (RFC 6749, RFC 7636).
    public static final String PARAM_RESPONSE_TYPE = "response_type";
    public static final String PARAM_CLIENT_ID = "client_id";
    public static final String PARAM_REDIRECT_URI = "redirect_uri";
    public static final String PARAM_STATE = "state";
    public static final String PARAM_CODE = "code";
    public static final String PARAM_CODE_CHALLENGE = "code_challenge";
    public static final String PARAM_CODE_CHALLENGE_METHOD = "code_challenge_method";
    public static final String PARAM_CODE_VERIFIER = "code_verifier";
    public static final String PARAM_GRANT_TYPE = "grant_type";
    public static final String PARAM_REFRESH_TOKEN = "refresh_token";
    public static final String PARAM_ERROR = "error";
    public static final String PARAM_ERROR_DESCRIPTION = "error_description";

    /** The response type of the authorization code flow. */
    public static final String RESPONSE_TYPE_CODE = "code";
    public static final String GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code";
    public static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";
    /** PKCE's code challenge method: SHA-256, the only one the token service accepts. */
    public static final String PKCE_METHOD_S256 = "S256";
    public static final String DIGEST_SHA_256 = "SHA-256";

    // Fields of the token endpoint's answer (RFC 6749, section 5).
    public static final String JSON_ACCESS_TOKEN = "access_token";
    public static final String JSON_TOKEN_TYPE = "token_type";
    public static final String JSON_EXPIRES_IN = "expires_in";
    public static final String JSON_REFRESH_TOKEN = "refresh_token";
    public static final String JSON_ERROR = "error";
    public static final String JSON_ERROR_DESCRIPTION = "error_description";

    // Authorization server metadata (RFC 8414).
    public static final String META_ISSUER = "issuer";
    public static final String META_AUTHORIZATION_ENDPOINT = "authorization_endpoint";
    public static final String META_TOKEN_ENDPOINT = "token_endpoint";
    public static final String META_JWKS_URI = "jwks_uri";
    public static final String META_END_SESSION_ENDPOINT = "end_session_endpoint";
    public static final String WELL_KNOWN_METADATA = "/.well-known/oauth-authorization-server";
    /** OpenID Connect discovery below an Entra External ID authority. */
    public static final String OIDC_DISCOVERY = "/v2.0/.well-known/openid-configuration";
    public static final String PARAM_SCOPE = "scope";
    /** The typ of Entra's access tokens (the token service's are at+jwt). */
    public static final String TOKEN_TYPE_JWT = "JWT";

    // Fields of this app's /api/policies answer.
    public static final String JSON_MEMBER = "member";
    public static final String JSON_POLICIES = "policies";
    public static final String JSON_WITHOUT_DETAILS = "withoutDetails";

    // Error codes (RFC 6749, RFC 6750, RFC 8414) and this app's own.
    public static final String ERROR_INVALID_REQUEST = "invalid_request";
    public static final String ERROR_INVALID_TOKEN = "invalid_token";
    public static final String ERROR_INSUFFICIENT_SCOPE = "insufficient_scope";
    public static final String ERROR_SERVER_ERROR = "server_error";
    public static final String ERROR_INVALID_METADATA = "invalid_metadata";
    public static final String ERROR_NOT_FOUND = "not_found";

    // Access tokens and the Bearer scheme (RFC 9068, RFC 6750).
    /** The typ header of an access token. */
    public static final String TOKEN_TYPE_ACCESS = "at+jwt";
    public static final String SCHEME_BEARER = "Bearer";
    public static final String SCHEME_BASIC = "Basic";
    public static final String REALM = "insure-sample";

    // This app's paths and the browser's session cookie.
    public static final String PATH_ROOT = "/";
    public static final String PATH_LOGIN = "login";
    public static final String PATH_CALLBACK = "callback";
    public static final String PATH_POLICIES = "policies";
    public static final String PATH_TOKEN = "token";
    public static final String PATH_LOGOUT = "logout";
    public static final String PATH_API_POLICIES = "/api/policies";
    public static final String PATH_MANAGE = "manage";
    public static final String PATH_NEW = "new";
    public static final String PATH_DELETE = "delete";
    /** The path parameter holding a policy number. */
    public static final String PATH_PARAM_NUMBER = "number";
    public static final String PATH_POLICY = PATH_POLICIES + "/{" + PATH_PARAM_NUMBER + "}";
    public static final String COOKIE_SESSION = "insure_sample";

    // ---- the policy form (/manage)
    public static final String FORM_CSRF = "csrf";
    public static final String FORM_NUMBER = "number";
    public static final String FORM_PRODUCT = "product";
    public static final String FORM_INSURED = "insured";
    public static final String FORM_STATUS = "status";
    public static final String FORM_EFFECTIVE = "effective";
    public static final String FORM_EXPIRES = "expires";
    public static final String FORM_PREMIUM = "annualPremium";
    public static final String FORM_COVERAGE_NAME = "coverageName";
    public static final String FORM_COVERAGE_LIMIT = "coverageLimit";
    public static final String FORM_COVERAGE_DEDUCTIBLE = "coverageDeductible";
    /** The prefix of this app's settings in application.properties. */
    public static final String CONFIG_PREFIX = "sample";

    // Response headers not in jakarta.ws.rs.core.HttpHeaders.
    public static final String HEADER_CSP = "Content-Security-Policy";
    public static final String HEADER_CONTENT_TYPE_OPTIONS = "X-Content-Type-Options";
    public static final String HEADER_REFERRER_POLICY = "Referrer-Policy";
    public static final String NO_REFERRER = "no-referrer";
    public static final String NOSNIFF = "nosniff";
    public static final String NO_STORE = "no-store";

    // Tracing and proxies (common to the request log and the calls to the token service).
    /** The trace ID of a request, on every response (log/HttpLog). */
    public static final String HEADER_TRACE_ID = "X-Trace-Id";
    /** W3C Trace Context: kept from a caller, and sent to the token service. */
    public static final String HEADER_TRACEPARENT = "traceparent";
    public static final String HEADER_FORWARDED_FOR = "X-Forwarded-For";
    /** RFC 7239. */
    public static final String HEADER_FORWARDED = "Forwarded";
    /** The prefix of the request log's settings in application.properties. */
    public static final String CONFIG_HTTP_LOG = "http-log";
}
