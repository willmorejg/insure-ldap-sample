package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.CONFIG_PREFIX;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;

import java.util.Optional;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;

/** Settings from application.properties (sample.*). */
@ConfigMapping(prefix = CONFIG_PREFIX)
public interface SampleConfig {

    /** This app's address as the browser sees it; the redirect URI is {publicUrl}/callback. */
    String publicUrl();

    Auth auth();

    /** Microsoft Entra ID, when sample.auth.provider is entra (SAMPLE_AUTH=entra). */
    Entra entra();

    Db db();

    /** The policies database. */
    interface Db {

        /** The SQLite file; created, with its folder, on first start. */
        String path();
    }

    /** Who signs people in and issues the access tokens this app trusts. */
    enum Provider {
        /** sf-ldap-sync's token service (OpenLDAP). */
        TOKEN_SERVICE,
        /** Microsoft Entra ID (External ID): an emailed one-time code; tokens for acme-insurance-api. */
        ENTRA
    }

    /** The token service and this app's registration with it. */
    interface Auth {

        /** token-service (the default) or entra. */
        @WithDefault("token-service")
        Provider provider();

        /** The token service's base URL, which is also the issuer of its tokens. */
        String serverUrl();

        /** The audience every access token must carry. */
        String audience();

        String clientId();

        /** Empty when not configured: sign-in then fails at the token endpoint. */
        String clientSecret();
    }

    /** The Entra tenant and this app's registration in it (entra/setup.sh in sf-ldap-sync writes these to .env). */
    interface Entra {

        /** https://{subdomain}.ciamlogin.com/{tenant ID} */
        Optional<String> authority();

        /** The insure-sample app registration. */
        Optional<String> clientId();

        Optional<String> clientSecret();

        /** acme-insurance-api: the audience of the access tokens, and the API whose access scope is asked for. */
        Optional<String> apiAppId();
    }

    default boolean entraSignIn() {
        return auth().provider() == Provider.ENTRA;
    }

    default String clientId() {
        return entraSignIn() ? required(entra().clientId(), "ENTRA_SAMPLE_CLIENT_ID") : auth().clientId();
    }

    default String clientSecret() {
        return entraSignIn() ? required(entra().clientSecret(), "ENTRA_SAMPLE_CLIENT_SECRET") : auth().clientSecret();
    }

    /** The audience every access token must carry. */
    default String audience() {
        return entraSignIn() ? required(entra().apiAppId(), "ENTRA_API_APP_ID") : auth().audience();
    }

    /** Who signs people in, as the home page names it. */
    default String signInService() {
        return entraSignIn() ? required(entra().authority(), "ENTRA_AUTHORITY") : auth().serverUrl();
    }

    private static String required(final Optional<String> value, final String env) {
        return value.filter(v -> !v.isBlank()).orElseThrow(() -> new IllegalStateException(
                env + " is not set (SAMPLE_AUTH=entra): run entra/setup.sh in sf-ldap-sync"));
    }

    default String redirectUri() {
        return publicUrl() + PATH_ROOT + PATH_CALLBACK;
    }
}
