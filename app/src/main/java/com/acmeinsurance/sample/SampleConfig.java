package com.acmeinsurance.sample;

import static com.acmeinsurance.sample.Constants.CONFIG_PREFIX;
import static com.acmeinsurance.sample.Constants.PATH_CALLBACK;
import static com.acmeinsurance.sample.Constants.PATH_ROOT;

import io.smallrye.config.ConfigMapping;

/** Settings from application.properties (sample.*). */
@ConfigMapping(prefix = CONFIG_PREFIX)
public interface SampleConfig {

    /** This app's address as the browser sees it; the redirect URI is {publicUrl}/callback. */
    String publicUrl();

    Auth auth();

    Db db();

    /** The policies database. */
    interface Db {

        /** The SQLite file; created, with its folder, on first start. */
        String path();
    }

    /** The token service and this app's registration with it. */
    interface Auth {

        /** The token service's base URL, which is also the issuer of its tokens. */
        String serverUrl();

        /** The audience every access token must carry. */
        String audience();

        String clientId();

        /** Empty when not configured: sign-in then fails at the token endpoint. */
        String clientSecret();
    }

    default String redirectUri() {
        return publicUrl() + PATH_ROOT + PATH_CALLBACK;
    }
}
