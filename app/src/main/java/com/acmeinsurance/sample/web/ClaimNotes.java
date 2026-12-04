package com.acmeinsurance.sample.web;

import static com.acmeinsurance.sample.Constants.CLAIM_ACCOUNTS;
import static com.acmeinsurance.sample.Constants.CLAIM_ADDRESS;
import static com.acmeinsurance.sample.Constants.CLAIM_AUDIENCE;
import static com.acmeinsurance.sample.Constants.CLAIM_AUTH_TIME;
import static com.acmeinsurance.sample.Constants.CLAIM_CLIENT_ID;
import static com.acmeinsurance.sample.Constants.CLAIM_EMAIL;
import static com.acmeinsurance.sample.Constants.CLAIM_EXPIRES;
import static com.acmeinsurance.sample.Constants.CLAIM_FAMILY_NAME;
import static com.acmeinsurance.sample.Constants.CLAIM_FEATURES;
import static com.acmeinsurance.sample.Constants.CLAIM_GIVEN_NAME;
import static com.acmeinsurance.sample.Constants.CLAIM_ISSUED_AT;
import static com.acmeinsurance.sample.Constants.CLAIM_ISSUER;
import static com.acmeinsurance.sample.Constants.CLAIM_JWT_ID;
import static com.acmeinsurance.sample.Constants.CLAIM_NAME;
import static com.acmeinsurance.sample.Constants.CLAIM_NOT_BEFORE;
import static com.acmeinsurance.sample.Constants.CLAIM_PHONE_NUMBER;
import static com.acmeinsurance.sample.Constants.CLAIM_POLICIES;
import static com.acmeinsurance.sample.Constants.CLAIM_PREFERRED_USERNAME;
import static com.acmeinsurance.sample.Constants.CLAIM_SUBJECT;
import static com.acmeinsurance.sample.Constants.CLAIM_USER_TYPE;

import java.util.Map;

/** One line on each claim the token service issues, for the token page. */
final class ClaimNotes {

    private static final Map<String, String> NOTES = Map.ofEntries(
            Map.entry(CLAIM_ISSUER, "Issuer: the token service. Checked: tokens from anywhere else are refused."),
            Map.entry(CLAIM_AUDIENCE, "Audience: the APIs the token is for. Checked against sample.auth.audience."),
            Map.entry(CLAIM_SUBJECT, "Subject: the member's entryUUID in the directory. Stable across renames."),
            Map.entry(CLAIM_EXPIRES, "Expiry (seconds since 1970). Checked; the app refreshes a minute before."),
            Map.entry(CLAIM_ISSUED_AT, "Issued at."),
            Map.entry(CLAIM_NOT_BEFORE, "Not valid before."),
            Map.entry(CLAIM_JWT_ID, "This token's unique ID."),
            Map.entry(CLAIM_AUTH_TIME, "When the password was entered. Refreshes keep it."),
            Map.entry(CLAIM_CLIENT_ID, "The app the token was issued to: this one."),
            Map.entry(CLAIM_PREFERRED_USERNAME, "The uid the member signed in with."),
            Map.entry(CLAIM_NAME, "Display name, from the directory."),
            Map.entry(CLAIM_GIVEN_NAME, "First name."),
            Map.entry(CLAIM_FAMILY_NAME, "Last name."),
            Map.entry(CLAIM_EMAIL, "Email, from the directory."),
            Map.entry(CLAIM_PHONE_NUMBER, "Phone (telephoneNumber), for members and other users."),
            Map.entry(CLAIM_ADDRESS, "Mailing address (OpenID Connect address claim), for members and other users."),
            Map.entry(CLAIM_USER_TYPE, "member, agent, internal or other. Decides which grant claims follow."),
            Map.entry(CLAIM_POLICIES, "The policies this member may see (acmePolicyNumber). The app shows only these."),
            Map.entry(CLAIM_FEATURES, "Feature permissions; agents, internal and other users only."),
            Map.entry(CLAIM_ACCOUNTS, "Account grants; agents, internal and other users only."));

    private ClaimNotes() {
    }

    static String about(final String claim) {
        return NOTES.getOrDefault(claim, "");
    }
}
