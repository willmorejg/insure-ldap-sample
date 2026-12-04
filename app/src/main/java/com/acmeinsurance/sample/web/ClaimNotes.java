package com.acmeinsurance.sample.web;

import java.util.Map;

/** One line on each claim the token service issues, for the token page. */
final class ClaimNotes {

    private static final Map<String, String> NOTES = Map.ofEntries(
            Map.entry("iss", "Issuer: the token service. Checked: tokens from anywhere else are refused."),
            Map.entry("aud", "Audience: the APIs the token is for. Checked against sample.auth.audience."),
            Map.entry("sub", "Subject: the member's entryUUID in the directory. Stable across renames."),
            Map.entry("exp", "Expiry (seconds since 1970). Checked; the app refreshes a minute before."),
            Map.entry("iat", "Issued at."),
            Map.entry("nbf", "Not valid before."),
            Map.entry("jti", "This token's unique ID."),
            Map.entry("auth_time", "When the password was entered. Refreshes keep it."),
            Map.entry("client_id", "The app the token was issued to: this one."),
            Map.entry("preferred_username", "The uid the member signed in with."),
            Map.entry("name", "Display name, from the directory."),
            Map.entry("given_name", "First name."),
            Map.entry("family_name", "Last name."),
            Map.entry("email", "Email, from the directory."),
            Map.entry("phone_number", "Phone (telephoneNumber), for members and other users."),
            Map.entry("address", "Mailing address (OpenID Connect address claim), for members and other users."),
            Map.entry("user_type", "member, agent, internal or other. Decides which grant claims follow."),
            Map.entry("policies", "The policies this member may see (acmePolicyNumber). The app shows only these."),
            Map.entry("features", "Feature permissions; agents, internal and other users only."),
            Map.entry("accounts", "Account grants; agents, internal and other users only."));

    private ClaimNotes() {
    }

    static String about(final String claim) {
        return NOTES.getOrDefault(claim, "");
    }
}
