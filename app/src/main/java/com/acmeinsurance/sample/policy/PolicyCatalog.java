package com.acmeinsurance.sample.policy;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * Every policy's details, from policies.json. It stands in for a policy administration system, which knows
 * nothing about who may see what: that decision comes from the access token (see {@link PolicyService}).
 */
@ApplicationScoped
public class PolicyCatalog {

    private static final String RESOURCE = "/policies.json";
    private final Map<String, Policy> byNumber;

    public PolicyCatalog(final ObjectMapper json) {
        try (InputStream in = PolicyCatalog.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException(RESOURCE + " is missing");
            }
            final List<Policy> all = json.readValue(in, new TypeReference<List<Policy>>() { });
            final Map<String, Policy> m = new TreeMap<>();
            for (final Policy p : all) {
                m.put(key(p.number()), p);
            }
            byNumber = Collections.unmodifiableMap(m);
        } catch (final IOException e) {
            throw new UncheckedIOException("Could not read " + RESOURCE, e);
        }
    }

    public Optional<Policy> find(final String number) {
        return Optional.ofNullable(number == null ? null : byNumber.get(key(number)));
    }

    /** Policy numbers compare without case, as acmePolicyNumber does in the directory. */
    private static String key(final String number) {
        return number.trim().toUpperCase(Locale.ROOT);
    }
}
