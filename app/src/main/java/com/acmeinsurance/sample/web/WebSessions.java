package com.acmeinsurance.sample.web;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.acmeinsurance.sample.auth.Pkce;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * Sessions in memory: a restart signs everyone out, which suits a sample. A real app with more than one
 * instance would keep them in a shared store.
 */
@ApplicationScoped
public class WebSessions {

    /** Matches the token service's longest session (24 hours after the password was entered). */
    private static final Duration IDLE_LIMIT = Duration.ofHours(24);
    private final Map<String, WebSession> sessions = new ConcurrentHashMap<>();

    WebSession create() {
        sweep();
        final WebSession s = new WebSession(Pkce.random(32));
        sessions.put(s.id(), s);
        return s;
    }

    Optional<WebSession> find(final String id) {
        if (id == null) {
            return Optional.empty();
        }
        final WebSession s = sessions.get(id);
        if (s == null || s.lastSeen().isBefore(Instant.now().minus(IDLE_LIMIT))) {
            sessions.remove(id);
            return Optional.empty();
        }
        s.touch();
        return Optional.of(s);
    }

    void remove(final String id) {
        if (id != null) {
            sessions.remove(id);
        }
    }

    private void sweep() {
        final Instant cutoff = Instant.now().minus(IDLE_LIMIT);
        sessions.values().removeIf(s -> s.lastSeen().isBefore(cutoff));
    }
}
