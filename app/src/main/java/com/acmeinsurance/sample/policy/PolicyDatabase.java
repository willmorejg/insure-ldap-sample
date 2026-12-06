package com.acmeinsurance.sample.policy;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.jboss.logging.Logger;
import org.sqlite.SQLiteConfig;

import com.acmeinsurance.sample.SampleConfig;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * The SQLite file that holds the policies. On first use it creates the tables and copies in policies.json, once:
 * PRAGMA user_version records that it was done, so policies a tester deletes stay deleted after a restart. A
 * connection per call keeps it simple; {@link PolicyCatalog} serializes the writes.
 */
@ApplicationScoped
public class PolicyDatabase {

    private static final Logger LOG = Logger.getLogger(PolicyDatabase.class);
    private static final String SEED = "/policies.json";
    private static final String JDBC_PREFIX = "jdbc:sqlite:";
    private static final int BUSY_TIMEOUT_MS = 5000;
    /** The schema version this code writes; 0 is a new, empty file. */
    private static final int VERSION = 1;
    /** Policy numbers compare without case, as acmePolicyNumber does in the directory. */
    private static final String[] SCHEMA = {
        """
        CREATE TABLE policy (
            number         TEXT PRIMARY KEY COLLATE NOCASE,
            product        TEXT NOT NULL,
            insured        TEXT NOT NULL,
            status         TEXT NOT NULL,
            effective      TEXT NOT NULL,
            expires        TEXT NOT NULL,
            annual_premium TEXT NOT NULL
        )""",
        """
        CREATE TABLE coverage (
            policy_number  TEXT NOT NULL COLLATE NOCASE REFERENCES policy (number) ON DELETE CASCADE,
            position       INTEGER NOT NULL,
            name           TEXT NOT NULL,
            coverage_limit TEXT NOT NULL,
            deductible     TEXT NOT NULL,
            PRIMARY KEY (policy_number, position)
        )""",
    };

    private final Path file;
    private final ObjectMapper json;
    private final SQLiteConfig sqlite = new SQLiteConfig();
    private boolean ready;

    public PolicyDatabase(final SampleConfig cfg, final ObjectMapper json) {
        this.file = Path.of(cfg.db().path()).toAbsolutePath();
        this.json = json;
        sqlite.enforceForeignKeys(true);
        sqlite.setBusyTimeout(BUSY_TIMEOUT_MS);
    }

    /** A new connection; the first call creates and fills the database if it is new. */
    public synchronized Connection connect() throws SQLException {
        if (!ready) {
            prepare();
            ready = true;
        }
        return open();
    }

    private Connection open() throws SQLException {
        return sqlite.createConnection(JDBC_PREFIX + file);
    }

    private void prepare() throws SQLException {
        try {
            Files.createDirectories(file.getParent());
        } catch (final IOException e) {
            throw new SQLException("cannot create " + file.getParent(), e);
        }
        try (Connection c = open(); Statement s = c.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL");
            final int version;
            try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
                version = rs.next() ? rs.getInt(1) : 0;
            }
            if (version == 0) {
                c.setAutoCommit(false);
                for (final String sql : SCHEMA) {
                    s.execute(sql); // NOSONAR - intentional schema creation statements
                }
                final List<Policy> seed = seed();
                for (final Policy p : seed) {
                    PolicyCatalog.insert(c, p);
                }
                s.execute("PRAGMA user_version = " + VERSION);
                c.commit();
                LOG.infof("Policies database created at %s with the %d policies of %s", file, seed.size(), SEED);
            } else {
                LOG.infof("Policies database: %s", file);
            }
        }
    }

    private List<Policy> seed() {
        try (InputStream in = PolicyDatabase.class.getResourceAsStream(SEED)) {
            if (in == null) {
                throw new IllegalStateException(SEED + " is missing");
            }
            return json.readValue(in, new TypeReference<List<Policy>>() { });
        } catch (final IOException e) {
            throw new UncheckedIOException("Could not read " + SEED, e);
        }
    }
}
