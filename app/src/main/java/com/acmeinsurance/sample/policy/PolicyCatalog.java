package com.acmeinsurance.sample.policy;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * Every policy's details, from the policies database. It stands in for a policy administration system, which knows
 * nothing about who may see or change what: those decisions come from the access token (see {@link PolicyService}).
 */
@ApplicationScoped
public class PolicyCatalog {

    private static final String SELECT_POLICY =
            "SELECT number, product, insured, status, effective, expires, annual_premium FROM policy";
    private static final String SELECT_COVERAGE =
            "SELECT policy_number, name, coverage_limit, deductible FROM coverage";
    private static final String INSERT_POLICY = "INSERT INTO policy (number, product, insured, status, effective, "
            + "expires, annual_premium) VALUES (?, ?, ?, ?, ?, ?, ?)";
    private static final String INSERT_COVERAGE = "INSERT INTO coverage (policy_number, position, name, "
            + "coverage_limit, deductible) VALUES (?, ?, ?, ?, ?)";
    private static final String UPDATE_POLICY = "UPDATE policy SET product = ?, insured = ?, status = ?, "
            + "effective = ?, expires = ?, annual_premium = ? WHERE number = ?";
    private static final String DELETE_COVERAGES = "DELETE FROM coverage WHERE policy_number = ?";
    private static final String DELETE_POLICY = "DELETE FROM policy WHERE number = ?";
    private static final String BY_NUMBER = " WHERE number = ?";
    private static final String BY_POLICY = " WHERE policy_number = ?";
    private static final String COVERAGE_ORDER = " ORDER BY policy_number, position";

    private final PolicyDatabase db;

    public PolicyCatalog(final PolicyDatabase db) {
        this.db = db;
    }

    public Optional<Policy> find(final String number) {
        if (number == null || number.isBlank()) {
            return Optional.empty();
        }
        final String n = number.trim();
        try (Connection c = db.connect()) {
            final List<Policy> found = read(c, SELECT_POLICY + BY_NUMBER, SELECT_COVERAGE + BY_POLICY
                    + COVERAGE_ORDER, n);
            return found.stream().findFirst();
        } catch (final SQLException e) {
            throw new PolicyStoreException("Could not read policy " + n, e);
        }
    }

    /** Every policy, by number. */
    public List<Policy> all() {
        try (Connection c = db.connect()) {
            return read(c, SELECT_POLICY + " ORDER BY number", SELECT_COVERAGE + COVERAGE_ORDER, null);
        } catch (final SQLException e) {
            throw new PolicyStoreException("Could not read the policies", e);
        }
    }

    /** @return false when a policy with this number (in any case) is already on file */
    public synchronized boolean create(final Policy p) {
        try (Connection c = db.connect()) {
            if (!read(c, SELECT_POLICY + BY_NUMBER, SELECT_COVERAGE + BY_POLICY, p.number()).isEmpty()) {
                return false;
            }
            c.setAutoCommit(false);
            insert(c, p);
            c.commit();
            return true;
        } catch (final SQLException e) {
            throw new PolicyStoreException("Could not add policy " + p.number(), e);
        }
    }

    /** Replaces everything but the number, coverages included. @return false when there is no such policy */
    public synchronized boolean update(final Policy p) {
        try (Connection c = db.connect()) {
            c.setAutoCommit(false);
            try (PreparedStatement s = c.prepareStatement(UPDATE_POLICY)) {
                s.setString(1, p.product());
                s.setString(2, p.insured());
                s.setString(3, p.status());
                s.setString(4, p.effective().toString());
                s.setString(5, p.expires().toString());
                s.setString(6, p.annualPremium().toPlainString());
                s.setString(7, p.number());
                if (s.executeUpdate() == 0) {
                    c.rollback();
                    return false;
                }
            }
            execute(c, DELETE_COVERAGES, p.number());
            insertCoverages(c, p);
            c.commit();
            return true;
        } catch (final SQLException e) {
            throw new PolicyStoreException("Could not change policy " + p.number(), e);
        }
    }

    /** Its coverages go with it. @return false when there is no such policy */
    public synchronized boolean delete(final String number) {
        try (Connection c = db.connect()) {
            return execute(c, DELETE_POLICY, number.trim()) > 0;
        } catch (final SQLException e) {
            throw new PolicyStoreException("Could not delete policy " + number, e);
        }
    }

    /** Writes a new policy and its coverages on a connection whose transaction the caller commits. */
    static void insert(final Connection c, final Policy p) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(INSERT_POLICY)) {
            s.setString(1, p.number());
            s.setString(2, p.product());
            s.setString(3, p.insured());
            s.setString(4, p.status());
            s.setString(5, p.effective().toString());
            s.setString(6, p.expires().toString());
            s.setString(7, p.annualPremium().toPlainString());
            s.executeUpdate();
        }
        insertCoverages(c, p);
    }

    private static void insertCoverages(final Connection c, final Policy p) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(INSERT_COVERAGE)) {
            int position = 0;
            for (final Policy.Coverage cov : p.coverages()) {
                s.setString(1, p.number());
                s.setInt(2, position++);
                s.setString(3, cov.name());
                s.setString(4, cov.limit());
                s.setString(5, cov.deductible());
                s.addBatch();
            }
            s.executeBatch();
        }
    }

    private static int execute(final Connection c, final String sql, final String number) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(sql)) {
            s.setString(1, number);
            return s.executeUpdate();
        }
    }

    /** Policies and their coverages; number null reads all of them. */
    private static List<Policy> read(final Connection c, final String policySql, final String coverageSql,
                                     final String number) throws SQLException {
        final Map<String, List<Policy.Coverage>> coverages = new LinkedHashMap<>();
        try (PreparedStatement s = c.prepareStatement(coverageSql)) {
            if (number != null) {
                s.setString(1, number);
            }
            try (ResultSet rs = s.executeQuery()) {
                while (rs.next()) {
                    coverages.computeIfAbsent(key(rs.getString(1)), k -> new ArrayList<>())
                            .add(new Policy.Coverage(rs.getString(2), rs.getString(3), rs.getString(4)));
                }
            }
        }
        final List<Policy> out = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement(policySql)) {
            if (number != null) {
                s.setString(1, number);
            }
            try (ResultSet rs = s.executeQuery()) {
                while (rs.next()) {
                    final String n = rs.getString(1);
                    out.add(new Policy(n, rs.getString(2), rs.getString(3), rs.getString(4),
                            LocalDate.parse(rs.getString(5)), LocalDate.parse(rs.getString(6)),
                            new BigDecimal(rs.getString(7)), List.copyOf(coverages.getOrDefault(key(n), List.of()))));
                }
            }
        }
        return out;
    }

    private static String key(final String number) {
        return number.toUpperCase(Locale.ROOT);
    }

    /** The database could not be read or written; the page answers 500. */
    public static final class PolicyStoreException extends RuntimeException {

        private static final long serialVersionUID = 1L;

        PolicyStoreException(final String message, final Throwable cause) {
            super(message, cause);
        }
    }
}
