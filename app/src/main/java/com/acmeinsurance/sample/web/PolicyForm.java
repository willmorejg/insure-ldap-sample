package com.acmeinsurance.sample.web;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import static com.acmeinsurance.sample.Constants.FORM_COVERAGE_DEDUCTIBLE;
import static com.acmeinsurance.sample.Constants.FORM_COVERAGE_LIMIT;
import static com.acmeinsurance.sample.Constants.FORM_COVERAGE_NAME;
import static com.acmeinsurance.sample.Constants.FORM_CSRF;
import static com.acmeinsurance.sample.Constants.FORM_EFFECTIVE;
import static com.acmeinsurance.sample.Constants.FORM_EXPIRES;
import static com.acmeinsurance.sample.Constants.FORM_INSURED;
import static com.acmeinsurance.sample.Constants.FORM_NUMBER;
import static com.acmeinsurance.sample.Constants.FORM_PREMIUM;
import static com.acmeinsurance.sample.Constants.FORM_PRODUCT;
import static com.acmeinsurance.sample.Constants.FORM_STATUS;
import com.acmeinsurance.sample.policy.Policy;

import jakarta.ws.rs.FormParam;

/**
 * The policy form (/manage), as typed: the page shows it again, errors and all, until it is valid. Quarkus REST
 * fills the fields (a {@code @BeanParam}), so they cannot be final.
 */
public final class PolicyForm {

    /** Letters, digits and hyphens with at least one digit (so no number reads as /manage/new), as HO-2026-000101. */
    private static final Pattern POLICY_NUMBER_PATTERN = Pattern.compile("(?=[A-Z-]*\\d)[A-Z0-9][A-Z0-9-]{1,31}");
    private static final int MAX_TEXT = 100;
    private static final int MAX_COVERAGES = 20;
    /** Empty coverage rows below the filled ones, so a coverage can be added without script. */
    private static final int SPARE_ROWS = 2;
    private static final BigDecimal MAX_PREMIUM = new BigDecimal("10000000");

    /** One coverage row as typed. */
    public record Row(String name, String limit, String deductible) {

        boolean blank() {
            return isBlank(name) && isBlank(limit) && isBlank(deductible);
        }
    }

    /** A valid form's policy, or what is wrong with it. */
    public record Checked(Policy policy, List<String> errors) {
    }

    @FormParam(FORM_CSRF)
    String csrf;
    @FormParam(FORM_NUMBER)
    String number;
    @FormParam(FORM_PRODUCT)
    String product;
    @FormParam(FORM_INSURED)
    String insured;
    @FormParam(FORM_STATUS)
    String status;
    @FormParam(FORM_EFFECTIVE)
    String effective;
    @FormParam(FORM_EXPIRES)
    String expires;
    @FormParam(FORM_PREMIUM)
    String annualPremium;
    @FormParam(FORM_COVERAGE_NAME)
    List<String> coverageName;
    @FormParam(FORM_COVERAGE_LIMIT)
    List<String> coverageLimit;
    @FormParam(FORM_COVERAGE_DEDUCTIBLE)
    List<String> coverageDeductible;

    /** An empty form, for a new policy. */
    static PolicyForm blank() {
        return new PolicyForm();
    }

    /** A policy's current values, to change. */
    static PolicyForm of(final Policy p) {
        final PolicyForm f = new PolicyForm();
        f.number = p.number();
        f.product = p.product();
        f.insured = p.insured();
        f.status = p.status();
        f.effective = p.effective().toString();
        f.expires = p.expires().toString();
        f.annualPremium = p.annualPremium().setScale(2, RoundingMode.HALF_UP).toPlainString();
        f.coverageName = new ArrayList<>();
        f.coverageLimit = new ArrayList<>();
        f.coverageDeductible = new ArrayList<>();
        for (final Policy.Coverage c : p.coverages()) {
            f.coverageName.add(c.name());
            f.coverageLimit.add(c.limit());
            f.coverageDeductible.add(c.deductible());
        }
        return f;
    }

    public String csrf() {
        return csrf;
    }

    public String number() {
        return number;
    }

    public String product() {
        return product;
    }

    public String insured() {
        return insured;
    }

    public String status() {
        return status;
    }

    public String effective() {
        return effective;
    }

    public String expires() {
        return expires;
    }

    public String annualPremium() {
        return annualPremium;
    }

    /** The rows typed so far, then {@value #SPARE_ROWS} empty ones. */
    public List<Row> rows() {
        final List<Row> rows = new ArrayList<>(typedRows());
        for (int i = 0; i < SPARE_ROWS; i++) {
            rows.add(new Row("", "", ""));
        }
        return rows;
    }

    /**
     * Checks every field; the policy is built only when there are no errors.
     *
     * @param fixedNumber the policy being changed (its number cannot change); null for a new policy
     */
    Checked check(final String fixedNumber) {
        final List<String> errors = new ArrayList<>();
        final String n = fixedNumber != null ? fixedNumber : trim(number).toUpperCase(Locale.ROOT);
        if (fixedNumber == null && !POLICY_NUMBER_PATTERN.matcher(n).matches()) {
            errors.add("Policy number: 2 to 32 letters, digits and hyphens, with at least one digit "
                    + "(for example HO-2026-000101).");
        }
        text(errors, "Product", product);
        text(errors, "Insured", insured);
        text(errors, "Status", status);
        final LocalDate from = date(errors, "Effective date", effective);
        final LocalDate to = date(errors, "Expiry date", expires);
        if (from != null && to != null && !to.isAfter(from)) {
            errors.add("Expiry date: must be after the effective date.");
        }
        final BigDecimal premium = premium(errors);
        final List<Policy.Coverage> coverages = coverages(errors);
        if (!errors.isEmpty()) {
            return new Checked(null, List.copyOf(errors));
        }
        return new Checked(new Policy(n, trim(product), trim(insured), trim(status), from, to, premium, coverages),
                List.of());
    }

    private BigDecimal premium(final List<String> errors) {
        final String raw = trim(annualPremium).replace(",", "").replace("$", "");
        try {
            final BigDecimal p = new BigDecimal(raw);
            if (p.signum() < 0 || p.compareTo(MAX_PREMIUM) >= 0 || p.stripTrailingZeros().scale() > 2) {
                errors.add("Annual premium: an amount from 0 to 9,999,999.99, at most two decimals.");
                return null;
            }
            return p.setScale(2, RoundingMode.UNNECESSARY);
        } catch (final NumberFormatException _) {
            errors.add("Annual premium: an amount such as 1284.00.");
            return null;
        }
    }

    private List<Policy.Coverage> coverages(final List<String> errors) {
        final List<Policy.Coverage> out = new ArrayList<>();
        for (final Row r : typedRows()) {
            if (r.blank()) {
                continue;
            }
            if (isBlank(r.name()) || isBlank(r.limit()) || isBlank(r.deductible())) {
                errors.add("Coverage " + (out.size() + 1) + ": needs a name, a limit and a deductible "
                        + "(write None for no deductible).");
            } else if (longest(r) > MAX_TEXT) {
                errors.add("Coverage " + (out.size() + 1) + ": at most " + MAX_TEXT + " characters a field.");
            }
            out.add(new Policy.Coverage(trim(r.name()), trim(r.limit()), trim(r.deductible())));
        }
        if (out.size() > MAX_COVERAGES) {
            errors.add("At most " + MAX_COVERAGES + " coverages.");
        }
        return List.copyOf(out);
    }

    private List<Row> typedRows() {
        final int size = Math.max(size(coverageName), Math.max(size(coverageLimit), size(coverageDeductible)));
        final List<Row> rows = new ArrayList<>();
        for (int i = 0; i < size; i++) {
            final Row r = new Row(at(coverageName, i), at(coverageLimit, i), at(coverageDeductible, i));
            if (!r.blank()) {
                rows.add(r);
            }
        }
        return rows;
    }

    private static void text(final List<String> errors, final String label, final String value) {
        if (isBlank(value)) {
            errors.add(label + ": required.");
        } else if (trim(value).length() > MAX_TEXT) {
            errors.add(label + ": at most " + MAX_TEXT + " characters.");
        }
    }

    private static LocalDate date(final List<String> errors, final String label, final String value) {
        try {
            return LocalDate.parse(trim(value));
        } catch (final DateTimeParseException _) {
            errors.add(label + ": a date such as 2026-03-01.");
            return null;
        }
    }

    private static int longest(final Row r) {
        return Math.max(trim(r.name()).length(), Math.max(trim(r.limit()).length(), trim(r.deductible()).length()));
    }

    private static int size(final List<String> l) {
        return l == null ? 0 : l.size();
    }

    private static String at(final List<String> l, final int i) {
        return l != null && i < l.size() && l.get(i) != null ? l.get(i) : "";
    }

    private static boolean isBlank(final String s) {
        return s == null || s.isBlank();
    }

    private static String trim(final String s) {
        return s == null ? "" : s.strip();
    }
}
