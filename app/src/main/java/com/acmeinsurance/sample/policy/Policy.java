package com.acmeinsurance.sample.policy;

import java.math.BigDecimal;
import java.text.NumberFormat;
import java.time.LocalDate;
import java.util.List;
import java.util.Locale;

/** A policy's details, as a policy administration system would hold them. Sample data only. */
public record Policy(String number, String product, String insured, String status, LocalDate effective,
                     LocalDate expires, BigDecimal annualPremium, List<Coverage> coverages) {

    /** The annual premium as the page shows it, for example $1,284.00. */
    public String premium() {
        return NumberFormat.getCurrencyInstance(Locale.US).format(annualPremium);
    }

    /** One line of cover. */
    public record Coverage(String name, String limit, String deductible) {
    }
}
