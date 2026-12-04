package com.acmeinsurance.sample.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.acmeinsurance.sample.auth.Member;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * The authorization rule, in one place: a member sees a policy only when its number is in the policies claim
 * of their access token. The grant lives in the directory (acmePolicyNumber on the member's entry), the token
 * service copies it into the token, and this app only reads the token. It never asks the directory itself.
 */
@ApplicationScoped
public class PolicyService {

    /** What one member may see: the policies found, and numbers on the token this catalog has no details for. */
    public record Held(List<Policy> policies, List<String> withoutDetails) {
    }

    /** Why a policy is not shown. */
    public enum Refusal {
        /** The token has no policies claim: not a member or other user. */
        NOT_A_POLICYHOLDER,
        /** The number is not in the token's policies claim. */
        NOT_HELD,
        /** Held, but there are no details for it. */
        UNKNOWN
    }

    /** A policy, or the reason it is refused. */
    public record Lookup(Optional<Policy> policy, Refusal refusal) {
    }

    private final PolicyCatalog catalog;

    public PolicyService(final PolicyCatalog catalog) {
        this.catalog = catalog;
    }

    public Held heldBy(final Member member) {
        final List<Policy> found = new ArrayList<>();
        final List<String> missing = new ArrayList<>();
        if (member.holdsPolicies()) {
            for (final String number : member.policies()) {
                catalog.find(number).ifPresentOrElse(found::add, () -> missing.add(number));
            }
        }
        return new Held(List.copyOf(found), List.copyOf(missing));
    }

    public Lookup lookup(final Member member, final String number) {
        if (!member.holdsPolicies()) {
            return new Lookup(Optional.empty(), Refusal.NOT_A_POLICYHOLDER);
        }
        if (!member.holds(number)) {
            // Checked before the catalog, so the answer does not tell whether someone else's policy exists.
            return new Lookup(Optional.empty(), Refusal.NOT_HELD);
        }
        final Optional<Policy> p = catalog.find(number);
        return new Lookup(p, p.isPresent() ? null : Refusal.UNKNOWN);
    }
}
