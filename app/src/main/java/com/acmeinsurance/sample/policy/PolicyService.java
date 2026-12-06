package com.acmeinsurance.sample.policy;

import static com.acmeinsurance.sample.Constants.FEATURE_TESTER;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jboss.logging.Logger;

import com.acmeinsurance.sample.auth.Member;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * The authorization rules, in one place, both read from the access token (this app never asks the directory):
 * <ul>
 * <li>A member sees a policy only when its number is in the policies claim. The grant lives in the directory
 * (acmePolicyNumber on the member's entry), and the token service copies it into the token.</li>
 * <li>A tester (the tester feature in the features claim, from acmeFeatureDN) reads, adds, changes and deletes
 * every policy. There is no read-only tester.</li>
 * </ul>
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

    private static final Logger LOG = Logger.getLogger(PolicyService.class);
    private final PolicyCatalog catalog;

    public PolicyService(final PolicyCatalog catalog) {
        this.catalog = catalog;
    }

    /** Thrown when someone without the tester feature tries to maintain policies. */
    public static final class NotATester extends Exception {

        private static final long serialVersionUID = 1L;

        NotATester(final Member m) {
            super(m.username() + " does not have the " + FEATURE_TESTER + " feature", null, false, false);
        }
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

    /** The second rule: testers maintain the policies. */
    public boolean canMaintain(final Member member) {
        return member.hasFeature(FEATURE_TESTER);
    }

    public List<Policy> all(final Member member) throws NotATester {
        check(member);
        return catalog.all();
    }

    public Optional<Policy> find(final Member member, final String number) throws NotATester {
        check(member);
        return catalog.find(number);
    }

    /** @return false when the number is already on file */
    public boolean create(final Member member, final Policy p) throws NotATester {
        check(member);
        final boolean done = catalog.create(p);
        if (done) {
            LOG.infof("Policy %s added by %s", p.number(), member.username());
        }
        return done;
    }

    /** @return false when there is no such policy */
    public boolean update(final Member member, final Policy p) throws NotATester {
        check(member);
        final boolean done = catalog.update(p);
        if (done) {
            LOG.infof("Policy %s changed by %s", p.number(), member.username());
        }
        return done;
    }

    /** @return false when there is no such policy */
    public boolean delete(final Member member, final String number) throws NotATester {
        check(member);
        final boolean done = catalog.delete(number);
        if (done) {
            LOG.infof("Policy %s deleted by %s", number, member.username());
        }
        return done;
    }

    private void check(final Member member) throws NotATester {
        if (!canMaintain(member)) {
            throw new NotATester(member);
        }
    }
}
