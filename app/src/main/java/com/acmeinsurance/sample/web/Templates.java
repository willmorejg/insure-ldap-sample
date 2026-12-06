package com.acmeinsurance.sample.web;

import java.util.List;

import com.acmeinsurance.sample.auth.Member;
import com.acmeinsurance.sample.policy.Policy;
import com.acmeinsurance.sample.policy.PolicyService;

import io.quarkus.qute.CheckedTemplate;
import io.quarkus.qute.TemplateInstance;

/** The pages, in src/main/resources/templates; Qute checks each template against these parameters at build. */
@CheckedTemplate
final class Templates {

    private Templates() {
    }

    /** One claim of the token page. */
    record Claim(String name, String value, String about) {
    }

    static native TemplateInstance home(String tokenService);

    static native TemplateInstance policies(Member member, PolicyService.Held held);

    static native TemplateInstance policy(Member member, Policy policy);

    static native TemplateInstance token(Member member, String header, List<Claim> claims, long secondsLeft);

    /** Policy maintenance (testers): every policy, and a notice about the last change (may be null). */
    static native TemplateInstance manage(Member member, List<Policy> policies, String notice);

    /** A new policy (creating) or a change to one, with what is wrong with the last attempt. */
    static native TemplateInstance policyForm(Member member, PolicyForm form, List<String> errors, boolean creating,
                                              String csrf);

    static native TemplateInstance policyDelete(Member member, Policy policy, String csrf);

    static native TemplateInstance problem(Member member, String title, String message, boolean signIn);
}
