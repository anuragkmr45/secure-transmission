package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import java.net.URI;

record ApplicationItem(
        String applicationId,
        String displayName,
        URI launchUri,
        String fqdn,
        String state,
        String unavailableReason,
        long policyGeneration,
        String supportCode) {

    static ApplicationItem from(JsonNode value) {
        PayloadReader.requireObject(value, "application item");
        var uri = PayloadReader.requiredHttpsUri(value, "launchUri");
        var fqdn = PayloadReader.requiredDnsName(value, "fqdn");
        if (!uri.getHost().equalsIgnoreCase(fqdn)) {
            throw new IllegalArgumentException("Application URI and FQDN do not match.");
        }
        var state = PayloadReader.requiredText(value, "state", 32);
        if (!state.equals("available") && !state.equals("unavailable")) {
            throw new IllegalArgumentException("Application state is invalid.");
        }
        var unavailableReason = PayloadReader.optionalText(
                value,
                "unavailableReason",
                160);
        if (state.equals("unavailable") && unavailableReason.isBlank()) {
            throw new IllegalArgumentException("An unavailable application needs a reason.");
        }
        return new ApplicationItem(
                PayloadReader.requiredUuid(value, "applicationId"),
                PayloadReader.requiredText(value, "displayName", 120),
                uri,
                fqdn,
                state,
                unavailableReason,
                PayloadReader.requiredPositiveLong(value, "policyGeneration"),
                PayloadReader.requiredSafeCode(value, "supportCode"));
    }

    boolean available() {
        return state.equals("available");
    }
}
