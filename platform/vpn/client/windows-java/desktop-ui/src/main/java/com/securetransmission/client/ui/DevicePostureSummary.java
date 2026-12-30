package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Set;
import java.util.regex.Pattern;

record DevicePostureSummary(String state, String lastFailureCode) {
    private static final DevicePostureSummary NOT_REPORTED =
            new DevicePostureSummary("", "");
    private static final Set<String> STATES = Set.of(
            "starting",
            "healthy",
            "review",
            "reconciled",
            "pending",
            "degraded",
            "contained",
            "blocked");
    private static final Pattern FAILURE_CODE = Pattern.compile(
            "^[a-z][a-z0-9_]{2,95}$");

    static DevicePostureSummary from(JsonNode payload) {
        if (payload == null || payload.isNull()) {
            return NOT_REPORTED;
        }

        PayloadReader.requireObject(payload, "device posture status");
        var state = PayloadReader.requiredText(payload, "state", 32);
        var lastFailureCode = PayloadReader.optionalText(
                payload,
                "lastFailureCode",
                96);
        if (!STATES.contains(state) ||
                (!lastFailureCode.isEmpty() &&
                        !FAILURE_CODE.matcher(lastFailureCode).matches())) {
            throw new IllegalArgumentException(
                    "The device posture status is invalid.");
        }

        return new DevicePostureSummary(state, lastFailureCode);
    }

    boolean isSafetyCheckPending() {
        return state.equals("starting") ||
                state.equals("pending") ||
                state.equals("degraded");
    }

    boolean requiresAdministratorReview() {
        return state.equals("contained") || state.equals("blocked");
    }

    boolean requiresWait() {
        return state.equals("starting") ||
                state.equals("contained") ||
                state.equals("blocked");
    }
}
