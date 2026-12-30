package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Set;

record ClientStatus(
        String displayStatus,
        boolean protectionActive,
        String protectionStatusCode,
        long policyGeneration,
        String connectionState,
        String authenticationState,
        String authenticationLastFailureCode,
        String activeApplicationId,
        String primaryAction,
        String pqcArchitectureLabel,
        PqcConnectionTelemetry connectionSecurity,
        DevicePostureSummary devicePosture) {

    private static final Set<String> CONNECTION_STATES = Set.of(
            "DisconnectedProtected",
            "ApplyingProtection",
            "Connecting",
            "Connected",
            "Disconnecting",
            "FaultedProtected",
            "RecoveringProtected",
            "RecoveryExhaustedProtected");
    private static final Set<String> AUTHENTICATION_STATES = Set.of(
            "SignedOut",
            "SignInPending",
            "Authenticated",
            "Failed");
    private static final Set<String> SAFETY_REVIEW_FAILURE_CODES = Set.of(
            "device_install_binding_review_required",
            "device_posture_review_required");

    static ClientStatus from(JsonNode payload) {
        PayloadReader.requireObject(payload, "status payload");
        var schemaVersion = PayloadReader.requiredInt(payload, "schemaVersion");
        if (schemaVersion != 2) {
            throw new IllegalArgumentException("Unsupported status schema.");
        }
        var protectionActive = PayloadReader.requiredBoolean(payload, "protectionActive");
        var connectionState = PayloadReader.requiredText(payload, "connectionState", 64);
        var authenticationState = PayloadReader.requiredText(payload, "authenticationState", 64);
        var authenticationLastFailureCode =
                PayloadReader.optionalSafeCode(payload, "lastSignInFailure");
        var activeApplicationId =
                PayloadReader.optionalUuid(payload, "activeApplicationId");
        var primaryAction = PayloadReader.requiredAction(payload, "primaryAction");
        var architectureLabel = payload.has("pqcArchitectureLabel")
                ? PayloadReader.requiredText(payload, "pqcArchitectureLabel", 64)
                : "PQC-grade architecture";
        if (!architectureLabel.equals("PQC-grade architecture")) {
            throw new IllegalArgumentException("The PQC architecture label is invalid.");
        }
        var connectionSecurity = payload.has("connectionSecurity") &&
                !payload.get("connectionSecurity").isNull()
                ? PqcConnectionTelemetry.from(payload.get("connectionSecurity"))
                : PqcConnectionTelemetry.disconnected();
        var devicePosture = DevicePostureSummary.from(payload.get("devicePosture"));
        if (!CONNECTION_STATES.contains(connectionState) ||
                !AUTHENTICATION_STATES.contains(authenticationState) ||
                (!protectionActive && !primaryAction.equals("wait")) ||
                (primaryAction.equals("disconnect") && !connectionState.equals("Connected")) ||
                (primaryAction.equals("connect") &&
                        !authenticationState.equals("Authenticated")) ||
                (connectionState.equals("RecoveringProtected") &&
                        !primaryAction.equals("wait")) ||
                (connectionState.equals("RecoveryExhaustedProtected") &&
                        !(primaryAction.equals("wait") ||
                                (primaryAction.equals("selectApplication") &&
                                        authenticationState.equals("Authenticated")))) ||
                (connectionState.equals("Connected") !=
                        !activeApplicationId.isEmpty()) ||
                (connectionState.equals("Connected") !=
                        connectionSecurity.state().equals("connected")) ||
                !hasValidSafetyRecoveryState(
                        authenticationState,
                        authenticationLastFailureCode,
                        primaryAction) ||
                (devicePosture.requiresWait() && !primaryAction.equals("wait"))) {
            throw new IllegalArgumentException("The status state machine is invalid.");
        }
        return new ClientStatus(
                PayloadReader.requiredText(payload, "displayStatus", 256),
                protectionActive,
                PayloadReader.requiredSafeCode(payload, "protectionStatusCode"),
                PayloadReader.requiredPositiveLong(payload, "policyGeneration"),
                connectionState,
                authenticationState,
                authenticationLastFailureCode,
                activeApplicationId,
                primaryAction,
                architectureLabel,
                connectionSecurity,
                devicePosture);
    }

    private static boolean hasValidSafetyRecoveryState(
            String authenticationState,
            String failureCode,
            String primaryAction) {
        if (failureCode.equals("network_connection_lost_sign_in_required")) {
            return (authenticationState.equals("Failed") &&
                    primaryAction.equals("wait")) ||
                    (authenticationState.equals("SignedOut") &&
                            (primaryAction.equals("wait") ||
                                    primaryAction.equals("signIn")));
        }

        return !SAFETY_REVIEW_FAILURE_CODES.contains(failureCode) ||
                ((authenticationState.equals("Failed") ||
                        authenticationState.equals("SignedOut")) &&
                        primaryAction.equals("wait"));
    }
}
