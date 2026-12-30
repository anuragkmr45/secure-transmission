package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;

record PqcConnectionTelemetry(
        String state,
        String primaryKeyExchange,
        String additionalKeyExchange,
        String trafficCipher,
        boolean approvedProposalMatched,
        boolean downgradeRejectionRecorded,
        boolean hybridPqcConnectionVerified) {

    private static final String X25519 = "X25519";
    private static final String ML_KEM_768 = "ML-KEM-768";
    private static final String AES_256_GCM = "AES-256-GCM";

    static PqcConnectionTelemetry disconnected() {
        return new PqcConnectionTelemetry(
                "disconnected", "", "", "", false, false, false);
    }

    static PqcConnectionTelemetry from(JsonNode value) {
        PayloadReader.requireObject(value, "connection security telemetry");
        var state = PayloadReader.requiredText(value, "state", 32);
        var primary = PayloadReader.optionalText(value, "primaryKeyExchange", 64);
        var additional = PayloadReader.optionalText(value, "additionalKeyExchange", 64);
        var traffic = PayloadReader.optionalText(value, "trafficCipher", 64);
        var proposalMatched = PayloadReader.requiredBoolean(
                value, "approvedProposalMatched");
        var downgradeRejected = PayloadReader.requiredBoolean(
                value, "downgradeRejectionRecorded");
        var serverVerified = PayloadReader.requiredBoolean(
                value, "hybridPqcConnectionVerified");
        var exactHybridEvidence = state.equals("connected") &&
                primary.equals(X25519) &&
                additional.equals(ML_KEM_768) &&
                traffic.equals(AES_256_GCM) &&
                proposalMatched &&
                downgradeRejected;
        if ((!state.equals("connected") && !state.equals("disconnected")) ||
                (state.equals("connected") && (primary.isBlank() || traffic.isBlank())) ||
                (state.equals("disconnected") &&
                        (!primary.isBlank() || !additional.isBlank() || !traffic.isBlank() ||
                                proposalMatched || downgradeRejected)) ||
                serverVerified != exactHybridEvidence) {
            throw new IllegalArgumentException(
                    "The connection security telemetry is internally inconsistent.");
        }

        return new PqcConnectionTelemetry(
                state,
                primary,
                additional,
                traffic,
                proposalMatched,
                downgradeRejected,
                exactHybridEvidence);
    }

    String algorithmSummary() {
        if (state.equals("disconnected")) {
            return "Connection telemetry appears after tunnel establishment.";
        }
        var additionalText = additionalKeyExchange.isBlank()
                ? "None recorded"
                : additionalKeyExchange;
        return "Primary exchange: " + primaryKeyExchange + System.lineSeparator() +
                "Additional exchange: " + additionalText + System.lineSeparator() +
                "Traffic protection: " + trafficCipher;
    }
}
