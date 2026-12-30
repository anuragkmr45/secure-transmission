package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.regex.Pattern;

record PqcCapabilitySummary(
        boolean verified,
        String artifactSha256,
        String baseKeyExchange,
        String additionalKeyExchange,
        String trafficCipher,
        Instant verifiedAt,
        Instant validUntil) {
    private static final Pattern SHA256 = Pattern.compile("^[a-f0-9]{64}$");

    static PqcCapabilitySummary unavailable() {
        return new PqcCapabilitySummary(
                false, "", "", "", "", Instant.EPOCH, Instant.EPOCH);
    }

    static PqcCapabilitySummary from(JsonNode value) {
        PayloadReader.requireObject(value, "PQC capability summary");
        var architecture = PayloadReader.requiredText(
                value, "architectureLabel", 64);
        var verified = PayloadReader.requiredBoolean(value, "verified");
        var state = PayloadReader.requiredText(value, "state", 64);
        if (!architecture.equals("PQC-grade architecture") ||
                !state.equals(verified
                        ? "hybrid-pqc-capability-verified"
                        : "verification-not-current")) {
            throw new IllegalArgumentException(
                    "The PQC capability state is invalid.");
        }
        if (!verified) {
            return unavailable();
        }

        var evidence = value.get("evidence");
        PayloadReader.requireObject(evidence, "verified PQC capability evidence");
        var artifactSha256 = PayloadReader.requiredText(
                evidence, "artifactSha256", 64);
        var baseKeyExchange = PayloadReader.requiredText(
                evidence, "baseKeyExchange", 32);
        var additionalKeyExchange = PayloadReader.requiredText(
                evidence, "additionalKeyExchange", 32);
        var trafficCipher = PayloadReader.requiredText(
                evidence, "trafficCipher", 32);
        var rekey = PayloadReader.requiredBoolean(evidence, "rekeyVerified");
        var downgrade = PayloadReader.requiredBoolean(
                evidence, "downgradeRejectionVerified");
        try {
            var verifiedAt = Instant.parse(PayloadReader.requiredText(
                    evidence, "verifiedAt", 64));
            var validUntil = Instant.parse(PayloadReader.requiredText(
                    evidence, "validUntil", 64));
            var now = Instant.now();
            if (!SHA256.matcher(artifactSha256).matches() ||
                    !baseKeyExchange.equals("X25519") ||
                    !additionalKeyExchange.equals("ML-KEM-768") ||
                    !trafficCipher.equals("AES-256-GCM") ||
                    !rekey || !downgrade ||
                    verifiedAt.isAfter(now.plus(1, ChronoUnit.MINUTES)) ||
                    !validUntil.isAfter(now) ||
                    !validUntil.isAfter(verifiedAt)) {
                throw new IllegalArgumentException(
                        "The verified PQC capability evidence is invalid or stale.");
            }
            return new PqcCapabilitySummary(
                    true,
                    artifactSha256,
                    baseKeyExchange,
                    additionalKeyExchange,
                    trafficCipher,
                    verifiedAt,
                    validUntil);
        } catch (DateTimeException exception) {
            throw new IllegalArgumentException(
                    "The PQC capability evidence time is invalid.", exception);
        }
    }

    String algorithmSummary() {
        return verified
                ? baseKeyExchange + " + " + additionalKeyExchange +
                        " / " + trafficCipher
                : "Fresh hash-bound capability evidence is required for the verified state.";
    }
}
