package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;

record ApplicationTunnelConnection(
        String applicationId,
        String tunnelInstanceId) {

    static ApplicationTunnelConnection from(JsonNode payload) {
        PayloadReader.requireObject(payload, "application tunnel connection payload");
        if (PayloadReader.requiredInt(payload, "schemaVersion") != 1) {
            throw new IllegalArgumentException(
                    "Unsupported application tunnel connection schema.");
        }

        return new ApplicationTunnelConnection(
                PayloadReader.requiredUuid(payload, "applicationId"),
                PayloadReader.requiredUuid(payload, "tunnelInstanceId"));
    }

    ApplicationTunnelConnection requireSelectedApplication(
            String selectedApplicationId) {
        if (selectedApplicationId == null ||
                !applicationId.equalsIgnoreCase(selectedApplicationId)) {
            throw new IllegalArgumentException(
                    "The connected application does not match the selection.");
        }
        return this;
    }
}
