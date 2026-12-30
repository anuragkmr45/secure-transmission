package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

record ApplicationCatalog(
        List<ApplicationItem> items,
        PqcCapabilitySummary pqcCapability) {
    private static final int MAXIMUM_APPLICATIONS = 200;

    ApplicationCatalog {
        items = List.copyOf(items);
        pqcCapability = pqcCapability == null
                ? PqcCapabilitySummary.unavailable()
                : pqcCapability;
    }

    static ApplicationCatalog from(JsonNode payload) {
        PayloadReader.requireObject(payload, "application catalog");
        if (PayloadReader.requiredInt(payload, "schemaVersion") != 1) {
            throw new IllegalArgumentException("Unsupported application catalog schema.");
        }
        var itemNodes = payload.get("items");
        if (itemNodes == null || !itemNodes.isArray() ||
                itemNodes.size() > MAXIMUM_APPLICATIONS) {
            throw new IllegalArgumentException("The application catalog is invalid.");
        }

        var items = new ArrayList<ApplicationItem>(itemNodes.size());
        var applicationIds = new HashSet<String>();
        for (var itemNode : itemNodes) {
            var item = ApplicationItem.from(itemNode);
            if (!applicationIds.add(item.applicationId().toLowerCase(java.util.Locale.ROOT))) {
                throw new IllegalArgumentException("The application catalog contains duplicates.");
            }
            items.add(item);
        }
        var capabilityNode = payload.get("pqcCapability");
        var capability = capabilityNode == null || capabilityNode.isNull()
                ? PqcCapabilitySummary.unavailable()
                : PqcCapabilitySummary.from(capabilityNode);
        return new ApplicationCatalog(items, capability);
    }
}
