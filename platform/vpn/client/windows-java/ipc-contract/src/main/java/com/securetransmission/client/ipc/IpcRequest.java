package com.securetransmission.client.ipc;

import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.Objects;
import java.util.UUID;

@JsonPropertyOrder({"version", "requestId", "operation", "payload"})
public record IpcRequest(
        int version,
        UUID requestId,
        IpcOperation operation,
        JsonNode payload) {

    public IpcRequest {
        if (version != IpcProtocol.VERSION) {
            throw new IllegalArgumentException("Unsupported IPC protocol version.");
        }
        Objects.requireNonNull(requestId, "requestId");
        if (requestId.equals(new UUID(0, 0))) {
            throw new IllegalArgumentException("The IPC request ID cannot be empty.");
        }
        Objects.requireNonNull(operation, "operation");
    }

    public static IpcRequest create(IpcOperation operation, JsonNode payload) {
        return new IpcRequest(IpcProtocol.VERSION, UUID.randomUUID(), operation, payload);
    }
}
