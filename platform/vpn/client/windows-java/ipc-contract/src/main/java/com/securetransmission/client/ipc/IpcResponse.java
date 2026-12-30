package com.securetransmission.client.ipc;

import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

@JsonPropertyOrder({"version", "requestId", "success", "code", "payload"})
public record IpcResponse(
        int version,
        UUID requestId,
        boolean success,
        String code,
        JsonNode payload) {

    private static final Pattern SAFE_CODE = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");

    public IpcResponse {
        Objects.requireNonNull(requestId, "requestId");
        Objects.requireNonNull(code, "code");
        if (version != IpcProtocol.VERSION || !SAFE_CODE.matcher(code).matches() ||
                success != code.equals("ok") ||
                (!success && payload != null && !payload.isNull())) {
            throw new IllegalArgumentException("The IPC response contract is invalid.");
        }
    }
}
