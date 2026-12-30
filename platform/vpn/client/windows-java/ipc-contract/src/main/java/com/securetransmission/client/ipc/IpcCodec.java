package com.securetransmission.client.ipc;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.io.IOException;
import java.util.UUID;

public final class IpcCodec {
    private static final ObjectMapper MAPPER = JsonMapper.builder(
                    JsonFactory.builder()
                            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                            .streamReadConstraints(StreamReadConstraints.builder()
                                    .maxNestingDepth(16)
                                    .maxStringLength(IpcProtocol.MAXIMUM_MESSAGE_BYTES)
                                    .maxNumberLength(128)
                                    .build())
                            .build())
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT)
            .build();

    private IpcCodec() {
    }

    public static byte[] encodeRequest(IpcRequest request) throws IOException {
        var encoded = MAPPER.writeValueAsBytes(request);
        requireBounded(encoded);
        return encoded;
    }

    public static IpcResponse decodeResponse(byte[] encoded, UUID expectedRequestId)
            throws IOException {
        requireBounded(encoded);
        var response = MAPPER.readValue(encoded, IpcResponse.class);
        if (!response.requestId().equals(expectedRequestId)) {
            throw new IOException("The IPC response request ID does not match.");
        }
        return response;
    }

    public static JsonNode objectNode() {
        return MAPPER.createObjectNode();
    }

    private static void requireBounded(byte[] encoded) throws IOException {
        if (encoded == null || encoded.length == 0 ||
                encoded.length > IpcProtocol.MAXIMUM_MESSAGE_BYTES) {
            throw new IOException("The IPC message length is invalid.");
        }
    }
}
