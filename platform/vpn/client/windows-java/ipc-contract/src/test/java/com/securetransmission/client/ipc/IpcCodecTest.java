package com.securetransmission.client.ipc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class IpcCodecTest {
    @Test
    void requestMatchesTheDotNetWireContract() throws Exception {
        var requestId = UUID.fromString("21df0352-f306-45ec-ac52-3ec15bb8987f");
        var request = new IpcRequest(
                IpcProtocol.VERSION,
                requestId,
                IpcOperation.GET_STATUS,
                null);

        var json = new String(IpcCodec.encodeRequest(request), StandardCharsets.UTF_8);

        assertEquals(
                "{\"version\":1,\"requestId\":\"21df0352-f306-45ec-ac52-3ec15bb8987f\"," +
                        "\"operation\":\"GetStatus\",\"payload\":null}",
                json);
    }

    @Test
    void signOutMatchesTheDotNetWireOperation() throws Exception {
        var request = new IpcRequest(
                IpcProtocol.VERSION,
                UUID.randomUUID(),
                IpcOperation.SIGN_OUT,
                null);

        var json = new String(IpcCodec.encodeRequest(request), StandardCharsets.UTF_8);

        assertTrue(json.contains("\"operation\":\"SignOut\""));
    }

    @Test
    void applicationBoundConnectMatchesTheDotNetWireContract() throws Exception {
        var requestId = UUID.fromString(
                "21df0352-f306-45ec-ac52-3ec15bb8987f");
        var payload = IpcCodec.objectNode();
        ((com.fasterxml.jackson.databind.node.ObjectNode) payload).put(
                "applicationId",
                "77777777-7777-4777-8777-777777777777");
        var request = new IpcRequest(
                IpcProtocol.VERSION,
                requestId,
                IpcOperation.CONNECT,
                payload);

        var json = new String(
                IpcCodec.encodeRequest(request),
                StandardCharsets.UTF_8);

        assertEquals(
                "{\"version\":1,\"requestId\":\"21df0352-f306-45ec-ac52-3ec15bb8987f\"," +
                        "\"operation\":\"Connect\",\"payload\":{" +
                        "\"applicationId\":\"77777777-7777-4777-8777-777777777777\"}}",
                json);
    }

    @Test
    void responseRejectsDuplicateMembers() {
        var requestId = UUID.randomUUID();
        var json = ("{\"version\":1,\"requestId\":\"" + requestId +
                "\",\"success\":true,\"success\":false,\"code\":\"ok\",\"payload\":null}")
                .getBytes(StandardCharsets.UTF_8);

        assertThrows(IOException.class, () -> IpcCodec.decodeResponse(json, requestId));
    }

    @Test
    void responseRejectsMismatchedRequestId() {
        var json = ("{\"version\":1,\"requestId\":\"" + UUID.randomUUID() +
                "\",\"success\":true,\"code\":\"ok\",\"payload\":null}")
                .getBytes(StandardCharsets.UTF_8);

        assertThrows(IOException.class, () -> IpcCodec.decodeResponse(json, UUID.randomUUID()));
    }

    @Test
    void responseRejectsInconsistentSuccessCode() {
        var requestId = UUID.randomUUID();
        var json = ("{\"version\":1,\"requestId\":\"" + requestId +
                "\",\"success\":true,\"code\":\"internal_error\",\"payload\":null}")
                .getBytes(StandardCharsets.UTF_8);

        assertThrows(IOException.class, () -> IpcCodec.decodeResponse(json, requestId));
    }

    @Test
    void pipeNameIsBoundToTheWindowsSession() {
        assertEquals("SecureTransmission.VpnClient.v1.17", IpcProtocol.pipeNameForSession(17));
        assertThrows(IllegalArgumentException.class, () -> IpcProtocol.pipeNameForSession(-1));
        assertTrue(IpcProtocol.MAXIMUM_MESSAGE_BYTES >= 64 * 1024);
    }
}
