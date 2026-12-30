package com.securetransmission.client.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securetransmission.client.ipc.IpcCodec;
import java.io.IOException;
import java.time.Instant;
import java.util.Locale;
import org.junit.jupiter.api.Test;

final class PayloadReaderTest {
    private static final String APPLICATION_ID =
            "77777777-7777-4777-8777-777777777777";

    @Test
    void applicationRequiresMatchingHttpsHost() {
        var item = IpcCodec.objectNode();
        ((com.fasterxml.jackson.databind.node.ObjectNode) item)
                .put("applicationId", APPLICATION_ID)
                .put("displayName", "Approved App")
                .put("launchUri", "https://app.example.test/")
                .put("fqdn", "app.example.test")
                .put("state", "available")
                .putNull("unavailableReason")
                .put("policyGeneration", 42)
                .put("supportCode", "APP_READY");

        assertEquals("app.example.test", ApplicationItem.from(item).fqdn());

        ((com.fasterxml.jackson.databind.node.ObjectNode) item)
                .put("launchUri", "https://attacker.example.test/");
        assertThrows(IllegalArgumentException.class, () -> ApplicationItem.from(item));
    }

    @Test
    void statusRejectsUnknownPrimaryAction() {
        var status = IpcCodec.objectNode();
        ((com.fasterxml.jackson.databind.node.ObjectNode) status)
                .put("schemaVersion", 2)
                .put("displayStatus", "Protected")
                .put("protectionActive", true)
                .put("protectionStatusCode", "ok")
                .put("policyGeneration", 1)
                .put("connectionState", "Connected")
                .put("authenticationState", "Authenticated")
                .put("primaryAction", "formatDisk");

        assertThrows(IllegalArgumentException.class, () -> ClientStatus.from(status));
    }

    @Test
    void statusReadsDotNetNetworkLossAndRecoveryWireShapes()
            throws IOException {
        try (var stream = PayloadReaderTest.class.getResourceAsStream(
                "dotnet-client-status-v2-network-loss.json")) {
            assertNotNull(stream);
            var status = (ObjectNode) new ObjectMapper().readTree(stream);

            assertFalse(status.has("authenticationLastFailureCode"));
            assertEquals(
                    "network_connection_lost_sign_in_required",
                    ClientStatus.from(status).authenticationLastFailureCode());

            status.put("primaryAction", "signIn");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(status));

            status.put("authenticationState", "SignedOut");
            var recovered = ClientStatus.from(status);
            assertEquals("signIn", recovered.primaryAction());
            assertEquals("SignedOut", recovered.authenticationState());

            status.put("primaryAction", "wait");
            status.put("protectionActive", false);
            var recoveredWaitingForSafetyChecks = ClientStatus.from(status);
            assertEquals("wait", recoveredWaitingForSafetyChecks.primaryAction());
            assertEquals(
                    "SignedOut",
                    recoveredWaitingForSafetyChecks.authenticationState());
        }
    }

    @Test
    void statusReadsProtectedTunnelRecoveryPhases() throws IOException {
        try (var stream = PayloadReaderTest.class.getResourceAsStream(
                "dotnet-client-status-v2-network-loss.json")) {
            assertNotNull(stream);
            var status = (ObjectNode) new ObjectMapper().readTree(stream);
            status.remove("lastSignInFailure");
            status.put("authenticationState", "Authenticated");
            status.put("connectionState", "RecoveringProtected");
            status.put("primaryAction", "wait");

            var recovering = ClientStatus.from(status);
            assertEquals("RecoveringProtected", recovering.connectionState());
            assertEquals("wait", recovering.primaryAction());

            status.put("connectionState", "RecoveryExhaustedProtected");
            status.put("primaryAction", "selectApplication");
            var exhausted = ClientStatus.from(status);
            assertEquals(
                    "RecoveryExhaustedProtected",
                    exhausted.connectionState());
            assertEquals("selectApplication", exhausted.primaryAction());

            status.put("authenticationState", "SignedOut");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(status));

            status.put("authenticationState", "Authenticated");
            status.put("connectionState", "RecoveringProtected");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(status));
        }
    }

    @Test
    void statusReadsPostureWaitContractAndRejectsSignInContradiction()
            throws IOException {
        try (var stream = PayloadReaderTest.class.getResourceAsStream(
                "dotnet-client-status-v2-network-loss.json")) {
            assertNotNull(stream);
            var status = (ObjectNode) new ObjectMapper().readTree(stream);
            status.put("authenticationState", "SignedOut");
            status.put("lastSignInFailure", "device_posture_review_required");
            status.put("primaryAction", "wait");
            var posture = status.putObject("devicePosture");
            posture.put("state", "blocked")
                    .put("lastFailureCode", "posture_security_failure");

            var blocked = ClientStatus.from(status);
            assertEquals("blocked", blocked.devicePosture().state());
            assertEquals(
                    "posture_security_failure",
                    blocked.devicePosture().lastFailureCode());

            status.put("primaryAction", "signIn");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(status));

            status.put("primaryAction", "wait");
            status.putNull("lastSignInFailure");
            posture.put("state", "pending").putNull("lastFailureCode");
            var pending = ClientStatus.from(status);
            assertEquals("pending", pending.devicePosture().state());
            assertEquals("", pending.devicePosture().lastFailureCode());

            posture.put("state", "starting");
            assertEquals("starting", ClientStatus.from(status).devicePosture().state());
            status.put("primaryAction", "signIn");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(status));

            status.put("primaryAction", "wait");
            posture.put("state", "unknown-posture-state");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(status));
        }
    }

    @Test
    void applicationTunnelResultRequiresExactSelectedApplicationBinding() {
        var result = (ObjectNode) IpcCodec.objectNode();
        result.put("schemaVersion", 1)
                .put("applicationId", APPLICATION_ID)
                .put(
                        "tunnelInstanceId",
                        "99999999-9999-4999-8999-999999999999");

        var connection = ApplicationTunnelConnection.from(result);
        assertEquals(
                APPLICATION_ID,
                connection.requireSelectedApplication(APPLICATION_ID).applicationId());
        assertThrows(
                IllegalArgumentException.class,
                () -> connection.requireSelectedApplication(
                        "88888888-8888-4888-8888-888888888888"));

        result.put("applicationId", "approved-app");
        assertThrows(
                IllegalArgumentException.class,
                () -> ApplicationTunnelConnection.from(result));
    }

    @Test
    void statusReadsDotNetConnectedApplicationBindingAndFailsClosedWithoutIt()
            throws IOException {
        try (var stream = PayloadReaderTest.class.getResourceAsStream(
                "dotnet-client-status-v2-application-connected.json")) {
            assertNotNull(stream);
            var statusPayload = (ObjectNode) new ObjectMapper().readTree(stream);
            var status = ClientStatus.from(statusPayload);

            assertEquals("Connected", status.connectionState());
            assertEquals(APPLICATION_ID, status.activeApplicationId());
            assertEquals("ECP-384", status.connectionSecurity().primaryKeyExchange());
            assertFalse(status.connectionSecurity().hybridPqcConnectionVerified());

            statusPayload.putNull("activeApplicationId");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> ClientStatus.from(statusPayload));
        }
    }

    @Test
    void catalogAcceptsServiceMaximumAndRejectsOverflow() {
        var catalog = (ObjectNode) IpcCodec.objectNode();
        catalog.put("schemaVersion", 1);
        var items = catalog.putArray("items");
        for (var index = 0; index < 200; index++) {
            var applicationId = String.format(
                    Locale.ROOT,
                    "00000000-0000-4000-8000-%012x",
                    index + 1);
            items.addObject()
                    .put("applicationId", applicationId)
                    .put("displayName", "Approved App " + index)
                    .put("launchUri", "https://app" + index + ".example.test/")
                    .put("fqdn", "app" + index + ".example.test")
                    .put("state", "available")
                    .putNull("unavailableReason")
                    .put("policyGeneration", 42)
                    .put("supportCode", "APP_READY");
        }

        assertEquals(200, ApplicationCatalog.from(catalog).items().size());

        items.addObject()
                .put("applicationId", "ffffffff-ffff-4fff-8fff-ffffffffffff")
                .put("displayName", "Overflow")
                .put("launchUri", "https://overflow.example.test/")
                .put("fqdn", "overflow.example.test")
                .put("state", "available")
                .putNull("unavailableReason")
                .put("policyGeneration", 42)
                .put("supportCode", "APP_READY");
        assertThrows(IllegalArgumentException.class, () -> ApplicationCatalog.from(catalog));
    }

    @Test
    void hybridBadgeRequiresEveryExactTelemetryField() {
        var telemetry = (ObjectNode) IpcCodec.objectNode();
        telemetry.put("state", "connected")
                .put("primaryKeyExchange", "X25519")
                .put("additionalKeyExchange", "ML-KEM-768")
                .put("trafficCipher", "AES-256-GCM")
                .put("approvedProposalMatched", true)
                .put("downgradeRejectionRecorded", true)
                .put("hybridPqcConnectionVerified", true);

        assertEquals(true,
                PqcConnectionTelemetry.from(telemetry).hybridPqcConnectionVerified());

        telemetry.put("additionalKeyExchange", "unknown-additional-exchange");
        assertThrows(
                IllegalArgumentException.class,
                () -> PqcConnectionTelemetry.from(telemetry));

        telemetry.put("hybridPqcConnectionVerified", false);
        assertEquals(false,
                PqcConnectionTelemetry.from(telemetry).hybridPqcConnectionVerified());
    }

    @Test
    void capabilityBadgeRequiresFreshExactHashBoundEvidence() {
        var catalog = (ObjectNode) IpcCodec.objectNode();
        catalog.put("schemaVersion", 1);
        catalog.putArray("items");
        var capability = catalog.putObject("pqcCapability");
        capability.put("architectureLabel", "PQC-grade architecture")
                .put("verified", true)
                .put("state", "hybrid-pqc-capability-verified");
        var evidence = capability.putObject("evidence");
        evidence.put("artifactSha256", "a".repeat(64))
                .put("baseKeyExchange", "X25519")
                .put("additionalKeyExchange", "ML-KEM-768")
                .put("trafficCipher", "AES-256-GCM")
                .put("rekeyVerified", true)
                .put("downgradeRejectionVerified", true)
                .put("verifiedAt", Instant.now().minusSeconds(60).toString())
                .put("validUntil", Instant.now().plusSeconds(3600).toString());

        assertEquals(true, ApplicationCatalog.from(catalog)
                .pqcCapability().verified());
        evidence.put("additionalKeyExchange", "unknown-additional-exchange");
        assertThrows(
                IllegalArgumentException.class,
                () -> ApplicationCatalog.from(catalog));
    }
}
