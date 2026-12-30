package com.securetransmission.client.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.junit.jupiter.api.Test;

final class UserGuidanceTest {
    @Test
    void statusStatesUsePlainLanguageLabels() {
        assertEquals("Not connected",
                UserGuidance.connection("DisconnectedProtected").label());
        assertEquals("Connection needs attention",
                UserGuidance.connection("FaultedProtected").label());
        assertEquals("Signed in",
                UserGuidance.authentication("Authenticated").label());
        assertEquals("Sign-in needs attention",
                UserGuidance.authentication("Failed").label());
    }

    @Test
    void verifiedProtectionDoesNotClaimThatTheTunnelIsConnected() {
        var guidance = UserGuidance.protection(true);

        assertEquals("Verified", guidance.label());
        assertTrue(guidance.explanation().contains("does not by itself mean"));
        assertTrue(guidance.explanation().contains("VPN is connected"));
    }

    @Test
    void pqcDrawerSeparatesReadinessFromVerifiedLiveNegotiation()
            throws IOException {
        try (var stream = UserGuidanceTest.class.getResourceAsStream(
                "MainView.fxml")) {
            assertNotNull(stream);
            var fxml = new String(stream.readAllBytes(), StandardCharsets.UTF_8);

            assertTrue(fxml.contains("target/readiness architecture"));
            assertTrue(fxml.contains(
                    "current connection must be treated as classical unless"));
            assertTrue(fxml.contains("independently verifies the exact live negotiation"));
        }
    }

    @Test
    void firstRunWalkthroughExposesKeyboardNavigationAndHelpReopen()
            throws IOException {
        try (var stream = UserGuidanceTest.class.getResourceAsStream(
                "MainView.fxml")) {
            assertNotNull(stream);
            var fxml = new String(stream.readAllBytes(), StandardCharsets.UTF_8);

            assertTrue(fxml.contains("onKeyPressed=\"#walkthroughKeyPressed\""));
            assertTrue(fxml.contains("onAction=\"#walkthroughPrevious\""));
            assertTrue(fxml.contains("onAction=\"#walkthroughNext\""));
            assertTrue(fxml.contains("onAction=\"#skipWalkthrough\""));
            assertTrue(fxml.contains("onAction=\"#reopenWalkthrough\""));
            assertTrue(fxml.contains("text=\"_Help\""));
            assertTrue(fxml.contains("mnemonicParsing=\"true\""));
            assertTrue(fxml.contains("Left/Right changes steps"));
        }
    }

    @Test
    void nextStepPrioritizesUnverifiedProtectionWithoutSuggestingBypass() {
        var guidance = UserGuidance.nextStep(status(
                false,
                "FaultedProtected",
                "Authenticated"));

        assertTrue(guidance.contains("support code"));
        assertTrue(guidance.contains("Do not disable"));
        assertFalse(guidance.contains("administrator"));
    }

    @Test
    void connectedUserIsDirectedToApprovedApplications() {
        var guidance = UserGuidance.nextStep(status(
                true,
                "Connected",
                "Authenticated"));

        assertTrue(guidance.contains("Applications tab"));
        assertTrue(guidance.contains("approved application"));
    }

    @Test
    void safetyBlocksNeverTellTheUserToSignInImmediately() {
        var network = status(
                true,
                "DisconnectedProtected",
                "Failed",
                "network_connection_lost_sign_in_required");
        var binding = status(
                true,
                "DisconnectedProtected",
                "Failed",
                "device_install_binding_review_required");
        var networkWithUnverifiedProtection = status(
                false,
                "DisconnectedProtected",
                "Failed",
                "network_connection_lost_sign_in_required");

        assertTrue(UserGuidance.nextStep(network).contains("Reconnect the approved"));
        assertTrue(UserGuidance.nextStep(network).contains("Refresh status"));
        assertTrue(UserGuidance.nextStep(networkWithUnverifiedProtection)
                .contains("Reconnect the approved"));
        assertTrue(UserGuidance.nextStep(binding).contains("administrator"));
        assertTrue(UserGuidance.nextStep(binding).contains("re-enrollment"));
        assertFalse(UserGuidance.nextStep(binding).contains("try again"));
        assertFalse(UserGuidance.nextStep(network).toLowerCase(Locale.ROOT)
                .contains("sign in"));
        assertEquals(
                "Network disconnected",
                UserGuidance.authentication(
                        network.authenticationState(),
                        network.authenticationLastFailureCode()).label());
        assertEquals(
                "Administrator review required",
                UserGuidance.authentication(
                        binding.authenticationState(),
                        binding.authenticationLastFailureCode()).label());
    }

    @Test
    void recoveredNetworkOffersFreshSignInAndExplainsSessionInvalidation() {
        var recovered = status(
                true,
                "DisconnectedProtected",
                "SignedOut",
                "network_connection_lost_sign_in_required",
                "signIn");

        var nextStep = UserGuidance.nextStep(recovered);
        var authentication = UserGuidance.authentication(
                recovered.authenticationState(),
                recovered.authenticationLastFailureCode());
        var tutorial = UserGuidance.tutorial(recovered);

        assertTrue(nextStep.contains("Select Sign in"));
        assertTrue(nextStep.contains("fresh sign-in"));
        assertTrue(nextStep.contains("cannot be reused"));
        assertEquals("Sign in again", authentication.label());
        assertTrue(authentication.explanation().contains("available again"));
        assertTrue(tutorial.authentication().startsWith("Current step"));
        assertTrue(tutorial.connection().contains("fresh sign-in"));
    }

    @Test
    void recoveredNetworkWaitsForSafetyChecksBeforeOfferingSignIn() {
        var recovered = status(
                false,
                "DisconnectedProtected",
                "SignedOut",
                "network_connection_lost_sign_in_required",
                "wait");

        var nextStep = UserGuidance.nextStep(recovered);
        var tutorial = UserGuidance.tutorial(recovered);

        assertTrue(nextStep.contains("available again"));
        assertTrue(nextStep.contains("safety checks"));
        assertTrue(nextStep.contains("Refresh status"));
        assertFalse(nextStep.toLowerCase(Locale.ROOT).contains("sign in"));
        assertTrue(tutorial.authentication().startsWith("Waiting"));
        assertFalse(nextStep.contains("Reconnect the approved"));
    }

    @Test
    void postureReviewWaitSuppressesSignInAcrossGuidanceAndAction() {
        var blocked = status(
                true,
                "DisconnectedProtected",
                "SignedOut",
                "device_posture_review_required",
                "wait",
                "blocked",
                "posture_security_failure");

        var nextStep = UserGuidance.nextStep(blocked);
        var authentication = UserGuidance.authentication(blocked);
        var tutorial = UserGuidance.tutorial(blocked);

        assertTrue(nextStep.contains("Wait"));
        assertTrue(nextStep.contains("Refresh status"));
        assertTrue(nextStep.contains("administrator"));
        assertFalse(nextStep.toLowerCase(Locale.ROOT).contains("sign in"));
        assertEquals("Device safety review required", authentication.label());
        assertTrue(authentication.explanation().contains("administrator"));
        assertTrue(tutorial.authentication().startsWith("Blocked"));
        assertTrue(tutorial.connection().startsWith("Blocked"));
        assertEquals("Refresh status",
                UserGuidance.primaryActionLabel(blocked.primaryAction()));
    }

    @Test
    void pendingOrStartingPostureWithoutAuthenticationFailureObeysWait() {
        for (var postureState : new String[] { "starting", "pending" }) {
            var pending = status(
                    true,
                    "DisconnectedProtected",
                    "SignedOut",
                    "",
                    "wait",
                    postureState,
                    "");

            var nextStep = UserGuidance.nextStep(pending);
            var authentication = UserGuidance.authentication(pending);
            var tutorial = UserGuidance.tutorial(pending);

            assertTrue(nextStep.contains("Wait"));
            assertTrue(nextStep.contains("device safety check"));
            assertTrue(nextStep.contains("Refresh status"));
            assertFalse(nextStep.toLowerCase(Locale.ROOT).contains("sign in"));
            assertFalse(nextStep.contains("administrator"));
            assertFalse(nextStep.contains("re-enrollment"));
            assertEquals("Device safety check pending", authentication.label());
            assertTrue(tutorial.authentication().startsWith("Waiting"));
            assertTrue(tutorial.connection().startsWith("Waiting"));
            assertEquals("Refresh status",
                    UserGuidance.primaryActionLabel(pending.primaryAction()));
        }
    }

    @Test
    void tunnelRecoveryPhasesExplainAutomaticRetryAndSafeManualNextStep() {
        var recovering = status(
                true,
                "RecoveringProtected",
                "Authenticated");
        var exhausted = status(
                true,
                "RecoveryExhaustedProtected",
                "Authenticated",
                "",
                "selectApplication");

        assertEquals(
                "Reconnecting safely",
                UserGuidance.connection(recovering.connectionState()).label());
        assertTrue(UserGuidance.connection(recovering.connectionState())
                .explanation().contains("fresh application binding"));
        assertTrue(UserGuidance.nextStep(recovering)
                .contains("No action is needed"));
        assertTrue(UserGuidance.tutorial(recovering).connection()
                .contains("healthy gateway"));

        assertEquals(
                "Automatic reconnect stopped",
                UserGuidance.connection(exhausted.connectionState()).label());
        assertTrue(UserGuidance.nextStep(exhausted)
                .contains("Connect & open"));
        assertTrue(UserGuidance.nextStep(exhausted)
                .contains("contact support"));
    }

    @Test
    void commonSafeCodesProvideFriendlyAndScopedRecovery() {
        var protection = UserGuidance.code("wfp_health_stale");
        var service = UserGuidance.code("pipe_open_failed_0x00000002");
        var signIn = UserGuidance.code("oidc_callback_timeout");
        var tunnel = UserGuidance.code("tunnel_broker_http_503");

        assertTrue(protection.explanation().contains("not currently verified"));
        assertTrue(protection.nextStep().contains("Refresh"));
        assertTrue(service.explanation().contains("securely reach"));
        assertTrue(signIn.nextStep().contains("Sign in"));
        assertTrue(tunnel.nextStep().contains("Connect"));
    }

    @Test
    void confirmedSignOutIsNotPresentedAsAnError() {
        var guidance = UserGuidance.code("session_signout_confirmed");

        assertTrue(guidance.explanation().contains("confirmed"));
        assertFalse(guidance.explanation().contains("could not"));
    }

    @Test
    void gettingStartedProgressTracksVerifiedLiveState() {
        var signedOut = UserGuidance.tutorial(status(
                true,
                "DisconnectedProtected",
                "SignedOut",
                "",
                "signIn"));
        var connected = UserGuidance.tutorial(status(
                true,
                "Connected",
                "Authenticated"));

        assertTrue(signedOut.protection().startsWith("Complete"));
        assertTrue(signedOut.authentication().startsWith("Current step"));
        assertTrue(signedOut.connection().startsWith("Waiting"));
        assertTrue(connected.authentication().startsWith("Complete"));
        assertTrue(connected.connection().contains("ready to open"));
    }

    @Test
    void gettingStartedProgressDoesNotInviteUnsafeRetryAfterNetworkLoss() {
        var progress = UserGuidance.tutorial(status(
                true,
                "DisconnectedProtected",
                "Failed",
                "network_connection_lost_sign_in_required"));

        assertTrue(progress.authentication().contains("restore the approved network"));
        assertTrue(progress.authentication().contains("refresh status"));
        assertFalse(progress.authentication().toLowerCase(Locale.ROOT)
                .contains("sign in"));
        assertTrue(progress.connection().startsWith("Waiting"));
    }

    @Test
    void applicationLaunchSafetyCodesExplainWhyOpeningWasDeferred() {
        var changing = UserGuidance.code("connection_change_in_progress");
        var unverified = UserGuidance.code("connection_status_not_verified");

        assertTrue(changing.explanation().contains("not opened"));
        assertTrue(changing.nextStep().contains("select the application once"));
        assertTrue(unverified.explanation().contains("not been verified"));
        assertTrue(unverified.nextStep().contains("Refresh"));
    }

    @Test
    void unknownSafeCodeUsesGenericAdviceAndApplicationCodeRemainsVisible() {
        var unknown = UserGuidance.code("future_service_condition");
        var application = UserGuidance.applicationUnavailable(
                "Policy update is still being applied.",
                "APP_POLICY_PENDING");

        assertTrue(unknown.explanation().contains("could not complete or verify"));
        assertTrue(unknown.nextStep().contains("support code"));
        assertTrue(application.contains("Policy update is still being applied."));
        assertTrue(application.contains("APP_POLICY_PENDING"));
    }

    private static ClientStatus status(
            boolean protectionActive,
            String connectionState,
            String authenticationState) {
        return status(
                protectionActive,
                connectionState,
                authenticationState,
                "");
    }

    private static ClientStatus status(
            boolean protectionActive,
            String connectionState,
            String authenticationState,
            String authenticationLastFailureCode) {
        return status(
                protectionActive,
                connectionState,
                authenticationState,
                authenticationLastFailureCode,
                defaultPrimaryAction(
                        connectionState,
                        authenticationState,
                        authenticationLastFailureCode));
    }

    private static ClientStatus status(
            boolean protectionActive,
            String connectionState,
            String authenticationState,
            String authenticationLastFailureCode,
            String primaryAction) {
        return status(
                protectionActive,
                connectionState,
                authenticationState,
                authenticationLastFailureCode,
                primaryAction,
                "",
                "");
    }

    private static ClientStatus status(
            boolean protectionActive,
            String connectionState,
            String authenticationState,
            String authenticationLastFailureCode,
            String primaryAction,
            String postureState,
            String postureFailureCode) {
        return new ClientStatus(
                "Status",
                protectionActive,
                protectionActive ? "ok" : "wfp_not_verified",
                1,
                connectionState,
                authenticationState,
                authenticationLastFailureCode,
                connectionState.equals("Connected")
                        ? "77777777-7777-4777-8777-777777777777"
                        : "",
                primaryAction,
                "PQC-grade architecture",
                PqcConnectionTelemetry.disconnected(),
                new DevicePostureSummary(postureState, postureFailureCode));
    }

    private static String defaultPrimaryAction(
            String connectionState,
            String authenticationState,
            String failureCode) {
        if (!failureCode.isEmpty() ||
                connectionState.equals("ApplyingProtection") ||
                connectionState.equals("Connecting") ||
                connectionState.equals("Disconnecting") ||
                connectionState.equals("RecoveringProtected")) {
            return "wait";
        }
        if (connectionState.equals("Connected")) {
            return "disconnect";
        }
        return authenticationState.equals("Authenticated")
                ? "selectApplication"
                : "signIn";
    }
}
