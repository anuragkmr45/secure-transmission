package com.securetransmission.client.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Locale;
import org.junit.jupiter.api.Test;

final class FirstRunWalkthroughTest {
    @Test
    void firstRunSupportsBoundedNavigationSkipAndReopen() {
        var walkthrough = new FirstRunWalkthrough();

        assertTrue(walkthrough.view().visible());
        assertEquals(1, walkthrough.view().stepNumber());
        assertFalse(walkthrough.view().previousAvailable());

        walkthrough.previous();
        assertEquals(1, walkthrough.view().stepNumber());
        walkthrough.next();
        assertEquals(2, walkthrough.view().stepNumber());
        assertTrue(walkthrough.view().previousAvailable());
        walkthrough.previous();
        assertEquals(1, walkthrough.view().stepNumber());

        walkthrough.skip();
        assertTrue(walkthrough.completed());
        assertFalse(walkthrough.view().visible());

        walkthrough.reopen();
        assertTrue(walkthrough.view().visible());
        assertEquals(1, walkthrough.view().stepNumber());

        for (var step = 1; step < walkthrough.view().totalSteps(); step++) {
            walkthrough.next();
        }
        assertTrue(walkthrough.view().finalStep());
        walkthrough.next();
        assertFalse(walkthrough.view().visible());
    }

    @Test
    void stepsCoverSignInApplicationConnectionLinkLossAndSafeSupport() {
        var walkthrough = new FirstRunWalkthrough();
        var combinedCopy = new StringBuilder();
        for (var step = 1; step <= walkthrough.view().totalSteps(); step++) {
            var view = walkthrough.view();
            combinedCopy.append(view.title()).append(' ')
                    .append(view.body()).append(' ');
            if (!view.finalStep()) {
                walkthrough.next();
            }
        }

        var copy = combinedCopy.toString();
        assertTrue(copy.contains("Sign in"));
        assertTrue(copy.contains("approved application"));
        assertTrue(copy.contains("Connect & open"));
        assertTrue(copy.contains("network link is lost") ||
                copy.contains("cable or Wi-Fi link is lost"));
        assertTrue(copy.contains("fresh sign-in"));
        assertTrue(copy.contains("Diagnostics > Copy"));
        assertTrue(copy.contains("Never share"));
        assertTrue(copy.contains("Do not disable Windows firewall"));
    }

    @Test
    void statusAwareStepsTrackLinkLossFreshLoginAndTunnelRecovery() {
        var walkthrough = new FirstRunWalkthrough();
        walkthrough.updateStatus(status(
                true,
                "DisconnectedProtected",
                "SignedOut",
                "network_connection_lost_sign_in_required",
                "signIn"));

        walkthrough.next();
        assertTrue(walkthrough.view().state().contains("sign in again"));
        walkthrough.next();
        assertTrue(walkthrough.view().state().contains("sign-in first"));
        walkthrough.next();

        walkthrough.updateStatus(status(
                true,
                "RecoveringProtected",
                "Authenticated",
                "",
                "wait"));
        assertTrue(walkthrough.view().state().contains("fresh binding"));
        assertTrue(walkthrough.view().state().contains("healthy gateway"));

        walkthrough.next();
        walkthrough.updateStatus(status(
                true,
                "DisconnectedProtected",
                "Failed",
                "network_connection_lost_sign_in_required",
                "wait"));
        assertTrue(walkthrough.view().state().contains("restore the approved link"));
        assertTrue(walkthrough.view().body().contains("old session"));

        walkthrough.next();
        assertTrue(walkthrough.view().state()
                .contains("network_connection_lost_sign_in_required"));
        assertTrue(walkthrough.view().body().contains("support code"));
        assertTrue(walkthrough.view().body().contains("private key"));
    }

    @Test
    void postureWaitKeepsEveryStepConsistentWithRefreshOnlyAction() {
        var statuses = new ClientStatus[] {
            status(
                    true,
                    "DisconnectedProtected",
                    "SignedOut",
                    "device_posture_review_required",
                    "wait",
                    "blocked",
                    "posture_security_failure"),
            status(
                    true,
                    "DisconnectedProtected",
                    "SignedOut",
                    "",
                    "wait",
                    "pending",
                    ""),
        };

        for (var status : statuses) {
            var walkthrough = new FirstRunWalkthrough();
            walkthrough.updateStatus(status);
            var combinedCopy = new StringBuilder();
            for (var step = 1; step <= walkthrough.view().totalSteps(); step++) {
                var view = walkthrough.view();
                combinedCopy.append(view.title()).append(' ')
                        .append(view.state()).append(' ')
                        .append(view.body()).append(' ');
                if (!view.finalStep()) {
                    walkthrough.next();
                }
            }

            var copy = combinedCopy.toString();
            assertTrue(copy.contains("Wait") || copy.contains("Waiting"));
            assertTrue(copy.contains("Refresh status"));
            assertFalse(copy.toLowerCase(Locale.ROOT).contains("sign in"));
            assertEquals(
                    "Refresh status",
                    UserGuidance.primaryActionLabel(status.primaryAction()));
        }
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
                "",
                primaryAction,
                "PQC-grade architecture",
                PqcConnectionTelemetry.disconnected(),
                new DevicePostureSummary(postureState, postureFailureCode));
    }
}
