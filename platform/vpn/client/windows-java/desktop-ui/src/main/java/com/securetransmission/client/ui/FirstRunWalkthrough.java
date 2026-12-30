package com.securetransmission.client.ui;

import java.util.List;

/**
 * Session-local navigation and status-aware copy for the first-run tutorial.
 * No identity, service status, or completion state is written to disk.
 */
final class FirstRunWalkthrough {
    private static final List<Step> STEPS = List.of(
            Step.PROTECTION,
            Step.SIGN_IN,
            Step.APPLICATION,
            Step.CONNECTION,
            Step.LINK_LOSS,
            Step.SUPPORT);

    private int index;
    private boolean visible = true;
    private boolean completed;
    private ClientStatus status;

    View view() {
        var step = STEPS.get(index);
        return new View(
                index + 1,
                STEPS.size(),
                title(step),
                state(step),
                body(step),
                index > 0,
                index == STEPS.size() - 1,
                visible);
    }

    void updateStatus(ClientStatus currentStatus) {
        status = currentStatus;
    }

    void clearStatus() {
        status = null;
    }

    void previous() {
        if (visible && index > 0) {
            index--;
        }
    }

    void next() {
        if (!visible) {
            return;
        }
        if (index == STEPS.size() - 1) {
            complete();
            return;
        }
        index++;
    }

    void skip() {
        complete();
    }

    void reopen() {
        index = 0;
        visible = true;
    }

    boolean completed() {
        return completed;
    }

    private void complete() {
        completed = true;
        visible = false;
    }

    private String title(Step step) {
        return switch (step) {
            case PROTECTION -> "Start with verified protection";
            case SIGN_IN -> waitingForServiceAction()
                    ? safetyReviewRequired()
                            ? "Wait for device safety review"
                            : deviceSafetyCheckPending()
                                    ? "Wait for device safety check"
                                    : "Wait for verified service guidance"
                    : "Sign in in the system browser";
            case APPLICATION -> "Choose an approved application";
            case CONNECTION -> "Connect, then open";
            case LINK_LOSS -> "After a network link loss";
            case SUPPORT -> "Share only safe diagnostics";
        };
    }

    private String state(Step step) {
        if (status == null) {
            return "Waiting for verified service status";
        }

        return switch (step) {
            case PROTECTION -> status.protectionActive()
                    ? "Protected - required local safeguards are verified"
                    : "Action required - protection is not currently verified";
            case SIGN_IN -> signInState();
            case APPLICATION -> applicationState();
            case CONNECTION -> connectionState();
            case LINK_LOSS -> linkLossState();
            case SUPPORT -> "Current support code: " + currentSupportCode();
        };
    }

    private String body(Step step) {
        return switch (step) {
            case PROTECTION ->
                    "Wait for the top badge to say Protected. This verifies the Windows " +
                            "network safeguards; it does not mean a VPN tunnel is connected.";
            case SIGN_IN -> signInBody();
            case APPLICATION ->
                    "Open Applications and choose only an application assigned to you. " +
                            "The client keeps one application-bound tunnel active at a time.";
            case CONNECTION ->
                    "Select Connect & open. The site opens only after the service verifies " +
                            "the selected application binding. During automatic recovery, wait; " +
                            "if bounded recovery stops, select the same application to retry.";
            case LINK_LOSS -> linkLossBody();
            case SUPPORT ->
                    "Use Diagnostics > Copy and share the displayed support code. Never share " +
                            "a password, authenticator code, PFX, certificate bundle password, or " +
                            "private key. Do not disable Windows firewall or DNS safeguards, and " +
                            "do not run this app as administrator.";
        };
    }

    private String signInState() {
        if (networkLossCode()) {
            return status.authenticationState().equals("SignedOut")
                    ? status.primaryAction().equals("signIn")
                            ? "Current step - network restored; sign in again"
                            : "Waiting - network restored; safety checks are finishing"
                    : "Paused - restore the approved network, then refresh status";
        }
        if (waitingForServiceAction()) {
            return safetyReviewRequired()
                    ? "Blocked - wait for device safety checks or administrator review"
                    : deviceSafetyCheckPending()
                            ? "Waiting - device safety check must finish first"
                            : "Waiting - use Refresh status until the service offers the next action";
        }
        return switch (status.authenticationState()) {
            case "Authenticated" -> "Complete - signed in for this Windows session";
            case "SignInPending" -> "In progress - finish in the system browser";
            case "Failed" -> "Action required - review the safe support guidance";
            default -> "Current step - select Sign in on Home";
        };
    }

    private String applicationState() {
        if (status.authenticationState().equals("Authenticated")) {
            return "Ready - your approved applications can be listed";
        }
        if (waitingForServiceAction()) {
            return safetyReviewRequired()
                    ? "Blocked - administrator review must finish first"
                    : deviceSafetyCheckPending()
                            ? "Waiting - device safety check must finish first"
                            : "Waiting - service safety checks must finish first";
        }
        return "Waiting - complete a safe sign-in first";
    }

    private String signInBody() {
        if (!waitingForServiceAction()) {
            return "Select Sign in on Home. Enter your password and authenticator code " +
                    "only in the system browser, then return to this app.";
        }
        if (safetyReviewRequired()) {
            return "Do not start browser authentication while access is blocked. Use Refresh status, " +
                    "and contact your administrator for review if the device safety check does not clear.";
        }
        if (deviceSafetyCheckPending()) {
            return "Wait for the device safety check to finish, then use Refresh status and follow " +
                    "only the next action provided by the service.";
        }
        return "Wait for the service safety checks to finish, then use Refresh status and follow " +
                "only the next action provided by the service.";
    }

    private String connectionState() {
        return switch (status.connectionState()) {
            case "Connected" -> "Complete - the selected application tunnel is verified";
            case "RecoveringProtected" ->
                    "In progress - safely trying a fresh binding and healthy gateway";
            case "RecoveryExhaustedProtected" ->
                    "Current step - choose the same approved application to retry";
            case "ApplyingProtection", "Connecting", "Disconnecting" ->
                    "In progress - wait for the protected change to finish";
            case "FaultedProtected" ->
                    "Action required - traffic remains protected; use the support code";
            default -> waitingForServiceAction()
                    ? safetyReviewRequired()
                            ? "Blocked - administrator review must finish first"
                            : deviceSafetyCheckPending()
                                    ? "Waiting - device safety check must finish first"
                                    : "Waiting - use Refresh status for the next action"
                    : status.authenticationState().equals("Authenticated")
                            ? "Current step - choose Connect & open"
                            : "Waiting - sign in and choose an application first";
        };
    }

    private String linkLossState() {
        if (!networkLossCode() && waitingForServiceAction()) {
            return safetyReviewRequired()
                    ? "Reference - device safety review remains the current priority"
                    : "Reference - wait for the next service-approved action";
        }
        if (!networkLossCode()) {
            return "Ready - remember that any link loss requires a fresh sign-in";
        }
        return status.authenticationState().equals("SignedOut")
                ? status.primaryAction().equals("signIn")
                        ? "Current step - the link is back; sign in again now"
                        : "Waiting - the link is back; safety checks are finishing"
                : "Paused - restore the approved link, then refresh status";
    }

    private String linkLossBody() {
        if (waitingForServiceAction()) {
            return "If the approved cable or Wi-Fi link is lost, traffic stays blocked and the old " +
                    "session cannot be reused. Restore the approved network, wait, and use Refresh " +
                    "status for the next service-approved action.";
        }
        return "If the approved cable or Wi-Fi link is lost, traffic stays blocked and " +
                "the previous sign-in is cleared. Restore the approved network, wait " +
                "for Sign in to appear, and complete a fresh sign-in. The old session " +
                "cannot be reused.";
    }

    private boolean networkLossCode() {
        return status.authenticationLastFailureCode()
                .equals("network_connection_lost_sign_in_required");
    }

    private boolean waitingForServiceAction() {
        return status != null && status.primaryAction().equals("wait");
    }

    private boolean safetyReviewRequired() {
        return status != null &&
                (status.authenticationLastFailureCode()
                        .equals("device_install_binding_review_required") ||
                        status.authenticationLastFailureCode()
                                .equals("device_posture_review_required") ||
                        (waitingForServiceAction() &&
                                status.devicePosture()
                                        .requiresAdministratorReview()));
    }

    private boolean deviceSafetyCheckPending() {
        return status != null && waitingForServiceAction() &&
                status.devicePosture().isSafetyCheckPending();
    }

    private String currentSupportCode() {
        return status.authenticationLastFailureCode().isEmpty()
                ? status.protectionStatusCode()
                : status.authenticationLastFailureCode();
    }

    private enum Step {
        PROTECTION,
        SIGN_IN,
        APPLICATION,
        CONNECTION,
        LINK_LOSS,
        SUPPORT,
    }

    record View(
            int stepNumber,
            int totalSteps,
            String title,
            String state,
            String body,
            boolean previousAvailable,
            boolean finalStep,
            boolean visible) {
    }
}
