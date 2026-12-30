package com.securetransmission.client.ui;

final class UserGuidance {
    private UserGuidance() {
    }

    record StateGuidance(String label, String explanation) {
    }

    record CodeGuidance(String explanation, String nextStep) {
    }

    record TutorialProgress(
            String protection,
            String authentication,
            String connection) {
    }

    static StateGuidance protection(boolean active) {
        return active
                ? new StateGuidance(
                        "Verified",
                        "The VPN service has verified the Windows safeguards that block unapproved traffic " +
                                "when the tunnel is unavailable. " +
                                "This does not by itself mean the VPN is connected.")
                : new StateGuidance(
                        "Not verified",
                        "The required Windows network safeguards could not be verified, so the VPN will not connect.");
    }

    static StateGuidance connection(String state) {
        return switch (state) {
            case "DisconnectedProtected" -> new StateGuidance(
                    "Not connected",
                    "The VPN tunnel is disconnected. Check Protection separately before connecting.");
            case "ApplyingProtection" -> new StateGuidance(
                    "Preparing protection",
                    "The service is applying the required safeguards before starting the VPN tunnel.");
            case "Connecting" -> new StateGuidance(
                    "Connecting",
                    "The service is establishing and verifying the VPN tunnel.");
            case "Connected" -> new StateGuidance(
                    "Connected",
                    "The VPN service reports that the tunnel is established. Protection is verified separately.");
            case "Disconnecting" -> new StateGuidance(
                    "Disconnecting",
                    "The service is closing the tunnel. Check Protection again when the change completes.");
            case "FaultedProtected" -> new StateGuidance(
                    "Connection needs attention",
                    "The tunnel is unavailable. Check the protection status before trying again.");
            case "RecoveringProtected" -> new StateGuidance(
                    "Reconnecting safely",
                    "The tunnel helper stopped unexpectedly. The service is keeping traffic blocked while it obtains a fresh application binding and tries a healthy gateway.");
            case "RecoveryExhaustedProtected" -> new StateGuidance(
                    "Automatic reconnect stopped",
                    "The bounded automatic recovery attempts finished without a verified tunnel. Network access remains protected.");
            default -> new StateGuidance(
                    "Checking",
                    "The client is waiting for a verified connection state from the VPN service.");
        };
    }

    static StateGuidance authentication(String state) {
        return authentication(state, "");
    }

    static StateGuidance authentication(ClientStatus status) {
        if (status.primaryAction().equals("wait")) {
            if (safetyReviewRequired(status)) {
                return new StateGuidance(
                        "Device safety review required",
                        "Wait while the device safety state is reviewed. Use Refresh status, and contact your administrator if access remains blocked.");
            }
            if (deviceSafetyCheckPending(status)) {
                return new StateGuidance(
                        "Device safety check pending",
                        "Wait for the device safety check to finish, then use Refresh status for the next service-approved action.");
            }
            if (status.authenticationState().equals("SignedOut")) {
                return new StateGuidance(
                        "Waiting for safety checks",
                        "The service has not offered authentication yet. Use Refresh status and follow only the action it provides.");
            }
        }

        return authentication(
                status.authenticationState(),
                status.authenticationLastFailureCode());
    }

    static StateGuidance authentication(String state, String failureCode) {
        if (failureCode.equals("network_connection_lost_sign_in_required")) {
            if (state.equals("SignedOut")) {
                return new StateGuidance(
                        "Sign in again",
                        "The approved network is available again. The previous sign-in was cleared for safety and cannot be reused.");
            }
            return new StateGuidance(
                    "Network disconnected",
                    "The approved network connection was lost. The previous sign-in was cleared for safety.");
        }
        if (failureCode.equals("device_install_binding_review_required")) {
            return new StateGuidance(
                    "Administrator review required",
                    "This computer no longer matches its commissioned installation identity, so access remains blocked.");
        }
        if (failureCode.equals("device_posture_review_required")) {
            return new StateGuidance(
                    "Device safety review required",
                    "This computer did not meet the required device safety state, so access remains blocked for administrator review.");
        }

        return switch (state) {
            case "SignedOut" -> new StateGuidance(
                    "Signed out",
                    "Sign in through the system browser before connecting.");
            case "SignInPending" -> new StateGuidance(
                    "Sign-in in progress",
                    "Finish entering your credentials and authenticator code in the system browser.");
            case "Authenticated" -> new StateGuidance(
                    "Signed in",
                    "Your identity is verified for this Windows session.");
            case "Failed" -> new StateGuidance(
                    "Sign-in needs attention",
                    "The previous sign-in was not completed or could not be verified.");
            default -> new StateGuidance(
                    "Checking",
                    "The client is waiting for a verified sign-in state from the VPN service.");
        };
    }

    static String nextStep(ClientStatus status) {
        if (status.authenticationLastFailureCode()
                .equals("network_connection_lost_sign_in_required")) {
            if (networkRecoveredAndFreshSignInRequired(status)) {
                return "The approved network is available again. Select Sign in and complete a fresh sign-in " +
                        "in the system browser; the previous session cannot be reused.";
            }
            if (networkRecovered(status)) {
                return "The approved network is available again, and the previous session cannot be reused. " +
                        "Wait for the safety checks to finish and use Refresh status for the next service-approved action.";
            }
            return "Reconnect the approved cable or Wi-Fi network, then wait and use Refresh status. " +
                    "The previous session cannot be reused.";
        }
        if (safetyReviewRequired(status)) {
            return "Wait and use Refresh status. Access remains blocked while your administrator reviews " +
                    "this computer; re-enrollment may be required if its approved identity or device safety state changed.";
        }
        if (deviceSafetyCheckPending(status)) {
            return "Wait for the device safety check to finish, then use Refresh status for the next service-approved action.";
        }
        if (!status.protectionActive()) {
            return "Wait a few seconds, then select Refresh. If protection is still not verified, " +
                    "contact support and provide the support code. Do not disable Windows network safeguards.";
        }
        if (status.primaryAction().equals("wait")) {
            if (status.connectionState().equals("ApplyingProtection") ||
                    status.connectionState().equals("Connecting") ||
                    status.connectionState().equals("Disconnecting") ||
                    status.connectionState().equals("RecoveringProtected")) {
                return "No action is needed while this change completes. The status refreshes automatically.";
            }
            return "Wait for the current service safety checks to finish, then use Refresh status for the next approved action.";
        }

        return switch (status.connectionState()) {
            case "ApplyingProtection", "Connecting", "Disconnecting", "RecoveringProtected" ->
                    "No action is needed while this change completes. The status refreshes automatically.";
            case "RecoveryExhaustedProtected" ->
                    "Automatic recovery stopped safely. Open Applications and select Connect & open for the same approved application to request a new connection, or contact support if it fails again.";
            case "Connected" ->
                    "The tunnel is bound to one approved application. In the Applications tab, select Open for it, " +
                            "choose Switch & open for another approved application, or select Disconnect when finished.";
            case "FaultedProtected" -> status.authenticationState().equals("Authenticated")
                    ? "Select Connect to try again. If it fails again, contact support and provide the support code."
                    : "Select Sign in and complete sign-in in the system browser before trying again.";
            default -> switch (status.authenticationState()) {
                case "Authenticated" ->
                        "Open Applications and select Connect & open for the application you need.";
                case "SignInPending" ->
                        "Complete sign-in in the system browser, then return here. The status refreshes automatically.";
                case "Failed" ->
                        "Select Sign in to try again. If sign-in keeps failing, contact support and provide the support code.";
                default -> "Select Sign in. Enter credentials and authenticator codes only in the system browser.";
            };
        };
    }

    static TutorialProgress tutorial(ClientStatus status) {
        var protection = status.protectionActive()
                ? "Complete - protection verified"
                : "Current step - protection must be verified";

        String authentication;
        if (status.authenticationLastFailureCode()
                .equals("network_connection_lost_sign_in_required")) {
            if (networkRecoveredAndFreshSignInRequired(status)) {
                authentication = "Current step - network restored; sign in again";
            } else if (networkRecovered(status)) {
                authentication = "Waiting - network restored; safety checks are finishing";
            } else {
                authentication = "Paused - restore the approved network, then refresh status";
            }
        } else if (safetyReviewRequired(status)) {
            authentication = "Blocked - administrator review or re-enrollment required";
        } else if (deviceSafetyCheckPending(status)) {
            authentication = "Waiting - device safety check must finish first";
        } else if (status.primaryAction().equals("wait") &&
                !status.authenticationState().equals("Authenticated")) {
            authentication = "Waiting - service safety checks must finish first";
        } else {
            authentication = switch (status.authenticationState()) {
                case "Authenticated" -> "Complete - signed in";
                case "SignInPending" -> "In progress - finish sign-in in the browser";
                case "Failed" -> "Current step - sign in again";
                default -> status.protectionActive()
                        ? "Current step - sign in using the browser"
                        : "Waiting - protection is checked first";
            };
        }

        String connection;
        if (status.authenticationLastFailureCode()
                .equals("network_connection_lost_sign_in_required")) {
            connection = networkRecovered(status)
                    ? status.primaryAction().equals("signIn")
                            ? "Waiting - complete a fresh sign-in, then connect an approved application"
                            : "Waiting - refresh status after the safety checks finish"
                    : "Waiting - restore the approved network, then refresh status";
        } else if (safetyReviewRequired(status)) {
            connection = "Blocked - administrator review required";
        } else if (deviceSafetyCheckPending(status)) {
            connection = "Waiting - device safety check must finish first";
        } else if (status.primaryAction().equals("wait") &&
                !status.authenticationState().equals("Authenticated")) {
            connection = "Waiting - service safety checks must finish first";
        } else {
            connection = switch (status.connectionState()) {
                case "Connected" -> "Complete - ready to open approved applications";
                case "ApplyingProtection", "Connecting" ->
                        "In progress - the protected connection is being verified";
                case "RecoveringProtected" ->
                        "In progress - safely trying a fresh binding and healthy gateway";
                case "RecoveryExhaustedProtected" ->
                        "Current step - choose the approved application to retry";
                case "Disconnecting" -> "In progress - disconnection is finishing";
                default -> status.protectionActive() &&
                        status.authenticationState().equals("Authenticated")
                                ? "Current step - connect and open an approved application"
                                : "Waiting - complete the earlier steps first";
            };
        }

        return new TutorialProgress(protection, authentication, connection);
    }

    static CodeGuidance code(String code) {
        if (code == null || code.isBlank()) {
            return genericCodeGuidance();
        }

        if (code.equals("ok")) {
            return new CodeGuidance(
                    "The required local network safeguards are verified.",
                    "Follow the connection guidance above.");
        }
        if (code.equals("network_connection_lost_sign_in_required")) {
            return new CodeGuidance(
                    "The approved network connection was lost, so the tunnel and previous sign-in were cleared.",
                    "If the network is still disconnected, reconnect it and wait for status to recover. " +
                            "When Sign in is shown, complete a fresh sign-in.");
        }
        if (code.equals("device_install_binding_review_required") ||
                code.equals("device_posture_review_required")) {
            return new CodeGuidance(
                    "This computer requires a device safety or commissioned-identity review, so VPN access remains blocked.",
                    "Wait, use Refresh status, and contact your administrator for review or re-enrollment. Do not alter safeguards.");
        }
        if (code.equals("wfp_initializing") || code.equals("wfp_policy_transitioning")) {
            return new CodeGuidance(
                    "Windows network safeguards are being checked or updated.",
                    "Wait a few seconds; the status refreshes automatically.");
        }
        if (code.startsWith("wfp_") ||
                code.equals("network_protection_unavailable") ||
                code.equals("security_prerequisite_unavailable")) {
            return new CodeGuidance(
                    "Required Windows network safeguards are not currently verified, so the VPN connection is held back.",
                    "Select Refresh. If this continues, contact support and provide this support code.");
        }
        if (code.equals("ipc_unavailable") || code.startsWith("pipe_") ||
                code.startsWith("process_session_")) {
            return new CodeGuidance(
                    "The client could not securely reach the Windows VPN service, so protection cannot be confirmed.",
                    "Wait a moment and select Refresh. If this continues, contact support and provide this support code.");
        }
        if (code.startsWith("oidc_") || code.startsWith("auth_")) {
            return new CodeGuidance(
                    "Sign-in was not completed or could not be securely verified.",
                    "Select Sign in and complete the browser steps again. If this continues, contact support with this code.");
        }
        if (code.equals("tunnel_application_binding_invalid") ||
                code.startsWith("application_selection_") ||
                code.equals("application_tunnel_not_available")) {
            return new CodeGuidance(
                    "The client could not verify that the tunnel is bound to the selected application, so it did not open it.",
                    "Select Refresh, then choose the approved application again. Contact support if this code remains.");
        }
        if (code.startsWith("tunnel_") || code.startsWith("ikev2_")) {
            return new CodeGuidance(
                    "The protected VPN tunnel could not be established or verified.",
                    "Check that you are signed in, then select Connect again. If this continues, contact support with this code.");
        }
        if (code.startsWith("application_catalog_")) {
            return new CodeGuidance(
                    "The approved application list could not be loaded or verified.",
                    "Select Refresh. If the list remains unavailable, contact support with this code.");
        }
        if (code.equals("browser_launch_failed")) {
            return new CodeGuidance(
                    "The system browser could not be opened.",
                    "Check that Windows has a default browser, then try again. Contact support if the problem continues.");
        }
        if (code.equals("connection_change_in_progress")) {
            return new CodeGuidance(
                    "The VPN connection is already changing, so the application was not opened yet.",
                    "Wait for the verified connection status to finish updating, then select the application once.");
        }
        if (code.equals("connection_status_not_verified")) {
            return new CodeGuidance(
                    "The VPN connection status has not been verified, so the application was not opened.",
                    "Select Refresh on Home. Open the application only after a verified status is shown.");
        }
        if (code.equals("session_signout_confirmed")) {
            return new CodeGuidance(
                    "The local VPN session was cleared and server sign-out was confirmed.",
                    "Use Sign in when you need access again.");
        }
        if (code.startsWith("session_signout_") || code.startsWith("signout_")) {
            return new CodeGuidance(
                    "Sign-out could not be fully confirmed.",
                    "Select Refresh and do not assume the session is signed out. Contact support if this code remains.");
        }
        if (code.equals("caller_not_authorized") || code.equals("interactive_caller_required")) {
            return new CodeGuidance(
                    "This Windows session is not authorized to use the VPN client.",
                    "Open the client normally in your assigned Windows account; do not run it as administrator. " +
                            "Contact support if access is still denied.");
        }
        if (code.endsWith("_contract_invalid") || code.endsWith("_destination_invalid") ||
                code.equals("invalid_message") || code.equals("invalid_request") ||
                code.equals("unexpected_payload") || code.equals("operation_not_supported") ||
                code.equals("internal_error")) {
            return new CodeGuidance(
                    "The client rejected an unexpected or invalid service response.",
                    "Select Refresh once. If this continues, contact support and provide this support code.");
        }

        return genericCodeGuidance();
    }

    static String applicationUnavailable(String reason, String supportCode) {
        var explanation = reason == null || reason.isBlank()
                ? "This application is not available under the current connection and policy."
                : reason;
        var code = supportCode == null || supportCode.isBlank()
                ? "unavailable"
                : supportCode;
        return explanation + " Refresh after signing in and connecting. If it remains unavailable, " +
                "contact support with code " + code + ".";
    }

    private static CodeGuidance genericCodeGuidance() {
        return new CodeGuidance(
                "The VPN service could not complete or verify the request.",
                "Select Refresh. If this continues, contact support and provide this support code.");
    }

    static String primaryActionLabel(String primaryAction) {
        return switch (primaryAction) {
            case "signIn" -> "Sign in";
            case "connect" -> "Connect";
            case "selectApplication" -> "Choose application";
            case "disconnect" -> "Disconnect";
            default -> "Refresh status";
        };
    }

    private static boolean safetyReviewRequired(ClientStatus status) {
        return status.authenticationLastFailureCode()
                .equals("device_install_binding_review_required") ||
                status.authenticationLastFailureCode()
                        .equals("device_posture_review_required") ||
                (status.primaryAction().equals("wait") &&
                        status.devicePosture().requiresAdministratorReview());
    }

    private static boolean deviceSafetyCheckPending(ClientStatus status) {
        return status.primaryAction().equals("wait") &&
                status.devicePosture().isSafetyCheckPending();
    }

    private static boolean networkRecoveredAndFreshSignInRequired(
            ClientStatus status) {
        return networkRecovered(status) &&
                status.primaryAction().equals("signIn");
    }

    private static boolean networkRecovered(ClientStatus status) {
        return status.authenticationState().equals("SignedOut");
    }
}
