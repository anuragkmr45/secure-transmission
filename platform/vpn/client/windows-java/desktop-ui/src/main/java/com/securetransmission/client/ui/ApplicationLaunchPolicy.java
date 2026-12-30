package com.securetransmission.client.ui;

final class ApplicationLaunchPolicy {
    private ApplicationLaunchPolicy() {
    }

    enum Action {
        OPEN,
        CONNECT_AND_OPEN,
        SWITCH_AND_OPEN,
        WAIT_FOR_CONNECTION_CHANGE,
        VERIFY_CONNECTION
    }

    static Action decide(
            String connectionState,
            String activeApplicationId,
            String requestedApplicationId) {
        if (requestedApplicationId == null || requestedApplicationId.isBlank()) {
            return Action.VERIFY_CONNECTION;
        }

        return switch (connectionState) {
            case "Connected" -> activeApplicationId != null &&
                    !activeApplicationId.isBlank()
                            ? activeApplicationId.equalsIgnoreCase(requestedApplicationId)
                                    ? Action.OPEN
                                    : Action.SWITCH_AND_OPEN
                            : Action.VERIFY_CONNECTION;
            case "DisconnectedProtected", "FaultedProtected", "RecoveryExhaustedProtected" ->
                    Action.CONNECT_AND_OPEN;
            case "ApplyingProtection", "Connecting", "Disconnecting", "RecoveringProtected" ->
                    Action.WAIT_FOR_CONNECTION_CHANGE;
            default -> Action.VERIFY_CONNECTION;
        };
    }

    static String buttonLabel(Action action) {
        return switch (action) {
            case OPEN -> "Open";
            case CONNECT_AND_OPEN -> "Connect & open";
            case SWITCH_AND_OPEN -> "Switch & open";
            case WAIT_FOR_CONNECTION_CHANGE -> "Please wait";
            case VERIFY_CONNECTION -> "Check status";
        };
    }
}
