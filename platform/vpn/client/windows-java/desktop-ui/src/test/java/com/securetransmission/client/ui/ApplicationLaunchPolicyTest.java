package com.securetransmission.client.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

final class ApplicationLaunchPolicyTest {
    private static final String APPLICATION_A =
            "77777777-7777-4777-8777-777777777777";
    private static final String APPLICATION_B =
            "88888888-8888-4888-8888-888888888888";

    @Test
    void connectedApplicationOpensWithoutAnotherConnectRequest() {
        assertEquals(
                ApplicationLaunchPolicy.Action.OPEN,
                ApplicationLaunchPolicy.decide(
                        "Connected",
                        APPLICATION_A,
                        APPLICATION_A));
    }

    @Test
    void connectedDifferentApplicationRequiresOneBoundSwitch() {
        assertEquals(
                ApplicationLaunchPolicy.Action.SWITCH_AND_OPEN,
                ApplicationLaunchPolicy.decide(
                        "Connected",
                        APPLICATION_A,
                        APPLICATION_B));
        assertEquals(
                "Switch & open",
                ApplicationLaunchPolicy.buttonLabel(
                        ApplicationLaunchPolicy.Action.SWITCH_AND_OPEN));
    }

    @Test
    void protectedDisconnectedApplicationConnectsExactlyOnceBeforeOpening() {
        assertEquals(
                ApplicationLaunchPolicy.Action.CONNECT_AND_OPEN,
                ApplicationLaunchPolicy.decide(
                        "DisconnectedProtected",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.CONNECT_AND_OPEN,
                ApplicationLaunchPolicy.decide(
                        "FaultedProtected",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.CONNECT_AND_OPEN,
                ApplicationLaunchPolicy.decide(
                        "RecoveryExhaustedProtected",
                        "",
                        APPLICATION_A));
    }

    @Test
    void transitionalAndUnverifiedStatesNeverOpenOrStartAnotherConnection() {
        assertEquals(
                ApplicationLaunchPolicy.Action.WAIT_FOR_CONNECTION_CHANGE,
                ApplicationLaunchPolicy.decide(
                        "Connecting",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.WAIT_FOR_CONNECTION_CHANGE,
                ApplicationLaunchPolicy.decide(
                        "Disconnecting",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.WAIT_FOR_CONNECTION_CHANGE,
                ApplicationLaunchPolicy.decide(
                        "RecoveringProtected",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.VERIFY_CONNECTION,
                ApplicationLaunchPolicy.decide(
                        "",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.VERIFY_CONNECTION,
                ApplicationLaunchPolicy.decide(
                        "UnexpectedFutureState",
                        "",
                        APPLICATION_A));
        assertEquals(
                ApplicationLaunchPolicy.Action.VERIFY_CONNECTION,
                ApplicationLaunchPolicy.decide(
                        "Connected",
                        "",
                        APPLICATION_A));
    }
}
