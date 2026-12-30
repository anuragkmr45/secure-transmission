package com.securetransmission.client.ipc;

public final class IpcProtocol {
    public static final int VERSION = 1;
    public static final int MAXIMUM_MESSAGE_BYTES = 64 * 1024;
    public static final String PIPE_BASE_NAME = "SecureTransmission.VpnClient.v1";

    private IpcProtocol() {
    }

    public static String pipeNameForSession(int sessionId) {
        if (sessionId < 0) {
            throw new IllegalArgumentException("The Windows session ID cannot be negative.");
        }

        return PIPE_BASE_NAME + "." + sessionId;
    }
}
