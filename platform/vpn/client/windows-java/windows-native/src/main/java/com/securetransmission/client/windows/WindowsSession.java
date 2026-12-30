package com.securetransmission.client.windows;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.Arena;

public final class WindowsSession {
    private WindowsSession() {
    }

    public static int currentSessionId() throws WindowsNativeException {
        requireWindows();
        try (var arena = Arena.ofConfined()) {
            var sessionId = arena.allocate(JAVA_INT);
            var result = WindowsNative.processIdToSessionId(
                    WindowsNative.getCurrentProcessId(),
                    sessionId,
                    arena);
            if (result.value() == 0) {
                throw new WindowsNativeException(
                        "process_session_lookup_failed",
                        result.lastError());
            }

            var value = sessionId.get(JAVA_INT, 0);
            if (value < 0) {
                throw new WindowsNativeException("process_session_invalid", 0);
            }
            return value;
        }
    }

    static void requireWindows() {
        if (!System.getProperty("os.name", "").startsWith("Windows")) {
            throw new UnsupportedOperationException("The Windows client requires Windows.");
        }
    }

}
