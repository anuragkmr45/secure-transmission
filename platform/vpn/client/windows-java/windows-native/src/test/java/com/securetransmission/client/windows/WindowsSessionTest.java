package com.securetransmission.client.windows;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class WindowsSessionTest {
    @Test
    void currentProcessHasANonnegativeWindowsSession() throws WindowsNativeException {
        assertTrue(WindowsSession.currentSessionId() >= 0);
    }
}
