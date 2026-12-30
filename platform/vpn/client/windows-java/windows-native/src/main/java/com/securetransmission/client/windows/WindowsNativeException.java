package com.securetransmission.client.windows;

import java.io.IOException;

public final class WindowsNativeException extends IOException {
    private static final long serialVersionUID = 1L;

    private final String safeCode;
    private final int nativeCode;

    WindowsNativeException(String operation, int nativeCode) {
        super("Windows operation failed: " + operation + " (0x" +
                String.format("%08X", nativeCode) + ")");
        this.safeCode = operation + "_0x" + String.format("%08X", nativeCode);
        this.nativeCode = nativeCode;
    }

    public String safeCode() {
        return safeCode;
    }

    public int nativeCode() {
        return nativeCode;
    }
}
