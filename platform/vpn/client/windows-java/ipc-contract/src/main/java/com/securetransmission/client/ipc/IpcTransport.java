package com.securetransmission.client.ipc;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.TimeoutException;

public interface IpcTransport extends AutoCloseable {
    byte[] exchange(byte[] encodedRequest, Duration timeout)
            throws IOException, TimeoutException;

    @Override
    default void close() {
    }
}
