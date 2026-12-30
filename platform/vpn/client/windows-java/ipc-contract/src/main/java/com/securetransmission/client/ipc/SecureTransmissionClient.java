package com.securetransmission.client.ipc;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeoutException;

public final class SecureTransmissionClient implements AutoCloseable {
    private final IpcTransport transport;
    private final ExecutorService executor;

    public SecureTransmissionClient(IpcTransport transport) {
        this.transport = Objects.requireNonNull(transport, "transport");
        executor = Executors.newVirtualThreadPerTaskExecutor();
    }

    public CompletableFuture<IpcResponse> send(
            IpcOperation operation,
            JsonNode payload,
            Duration timeout) {
        Objects.requireNonNull(operation, "operation");
        requireTimeout(timeout);
        var request = IpcRequest.create(operation, payload);
        return CompletableFuture.supplyAsync(() -> {
            try {
                var encodedRequest = IpcCodec.encodeRequest(request);
                var encodedResponse = transport.exchange(encodedRequest, timeout);
                return IpcCodec.decodeResponse(encodedResponse, request.requestId());
            } catch (IOException | TimeoutException exception) {
                throw new CompletionException(exception);
            }
        }, executor);
    }

    private static void requireTimeout(Duration timeout) {
        Objects.requireNonNull(timeout, "timeout");
        if (timeout.isZero() || timeout.isNegative() || timeout.compareTo(Duration.ofMinutes(2)) > 0) {
            throw new IllegalArgumentException("The IPC timeout is outside the supported range.");
        }
    }

    @Override
    public void close() {
        transport.close();
        executor.shutdownNow();
    }
}
