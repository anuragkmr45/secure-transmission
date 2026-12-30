package com.securetransmission.client.windows;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import com.securetransmission.client.ipc.IpcProtocol;
import com.securetransmission.client.ipc.IpcTransport;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.regex.Pattern;

public final class WindowsNamedPipeTransport implements IpcTransport {
    private static final Pattern PIPE_NAME = Pattern.compile(
            "^SecureTransmission\\.VpnClient\\.v1\\.[0-9]{1,10}$");
    private static final int CLIENT_ACCESS_WITHOUT_CREATE_PIPE_INSTANCE = 0x0012019B;
    private static final int OPEN_EXISTING = 3;
    private static final int SECURITY_IDENTIFICATION = 0x00010000;
    private static final int SECURITY_SQOS_PRESENT = 0x00100000;
    private static final int ERROR_FILE_NOT_FOUND = 2;
    private static final int ERROR_PIPE_BUSY = 231;
    private static final int ERROR_MORE_DATA = 234;
    private static final int SE_KERNEL_OBJECT = 6;
    private static final int OWNER_SECURITY_INFORMATION = 0x00000001;
    private static final int WIN_LOCAL_SYSTEM_SID = 22;

    private final String pipeName;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final java.util.Set<PipeHandle> activeHandles = ConcurrentHashMap.newKeySet();

    public WindowsNamedPipeTransport(int sessionId) {
        this(IpcProtocol.pipeNameForSession(sessionId));
    }

    WindowsNamedPipeTransport(String pipeName) {
        this.pipeName = Objects.requireNonNull(pipeName, "pipeName");
        if (!PIPE_NAME.matcher(pipeName).matches()) {
            throw new IllegalArgumentException("The named-pipe name is invalid.");
        }
        WindowsSession.requireWindows();
    }

    @Override
    public byte[] exchange(byte[] encodedRequest, Duration timeout)
            throws IOException, TimeoutException {
        Objects.requireNonNull(encodedRequest, "encodedRequest");
        Objects.requireNonNull(timeout, "timeout");
        if (timeout.isZero() || timeout.isNegative() ||
                timeout.compareTo(Duration.ofMinutes(2)) > 0) {
            throw new IllegalArgumentException("The IPC timeout is outside the supported range.");
        }
        if (closed.get()) {
            throw new IOException("The named-pipe transport is closed.");
        }
        if (encodedRequest.length == 0 ||
                encodedRequest.length > IpcProtocol.MAXIMUM_MESSAGE_BYTES) {
            throw new IOException("The IPC request length is invalid.");
        }

        var activeHandle = new AtomicReference<PipeHandle>();
        Future<byte[]> future;
        try {
            future = executor.submit(
                    () -> exchangeCore(encodedRequest, timeout, activeHandle));
        } catch (RejectedExecutionException exception) {
            throw new IOException("The named-pipe transport is closed.", exception);
        }
        try {
            return future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.TimeoutException exception) {
            var handle = activeHandle.get();
            if (handle != null) {
                handle.cancelAndClose();
            }
            future.cancel(true);
            throw new TimeoutException("The service IPC transaction timed out.");
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            var handle = activeHandle.get();
            if (handle != null) {
                handle.cancelAndClose();
            }
            throw new IOException("The service IPC transaction was interrupted.", exception);
        } catch (ExecutionException exception) {
            var cause = exception.getCause();
            if (cause instanceof IOException ioException) {
                throw ioException;
            }
            if (cause instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            throw new IOException("The service IPC transaction failed.", cause);
        }
    }

    private byte[] exchangeCore(
            byte[] encodedRequest,
            Duration timeout,
            AtomicReference<PipeHandle> activeHandle) throws IOException {
        var deadline = System.nanoTime() + timeout.toNanos();
        try (var handle = open(deadline)) {
            activeHandles.add(handle);
            activeHandle.set(handle);
            try {
                if (closed.get()) {
                    throw new IOException("The named-pipe transport is closed.");
                }
                authenticateServer(handle.value());

                var requestLength = ByteBuffer.allocate(Integer.BYTES)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(encodedRequest.length)
                        .array();
                writeExactly(handle.value(), requestLength);
                writeExactly(handle.value(), encodedRequest);

                var responseLengthBytes = readExactly(
                        handle.value(),
                        Integer.BYTES,
                        deadline);
                var responseLength = ByteBuffer.wrap(responseLengthBytes)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .getInt();
                if (responseLength <= 0 ||
                        responseLength > IpcProtocol.MAXIMUM_MESSAGE_BYTES) {
                    throw new IOException("The IPC response length is invalid.");
                }
                return readExactly(handle.value(), responseLength, deadline);
            } finally {
                activeHandles.remove(handle);
                activeHandle.compareAndSet(handle, null);
            }
        }
    }

    private PipeHandle open(long deadline) throws IOException {
        try (var arena = Arena.ofConfined()) {
            var path = arena.allocateFrom(
                    "\\\\.\\pipe\\" + pipeName,
                    StandardCharsets.UTF_16LE);
            while (true) {
                if (closed.get() || Thread.currentThread().isInterrupted()) {
                    throw new IOException("The named-pipe open was interrupted.");
                }
                var remainingNanos = deadline - System.nanoTime();
                if (remainingNanos <= 0) {
                    throw new IOException(
                            "The service named pipe was not available before the deadline.");
                }

                var result = WindowsNative.createFile(
                        path,
                        CLIENT_ACCESS_WITHOUT_CREATE_PIPE_INSTANCE,
                        0,
                        OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        arena);
                if (!isInvalid(result.value())) {
                    return new PipeHandle(result.value());
                }

                if (result.lastError() != ERROR_FILE_NOT_FOUND &&
                        result.lastError() != ERROR_PIPE_BUSY) {
                    throw new WindowsNativeException(
                            "pipe_open_failed",
                            result.lastError());
                }
                var remainingMillis = Math.max(
                        1,
                        Math.min(100, TimeUnit.NANOSECONDS.toMillis(remainingNanos)));
                WindowsNative.waitNamedPipe(path, (int) remainingMillis);
            }
        }
    }

    private static void authenticateServer(MemorySegment handle) throws IOException {
        try (var arena = Arena.ofConfined()) {
            var serverSession = arena.allocate(JAVA_INT);
            var sessionResult = WindowsNative.getNamedPipeServerSessionId(
                    handle,
                    serverSession,
                    arena);
            if (sessionResult.value() == 0) {
                throw new WindowsNativeException(
                        "pipe_server_session_lookup_failed",
                        sessionResult.lastError());
            }
            if (serverSession.get(JAVA_INT, 0) != 0) {
                throw new IOException(
                        "The service pipe server is not running in Windows session zero.");
            }

            var ownerSid = arena.allocate(ADDRESS);
            var securityDescriptor = arena.allocate(ADDRESS);
            var result = WindowsNative.getSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    ownerSid,
                    securityDescriptor);
            if (result != 0) {
                throw new WindowsNativeException("pipe_owner_lookup_failed", result);
            }

            var descriptor = securityDescriptor.get(ADDRESS, 0);
            try {
                var sid = ownerSid.get(ADDRESS, 0);
                if (isNull(sid) ||
                        !WindowsNative.isWellKnownSid(sid, WIN_LOCAL_SYSTEM_SID)) {
                    throw new IOException("The service pipe is not owned by LocalSystem.");
                }
            } finally {
                if (!isNull(descriptor)) {
                    WindowsNative.localFree(descriptor);
                }
            }
        }
    }

    private static void writeExactly(MemorySegment handle, byte[] value) throws IOException {
        var offset = 0;
        while (offset < value.length) {
            if (Thread.currentThread().isInterrupted()) {
                throw new IOException("The named-pipe write was interrupted.");
            }
            var remaining = value.length - offset;
            try (var arena = Arena.ofConfined()) {
                var buffer = arena.allocate(remaining);
                MemorySegment.copy(value, offset, buffer, JAVA_BYTE, 0, remaining);
                var written = arena.allocate(JAVA_INT);
                var result = WindowsNative.writeFile(
                        handle,
                        buffer,
                        remaining,
                        written,
                        arena);
                if (result.value() == 0) {
                    throw new WindowsNativeException(
                            "pipe_write_failed",
                            result.lastError());
                }
                var count = written.get(JAVA_INT, 0);
                if (count <= 0 || count > remaining) {
                    throw new IOException(
                            "Windows returned an invalid named-pipe write count.");
                }
                offset += count;
            }
        }
    }

    private static byte[] readExactly(
            MemorySegment handle,
            int length,
            long deadline) throws IOException {
        var value = new byte[length];
        var offset = 0;
        while (offset < length) {
            var available = waitForAvailableBytes(handle, deadline);
            var remaining = Math.min(length - offset, available);
            try (var arena = Arena.ofConfined()) {
                var buffer = arena.allocate(remaining);
                var bytesRead = arena.allocate(JAVA_INT);
                var result = WindowsNative.readFile(
                        handle,
                        buffer,
                        remaining,
                        bytesRead,
                        arena);
                if (result.value() == 0 && result.lastError() != ERROR_MORE_DATA) {
                    throw new WindowsNativeException(
                            "pipe_read_failed",
                            result.lastError());
                }
                var count = bytesRead.get(JAVA_INT, 0);
                if (count <= 0 || count > remaining) {
                    throw new IOException(
                            "Windows returned an invalid named-pipe read count.");
                }
                MemorySegment.copy(buffer, JAVA_BYTE, 0, value, offset, count);
                offset += count;
            }
        }
        return value;
    }

    private static int waitForAvailableBytes(
            MemorySegment handle,
            long deadline) throws IOException {
        while (true) {
            if (Thread.currentThread().isInterrupted()) {
                throw new IOException("The named-pipe read was interrupted.");
            }
            var remainingNanos = deadline - System.nanoTime();
            if (remainingNanos <= 0) {
                throw new IOException("The named-pipe response deadline expired.");
            }
            try (var arena = Arena.ofConfined()) {
                var totalBytesAvailable = arena.allocate(JAVA_INT);
                var result = WindowsNative.peekNamedPipe(
                        handle,
                        totalBytesAvailable,
                        arena);
                if (result.value() == 0) {
                    throw new WindowsNativeException(
                            "pipe_peek_failed",
                            result.lastError());
                }
                var available = totalBytesAvailable.get(JAVA_INT, 0);
                if (available > 0) {
                    return available;
                }
            }
            LockSupport.parkNanos(Math.min(
                    remainingNanos,
                    TimeUnit.MILLISECONDS.toNanos(25)));
        }
    }

    private static boolean isInvalid(MemorySegment handle) {
        return handle == null || handle.address() == 0 || handle.address() == -1L;
    }

    private static boolean isNull(MemorySegment pointer) {
        return pointer == null || pointer.address() == 0;
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            activeHandles.forEach(PipeHandle::cancelAndClose);
            executor.shutdownNow();
        }
    }

    private static final class PipeHandle implements AutoCloseable {
        private final MemorySegment handle;
        private final AtomicBoolean closed = new AtomicBoolean();

        private PipeHandle(MemorySegment handle) {
            this.handle = handle;
        }

        private MemorySegment value() throws IOException {
            if (closed.get()) {
                throw new IOException("The service pipe was closed.");
            }
            return handle;
        }

        private void cancelAndClose() {
            if (closed.compareAndSet(false, true)) {
                WindowsNative.cancelIo(handle);
                WindowsNative.closeHandle(handle);
            }
        }

        @Override
        public void close() {
            if (closed.compareAndSet(false, true)) {
                WindowsNative.closeHandle(handle);
            }
        }
    }
}
