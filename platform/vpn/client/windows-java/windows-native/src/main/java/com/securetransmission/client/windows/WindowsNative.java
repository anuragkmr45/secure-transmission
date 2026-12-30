package com.securetransmission.client.windows;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

@SuppressWarnings("restricted")
final class WindowsNative {
    private static final Arena LIBRARY_ARENA = Arena.global();
    private static final Linker LINKER = Linker.nativeLinker();
    private static final Linker.Option CAPTURE_LAST_ERROR =
            Linker.Option.captureCallState("GetLastError");
    private static final StructLayout CALL_STATE_LAYOUT =
            Linker.Option.captureStateLayout();
    private static final long LAST_ERROR_OFFSET =
            CALL_STATE_LAYOUT.byteOffset(groupElement("GetLastError"));

    private static final SymbolLookup KERNEL32 =
            SymbolLookup.libraryLookup("kernel32.dll", LIBRARY_ARENA);
    private static final SymbolLookup ADVAPI32 =
            SymbolLookup.libraryLookup("advapi32.dll", LIBRARY_ARENA);

    private static final MethodHandle GET_CURRENT_PROCESS_ID = downcall(
            KERNEL32,
            "GetCurrentProcessId",
            FunctionDescriptor.of(JAVA_INT));
    private static final MethodHandle PROCESS_ID_TO_SESSION_ID = capturedDowncall(
            KERNEL32,
            "ProcessIdToSessionId",
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS));
    private static final MethodHandle CREATE_FILE = capturedDowncall(
            KERNEL32,
            "CreateFileW",
            FunctionDescriptor.of(
                    ADDRESS,
                    ADDRESS,
                    JAVA_INT,
                    JAVA_INT,
                    ADDRESS,
                    JAVA_INT,
                    JAVA_INT,
                    ADDRESS));
    private static final MethodHandle WAIT_NAMED_PIPE = downcall(
            KERNEL32,
            "WaitNamedPipeW",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
    private static final MethodHandle GET_NAMED_PIPE_SERVER_SESSION_ID = capturedDowncall(
            KERNEL32,
            "GetNamedPipeServerSessionId",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private static final MethodHandle READ_FILE = capturedDowncall(
            KERNEL32,
            "ReadFile",
            FunctionDescriptor.of(
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS,
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS));
    private static final MethodHandle PEEK_NAMED_PIPE = capturedDowncall(
            KERNEL32,
            "PeekNamedPipe",
            FunctionDescriptor.of(
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS,
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS,
                    ADDRESS));
    private static final MethodHandle WRITE_FILE = capturedDowncall(
            KERNEL32,
            "WriteFile",
            FunctionDescriptor.of(
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS,
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS));
    private static final MethodHandle CANCEL_IO = downcall(
            KERNEL32,
            "CancelIoEx",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private static final MethodHandle CLOSE_HANDLE = downcall(
            KERNEL32,
            "CloseHandle",
            FunctionDescriptor.of(JAVA_INT, ADDRESS));
    private static final MethodHandle LOCAL_FREE = downcall(
            KERNEL32,
            "LocalFree",
            FunctionDescriptor.of(ADDRESS, ADDRESS));
    private static final MethodHandle GET_SECURITY_INFO = downcall(
            ADVAPI32,
            "GetSecurityInfo",
            FunctionDescriptor.of(
                    JAVA_INT,
                    ADDRESS,
                    JAVA_INT,
                    JAVA_INT,
                    ADDRESS,
                    ADDRESS,
                    ADDRESS,
                    ADDRESS,
                    ADDRESS));
    private static final MethodHandle IS_WELL_KNOWN_SID = downcall(
            ADVAPI32,
            "IsWellKnownSid",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));

    private WindowsNative() {
    }

    static int getCurrentProcessId() {
        return (int) invoke(GET_CURRENT_PROCESS_ID);
    }

    static IntResult processIdToSessionId(
            int processId,
            MemorySegment sessionId,
            Arena arena) {
        return invokeCapturedInt(
                PROCESS_ID_TO_SESSION_ID,
                arena,
                processId,
                sessionId);
    }

    static AddressResult createFile(
            MemorySegment path,
            int desiredAccess,
            int shareMode,
            int creationDisposition,
            int flagsAndAttributes,
            Arena arena) {
        return invokeCapturedAddress(
                CREATE_FILE,
                arena,
                path,
                desiredAccess,
                shareMode,
                MemorySegment.NULL,
                creationDisposition,
                flagsAndAttributes,
                MemorySegment.NULL);
    }

    static void waitNamedPipe(MemorySegment path, int timeoutMillis) {
        invoke(WAIT_NAMED_PIPE, path, timeoutMillis);
    }

    static IntResult getNamedPipeServerSessionId(
            MemorySegment handle,
            MemorySegment sessionId,
            Arena arena) {
        return invokeCapturedInt(
                GET_NAMED_PIPE_SERVER_SESSION_ID,
                arena,
                handle,
                sessionId);
    }

    static IntResult readFile(
            MemorySegment handle,
            MemorySegment buffer,
            int bytesToRead,
            MemorySegment bytesRead,
            Arena arena) {
        return invokeCapturedInt(
                READ_FILE,
                arena,
                handle,
                buffer,
                bytesToRead,
                bytesRead,
                MemorySegment.NULL);
    }

    static IntResult writeFile(
            MemorySegment handle,
            MemorySegment buffer,
            int bytesToWrite,
            MemorySegment bytesWritten,
            Arena arena) {
        return invokeCapturedInt(
                WRITE_FILE,
                arena,
                handle,
                buffer,
                bytesToWrite,
                bytesWritten,
                MemorySegment.NULL);
    }

    static IntResult peekNamedPipe(
            MemorySegment handle,
            MemorySegment totalBytesAvailable,
            Arena arena) {
        return invokeCapturedInt(
                PEEK_NAMED_PIPE,
                arena,
                handle,
                MemorySegment.NULL,
                0,
                MemorySegment.NULL,
                totalBytesAvailable,
                MemorySegment.NULL);
    }

    static void cancelIo(MemorySegment handle) {
        invoke(CANCEL_IO, handle, MemorySegment.NULL);
    }

    static void closeHandle(MemorySegment handle) {
        invoke(CLOSE_HANDLE, handle);
    }

    static void localFree(MemorySegment memory) {
        invoke(LOCAL_FREE, memory);
    }

    static int getSecurityInfo(
            MemorySegment handle,
            int objectType,
            int securityInfo,
            MemorySegment owner,
            MemorySegment securityDescriptor) {
        return (int) invoke(
                GET_SECURITY_INFO,
                handle,
                objectType,
                securityInfo,
                owner,
                MemorySegment.NULL,
                MemorySegment.NULL,
                MemorySegment.NULL,
                securityDescriptor);
    }

    static boolean isWellKnownSid(MemorySegment sid, int wellKnownSidType) {
        return (int) invoke(IS_WELL_KNOWN_SID, sid, wellKnownSidType) != 0;
    }

    private static MethodHandle downcall(
            SymbolLookup lookup,
            String symbol,
            FunctionDescriptor descriptor) {
        return LINKER.downcallHandle(lookup.findOrThrow(symbol), descriptor);
    }

    private static MethodHandle capturedDowncall(
            SymbolLookup lookup,
            String symbol,
            FunctionDescriptor descriptor) {
        return LINKER.downcallHandle(
                lookup.findOrThrow(symbol),
                descriptor,
                CAPTURE_LAST_ERROR);
    }

    private static IntResult invokeCapturedInt(
            MethodHandle handle,
            Arena arena,
            Object... arguments) {
        var callState = arena.allocate(CALL_STATE_LAYOUT);
        var result = (int) invoke(handle, prepend(callState, arguments));
        return new IntResult(result, lastError(callState));
    }

    private static AddressResult invokeCapturedAddress(
            MethodHandle handle,
            Arena arena,
            Object... arguments) {
        var callState = arena.allocate(CALL_STATE_LAYOUT);
        var result = (MemorySegment) invoke(handle, prepend(callState, arguments));
        return new AddressResult(result, lastError(callState));
    }

    private static int lastError(MemorySegment callState) {
        return callState.get(JAVA_INT, LAST_ERROR_OFFSET);
    }

    private static Object[] prepend(MemorySegment first, Object[] remaining) {
        var arguments = new Object[remaining.length + 1];
        arguments[0] = first;
        System.arraycopy(remaining, 0, arguments, 1, remaining.length);
        return arguments;
    }

    private static Object invoke(MethodHandle handle, Object... arguments) {
        try {
            return handle.invokeWithArguments(arguments);
        } catch (Throwable exception) {
            throw new IllegalStateException("A required Windows API call could not be invoked.", exception);
        }
    }

    record IntResult(int value, int lastError) {
    }

    record AddressResult(MemorySegment value, int lastError) {
    }
}
