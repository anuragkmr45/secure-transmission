using System.Buffers.Binary;
using System.ComponentModel;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using SecureTransmission.Client.Ipc;

namespace SecureTransmission.Client.Platform.Windows.Ipc;

public sealed record SecurePipeEndpoint(
    string PipeName,
    SecurityIdentifier ExpectedUser,
    int ExpectedSessionId);

internal sealed class IpcListenerUnavailableException : IOException
{
    public IpcListenerUnavailableException(
        string pipeName,
        Win32Exception innerException)
        : base(
            $"The IPC listener pipe '{pipeName}' could not be created.",
            innerException)
    {
        PipeName = pipeName;
        NativeErrorCode = innerException.NativeErrorCode;
    }

    public string PipeName { get; }

    public int NativeErrorCode { get; }
}

/// <summary>
/// Creates a message-mode named pipe with a protected DACL and
/// PIPE_REJECT_REMOTE_CLIENTS. The DACL grants only SYSTEM, local
/// administrators, and the expected interactive user.
/// </summary>
public static partial class WindowsNamedPipeFactory
{
    private const uint PipeAccessDuplex = 0x00000003;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint PipeTypeMessage = 0x00000004;
    private const uint PipeReadModeMessage = 0x00000002;
    private const uint PipeRejectRemoteClients = 0x00000008;
    private const uint SecurityDescriptorRevision = 1;
    private const int MaximumInstances = 8;

    public static unsafe NamedPipeServerStream CreateServer(SecurePipeEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        EnsureWindows();
        ValidatePipeName(endpoint.PipeName);
        if (endpoint.ExpectedSessionId < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(endpoint));
        }

        var sddl = BuildSecurityDescriptorForTest(endpoint.ExpectedUser);
        using (var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
        {
            var localSystem = new SecurityIdentifier(
                WellKnownSidType.LocalSystemSid,
                null);
            if (identity.User == localSystem)
            {
                // Make the client-side owner check deterministic rather than
                // relying on the token's default-owner field.
                sddl = $"O:SY{sddl}";
            }
        }
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                sddl,
                SecurityDescriptorRevision,
                out var securityDescriptor,
                out _))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        try
        {
            var attributes = new SecurityAttributes
            {
                Length = sizeof(SecurityAttributes),
                SecurityDescriptor = securityDescriptor,
                InheritHandle = 0,
            };
            var pipePath = $@"\\.\pipe\{endpoint.PipeName}";
            var handle = CreateNamedPipe(
                pipePath,
                PipeAccessDuplex | FileFlagFirstPipeInstance | FileFlagOverlapped,
                PipeTypeMessage | PipeReadModeMessage | PipeRejectRemoteClients,
                MaximumInstances,
                IpcProtocol.MaximumMessageBytes + sizeof(int),
                IpcProtocol.MaximumMessageBytes + sizeof(int),
                0,
                ref attributes);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }

            return new NamedPipeServerStream(
                PipeDirection.InOut,
                isAsync: true,
                isConnected: false,
                handle);
        }
        finally
        {
            _ = LocalFree(securityDescriptor);
        }
    }

    internal static string BuildSecurityDescriptorForTest(SecurityIdentifier expectedUser)
    {
        ArgumentNullException.ThrowIfNull(expectedUser);
        // The individual FILE_GENERIC_READ/WRITE members, excluding
        // FILE_APPEND_DATA. On named pipes that bit is FILE_CREATE_PIPE_INSTANCE.
        const string clientAccessWithoutCreateInstance = "0x0012019B";
        return $"D:P(A;;GA;;;SY)(A;;{clientAccessWithoutCreateInstance};;;BA)" +
               $"(A;;{clientAccessWithoutCreateInstance};;;{expectedUser.Value})";
    }

    internal static uint OpenModeForTest =>
        PipeAccessDuplex | FileFlagFirstPipeInstance | FileFlagOverlapped;

    private static void ValidatePipeName(string pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName) ||
            pipeName.Length > 128 ||
            pipeName.Any(character =>
                !(char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_')))
        {
            throw new ArgumentException("The named-pipe endpoint name is invalid.", nameof(pipeName));
        }
    }

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows named-pipe ACLs require Windows.");
        }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW",
        StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafePipeHandle CreateNamedPipe(
        string name,
        uint openMode,
        uint pipeMode,
        int maximumInstances,
        int outBufferSize,
        int inBufferSize,
        uint defaultTimeout,
        ref SecurityAttributes securityAttributes);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr LocalFree(IntPtr memory);

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;

        public int InheritHandle;
    }
}

public static partial class WindowsNamedPipePeerAuthorizer
{
    public static IpcCaller Authorize(
        NamedPipeServerStream pipe,
        SecurePipeEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException("The named-pipe client is not connected.");
        }

        if (!GetNamedPipeClientSessionId(pipe.SafePipeHandle, out var clientSessionId))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        string? callerSid = null;
        string? logonAuthenticationId = null;
        var isAdministrator = false;
        pipe.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
            callerSid = identity.User?.Value;
            logonAuthenticationId = GetLogonAuthenticationId(identity);
            isAdministrator = new WindowsPrincipal(identity).IsInRole(
                WindowsBuiltInRole.Administrator);
        });

        if (string.IsNullOrWhiteSpace(callerSid) ||
            string.IsNullOrWhiteSpace(logonAuthenticationId))
        {
            throw new UnauthorizedAccessException(
                "The named-pipe client has no complete Windows logon identity.");
        }

        var expectedUser =
            string.Equals(callerSid, endpoint.ExpectedUser.Value, StringComparison.OrdinalIgnoreCase);
        var sessionId = checked((int)clientSessionId);
        var expectedSession = sessionId == endpoint.ExpectedSessionId;
        if ((!expectedUser || !expectedSession) && !isAdministrator)
        {
            throw new UnauthorizedAccessException(
                "The named-pipe client is not the expected interactive user or a local administrator.");
        }

        return new IpcCaller(
            callerSid,
            sessionId,
            expectedUser && expectedSession,
            isAdministrator,
            logonAuthenticationId);
    }

    private static unsafe string GetLogonAuthenticationId(WindowsIdentity identity)
    {
        const int tokenStatisticsInformationClass = 10;
        var size = checked((uint)sizeof(TokenStatistics));
        if (!GetTokenInformation(
                identity.AccessToken,
                tokenStatisticsInformationClass,
                out var statistics,
                size,
                out var requiredSize) ||
            requiredSize > size)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        var authenticationId =
            ((ulong)(uint)statistics.AuthenticationId.HighPart << 32) |
            statistics.AuthenticationId.LowPart;
        if (authenticationId == 0)
        {
            throw new UnauthorizedAccessException(
                "The named-pipe client token has no logon authentication identifier.");
        }

        return authenticationId.ToString("X16", CultureInfo.InvariantCulture);
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientSessionId(
        SafePipeHandle pipe,
        out uint clientSessionId);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeAccessTokenHandle token,
        int tokenInformationClass,
        out TokenStatistics tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenStatistics
    {
        public Luid TokenId;
        public Luid AuthenticationId;
        public long ExpirationTime;
        public int TokenType;
        public int ImpersonationLevel;
        public uint DynamicCharged;
        public uint DynamicAvailable;
        public uint GroupCount;
        public uint PrivilegeCount;
        public Luid ModifiedId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }
}

internal static partial class WindowsNamedPipeClientFactory
{
    private const uint ClientAccessWithoutCreatePipeInstance = 0x0012019B;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint SecurityIdentification = 0x00010000;
    private const uint SecuritySqosPresent = 0x00100000;
    private const uint OpenExisting = 3;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPipeBusy = 231;
    private const int SeKernelObject = 6;
    private const uint OwnerSecurityInformation = 0x00000001;
    private const int RetryDelayMilliseconds = 25;

    public static async Task<NamedPipeClientStream> ConnectAuthenticatedAsync(
        string pipeName,
        CancellationToken cancellationToken)
    {
        ValidatePipeName(pipeName);
        var pipe = await Task.Run(
                () => OpenPipe(pipeName, cancellationToken),
                CancellationToken.None)
            .ConfigureAwait(false);
        try
        {
            EnsureTrustedServer(pipe);
            return pipe;
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    internal static Task<NamedPipeClientStream> ConnectWithoutAuthenticationForTestAsync(
        string pipeName,
        CancellationToken cancellationToken)
    {
        ValidatePipeName(pipeName);
        return Task.Run(
            () => OpenPipe(pipeName, cancellationToken),
            CancellationToken.None);
    }

    internal static void EnsureTrustedServer(NamedPipeClientStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException("The named-pipe server is not connected.");
        }

        if (!GetNamedPipeServerSessionId(pipe.SafePipeHandle, out var serverSessionId))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        if (serverSessionId != 0)
        {
            throw new UnauthorizedAccessException(
                "The named-pipe server is not running in the Windows service session.");
        }

        var result = GetSecurityInfo(
            pipe.SafePipeHandle,
            SeKernelObject,
            OwnerSecurityInformation,
            out var ownerSid,
            out _,
            out _,
            out _,
            out var securityDescriptor);
        if (result != 0)
        {
            throw new Win32Exception(checked((int)result));
        }

        try
        {
            if (ownerSid == IntPtr.Zero)
            {
                throw new SecurityException(
                    "The named-pipe server security descriptor has no owner.");
            }

            var owner = new SecurityIdentifier(ownerSid);
            if (!IsTrustedServerIdentityForTest(owner, serverSessionId))
            {
                throw new UnauthorizedAccessException(
                    "The named-pipe server is not owned by LocalSystem.");
            }
        }
        finally
        {
            if (securityDescriptor != IntPtr.Zero)
            {
                _ = LocalFree(securityDescriptor);
            }
        }
    }

    internal static bool IsTrustedServerIdentityForTest(
        SecurityIdentifier owner,
        uint serverSessionId)
    {
        ArgumentNullException.ThrowIfNull(owner);
        var localSystem = new SecurityIdentifier(
            WellKnownSidType.LocalSystemSid,
            null);
        return serverSessionId == 0 && owner == localSystem;
    }

    private static NamedPipeClientStream OpenPipe(
        string pipeName,
        CancellationToken cancellationToken)
    {
        var pipePath = $@"\\.\pipe\{pipeName}";
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var handle = CreateFile(
                pipePath,
                ClientAccessWithoutCreatePipeInstance,
                0,
                IntPtr.Zero,
                OpenExisting,
                FileFlagOverlapped | SecuritySqosPresent | SecurityIdentification,
                IntPtr.Zero);
            if (!handle.IsInvalid)
            {
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    return new NamedPipeClientStream(
                        PipeDirection.InOut,
                        isAsync: true,
                        isConnected: true,
                        handle);
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }

            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (error is not (ErrorFileNotFound or ErrorPipeBusy))
            {
                throw new Win32Exception(error);
            }

            if (cancellationToken.WaitHandle.WaitOne(RetryDelayMilliseconds))
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }
    }

    private static void ValidatePipeName(string pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName) ||
            pipeName.Length > 128 ||
            pipeName.Any(character =>
                !(char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_')))
        {
            throw new ArgumentException("The named-pipe endpoint name is invalid.", nameof(pipeName));
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW",
        StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafePipeHandle CreateFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerSessionId(
        SafePipeHandle pipe,
        out uint serverSessionId);

    [LibraryImport("advapi32.dll")]
    private static partial uint GetSecurityInfo(
        SafePipeHandle handle,
        int objectType,
        uint securityInformation,
        out IntPtr owner,
        out IntPtr group,
        out IntPtr dacl,
        out IntPtr sacl,
        out IntPtr securityDescriptor);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr LocalFree(IntPtr memory);
}

public sealed class NamedPipeIpcHost
{
    private static readonly TimeSpan DefaultReceiveTimeout =
        TimeSpan.FromSeconds(5);
    private static readonly TimeSpan DefaultDispatchTimeout =
        TimeSpan.FromMinutes(2);
    private static readonly TimeSpan DefaultWriteTimeout =
        TimeSpan.FromSeconds(5);
    private readonly SecurePipeEndpoint _endpoint;
    private readonly IpcDispatcher _dispatcher;
    private readonly TimeSpan _receiveTimeout;
    private readonly TimeSpan _dispatchTimeout;
    private readonly TimeSpan _writeTimeout;

    public NamedPipeIpcHost(
        SecurePipeEndpoint endpoint,
        IpcDispatcher dispatcher,
        TimeSpan? receiveTimeout = null,
        TimeSpan? dispatchTimeout = null,
        TimeSpan? writeTimeout = null)
    {
        _endpoint = endpoint;
        _dispatcher = dispatcher;
        _receiveTimeout = receiveTimeout ?? DefaultReceiveTimeout;
        _dispatchTimeout = dispatchTimeout ?? DefaultDispatchTimeout;
        _writeTimeout = writeTimeout ?? DefaultWriteTimeout;
        if (_receiveTimeout <= TimeSpan.Zero ||
            _dispatchTimeout <= TimeSpan.Zero ||
            _writeTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(receiveTimeout),
                "Named-pipe phase deadlines must be positive.");
        }
    }

    public async Task ServeOneAsync(CancellationToken cancellationToken)
    {
        await using var pipe = CreateServer();
        await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
        var caller = WindowsNamedPipePeerAuthorizer.Authorize(pipe, _endpoint);

        using var receiveDeadline =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        receiveDeadline.CancelAfter(_receiveTimeout);
        var lengthBuffer = new byte[sizeof(int)];
        await ReadExactlyAsync(pipe, lengthBuffer, receiveDeadline.Token)
            .ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32LittleEndian(lengthBuffer);
        if (length <= 0 || length > IpcProtocol.MaximumMessageBytes)
        {
            throw new InvalidDataException("The IPC message length is invalid.");
        }

        var request = new byte[length];
        await ReadExactlyAsync(pipe, request, receiveDeadline.Token)
            .ConfigureAwait(false);
        using var dispatchDeadline =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        dispatchDeadline.CancelAfter(_dispatchTimeout);
        var response = await _dispatcher.DispatchAsync(
            request,
            caller,
            dispatchDeadline.Token).ConfigureAwait(false);

        using var writeDeadline =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        writeDeadline.CancelAfter(_writeTimeout);
        BinaryPrimitives.WriteInt32LittleEndian(lengthBuffer, response.Length);
        await pipe.WriteAsync(lengthBuffer, writeDeadline.Token).ConfigureAwait(false);
        await pipe.WriteAsync(response, writeDeadline.Token).ConfigureAwait(false);
        await pipe.FlushAsync(writeDeadline.Token).ConfigureAwait(false);
    }

    private NamedPipeServerStream CreateServer()
    {
        try
        {
            return WindowsNamedPipeFactory.CreateServer(_endpoint);
        }
        catch (Win32Exception exception)
        {
            throw new IpcListenerUnavailableException(
                _endpoint.PipeName,
                exception);
        }
    }

    private static async Task ReadExactlyAsync(
        Stream stream,
        Memory<byte> destination,
        CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < destination.Length)
        {
            var read = await stream.ReadAsync(destination[offset..], cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("The IPC peer disconnected mid-message.");
            }

            offset += read;
        }
    }
}

public sealed class NamedPipeIpcClient
{
    private readonly System.Text.Json.JsonSerializerOptions _serializerOptions =
        new(System.Text.Json.JsonSerializerDefaults.Web);

    public async Task<IpcResponse> SendAsync(
        string pipeName,
        IpcRequest request,
        TimeSpan connectTimeout,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(connectTimeout);
        await using var pipe =
            await WindowsNamedPipeClientFactory.ConnectAuthenticatedAsync(
                    pipeName,
                    timeout.Token)
                .ConfigureAwait(false);

        var requestBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            request,
            _serializerOptions);
        if (requestBytes.Length > IpcProtocol.MaximumMessageBytes)
        {
            throw new InvalidDataException("The IPC request is too large.");
        }

        var lengthBuffer = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(lengthBuffer, requestBytes.Length);
        await pipe.WriteAsync(lengthBuffer, timeout.Token).ConfigureAwait(false);
        await pipe.WriteAsync(requestBytes, timeout.Token).ConfigureAwait(false);
        await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);

        await ReadExactlyAsync(pipe, lengthBuffer, timeout.Token).ConfigureAwait(false);
        var responseLength = BinaryPrimitives.ReadInt32LittleEndian(lengthBuffer);
        if (responseLength <= 0 || responseLength > IpcProtocol.MaximumMessageBytes)
        {
            throw new InvalidDataException("The IPC response length is invalid.");
        }

        var response = new byte[responseLength];
        await ReadExactlyAsync(pipe, response, timeout.Token).ConfigureAwait(false);
        return IpcDispatcher.DeserializeResponse(response);
    }

    private static async Task ReadExactlyAsync(
        Stream stream,
        Memory<byte> destination,
        CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < destination.Length)
        {
            var read = await stream.ReadAsync(destination[offset..], cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("The IPC service disconnected mid-message.");
            }

            offset += read;
        }
    }
}
