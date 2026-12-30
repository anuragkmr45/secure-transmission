using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using SecureTransmission.Client.Ipc;
using SecureTransmission.Client.Platform.Windows.Ipc;
using SecureTransmission.Client.Service;

namespace SecureTransmission.Client.Tests;

public sealed class IpcProtocolTests
{
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task Dispatcher_AllowsExpectedInteractiveUser()
    {
        var handler = new RecordingHandler();
        var dispatcher = new IpcDispatcher(handler);
        var requestId = Guid.NewGuid();
        var request = Encode(new
        {
            version = IpcProtocol.Version,
            requestId,
            operation = "getStatus",
            payload = (object?)null,
        });

        var response = IpcDispatcher.DeserializeResponse(await dispatcher.DispatchAsync(
            request,
            new IpcCaller("S-1-5-21-1-2-3-1001", 2, true, false)));

        Assert.True(response.Success);
        Assert.Equal(requestId, response.RequestId);
        Assert.Equal(IpcOperation.GetStatus, handler.LastOperation);
    }

    [Fact]
    public async Task Dispatcher_DeniesIdentityNotEstablishedByPipeTransport()
    {
        var handler = new RecordingHandler();
        var dispatcher = new IpcDispatcher(handler);
        var request = Encode(new
        {
            version = IpcProtocol.Version,
            requestId = Guid.NewGuid(),
            operation = "connect",
            payload = (object?)null,
        });

        var response = IpcDispatcher.DeserializeResponse(await dispatcher.DispatchAsync(
            request,
            new IpcCaller("S-1-5-21-1-2-3-2002", 3, false, false)));

        Assert.False(response.Success);
        Assert.Equal("caller_not_authorized", response.Code);
        Assert.Null(handler.LastOperation);
    }

    [Theory]
    [InlineData("not-a-sid", 2, "0000000000001234")]
    [InlineData("S-1-5-21-1-2-3-1001", -1, "0000000000001234")]
    [InlineData("S-1-5-21-1-2-3-1001", 2, "not-a-luid")]
    public async Task Dispatcher_RejectsMalformedCallerIdentityBeforeCommandHandling(
        string sid,
        int sessionId,
        string logonAuthenticationId)
    {
        var handler = new RecordingHandler();
        var dispatcher = new IpcDispatcher(handler);
        var request = Encode(new
        {
            version = IpcProtocol.Version,
            requestId = Guid.NewGuid(),
            operation = "connect",
            payload = (object?)null,
        });

        var response = IpcDispatcher.DeserializeResponse(await dispatcher.DispatchAsync(
            request,
            new IpcCaller(
                sid,
                sessionId,
                true,
                false,
                logonAuthenticationId)));

        Assert.False(response.Success);
        Assert.Equal("caller_identity_invalid", response.Code);
        Assert.Null(handler.LastOperation);
    }

    [Fact]
    public async Task Dispatcher_RejectsUnknownFieldsAndDoesNotLeakExceptions()
    {
        var dispatcher = new IpcDispatcher(new ThrowingHandler());
        var caller = new IpcCaller("S-1-5-21-1-2-3-1001", 2, true, false);
        var unknownFieldResponse = IpcDispatcher.DeserializeResponse(await dispatcher.DispatchAsync(
            Encoding.UTF8.GetBytes(
                $$"""{"version":1,"requestId":"{{Guid.NewGuid()}}","operation":"getStatus","payload":null,"rawCommand":"format c:"}"""),
            caller));
        var exceptionResponse = IpcDispatcher.DeserializeResponse(await dispatcher.DispatchAsync(
            Encode(new
            {
                version = IpcProtocol.Version,
                requestId = Guid.NewGuid(),
                operation = "getStatus",
                payload = (object?)null,
            }),
            caller));

        Assert.Equal("invalid_message", unknownFieldResponse.Code);
        Assert.Equal("internal_error", exceptionResponse.Code);
        Assert.DoesNotContain("sensitive-internal-path", JsonSerializer.Serialize(exceptionResponse));
    }

    [Fact]
    public void PipeDescriptor_GrantsOnlySystemAdminsAndExpectedUser()
    {
        var expectedUser = new SecurityIdentifier("S-1-5-21-1-2-3-1001");

        var descriptor = WindowsNamedPipeFactory.BuildSecurityDescriptorForTest(expectedUser);

        Assert.Equal(
            "D:P(A;;GA;;;SY)(A;;0x0012019B;;;BA)(A;;0x0012019B;;;S-1-5-21-1-2-3-1001)",
            descriptor);
        Assert.NotEqual(
            0u,
            WindowsNamedPipeFactory.OpenModeForTest & 0x00080000u);
        Assert.DoesNotContain("GW", descriptor, StringComparison.Ordinal);
        Assert.DoesNotContain("WD", descriptor, StringComparison.Ordinal);
        Assert.DoesNotContain("AU", descriptor, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WindowsPipe_AuthenticatesLocalUserFromKernelIdentity()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var expectedUser = identity.User
            ?? throw new InvalidOperationException("The test process has no Windows user SID.");
        var endpoint = new SecurePipeEndpoint(
            $"SecureTransmission.Test.{Guid.NewGuid():N}",
            expectedUser,
            Process.GetCurrentProcess().SessionId);
        await using var server = WindowsNamedPipeFactory.CreateServer(endpoint);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var accept = server.WaitForConnectionAsync(timeout.Token);
        await using var client =
            await WindowsNamedPipeClientFactory
                .ConnectWithoutAuthenticationForTestAsync(
                    endpoint.PipeName,
                    timeout.Token);
        await accept;
        var caller = WindowsNamedPipePeerAuthorizer.Authorize(server, endpoint);

        Assert.Equal(expectedUser.Value, caller.SecurityIdentifier, ignoreCase: true);
        Assert.Equal(endpoint.ExpectedSessionId, caller.SessionId);
        Assert.True(caller.IsExpectedInteractiveUser);
        Assert.Matches(
            "^[0-9A-F]{16}$",
            caller.LogonAuthenticationId);
    }

    [Fact]
    public void WindowsPipe_FirstInstanceFlagRejectsAnExistingNamespace()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var expectedUser = identity.User
            ?? throw new InvalidOperationException("The test process has no Windows user SID.");
        var endpoint = new SecurePipeEndpoint(
            $"SecureTransmission.Test.{Guid.NewGuid():N}",
            expectedUser,
            Process.GetCurrentProcess().SessionId);
        using var first = WindowsNamedPipeFactory.CreateServer(endpoint);

        Assert.Throws<Win32Exception>(
            () => WindowsNamedPipeFactory.CreateServer(endpoint));
    }

    [Fact]
    public async Task IpcClient_RejectsANonServicePipeBeforeSendingARequest()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var expectedUser = identity.User
            ?? throw new InvalidOperationException("The test process has no Windows user SID.");
        var localSystem = new SecurityIdentifier(
            WellKnownSidType.LocalSystemSid,
            null);
        if (Process.GetCurrentProcess().SessionId == 0 &&
            expectedUser == localSystem)
        {
            return;
        }

        var endpoint = new SecurePipeEndpoint(
            $"SecureTransmission.Test.{Guid.NewGuid():N}",
            expectedUser,
            Process.GetCurrentProcess().SessionId);
        await using var server = WindowsNamedPipeFactory.CreateServer(endpoint);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var accept = server.WaitForConnectionAsync(timeout.Token);
        var client = new NamedPipeIpcClient();
        var send = client.SendAsync(
            endpoint.PipeName,
            new IpcRequest(
                IpcProtocol.Version,
                Guid.NewGuid(),
                IpcOperation.GetStatus,
                null),
            TimeSpan.FromSeconds(5),
            timeout.Token);

        await accept;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => send);
    }

    [Fact]
    public async Task IpcHost_IdleAuthorizedPeerCannotHoldTheServerIndefinitely()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var expectedUser = identity.User
            ?? throw new InvalidOperationException("The test process has no Windows user SID.");
        var endpoint = new SecurePipeEndpoint(
            $"SecureTransmission.Test.{Guid.NewGuid():N}",
            expectedUser,
            Process.GetCurrentProcess().SessionId);
        var host = new NamedPipeIpcHost(
            endpoint,
            new IpcDispatcher(new RecordingHandler()),
            receiveTimeout: TimeSpan.FromMilliseconds(25),
            dispatchTimeout: TimeSpan.FromSeconds(1),
            writeTimeout: TimeSpan.FromSeconds(1));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var serve = host.ServeOneAsync(timeout.Token);
        await using var idleClient =
            await WindowsNamedPipeClientFactory
                .ConnectWithoutAuthenticationForTestAsync(
                    endpoint.PipeName,
                    timeout.Token);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => serve);
    }

    [Fact]
    public void PipeServerTrust_RequiresLocalSystemOwnerInSessionZero()
    {
        var localSystem = new SecurityIdentifier(
            WellKnownSidType.LocalSystemSid,
            null);
        var ordinaryUser = new SecurityIdentifier("S-1-5-21-1-2-3-1001");

        Assert.True(
            WindowsNamedPipeClientFactory.IsTrustedServerIdentityForTest(
                localSystem,
                0));
        Assert.False(
            WindowsNamedPipeClientFactory.IsTrustedServerIdentityForTest(
                localSystem,
                1));
        Assert.False(
            WindowsNamedPipeClientFactory.IsTrustedServerIdentityForTest(
                ordinaryUser,
                0));
    }

    [Fact]
    public void OidcSessionBinding_DoesNotSurviveAReplacementWindowsLogon()
    {
        var established = new IpcCaller(
            "S-1-5-21-1-2-3-1001",
            2,
            true,
            false,
            "0000000000001234");
        var replacementLogon = established with
        {
            LogonAuthenticationId = "0000000000005678",
        };

        Assert.True(
            OidcInteractiveSessionController.IsSameWindowsLogonForTest(
                established,
                established));
        Assert.False(
            OidcInteractiveSessionController.IsSameWindowsLogonForTest(
                established,
                replacementLogon));
    }

    [Theory]
    [InlineData(0, "SecureTransmission.VpnClient.v1.0")]
    [InlineData(42, "SecureTransmission.VpnClient.v1.42")]
    public void PipeName_IsVersionedAndSessionScoped(int sessionId, string expected) =>
        Assert.Equal(expected, IpcProtocol.PipeNameForSession(sessionId));

    private static byte[] Encode(object value) =>
        JsonSerializer.SerializeToUtf8Bytes(value, SerializerOptions);

    private sealed class RecordingHandler : IClientCommandHandler
    {
        public IpcOperation? LastOperation { get; private set; }

        public Task<object?> HandleAsync(
            IpcOperation operation,
            JsonElement? payload,
            IpcCaller caller,
            CancellationToken cancellationToken)
        {
            LastOperation = operation;
            return Task.FromResult<object?>(new { displayStatus = "Protected" });
        }
    }

    private sealed class ThrowingHandler : IClientCommandHandler
    {
        public Task<object?> HandleAsync(
            IpcOperation operation,
            JsonElement? payload,
            IpcCaller caller,
            CancellationToken cancellationToken) =>
            throw new InvalidOperationException(@"sensitive-internal-path C:\secrets\token.txt");
    }
}
