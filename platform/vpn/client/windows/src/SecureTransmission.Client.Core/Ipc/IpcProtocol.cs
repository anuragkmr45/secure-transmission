using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SecureTransmission.Client.Ipc;

public static class IpcProtocol
{
    public const int Version = 1;
    public const int MaximumMessageBytes = 64 * 1024;
    public const string PipeBaseName = "SecureTransmission.VpnClient.v1";

    public static string PipeNameForSession(int sessionId)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sessionId);

        return $"{PipeBaseName}.{sessionId}";
    }
}

[JsonConverter(typeof(JsonStringEnumConverter<IpcOperation>))]
public enum IpcOperation
{
    GetStatus,
    BeginInteractiveSignIn,
    ListApplications,
    Connect,
    Disconnect,
    SignOut,
}

public sealed record IpcRequest(
    int Version,
    Guid RequestId,
    IpcOperation Operation,
    JsonElement? Payload);

public sealed record IpcResponse(
    int Version,
    Guid RequestId,
    bool Success,
    string Code,
    JsonElement? Payload);

public sealed record ClientStatusV2(
    int SchemaVersion,
    string DisplayStatus,
    bool ProtectionActive,
    string ProtectionStatusCode,
    DateTimeOffset ProtectionCheckedAt,
    long PolicyGeneration,
    IReadOnlyCollection<long> ObservedPolicyGenerations,
    string ConnectionState,
    string AuthenticationState,
    DateTimeOffset? AuthenticationExpiresAt,
    string? LastSignInFailure,
    Guid? ActiveApplicationId,
    string PrimaryAction,
    ConnectionSecurityTelemetryV1? ConnectionSecurity = null,
    string PqcArchitectureLabel = "PQC-grade architecture",
    DevicePostureStatusV1? DevicePosture = null);

public sealed record DevicePostureStatusV1(
    string State,
    long LastAcceptedGeneration,
    DateTimeOffset? LastAcceptedAt,
    long? PendingGeneration,
    string? LastFailureCode,
    string? LastAssessment,
    string? LastServerAction,
    bool RemoteAttestationVerified,
    bool RawIdentifiersUploaded);

public sealed record ApplicationTunnelConnectionV1(
    int SchemaVersion,
    Guid ApplicationId,
    Guid TunnelInstanceId);

public sealed record ConnectionSecurityTelemetryV1(
    string State,
    string? PrimaryKeyExchange,
    string? AdditionalKeyExchange,
    string? TrafficCipher,
    bool ApprovedProposalMatched,
    bool DowngradeRejectionRecorded,
    bool HybridPqcConnectionVerified);

public sealed record ApplicationCatalogItemV1(
    string Id,
    string ApplicationId,
    string DisplayName,
    Uri LaunchUri,
    string Fqdn,
    string State,
    string? UnavailableReason,
    long PolicyGeneration,
    long FirewallGeneration,
    string SupportCode);

public sealed record ApplicationCatalogV1(
    int SchemaVersion,
    DateTimeOffset GeneratedAt,
    IReadOnlyList<ApplicationCatalogItemV1> Items,
    PqcCapabilitySummaryV1? PqcCapability = null);

public sealed record PqcCapabilitySummaryV1(
    string ArchitectureLabel,
    bool Verified,
    string State,
    PqcCapabilityEvidenceSummaryV1? Evidence);

public sealed record PqcCapabilityEvidenceSummaryV1(
    string ArtifactSha256,
    string BaseKeyExchange,
    string AdditionalKeyExchange,
    string TrafficCipher,
    bool RekeyVerified,
    bool DowngradeRejectionVerified,
    DateTimeOffset VerifiedAt,
    DateTimeOffset ValidUntil);

public sealed record IpcCaller(
    string SecurityIdentifier,
    int SessionId,
    bool IsExpectedInteractiveUser,
    bool IsLocalAdministrator,
    string LogonAuthenticationId = "");

public interface IClientCommandHandler
{
    Task<object?> HandleAsync(
        IpcOperation operation,
        JsonElement? payload,
        IpcCaller caller,
        CancellationToken cancellationToken);
}

public sealed class IpcDispatcher
{
    private static readonly Regex LogonAuthenticationIdPattern =
        new("^[0-9A-F]{16}$", RegexOptions.CultureInvariant);
    private static readonly Regex SecurityIdentifierPattern =
        new("^S-[1-9][0-9]*(?:-[0-9]+){1,15}$", RegexOptions.CultureInvariant);

    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16,
    };

    private readonly IClientCommandHandler _handler;

    public IpcDispatcher(IClientCommandHandler handler)
    {
        _handler = handler;
    }

    public async Task<byte[]> DispatchAsync(
        ReadOnlyMemory<byte> encodedRequest,
        IpcCaller caller,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (!IsValidCallerShape(caller))
        {
            return SerializeFailure(Guid.Empty, "caller_identity_invalid");
        }

        if (encodedRequest.IsEmpty || encodedRequest.Length > IpcProtocol.MaximumMessageBytes)
        {
            return SerializeFailure(Guid.Empty, "invalid_message");
        }

        IpcRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<IpcRequest>(encodedRequest.Span, SerializerOptions);
        }
        catch (JsonException)
        {
            return SerializeFailure(Guid.Empty, "invalid_message");
        }

        if (request is null ||
            request.Version != IpcProtocol.Version ||
            request.RequestId == Guid.Empty ||
            !Enum.IsDefined(request.Operation))
        {
            return SerializeFailure(request?.RequestId ?? Guid.Empty, "invalid_request");
        }

        if (!caller.IsExpectedInteractiveUser && !caller.IsLocalAdministrator)
        {
            return SerializeFailure(request.RequestId, "caller_not_authorized");
        }

        try
        {
            var result = await _handler.HandleAsync(
                request.Operation,
                request.Payload,
                caller,
                cancellationToken).ConfigureAwait(false);
            JsonElement? payload = result is null
                ? null
                : JsonSerializer.SerializeToElement(result, SerializerOptions);
            return Serialize(new IpcResponse(
                IpcProtocol.Version,
                request.RequestId,
                true,
                "ok",
                payload));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ClientCommandDeniedException exception)
        {
            return SerializeFailure(request.RequestId, exception.SafeCode);
        }
        catch
        {
            // Internal exception messages can contain paths, endpoint names, or
            // protocol data. The UI gets a stable code; detailed logs remain in
            // the privileged service's redacted event sink.
            return SerializeFailure(request.RequestId, "internal_error");
        }
    }

    public static IpcResponse DeserializeResponse(ReadOnlySpan<byte> response) =>
        JsonSerializer.Deserialize<IpcResponse>(response, SerializerOptions)
        ?? throw new InvalidDataException("The IPC response was empty.");

    private static byte[] SerializeFailure(Guid requestId, string code) =>
        Serialize(new IpcResponse(
            IpcProtocol.Version,
            requestId,
            false,
            code,
            null));

    private static bool IsValidCallerShape(IpcCaller caller)
    {
        if (caller.SessionId < 0 ||
            string.IsNullOrWhiteSpace(caller.SecurityIdentifier) ||
            caller.SecurityIdentifier.Length > 184 ||
            !SecurityIdentifierPattern.IsMatch(caller.SecurityIdentifier))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(caller.LogonAuthenticationId) &&
            !LogonAuthenticationIdPattern.IsMatch(caller.LogonAuthenticationId))
        {
            return false;
        }

        return true;
    }

    private static byte[] Serialize(IpcResponse response)
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(response, SerializerOptions);
        if (encoded.Length > IpcProtocol.MaximumMessageBytes)
        {
            return JsonSerializer.SerializeToUtf8Bytes(
                new IpcResponse(
                    IpcProtocol.Version,
                    response.RequestId,
                    false,
                    "response_too_large",
                    null),
                SerializerOptions);
        }

        return encoded;
    }
}

public sealed class ClientCommandDeniedException : InvalidOperationException
{
    public ClientCommandDeniedException(string safeCode)
        : base("The client command was denied.")
    {
        if (string.IsNullOrWhiteSpace(safeCode) ||
            safeCode.Length > 64 ||
            safeCode.Any(character =>
                !(char.IsAsciiLetterOrDigit(character) || character is '_' or '-')))
        {
            throw new ArgumentException("The safe denial code is invalid.", nameof(safeCode));
        }

        SafeCode = safeCode;
    }

    public string SafeCode { get; }
}
