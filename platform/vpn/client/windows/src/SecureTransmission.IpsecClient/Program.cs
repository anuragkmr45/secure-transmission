using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Enrollment;

namespace SecureTransmission.IpsecClient;

internal static partial class Program
{
    private const int ConfigurationError = 78;
    private const int RuntimeError = 75;
    private const int MaximumAssertionBytes = 32 * 1024;
    private const int MaximumAdmissionResponseBytes = 1024;
    private const int MaximumPowerShellOutputBytes = 16 * 1024;
    private const ushort RequiredAdmissionPort = 9445;
    private const string RequiredSecurityProfile =
        "ikev2-classical-p384-aes256gcm-sha384-v1";
    private const string RequiredProfileName =
        "Secure Transmission Classical IKEv2";

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 1 &&
            string.Equals(args[0], "--self-check", StringComparison.Ordinal))
        {
            return await SelfCheckAsync().ConfigureAwait(false);
        }

        if (args.Length > 0 &&
            string.Equals(args[0], "disconnect", StringComparison.Ordinal))
        {
            var profileName = ParseDisconnectArguments(args);
            if (profileName is null)
            {
                Console.Error.WriteLine(
                    "SecureTransmission.IpsecClient refused to disconnect: invalid arguments.");
                return ConfigurationError;
            }

            return await DisconnectAsync(profileName).ConfigureAwait(false);
        }

        if (args.Length == 0 ||
            !string.Equals(args[0], "connect", StringComparison.Ordinal))
        {
            Console.Error.WriteLine(
                "SecureTransmission.IpsecClient refused to start: invalid arguments.");
            return ConfigurationError;
        }

        var request = ParseConnectArguments(args);
        if (request is null)
        {
            Console.Error.WriteLine(
                "SecureTransmission.IpsecClient refused to start: invalid connect request.");
            return ConfigurationError;
        }

        var assertion = await ReadBoundedStandardInputAsync().ConfigureAwait(false);
        if (assertion.Length == 0)
        {
            Console.Error.WriteLine(
                "SecureTransmission.IpsecClient refused to start: missing tunnel assertion.");
            return ConfigurationError;
        }

        try
        {
            using var admissionChannel = await DeliverAdmissionAsync(
                    request,
                    assertion)
                .ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(assertion);
            using var runner = WindowsNativeIkev2Runner.Connect(request);
            var observed = await runner.ReadReadyAsync().ConfigureAwait(false);
            var gatewayEvidence = await admissionChannel
                .ReadAuthenticatedIkeEvidenceAsync(request)
                .ConfigureAwait(false);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                tunnel_instance_id = request.TunnelInstanceId,
                gateway_id = request.ExpectedGateway,
                address = request.Address,
                port = request.IkePort,
                protocol = "ikev2",
                security_profile_id = request.SecurityProfile,
                authenticated_gateway_identity = request.ExpectedGateway,
                authenticated_client_ike_identity =
                    gatewayEvidence.AuthenticatedIkeIdentity,
                authenticated_client_certificate_sha256 =
                    gatewayEvidence.CertificateThumbprintSha256,
                interface_index = observed.InterfaceIndex,
                assigned_virtual_ip = observed.AssignedVirtualIp,
                negotiated_proposal =
                    "ike:aes256-sha384-prfsha384-ecp384;esp:aes256gcm16-ecp384",
                pqc_profile = "classical",
            }));
            await Console.Out.FlushAsync().ConfigureAwait(false);
            return await runner.WaitForExitAsync().ConfigureAwait(false);
        }
        catch (NativeIkev2Exception exception)
        {
            Console.Error.WriteLine(
                $"SecureTransmission.IpsecClient failed closed: {exception.SafeCode}.");
            return RuntimeError;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(assertion);
        }
    }

    private static async Task<int> SelfCheckAsync()
    {
        var status = "unavailable";
        var reason = "windows_required";
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var process = WindowsNativeIkev2Runner.StartPowerShell(
                    SelfCheckScript,
                    new Dictionary<string, string>());
                var output = await WindowsNativeIkev2Runner
                    .ReadBoundedLineAsync(process, MaximumPowerShellOutputBytes)
                    .ConfigureAwait(false);
                await process.WaitForExitAsync().ConfigureAwait(false);
                if (process.ExitCode == 0 &&
                    string.Equals(output, "ready", StringComparison.Ordinal))
                {
                    status = "ready";
                    reason = "ok";
                }
                else
                {
                    reason = "windows_vpn_client_commands_unavailable";
                }
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or IOException or
                    UnauthorizedAccessException)
            {
                reason = "windows_vpn_client_commands_unavailable";
            }
        }

        Console.WriteLine(JsonSerializer.Serialize(new
        {
            kind = "secure-transmission.windows-ipsec-client.self-check.v1",
            transport = "ikev2-ipsec",
            implementation = "windows-native-ikev2-machine-certificate",
            security_profile = "pqc-grade-architecture",
            pqc_capability_evidence = "fresh-independent-proof-required",
            status,
            reason,
            evidence_json_stdout = true,
            proof_boundary =
                "Reports the packaged Windows native IKEv2 machine-certificate path. Hybrid connection status is enabled only by verified RFC 9370 ML-KEM-768 telemetry.",
        }));
        return status == "ready" ? 0 : RuntimeError;
    }

    private static async Task<int> DisconnectAsync(string profileName)
    {
        try
        {
            using var process = WindowsNativeIkev2Runner.StartPowerShell(
                DisconnectScript,
                new Dictionary<string, string>
                {
                    ["ST_PROFILE_NAME"] = profileName,
                });
            _ = await WindowsNativeIkev2Runner
                .ReadBoundedLineAsync(process, MaximumPowerShellOutputBytes)
                .ConfigureAwait(false);
            await process.WaitForExitAsync().ConfigureAwait(false);
            return process.ExitCode == 0 ? 0 : RuntimeError;
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or IOException or
                UnauthorizedAccessException)
        {
            return RuntimeError;
        }
    }

    private static ConnectRequest? ParseConnectArguments(string[] args)
    {
        string? address = null;
        string? securityProfile = null;
        string? expectedGateway = null;
        string? certificateThumbprint = null;
        string? profileName = null;
        string? clientNonce = null;
        string? ikeIdentity = null;
        string? admissionServerTrustAnchorSha256 = null;
        var routes = new List<string>();
        Guid tunnelInstance = Guid.Empty;
        Guid deviceId = Guid.Empty;
        ushort ikePort = 0;
        ushort natTraversalPort = 0;
        ushort admissionPort = 0;
        var assertionStdin = false;
        var evidenceJsonStdout = false;

        for (var index = 1; index < args.Length; index++)
        {
            switch (args[index])
            {
                case "--address":
                    address = RequiredValue(args, ref index);
                    break;
                case "--ike-port":
                    ikePort = ParsePort(RequiredValue(args, ref index));
                    break;
                case "--nat-t-port":
                    natTraversalPort = ParsePort(RequiredValue(args, ref index));
                    break;
                case "--security-profile":
                    securityProfile = RequiredValue(args, ref index);
                    break;
                case "--expected-gateway":
                    expectedGateway = RequiredValue(args, ref index);
                    break;
                case "--tunnel-instance":
                    _ = Guid.TryParse(
                        RequiredValue(args, ref index),
                        out tunnelInstance);
                    break;
                case "--certificate-thumbprint-sha256":
                    certificateThumbprint = RequiredValue(args, ref index);
                    break;
                case "--profile-name":
                    profileName = RequiredValue(args, ref index);
                    break;
                case "--admission-port":
                    admissionPort = ParsePort(RequiredValue(args, ref index));
                    break;
                case "--admission-server-trust-anchor-sha256":
                    admissionServerTrustAnchorSha256 =
                        RequiredValue(args, ref index);
                    break;
                case "--device-id":
                    _ = Guid.TryParseExact(
                        RequiredValue(args, ref index),
                        "D",
                        out deviceId);
                    break;
                case "--client-nonce":
                    clientNonce = RequiredValue(args, ref index);
                    break;
                case "--ike-identity":
                    ikeIdentity = RequiredValue(args, ref index);
                    break;
                case "--route-prefix":
                    routes.Add(RequiredValue(args, ref index));
                    break;
                case "--assertion-stdin":
                    assertionStdin = true;
                    break;
                case "--evidence-json-stdout":
                    evidenceJsonStdout = true;
                    break;
                default:
                    return null;
            }
        }

        if (!IPAddress.TryParse(address, out var parsedAddress) ||
            parsedAddress.AddressFamily !=
                System.Net.Sockets.AddressFamily.InterNetwork ||
            ikePort != 500 ||
            natTraversalPort != 4500 ||
            admissionPort != RequiredAdmissionPort ||
            !Sha256Pattern().IsMatch(
                admissionServerTrustAnchorSha256 ?? string.Empty) ||
            (admissionServerTrustAnchorSha256?.All(
                character => character == '0') ?? true) ||
            tunnelInstance == Guid.Empty ||
            deviceId == Guid.Empty ||
            !string.Equals(
                securityProfile,
                RequiredSecurityProfile,
                StringComparison.Ordinal) ||
            !GatewayIdPattern().IsMatch(expectedGateway ?? string.Empty) ||
            !Sha256Pattern().IsMatch(certificateThumbprint ?? string.Empty) ||
            (certificateThumbprint?.All(character => character == '0') ?? true) ||
            !string.Equals(profileName, RequiredProfileName, StringComparison.Ordinal) ||
            routes.Count is < 1 or > 16 ||
            routes.Any(route => !IsCanonicalIpv4Prefix(route)) ||
            routes.Distinct(StringComparer.Ordinal).Count() != routes.Count ||
            !IsCanonicalClientNonce(clientNonce) ||
            !DeviceIkeIdentity.IsCanonicalForDevice(
                ikeIdentity,
                deviceId) ||
            !assertionStdin ||
            !evidenceJsonStdout)
        {
            return null;
        }

        return new ConnectRequest(
            parsedAddress.ToString(),
            ikePort,
            natTraversalPort,
            securityProfile!,
            expectedGateway!,
            tunnelInstance,
            certificateThumbprint!.ToUpperInvariant(),
            profileName!,
            routes,
            admissionPort,
            admissionServerTrustAnchorSha256!.ToUpperInvariant(),
            deviceId,
            clientNonce!,
            ikeIdentity!);
    }

    private static string? ParseDisconnectArguments(string[] args)
    {
        if (args.Length != 3 ||
            !string.Equals(args[1], "--profile-name", StringComparison.Ordinal) ||
            !string.Equals(args[2], RequiredProfileName, StringComparison.Ordinal))
        {
            return null;
        }

        return args[2];
    }

    private static string RequiredValue(string[] args, ref int index)
    {
        index++;
        if (index >= args.Length ||
            args[index].StartsWith("--", StringComparison.Ordinal))
        {
            return string.Empty;
        }

        return args[index];
    }

    private static ushort ParsePort(string value) =>
        ushort.TryParse(value, out var port) ? port : (ushort)0;

    private static bool IsCanonicalIpv4Prefix(string value)
    {
        var separator = value.LastIndexOf('/');
        if (separator <= 0 ||
            !IPAddress.TryParse(value[..separator], out var address) ||
            address.AddressFamily !=
                System.Net.Sockets.AddressFamily.InterNetwork ||
            !int.TryParse(value[(separator + 1)..], out var prefix) ||
            prefix is < 16 or > 32)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        var numeric = ((uint)bytes[0] << 24) |
                      ((uint)bytes[1] << 16) |
                      ((uint)bytes[2] << 8) |
                      bytes[3];
        var mask = prefix == 0 ? 0U : uint.MaxValue << (32 - prefix);
        return (numeric & mask) == numeric &&
               string.Equals(
                   $"{address}/{prefix}",
                   value,
                   StringComparison.Ordinal);
    }

    private static bool IsCanonicalClientNonce(string? value)
    {
        if (value is null || !ClientNoncePattern().IsMatch(value))
        {
            return false;
        }

        try
        {
            var decoded = Convert.FromBase64String(
                value.Replace('-', '+').Replace('_', '/') + "=");
            return decoded.Length == 32 &&
                   string.Equals(
                       Convert.ToBase64String(decoded)
                           .TrimEnd('=')
                           .Replace('+', '-')
                           .Replace('/', '_'),
                       value,
                       StringComparison.Ordinal);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static async Task<AdmissionChannel> DeliverAdmissionAsync(
        ConnectRequest request,
        byte[] assertion)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new NativeIkev2Exception("windows_required");
        }

        string assertionText;
        try
        {
            assertionText = Encoding.UTF8.GetString(assertion);
        }
        catch (DecoderFallbackException)
        {
            throw new NativeIkev2Exception("admission_assertion_invalid");
        }
        if (assertionText.Length < 128 ||
            assertionText.ContainsAny('\0', '\r', '\n') ||
            !Encoding.UTF8.GetBytes(assertionText).AsSpan()
                .SequenceEqual(assertion))
        {
            throw new NativeIkev2Exception("admission_assertion_invalid");
        }

        using var clientStore = new X509Store(
            StoreName.My,
            StoreLocation.LocalMachine);
        using var rootStore = new X509Store(
            StoreName.Root,
            StoreLocation.LocalMachine);
        try
        {
            clientStore.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            rootStore.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        }
        catch (CryptographicException)
        {
            throw new NativeIkev2Exception(
                "admission_certificate_store_unavailable");
        }

        var now = DateTime.UtcNow;
        var clientCertificates = clientStore.Certificates
            .Find(
                X509FindType.FindByTimeValid,
                now,
                validOnly: false)
            .Cast<X509Certificate2>()
            .Where(certificate =>
                certificate.HasPrivateKey &&
                string.Equals(
                    certificate.GetCertHashString(HashAlgorithmName.SHA256),
                    request.CertificateThumbprintSha256,
                    StringComparison.OrdinalIgnoreCase) &&
                HasEnhancedKeyUsage(
                    certificate,
                    "1.3.6.1.5.5.7.3.2") &&
                HasDigitalSignatureKeyUsage(certificate) &&
                IsEndEntityCertificate(certificate) &&
                HasExactIkeIdentityProfile(
                    certificate,
                    request.DeviceId,
                    request.IkeIdentity))
            .ToArray();
        if (clientCertificates.Length != 1)
        {
            throw new NativeIkev2Exception(
                "admission_client_certificate_unavailable");
        }
        var clientCertificate = new X509Certificate2(clientCertificates[0]);

        var pinnedRoots = rootStore.Certificates
            .Find(
                X509FindType.FindByTimeValid,
                now,
                validOnly: false)
            .Cast<X509Certificate2>()
            .Where(certificate =>
                string.Equals(
                    certificate.GetCertHashString(HashAlgorithmName.SHA256),
                    request.AdmissionServerTrustAnchorSha256,
                    StringComparison.OrdinalIgnoreCase) &&
                certificate.Extensions
                    .OfType<X509BasicConstraintsExtension>()
                    .Any(extension => extension.CertificateAuthority))
            .ToArray();
        if (pinnedRoots.Length != 1)
        {
            throw new NativeIkev2Exception(
                "admission_pinned_issuer_unavailable");
        }
        var pinnedRoot = new X509Certificate2(pinnedRoots[0]);

        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            CheckCertificateRevocationList = false,
            ClientCertificateOptions = ClientCertificateOption.Manual,
            SslProtocols = SslProtocols.Tls13,
            UseCookies = false,
            UseDefaultCredentials = false,
            UseProxy = false,
        };
        handler.ClientCertificates.Add(clientCertificate);
        handler.ServerCertificateCustomValidationCallback =
            (_message, certificate, _chain, errors) =>
                ValidateAdmissionServerCertificate(
                    certificate,
                    errors,
                    pinnedRoot,
                    clientCertificate,
                    request.ExpectedGateway,
                    request.Address);

        var httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
        var admissionChannel = new AdmissionChannel(
            httpClient,
            clientCertificate,
            pinnedRoot);
        using var content = new ByteArrayContent(
            JsonSerializer.SerializeToUtf8Bytes(new
            {
                assertion = assertionText,
                certificate_thumbprint_sha256 =
                    request.CertificateThumbprintSha256.ToLowerInvariant(),
                device_id = request.DeviceId.ToString("D"),
                remote_identity =
                    $"{request.TunnelInstanceId:D}.{request.ClientNonce}",
            }));
        content.Headers.ContentType = new MediaTypeHeaderValue(
            "application/json")
        {
            CharSet = "utf-8",
        };
        var admissionUri = new UriBuilder(
            Uri.UriSchemeHttps,
            request.Address,
            request.AdmissionPort,
            "admissions").Uri;
        using var admissionRequest = new HttpRequestMessage(
            HttpMethod.Post,
            admissionUri)
        {
            Content = content,
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

        try
        {
            using var response = await httpClient.SendAsync(
                    admissionRequest,
                    HttpCompletionOption.ResponseHeadersRead)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.NoContent)
            {
                throw new NativeIkev2Exception(
                    "admission_request_rejected");
            }
            if ((response.Content.Headers.ContentLength ?? 0) >
                MaximumAdmissionResponseBytes)
            {
                throw new NativeIkev2Exception(
                    "admission_response_invalid");
            }
            var responseBytes = await response.Content.ReadAsByteArrayAsync()
                .ConfigureAwait(false);
            if (responseBytes.Length != 0)
            {
                throw new NativeIkev2Exception(
                    "admission_response_invalid");
            }
            return admissionChannel;
        }
        catch (NativeIkev2Exception)
        {
            admissionChannel.Dispose();
            throw;
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or
                OperationCanceledException or CryptographicException)
        {
            admissionChannel.Dispose();
            throw new NativeIkev2Exception(
                "admission_transport_failed");
        }
    }

    private static bool HasEnhancedKeyUsage(
        X509Certificate2 certificate,
        string requiredOid)
    {
        var extensions = certificate.Extensions
            .OfType<X509EnhancedKeyUsageExtension>()
            .ToArray();
        return extensions.Length == 1 &&
               extensions[0].EnhancedKeyUsages
                   .Cast<Oid>()
                   .Any(oid => string.Equals(
                       oid.Value,
                       requiredOid,
                       StringComparison.Ordinal));
    }

    private static bool HasDigitalSignatureKeyUsage(
        X509Certificate2 certificate)
    {
        var extensions = certificate.Extensions
            .OfType<X509KeyUsageExtension>()
            .ToArray();
        return extensions.Length == 1 &&
               extensions[0].KeyUsages.HasFlag(
                   X509KeyUsageFlags.DigitalSignature);
    }

    private static bool IsEndEntityCertificate(
        X509Certificate2 certificate)
    {
        var extensions = certificate.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .ToArray();
        return extensions.Length == 1 &&
               !extensions[0].CertificateAuthority;
    }

    private static bool HasExactIkeIdentityProfile(
        X509Certificate2 certificate,
        Guid deviceId,
        string ikeIdentity)
    {
        try
        {
            DeviceIkeIdentity.ValidateCertificateProfile(
                deviceId,
                certificate,
                ikeIdentity);
            return true;
        }
        catch (SecurityException)
        {
            return false;
        }
    }

    private static bool ValidateAdmissionServerCertificate(
        X509Certificate2? serverCertificate,
        SslPolicyErrors policyErrors,
        X509Certificate2 pinnedRoot,
        X509Certificate2 clientCertificate,
        string expectedGateway,
        string expectedAddress)
    {
        if (serverCertificate is null ||
            policyErrors != SslPolicyErrors.None ||
            !HasEnhancedKeyUsage(
                serverCertificate,
                "1.3.6.1.5.5.7.3.1") ||
            !HasExactAdmissionServerIdentity(
                serverCertificate,
                expectedGateway,
                expectedAddress) ||
            serverCertificate.RawData.AsSpan()
                .SequenceEqual(clientCertificate.RawData))
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(pinnedRoot);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        if (!chain.Build(serverCertificate) ||
            chain.ChainElements.Count < 2)
        {
            return false;
        }
        var observedRoot = chain.ChainElements[^1].Certificate;
        return CryptographicOperations.FixedTimeEquals(
            observedRoot.RawData,
            pinnedRoot.RawData);
    }

    private static bool HasExactAdmissionServerIdentity(
        X509Certificate2 certificate,
        string expectedGateway,
        string expectedAddress)
    {
        if (!string.Equals(
                certificate.Subject,
                $"CN={expectedGateway}",
                StringComparison.Ordinal) ||
            !IPAddress.TryParse(expectedAddress, out var expectedIp))
        {
            return false;
        }

        var extensions = certificate.Extensions
            .Cast<X509Extension>()
            .Where(extension => string.Equals(
                extension.Oid?.Value,
                "2.5.29.17",
                StringComparison.Ordinal))
            .ToArray();
        if (extensions.Length != 1)
        {
            return false;
        }

        try
        {
            var reader = new AsnReader(
                extensions[0].RawData,
                AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            var expectedIpBytes = expectedIp.GetAddressBytes();
            var expectedUri =
                $"urn:secure-transmission:gateway:{expectedGateway}";
            var matchingIpCount = 0;
            var matchingUriCount = 0;
            while (sequence.HasData)
            {
                var tag = sequence.PeekTag();
                if (tag == new Asn1Tag(TagClass.ContextSpecific, 7))
                {
                    var candidate = sequence.ReadOctetString(tag);
                    if (candidate.AsSpan().SequenceEqual(expectedIpBytes))
                    {
                        matchingIpCount++;
                    }
                }
                else if (tag == new Asn1Tag(TagClass.ContextSpecific, 6))
                {
                    var candidate = sequence.ReadCharacterString(
                        UniversalTagNumber.IA5String,
                        tag);
                    if (string.Equals(
                            candidate,
                            expectedUri,
                            StringComparison.Ordinal))
                    {
                        matchingUriCount++;
                    }
                }
                else
                {
                    sequence.ReadEncodedValue();
                }
            }
            reader.ThrowIfNotEmpty();
            return matchingIpCount == 1 && matchingUriCount == 1;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static async Task<byte[]> ReadBoundedStandardInputAsync()
    {
        using var buffer = new MemoryStream();
        using var standardInput = Console.OpenStandardInput();
        var scratch = new byte[4096];
        while (true)
        {
            var read = await standardInput.ReadAsync(scratch).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > MaximumAssertionBytes)
            {
                return [];
            }

            buffer.Write(scratch, 0, read);
        }

        return buffer.ToArray();
    }

    [GeneratedRegex("^[A-Fa-f0-9]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Pattern();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$", RegexOptions.CultureInvariant)]
    private static partial Regex GatewayIdPattern();

    [GeneratedRegex("^[A-Za-z0-9_-]{43}$", RegexOptions.CultureInvariant)]
    private static partial Regex ClientNoncePattern();

    private sealed record ConnectRequest(
        string Address,
        ushort IkePort,
        ushort NatTraversalPort,
        string SecurityProfile,
        string ExpectedGateway,
        Guid TunnelInstanceId,
        string CertificateThumbprintSha256,
        string ProfileName,
        IReadOnlyList<string> Routes,
        ushort AdmissionPort,
        string AdmissionServerTrustAnchorSha256,
        Guid DeviceId,
        string ClientNonce,
        string IkeIdentity);

    private sealed record ObservedConnection(
        uint InterfaceIndex,
        string AssignedVirtualIp);

    private sealed record GatewayAdmissionEvidence(
        string AuthenticatedIkeIdentity,
        string CertificateThumbprintSha256);

    private sealed class NativeIkev2Exception(string safeCode) :
        InvalidOperationException
    {
        public string SafeCode { get; } = safeCode;
    }

    private sealed class AdmissionChannel : IDisposable
    {
        private readonly HttpClient _httpClient;
        private readonly X509Certificate2 _clientCertificate;
        private readonly X509Certificate2 _pinnedRoot;

        public AdmissionChannel(
            HttpClient httpClient,
            X509Certificate2 clientCertificate,
            X509Certificate2 pinnedRoot)
        {
            _httpClient = httpClient;
            _clientCertificate = clientCertificate;
            _pinnedRoot = pinnedRoot;
        }

        public async Task<GatewayAdmissionEvidence>
            ReadAuthenticatedIkeEvidenceAsync(ConnectRequest request)
        {
            var endpoint = new UriBuilder(
                Uri.UriSchemeHttps,
                request.Address,
                request.AdmissionPort,
                "admission-evidence").Uri;
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline)
            {
                using var content = new ByteArrayContent(
                    JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        certificate_thumbprint_sha256 = request
                            .CertificateThumbprintSha256
                            .ToLowerInvariant(),
                        device_id = request.DeviceId.ToString("D"),
                        remote_identity =
                            $"{request.TunnelInstanceId:D}.{request.ClientNonce}",
                    }));
                content.Headers.ContentType = new MediaTypeHeaderValue(
                    "application/json")
                {
                    CharSet = "utf-8",
                };
                using var evidenceRequest = new HttpRequestMessage(
                    HttpMethod.Post,
                    endpoint)
                {
                    Content = content,
                    Version = HttpVersion.Version11,
                    VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                };
                HttpResponseMessage response;
                try
                {
                    response = await _httpClient.SendAsync(
                            evidenceRequest,
                            HttpCompletionOption.ResponseHeadersRead)
                        .ConfigureAwait(false);
                }
                catch (Exception exception) when (
                    exception is HttpRequestException or IOException or
                        OperationCanceledException or CryptographicException)
                {
                    throw new NativeIkev2Exception(
                        "ike_identity_evidence_transport_failed");
                }

                using (response)
                {
                    if (response.StatusCode == HttpStatusCode.Conflict)
                    {
                        await ReadBoundedEvidenceBodyAsync(response.Content)
                            .ConfigureAwait(false);
                        await Task.Delay(200).ConfigureAwait(false);
                        continue;
                    }
                    if (response.StatusCode != HttpStatusCode.OK ||
                        !string.Equals(
                            response.Content.Headers.ContentType?.MediaType,
                            "application/json",
                            StringComparison.OrdinalIgnoreCase))
                    {
                        throw new NativeIkev2Exception(
                            "ike_identity_evidence_rejected");
                    }

                    var bytes = await ReadBoundedEvidenceBodyAsync(
                            response.Content)
                        .ConfigureAwait(false);
                    return ParseEvidence(bytes, request);
                }
            }

            throw new NativeIkev2Exception(
                "ike_identity_evidence_unavailable");
        }

        private static async Task<byte[]> ReadBoundedEvidenceBodyAsync(
            HttpContent content)
        {
            if ((content.Headers.ContentLength ?? 0) >
                MaximumAdmissionResponseBytes)
            {
                throw new NativeIkev2Exception(
                    "ike_identity_evidence_invalid");
            }
            var bytes = await content.ReadAsByteArrayAsync()
                .ConfigureAwait(false);
            if (bytes.Length is < 32 or > MaximumAdmissionResponseBytes)
            {
                throw new NativeIkev2Exception(
                    "ike_identity_evidence_invalid");
            }
            return bytes;
        }

        private static GatewayAdmissionEvidence ParseEvidence(
            byte[] encoded,
            ConnectRequest request)
        {
            try
            {
                using var document = JsonDocument.Parse(encoded);
                var root = document.RootElement;
                var expected = new HashSet<string>(StringComparer.Ordinal)
                {
                    "authenticated_ike_identity",
                    "certificate_thumbprint_sha256",
                    "device_id",
                    "kind",
                    "tunnel_instance_id",
                };
                if (root.ValueKind != JsonValueKind.Object ||
                    root.EnumerateObject().Any(property =>
                        !expected.Remove(property.Name)) ||
                    expected.Count != 0 ||
                    root.GetProperty("kind").GetString() !=
                        "secure-transmission.ike-admission-evidence.v1" ||
                    root.GetProperty("device_id").GetGuid() !=
                        request.DeviceId ||
                    root.GetProperty("tunnel_instance_id").GetGuid() !=
                        request.TunnelInstanceId)
                {
                    throw new JsonException();
                }
                var identity = root.GetProperty(
                    "authenticated_ike_identity").GetString();
                var thumbprint = root.GetProperty(
                    "certificate_thumbprint_sha256").GetString();
                if (identity is not string authenticatedIkeIdentity ||
                    thumbprint is not string certificateThumbprintSha256 ||
                    !string.Equals(
                        authenticatedIkeIdentity,
                        request.IkeIdentity,
                        StringComparison.Ordinal) ||
                    !string.Equals(
                        certificateThumbprintSha256,
                        request.CertificateThumbprintSha256,
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new JsonException();
                }
                return new GatewayAdmissionEvidence(
                    authenticatedIkeIdentity,
                    certificateThumbprintSha256.ToUpperInvariant());
            }
            catch (Exception exception) when (
                exception is JsonException or InvalidOperationException or
                    FormatException or KeyNotFoundException)
            {
                throw new NativeIkev2Exception(
                    "ike_identity_evidence_invalid");
            }
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _clientCertificate.Dispose();
            _pinnedRoot.Dispose();
        }
    }

    private sealed class WindowsNativeIkev2Runner : IDisposable
    {
        private readonly Process _process;
        private readonly Task<string> _standardError;

        private WindowsNativeIkev2Runner(Process process)
        {
            _process = process;
            _standardError = process.StandardError.ReadToEndAsync();
        }

        public static WindowsNativeIkev2Runner Connect(ConnectRequest request)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new NativeIkev2Exception("windows_required");
            }

            var process = StartPowerShell(
                ConnectScript,
                new Dictionary<string, string>
                {
                    ["ST_PROFILE_NAME"] = request.ProfileName,
                    ["ST_SERVER_ADDRESS"] = request.Address,
                    ["ST_CERT_SHA256"] =
                        request.CertificateThumbprintSha256,
                    ["ST_IKE_IDENTITY"] = request.IkeIdentity,
                    ["ST_ROUTE_PREFIXES"] = string.Join(';', request.Routes),
                });
            return new WindowsNativeIkev2Runner(process);
        }

        public async Task<ObservedConnection> ReadReadyAsync()
        {
            string encoded;
            try
            {
                encoded = await ReadBoundedLineAsync(
                        _process,
                        MaximumPowerShellOutputBytes)
                    .WaitAsync(TimeSpan.FromSeconds(60))
                    .ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                throw new NativeIkev2Exception("ikev2_start_timeout");
            }

            if (_process.HasExited)
            {
                _ = await _standardError.ConfigureAwait(false);
                throw new NativeIkev2Exception("ikev2_connection_failed");
            }

            try
            {
                using var document = JsonDocument.Parse(encoded);
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object ||
                    root.EnumerateObject().Count() != 3 ||
                    root.GetProperty("status").GetString() != "connected")
                {
                    throw new JsonException();
                }

                var interfaceIndex =
                    root.GetProperty("interface_index").GetUInt32();
                var assignedIp =
                    root.GetProperty("assigned_virtual_ip").GetString();
                if (interfaceIndex == 0 ||
                    !IPAddress.TryParse(assignedIp, out var parsed) ||
                    parsed.AddressFamily !=
                        System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    throw new JsonException();
                }

                return new ObservedConnection(interfaceIndex, assignedIp);
            }
            catch (Exception exception) when (
                exception is JsonException or InvalidOperationException or
                    KeyNotFoundException)
            {
                throw new NativeIkev2Exception(
                    "ikev2_connection_evidence_invalid");
            }
        }

        public async Task<int> WaitForExitAsync()
        {
            await _process.WaitForExitAsync().ConfigureAwait(false);
            _ = await _standardError.ConfigureAwait(false);
            return _process.ExitCode == 0 ? 0 : RuntimeError;
        }

        public void Dispose()
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }

            _process.Dispose();
        }

        internal static Process StartPowerShell(
            string script,
            IReadOnlyDictionary<string, string> environment)
        {
            var powerShell = Path.Combine(
                Environment.SystemDirectory,
                "WindowsPowerShell",
                "v1.0",
                "powershell.exe");
            if (!File.Exists(powerShell))
            {
                throw new NativeIkev2Exception("powershell_unavailable");
            }

            var encoded = Convert.ToBase64String(
                Encoding.Unicode.GetBytes(script));
            var startInfo = new ProcessStartInfo
            {
                FileName = powerShell,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            startInfo.ArgumentList.Add("-NoLogo");
            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-NonInteractive");
            startInfo.ArgumentList.Add("-EncodedCommand");
            startInfo.ArgumentList.Add(encoded);
            foreach (var pair in environment)
            {
                startInfo.Environment[pair.Key] = pair.Value;
            }

            var process = new Process
            {
                StartInfo = startInfo,
                EnableRaisingEvents = true,
            };
            if (!process.Start())
            {
                process.Dispose();
                throw new NativeIkev2Exception("powershell_start_failed");
            }

            return process;
        }

        internal static async Task<string> ReadBoundedLineAsync(
            Process process,
            int maximumBytes)
        {
            var line = await process.StandardOutput.ReadLineAsync()
                .ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line) ||
                Encoding.UTF8.GetByteCount(line) > maximumBytes)
            {
                throw new NativeIkev2Exception(
                    "powershell_output_invalid");
            }

            return line;
        }
    }

    private const string SelfCheckScript = """
        $ErrorActionPreference = 'Stop'
        Import-Module VpnClient -ErrorAction Stop
        $required = @(
          'Add-VpnConnection',
          'Set-VpnConnectionIPsecConfiguration',
          'Get-VpnConnection',
          'Add-VpnConnectionRoute',
          'Remove-VpnConnection'
        )
        foreach ($name in $required) {
          if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
            exit 75
          }
        }
        $rasdial = Join-Path $env:SystemRoot 'System32\rasdial.exe'
        if (-not (Test-Path -LiteralPath $rasdial -PathType Leaf)) {
          exit 75
        }
        [Console]::Out.WriteLine('ready')
        """;

    private const string ConnectScript = """
        $ErrorActionPreference = 'Stop'
        Import-Module VpnClient -ErrorAction Stop

        function Get-Sha256Hex([byte[]]$Bytes) {
          $sha = [System.Security.Cryptography.SHA256]::Create()
          try {
            return -join ($sha.ComputeHash($Bytes) | ForEach-Object {
              $_.ToString('x2')
            })
          }
          finally {
            $sha.Dispose()
          }
        }

        $profile = $env:ST_PROFILE_NAME
        $server = $env:ST_SERVER_ADDRESS
        $thumbprint = ([string]$env:ST_CERT_SHA256).ToLowerInvariant()
        $ikeIdentity = [string]$env:ST_IKE_IDENTITY
        $routes = @(([string]$env:ST_ROUTE_PREFIXES).Split(
          [char]';',
          [System.StringSplitOptions]::RemoveEmptyEntries))
        $rasdial = Join-Path $env:SystemRoot 'System32\rasdial.exe'

        $matchingCertificates = @(
          Get-ChildItem Cert:\LocalMachine\My |
            Where-Object {
              $_.HasPrivateKey -and
              (Get-Sha256Hex $_.RawData) -eq $thumbprint
            }
        )
        if ($matchingCertificates.Count -ne 1) {
          throw 'commissioned_client_certificate_not_found'
        }
        $clientCertificate = $matchingCertificates[0]
        if (
          $clientCertificate.Subject -cne "CN=$ikeIdentity" -or
          $clientCertificate.GetNameInfo(
            [System.Security.Cryptography.X509Certificates.X509NameType]::DnsName,
            $false) -cne $ikeIdentity
        ) {
          throw 'commissioned_client_ike_identity_mismatch'
        }

        $eligibleCertificates = @(
          Get-ChildItem Cert:\LocalMachine\My |
            Where-Object {
              $_.HasPrivateKey -and
              $_.NotBefore.ToUniversalTime() -le [DateTime]::UtcNow -and
              $_.NotAfter.ToUniversalTime() -gt [DateTime]::UtcNow -and
              $_.Issuer -ceq $clientCertificate.Issuer -and
              @($_.EnhancedKeyUsageList | Where-Object {
                $_.ObjectId.Value -eq '1.3.6.1.5.5.7.3.2'
              }).Count -ge 1
            }
        )
        if (
          $eligibleCertificates.Count -ne 1 -or
          (Get-Sha256Hex $eligibleCertificates[0].RawData) -ne $thumbprint
        ) {
          throw 'ambiguous_machine_certificate_selection'
        }

        $matchingIssuers = @(
          Get-ChildItem Cert:\LocalMachine\Root |
            Where-Object {
              $_.Subject -eq $clientCertificate.Issuer -and
              $_.NotAfter.ToUniversalTime() -gt [DateTime]::UtcNow
            }
        )
        if ($matchingIssuers.Count -ne 1) {
          throw 'commissioned_client_issuer_not_found'
        }

        $existing = Get-VpnConnection `
          -Name $profile `
          -AllUserConnection `
          -ErrorAction SilentlyContinue
        if ($existing -and $existing.ConnectionStatus -eq 'Connected') {
          & $rasdial $profile '/disconnect' *> $null
          if ($LASTEXITCODE -ne 0) {
            throw 'stale_vpn_disconnect_failed'
          }
        }
        if ($existing) {
          Remove-VpnConnection `
            -Name $profile `
            -AllUserConnection `
            -Force `
            -ErrorAction Stop
        }

        Add-VpnConnection `
          -Name $profile `
          -ServerAddress $server `
          -TunnelType Ikev2 `
          -AuthenticationMethod MachineCertificate `
          -MachineCertificateIssuerFilter $matchingIssuers[0] `
          -MachineCertificateEKUFilter @('1.3.6.1.5.5.7.3.2') `
          -EncryptionLevel Maximum `
          -SplitTunneling `
          -AllUserConnection `
          -Force `
          -ErrorAction Stop | Out-Null

        Set-VpnConnectionIPsecConfiguration `
          -ConnectionName $profile `
          -AuthenticationTransformConstants GCMAES256 `
          -CipherTransformConstants GCMAES256 `
          -DHGroup ECP384 `
          -EncryptionMethod AES256 `
          -IntegrityCheckMethod SHA384 `
          -PfsGroup ECP384 `
          -AllUserConnection `
          -Force `
          -ErrorAction Stop | Out-Null

        foreach ($route in $routes) {
          Add-VpnConnectionRoute `
            -ConnectionName $profile `
            -DestinationPrefix $route `
            -RouteMetric 1 `
            -AllUserConnection `
            -ErrorAction Stop | Out-Null
        }

        & $rasdial $profile *> $null
        if ($LASTEXITCODE -ne 0) {
          throw "rasdial_connect_failed_$LASTEXITCODE"
        }

        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
          $vpn = Get-VpnConnection `
            -Name $profile `
            -AllUserConnection `
            -ErrorAction Stop
          $interfaces = @(
            Get-NetIPInterface `
              -InterfaceAlias $profile `
              -AddressFamily IPv4 `
              -ErrorAction SilentlyContinue |
                Where-Object { $_.ConnectionState -eq 'Connected' }
          )
          $addresses = @(
            Get-NetIPAddress `
              -InterfaceAlias $profile `
              -AddressFamily IPv4 `
              -ErrorAction SilentlyContinue |
                Where-Object {
                  $_.IPAddress -notlike '169.254.*' -and
                  $_.IPAddress -ne '127.0.0.1'
                }
          )
          if (
            $vpn.ConnectionStatus -eq 'Connected' -and
            $interfaces.Count -eq 1 -and
            $addresses.Count -ge 1
          ) {
            break
          }
          Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $deadline)

        if (
          $vpn.ConnectionStatus -ne 'Connected' -or
          $interfaces.Count -ne 1 -or
          $addresses.Count -lt 1
        ) {
          throw 'vpn_interface_evidence_unavailable'
        }

        [ordered]@{
          status = 'connected'
          interface_index = [uint32]$interfaces[0].InterfaceIndex
          assigned_virtual_ip = [string]$addresses[0].IPAddress
        } | ConvertTo-Json -Compress | ForEach-Object {
          [Console]::Out.WriteLine($_)
        }
        [Console]::Out.Flush()

        while ($true) {
          Start-Sleep -Seconds 2
          $vpn = Get-VpnConnection `
            -Name $profile `
            -AllUserConnection `
            -ErrorAction SilentlyContinue
          if (-not $vpn -or $vpn.ConnectionStatus -ne 'Connected') {
            exit 75
          }
        }
        """;

    private const string DisconnectScript = """
        $ErrorActionPreference = 'Stop'
        Import-Module VpnClient -ErrorAction Stop
        $profile = $env:ST_PROFILE_NAME
        $rasdial = Join-Path $env:SystemRoot 'System32\rasdial.exe'
        $vpn = Get-VpnConnection `
          -Name $profile `
          -AllUserConnection `
          -ErrorAction SilentlyContinue
        if ($vpn -and $vpn.ConnectionStatus -eq 'Connected') {
          & $rasdial $profile '/disconnect' *> $null
          if ($LASTEXITCODE -ne 0) {
            exit 75
          }
        }
        if ($vpn) {
          Remove-VpnConnection `
            -Name $profile `
            -AllUserConnection `
            -Force `
            -ErrorAction Stop
        }
        [Console]::Out.WriteLine('disconnected')
        """;
}
