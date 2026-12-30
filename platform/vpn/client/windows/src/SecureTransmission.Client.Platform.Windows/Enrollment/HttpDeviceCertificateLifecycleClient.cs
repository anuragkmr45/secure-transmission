using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Security;

namespace SecureTransmission.Client.Platform.Windows.Enrollment;

internal sealed record DeviceCertificateLifecycleClientConfiguration(
    Uri ApiBaseUri,
    PinnedTlsPolicy TlsPolicy,
    TimeSpan RequestTimeout,
    int MaximumResponseBytes)
{
    public Uri EnrollmentEndpoint => new(ApiBaseUri, "device-certificates/enroll");

    public Uri RenewalEndpoint => new(ApiBaseUri, "device-certificates/renew");

    public Uri RevocationEndpoint => new(ApiBaseUri, "device-certificates/revoke");

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(ApiBaseUri);
        ArgumentNullException.ThrowIfNull(TlsPolicy);
        TlsPolicy.ValidateEndpoint(ApiBaseUri, nameof(ApiBaseUri));
        if (!string.Equals(ApiBaseUri.AbsolutePath, "/api/v1/", StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(ApiBaseUri.Query) ||
            RequestTimeout < TimeSpan.FromSeconds(2) ||
            RequestTimeout > TimeSpan.FromSeconds(30) ||
            MaximumResponseBytes is < 1024 or > 64 * 1024)
        {
            throw new ArgumentException(
                "The device certificate lifecycle client configuration is outside the supported security bounds.");
        }

        TlsPolicy.ValidateEndpoint(EnrollmentEndpoint, nameof(EnrollmentEndpoint));
        TlsPolicy.ValidateEndpoint(RenewalEndpoint, nameof(RenewalEndpoint));
        TlsPolicy.ValidateEndpoint(RevocationEndpoint, nameof(RevocationEndpoint));
    }
}

internal sealed class DeviceCertificateLifecycleException :
    InvalidOperationException
{
    public DeviceCertificateLifecycleException(string safeCode, string message)
        : base(message)
    {
        SafeCode = safeCode;
    }

    public string SafeCode { get; }
}

internal sealed class HttpDeviceCertificateLifecycleClient :
    IDeviceEnrollmentClient,
    IDeviceCertificateRenewalClient,
    IDeviceCertificateRevocationClient,
    IDisposable
{
    private const int MaximumCsrBytes = 64 * 1024;
    private const int MaximumCertificateBytes = 64 * 1024;
    private const int MaximumAttestationBytes = 64 * 1024;
    private const int MaximumIssuerCertificates = 8;
    private static readonly Regex Sha256ThumbprintPattern =
        new("^[A-Fa-f0-9]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex RevocationReasonPattern =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private readonly HttpClient _enrollmentHttpClient;
    private readonly DeviceCertificateLifecycleClientConfiguration
        _enrollmentConfiguration;
    private readonly DeviceCertificateLifecycleClientConfiguration?
        _postEnrollmentConfiguration;
    private readonly Func<Guid, CancellationToken, Task<IMutualTlsHttpTransport>>?
        _postEnrollmentTransportFactory;
    private readonly bool _ownsHttpClient;

    public HttpDeviceCertificateLifecycleClient(
        HttpClient httpClient,
        DeviceCertificateLifecycleClientConfiguration configuration,
        bool ownsHttpClient = false)
    {
        _enrollmentHttpClient = httpClient ??
            throw new ArgumentNullException(nameof(httpClient));
        _enrollmentConfiguration = configuration ??
            throw new ArgumentNullException(nameof(configuration));
        _enrollmentConfiguration.Validate();
        _postEnrollmentConfiguration = null;
        _postEnrollmentTransportFactory = null;
        _ownsHttpClient = ownsHttpClient;
    }

    public HttpDeviceCertificateLifecycleClient(
        HttpClient enrollmentHttpClient,
        DeviceCertificateLifecycleClientConfiguration enrollmentConfiguration,
        Guid commissionedDeviceId,
        IMachineTunnelCertificateSource certificateSource,
        TunnelBrokerConfiguration brokerConfiguration,
        bool ownsHttpClient = false,
        TimeProvider? timeProvider = null)
        : this(
            enrollmentHttpClient,
            enrollmentConfiguration,
            CreatePostEnrollmentConfiguration(
                enrollmentConfiguration,
                brokerConfiguration),
            async (requestedDeviceId, cancellationToken) =>
            {
                if (requestedDeviceId != commissionedDeviceId)
                {
                    throw new SecurityException(
                        "The post-enrollment certificate request is bound to a different commissioned device.");
                }

                return await MachineCertificateHttpTransport.CreateAsync(
                    commissionedDeviceId,
                    certificateSource,
                    brokerConfiguration.TlsPolicy,
                    timeProvider,
                    cancellationToken).ConfigureAwait(false);
            },
            ownsHttpClient)
    {
        if (commissionedDeviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(commissionedDeviceId));
        }

        ArgumentNullException.ThrowIfNull(certificateSource);
    }

    internal HttpDeviceCertificateLifecycleClient(
        HttpClient enrollmentHttpClient,
        DeviceCertificateLifecycleClientConfiguration enrollmentConfiguration,
        DeviceCertificateLifecycleClientConfiguration postEnrollmentConfiguration,
        Func<Guid, CancellationToken, Task<IMutualTlsHttpTransport>>
            postEnrollmentTransportFactory,
        bool ownsHttpClient = false)
    {
        _enrollmentHttpClient = enrollmentHttpClient ??
            throw new ArgumentNullException(nameof(enrollmentHttpClient));
        _enrollmentConfiguration = enrollmentConfiguration ??
            throw new ArgumentNullException(nameof(enrollmentConfiguration));
        _postEnrollmentConfiguration = postEnrollmentConfiguration ??
            throw new ArgumentNullException(nameof(postEnrollmentConfiguration));
        _postEnrollmentTransportFactory = postEnrollmentTransportFactory ??
            throw new ArgumentNullException(nameof(postEnrollmentTransportFactory));
        _enrollmentConfiguration.Validate();
        _postEnrollmentConfiguration.Validate();
        _ownsHttpClient = ownsHttpClient;
    }

    public async Task<IssuedCertificateChain> EnrollAsync(
        EnrollmentSubmission submission,
        CancellationToken cancellationToken)
    {
        ValidateEnrollmentSubmission(submission);
        var body = SerializeEnrollmentRequest(submission);
        using var request = JsonPost(
            _enrollmentConfiguration.EnrollmentEndpoint,
            body);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            submission.BootstrapAuthorization.Value);
        return await SendCertificateRequestAsync(
            request,
            "device_certificate_enrollment",
            submission.DeviceId,
            _enrollmentConfiguration,
            (httpRequest, requestCancellationToken) =>
                _enrollmentHttpClient.SendAsync(
                    httpRequest,
                    HttpCompletionOption.ResponseHeadersRead,
                    requestCancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<IssuedCertificateChain> RenewAsync(
        RenewalSubmission submission,
        CancellationToken cancellationToken)
    {
        ValidateRenewalSubmission(submission);
        var configuration = RequirePostEnrollmentConfiguration();
        using var request = JsonPost(
            configuration.RenewalEndpoint,
            SerializeRenewalRequest(submission));
        using var transport = await CreatePostEnrollmentTransportAsync(
                submission.DeviceId,
                submission.CurrentCertificateThumbprintSha256,
                cancellationToken)
            .ConfigureAwait(false);
        return await SendCertificateRequestAsync(
                request,
                "device_certificate_renewal",
                submission.DeviceId,
                configuration,
                transport.SendAsync,
                cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task RevokeAsync(
        DeviceCertificateRevocationRequest request,
        CancellationToken cancellationToken)
    {
        ValidateRevocationRequest(request);
        var configuration = RequirePostEnrollmentConfiguration();
        using var httpRequest = JsonPost(
            configuration.RevocationEndpoint,
            SerializeRevocationRequest(request));
        using var transport = await CreatePostEnrollmentTransportAsync(
                request.DeviceId,
                request.CertificateThumbprintSha256,
                cancellationToken)
            .ConfigureAwait(false);
        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(configuration.RequestTimeout);
        HttpResponseMessage response;
        try
        {
            response = await transport.SendAsync(httpRequest, timeout.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new DeviceCertificateLifecycleException(
                "device_certificate_revocation_timeout",
                "The certificate revocation endpoint did not respond within the configured timeout.");
        }
        catch (HttpRequestException exception)
        {
            throw new DeviceCertificateLifecycleException(
                "device_certificate_revocation_transport_failed",
                $"The certificate revocation transport failed ({exception.HttpRequestError}).");
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.NoContent)
            {
                throw new DeviceCertificateLifecycleException(
                    $"device_certificate_revocation_http_{(int)response.StatusCode}",
                    "The certificate revocation endpoint rejected the request.");
            }

            if (response.Content.Headers.ContentLength is > 0)
            {
                throw new DeviceCertificateLifecycleException(
                    "device_certificate_revocation_body_unexpected",
                    "The certificate revocation endpoint returned a response body.");
            }

            await using var stream = await response.Content
                .ReadAsStreamAsync(timeout.Token)
                .ConfigureAwait(false);
            if (stream.ReadByte() != -1)
            {
                throw new DeviceCertificateLifecycleException(
                    "device_certificate_revocation_body_unexpected",
                    "The certificate revocation endpoint returned a response body.");
            }
        }
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _enrollmentHttpClient.Dispose();
        }

        GC.SuppressFinalize(this);
    }

    private static async Task<IssuedCertificateChain> SendCertificateRequestAsync(
        HttpRequestMessage request,
        string operation,
        Guid expectedDeviceId,
        DeviceCertificateLifecycleClientConfiguration configuration,
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>
            sendAsync,
        CancellationToken cancellationToken)
    {
        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(configuration.RequestTimeout);
        HttpResponseMessage response;
        try
        {
            response = await sendAsync(request, timeout.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new DeviceCertificateLifecycleException(
                $"{operation}_timeout",
                "The certificate lifecycle endpoint did not respond within the configured timeout.");
        }
        catch (HttpRequestException exception)
        {
            throw new DeviceCertificateLifecycleException(
                $"{operation}_transport_failed",
                $"The certificate lifecycle transport failed ({exception.HttpRequestError}).");
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new DeviceCertificateLifecycleException(
                    $"{operation}_http_{(int)response.StatusCode}",
                    "The certificate lifecycle endpoint rejected the request.");
            }

            if (!string.Equals(
                    response.Content.Headers.ContentType?.MediaType,
                    "application/json",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new DeviceCertificateLifecycleException(
                    $"{operation}_content_type",
                    "The certificate lifecycle endpoint returned an unexpected content type.");
            }

            var responseBytes = await ReadBoundedResponseAsync(
                response.Content,
                operation,
                configuration.MaximumResponseBytes,
                timeout.Token).ConfigureAwait(false);
            return ParseIssuedCertificateChain(
                responseBytes,
                operation,
                expectedDeviceId);
        }
    }

    private static async Task<byte[]> ReadBoundedResponseAsync(
        HttpContent content,
        string operation,
        int maximumResponseBytes,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength >
            maximumResponseBytes)
        {
            throw new DeviceCertificateLifecycleException(
                $"{operation}_response_too_large",
                "The certificate lifecycle response exceeded the configured size limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);
        using var buffer = new MemoryStream(
            Math.Min(maximumResponseBytes, 8 * 1024));
        var chunk = new byte[4 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > maximumResponseBytes)
            {
                throw new DeviceCertificateLifecycleException(
                    $"{operation}_response_too_large",
                    "The certificate lifecycle response exceeded the configured size limit.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private DeviceCertificateLifecycleClientConfiguration
        RequirePostEnrollmentConfiguration() =>
        _postEnrollmentConfiguration ??
        throw new SecurityException(
            "Certificate renewal and revocation require a commissioned machine-certificate broker transport.");

    private async Task<IMutualTlsHttpTransport>
        CreatePostEnrollmentTransportAsync(
            Guid deviceId,
            string currentCertificateThumbprintSha256,
            CancellationToken cancellationToken)
    {
        var factory = _postEnrollmentTransportFactory ??
            throw new SecurityException(
                "Certificate renewal and revocation require a commissioned machine-certificate broker transport.");
        var transport = await factory(deviceId, cancellationToken)
            .ConfigureAwait(false);
        if (transport.Binding.DeviceId != deviceId ||
            !string.Equals(
                transport.Binding.CertificateThumbprintSha256,
                currentCertificateThumbprintSha256,
                StringComparison.OrdinalIgnoreCase))
        {
            transport.Dispose();
            throw new SecurityException(
                "The certificate lifecycle broker transport is not bound to the current commissioned certificate.");
        }

        return transport;
    }

    private static DeviceCertificateLifecycleClientConfiguration
        CreatePostEnrollmentConfiguration(
            DeviceCertificateLifecycleClientConfiguration
                enrollmentConfiguration,
            TunnelBrokerConfiguration brokerConfiguration)
    {
        ArgumentNullException.ThrowIfNull(enrollmentConfiguration);
        ArgumentNullException.ThrowIfNull(brokerConfiguration);
        enrollmentConfiguration.Validate();
        brokerConfiguration.Validate();
        return new DeviceCertificateLifecycleClientConfiguration(
            brokerConfiguration.ApiBaseUri,
            brokerConfiguration.TlsPolicy,
            brokerConfiguration.RequestTimeout,
            enrollmentConfiguration.MaximumResponseBytes);
    }

    private static HttpRequestMessage JsonPost(Uri endpoint, byte[] body)
    {
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8",
        };
        var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = content,
        };
        PinnedHttpClientFactory.RequireExactHttp2(request);
        request.Headers.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
        return request;
    }

    private static byte[] SerializeEnrollmentRequest(
        EnrollmentSubmission submission)
    {
        using var stream = new MemoryStream(8 * 1024);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("device_id", submission.DeviceId);
            writer.WriteString(
                "csr_der",
                StrictJson.Base64UrlEncode(
                    submission.CertificateSigningRequest.Span));
            WriteAttestation(writer, submission.Attestation);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private static byte[] SerializeRenewalRequest(RenewalSubmission submission)
    {
        using var stream = new MemoryStream(8 * 1024);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("device_id", submission.DeviceId);
            writer.WriteString(
                "current_certificate_thumbprint_sha256",
                submission.CurrentCertificateThumbprintSha256.ToUpperInvariant());
            writer.WriteString(
                "csr_der",
                StrictJson.Base64UrlEncode(
                    submission.CertificateSigningRequest.Span));
            WriteAttestation(writer, submission.Attestation);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private static byte[] SerializeRevocationRequest(
        DeviceCertificateRevocationRequest request)
    {
        using var stream = new MemoryStream(512);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("device_id", request.DeviceId);
            writer.WriteString(
                "certificate_thumbprint_sha256",
                request.CertificateThumbprintSha256.ToUpperInvariant());
            writer.WriteString("reason", request.Reason);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private static void WriteAttestation(
        Utf8JsonWriter writer,
        TpmAttestationEvidence? attestation)
    {
        writer.WritePropertyName("attestation");
        if (attestation is null)
        {
            writer.WriteNullValue();
            return;
        }

        ValidateAttestation(attestation);
        writer.WriteStartObject();
        writer.WriteString("format", attestation.Format);
        writer.WriteString(
            "statement",
            StrictJson.Base64UrlEncode(attestation.Statement.Span));
        writer.WriteStartObject("metadata");
        foreach (var item in attestation.Metadata
                     .OrderBy(item => item.Key, StringComparer.Ordinal))
        {
            writer.WriteString(item.Key, item.Value);
        }

        writer.WriteEndObject();
        writer.WriteEndObject();
    }

    private static IssuedCertificateChain ParseIssuedCertificateChain(
        ReadOnlyMemory<byte> responseBytes,
        string operation,
        Guid expectedDeviceId)
    {
        try
        {
            using var document = StrictJson.Parse(responseBytes, maximumDepth: 8);
            var root = StrictJson.RequireObject(
                document.RootElement,
                "Certificate lifecycle response");
            var hasAttestationVerification =
                root.TryGetProperty("attestation_verification", out var receipt);
            RequireExactProperties(
                root,
                hasAttestationVerification
                    ? [
                        "attestation_verification",
                        "ike_identity",
                        "issuer_certificates_der",
                        "leaf_certificate_der",
                    ]
                    : [
                        "ike_identity",
                        "issuer_certificates_der",
                        "leaf_certificate_der",
                    ]);
            var ikeIdentity = StrictJson.RequiredString(
                root,
                "ike_identity",
                62);
            if (!DeviceIkeIdentity.IsCanonicalForDevice(
                    ikeIdentity,
                    expectedDeviceId))
            {
                throw new DeviceCertificateLifecycleException(
                    $"{operation}_json_invalid",
                    "The certificate lifecycle response returned an invalid IKE identity.");
            }
            var leaf = StrictJson.Base64UrlDecode(
                StrictJson.RequiredString(root, "leaf_certificate_der", 96 * 1024),
                MaximumCertificateBytes,
                "leaf certificate");
            if (!root.TryGetProperty("issuer_certificates_der", out var issuers) ||
                issuers.ValueKind != JsonValueKind.Array ||
                issuers.GetArrayLength() > MaximumIssuerCertificates)
            {
                throw new DeviceCertificateLifecycleException(
                    $"{operation}_json_invalid",
                    "The certificate lifecycle response returned invalid issuers.");
            }

            var issuerCertificates = new List<ReadOnlyMemory<byte>>(
                issuers.GetArrayLength());
            var certificateHashes = new HashSet<string>(StringComparer.Ordinal)
            {
                Convert.ToHexString(SHA256.HashData(leaf)),
            };
            foreach (var item in issuers.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String)
                {
                    throw new DeviceCertificateLifecycleException(
                        $"{operation}_json_invalid",
                        "The certificate lifecycle response returned a non-string issuer certificate.");
                }

                var issuer = StrictJson.Base64UrlDecode(
                    item.GetString()!,
                    MaximumCertificateBytes,
                    "issuer certificate");
                if (!certificateHashes.Add(
                        Convert.ToHexString(SHA256.HashData(issuer))))
                {
                    throw new DeviceCertificateLifecycleException(
                        $"{operation}_json_invalid",
                        "The certificate lifecycle response returned duplicate certificate material.");
                }

                issuerCertificates.Add(issuer);
            }

            EnrollmentAttestationVerification? verification = null;
            if (hasAttestationVerification &&
                receipt.ValueKind != JsonValueKind.Null)
            {
                if (receipt.ValueKind != JsonValueKind.Object)
                {
                    throw new DeviceCertificateLifecycleException(
                        $"{operation}_json_invalid",
                        "The certificate lifecycle response returned an invalid attestation verification receipt.");
                }

                RequireExactProperties(
                    receipt,
                    "csr_sha256",
                    "device_id",
                    "key_id",
                    "kind",
                    "public_key_spki_sha256",
                    "verified",
                    "verifier");
                var deviceIdText = StrictJson.RequiredString(
                    receipt,
                    "device_id",
                    36);
                if (!Guid.TryParseExact(deviceIdText, "D", out var deviceId) ||
                    deviceIdText != deviceId.ToString("D") ||
                    !receipt.TryGetProperty("verified", out var verifiedElement) ||
                    verifiedElement.ValueKind is not (
                        JsonValueKind.True or JsonValueKind.False))
                {
                    throw new DeviceCertificateLifecycleException(
                        $"{operation}_json_invalid",
                        "The certificate lifecycle attestation verification receipt is malformed.");
                }

                verification = new EnrollmentAttestationVerification(
                    StrictJson.RequiredString(receipt, "kind", 128),
                    verifiedElement.GetBoolean(),
                    StrictJson.RequiredString(receipt, "verifier", 100),
                    StrictJson.RequiredString(receipt, "key_id", 100),
                    deviceId,
                    StrictJson.RequiredString(receipt, "csr_sha256", 64),
                    StrictJson.RequiredString(
                        receipt,
                        "public_key_spki_sha256",
                        64));
            }

            return new IssuedCertificateChain(
                leaf,
                issuerCertificates,
                verification,
                ikeIdentity);
        }
        catch (OidcProtocolException)
        {
            throw new DeviceCertificateLifecycleException(
                $"{operation}_json_invalid",
                "The certificate lifecycle response is not strict JSON.");
        }
        catch (FormatException)
        {
            throw new DeviceCertificateLifecycleException(
                $"{operation}_json_invalid",
                "The certificate lifecycle response encoded invalid certificate data.");
        }
    }

    private static void ValidateEnrollmentSubmission(
        EnrollmentSubmission submission)
    {
        ArgumentNullException.ThrowIfNull(submission);
        ValidateDeviceId(submission.DeviceId);
        ValidateCsr(submission.CertificateSigningRequest);
        ArgumentNullException.ThrowIfNull(submission.BootstrapAuthorization);
        if (submission.Attestation is not null)
        {
            ValidateAttestation(submission.Attestation);
        }
    }

    private static void ValidateRenewalSubmission(RenewalSubmission submission)
    {
        ArgumentNullException.ThrowIfNull(submission);
        ValidateDeviceId(submission.DeviceId);
        ValidateThumbprint(submission.CurrentCertificateThumbprintSha256);
        ValidateCsr(submission.CertificateSigningRequest);
        if (submission.Attestation is not null)
        {
            ValidateAttestation(submission.Attestation);
        }
    }

    private static void ValidateRevocationRequest(
        DeviceCertificateRevocationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateDeviceId(request.DeviceId);
        ValidateThumbprint(request.CertificateThumbprintSha256);
        if (!RevocationReasonPattern.IsMatch(request.Reason ?? string.Empty))
        {
            throw new SecurityException(
                "The certificate revocation reason is invalid.");
        }
    }

    private static void ValidateDeviceId(Guid deviceId)
    {
        if (deviceId == Guid.Empty)
        {
            throw new SecurityException(
                "A device certificate lifecycle request requires a device ID.");
        }
    }

    private static void ValidateThumbprint(string thumbprint)
    {
        if (!Sha256ThumbprintPattern.IsMatch(thumbprint ?? string.Empty))
        {
            throw new SecurityException(
                "A certificate lifecycle request requires a SHA-256 thumbprint.");
        }
    }

    private static void ValidateCsr(ReadOnlyMemory<byte> csr)
    {
        if (csr.IsEmpty || csr.Length > MaximumCsrBytes)
        {
            throw new SecurityException(
                "A certificate lifecycle request requires a bounded CSR.");
        }
    }

    private static void ValidateAttestation(TpmAttestationEvidence attestation)
    {
        if (string.IsNullOrWhiteSpace(attestation.Format) ||
            attestation.Format.Length > 64 ||
            attestation.Format.Any(character =>
                char.IsControl(character) || char.IsWhiteSpace(character)) ||
            attestation.Statement.IsEmpty ||
            attestation.Statement.Length > MaximumAttestationBytes ||
            attestation.Metadata.Count > 16 ||
            attestation.Metadata.Any(item =>
                string.IsNullOrWhiteSpace(item.Key) ||
                string.IsNullOrWhiteSpace(item.Value) ||
                item.Key.Length > 64 ||
                item.Value.Length > 512 ||
                item.Key.Any(char.IsControl) ||
                item.Value.Any(char.IsControl)))
        {
            throw new SecurityException(
                "TPM attestation evidence is outside certificate lifecycle bounds.");
        }
    }

    private static void RequireExactProperties(
        JsonElement element,
        params string[] expected)
    {
        var actual = element
            .EnumerateObject()
            .Select(property => property.Name)
            .Order(StringComparer.Ordinal)
            .ToArray();
        if (!actual.SequenceEqual(expected.Order(StringComparer.Ordinal)))
        {
            throw new DeviceCertificateLifecycleException(
                "device_certificate_lifecycle_json_unexpected_member",
                string.Format(
                    CultureInfo.InvariantCulture,
                    "Certificate lifecycle JSON contained unexpected members ({0}).",
                    string.Join(",", actual)));
        }
    }
}
