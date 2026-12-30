using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Security;

namespace SecureTransmission.Client.Service;

internal static class GenericDeviceActivationCodeParser
{
    private static readonly Regex Pattern = new(
        "^st_activate_[A-Za-z0-9_-]{43}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static string Parse(string activationCode)
    {
        if (activationCode is null ||
            activationCode.Length != 55 ||
            !Pattern.IsMatch(activationCode))
        {
            throw new ServiceConfigurationException(
                "generic_activation_invalid");
        }

        return activationCode;
    }
}

internal sealed record GenericClientCommissioningExchange(
    Guid DeviceId,
    BootstrapAuthorization CommissioningAuthorization,
    DateTimeOffset ExpiresAt);

internal sealed class GenericClientCommissioningExchangeClient
{
    private const int MaximumResponseBytes = 4 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(15);
    private const string ExpectedResponseKind =
        "secure-transmission.windows-client.one-time-commissioning.v1";

    private readonly HttpClient _httpClient;
    private readonly Uri _endpoint;

    public GenericClientCommissioningExchangeClient(
        HttpClient httpClient,
        Uri apiBaseUri,
        PinnedTlsPolicy tlsPolicy)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        ArgumentNullException.ThrowIfNull(apiBaseUri);
        ArgumentNullException.ThrowIfNull(tlsPolicy);
        if (!apiBaseUri.IsAbsoluteUri ||
            !string.Equals(
                apiBaseUri.Scheme,
                Uri.UriSchemeHttps,
                StringComparison.Ordinal) ||
            !string.Equals(apiBaseUri.AbsolutePath, "/api/v1/", StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(apiBaseUri.UserInfo) ||
            !string.IsNullOrEmpty(apiBaseUri.Query) ||
            !string.IsNullOrEmpty(apiBaseUri.Fragment))
        {
            throw new ArgumentException(
                "The generic client commissioning API base URI is invalid.",
                nameof(apiBaseUri));
        }

        tlsPolicy.ValidateEndpoint(apiBaseUri, nameof(apiBaseUri));
        _endpoint = new Uri(apiBaseUri, "access/client-commissioning");
        tlsPolicy.ValidateEndpoint(_endpoint, nameof(apiBaseUri));
    }

    public async Task<GenericClientCommissioningExchange> ExchangeAsync(
        string activationCode,
        CancellationToken cancellationToken)
    {
        activationCode = GenericDeviceActivationCodeParser.Parse(activationCode);
        var requestBytes = SerializeRequest(activationCode);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
            {
                Content = new ByteArrayContent(requestBytes),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue(
                "application/json")
            {
                CharSet = "utf-8",
            };
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.CacheControl = new CacheControlHeaderValue
            {
                NoStore = true,
            };
            PinnedHttpClientFactory.RequireExactHttp2(request);

            using var timeout =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(RequestTimeout);
            HttpResponseMessage response;
            try
            {
                response = await _httpClient.SendAsync(
                        request,
                        HttpCompletionOption.ResponseHeadersRead,
                        timeout.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
                when (!cancellationToken.IsCancellationRequested)
            {
                throw new ServiceConfigurationException(
                    "generic_client_commissioning_timeout");
            }
            catch (HttpRequestException)
            {
                throw new ServiceConfigurationException(
                    "generic_client_commissioning_transport_failed");
            }

            using (response)
            {
                if (response.StatusCode != HttpStatusCode.OK)
                {
                    throw new ServiceConfigurationException(
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"generic_client_commissioning_http_{(int)response.StatusCode}"));
                }

                if (!string.Equals(
                        response.Content.Headers.ContentType?.MediaType,
                        "application/json",
                        StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(
                         response.Content.Headers.ContentType?.CharSet) &&
                     !string.Equals(
                         response.Content.Headers.ContentType.CharSet,
                         "utf-8",
                         StringComparison.OrdinalIgnoreCase)) ||
                    response.Content.Headers.ContentEncoding.Count != 0)
                {
                    throw new ServiceConfigurationException(
                        "generic_client_commissioning_content_type_invalid");
                }

                byte[] responseBytes;
                try
                {
                    responseBytes = await ReadBoundedResponseAsync(
                            response.Content,
                            timeout.Token)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    throw new ServiceConfigurationException(
                        "generic_client_commissioning_timeout");
                }
                catch (Exception exception) when (
                    exception is HttpRequestException or IOException)
                {
                    throw new ServiceConfigurationException(
                        "generic_client_commissioning_transport_failed");
                }

                try
                {
                    return ParseResponse(responseBytes);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(responseBytes);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(requestBytes);
        }
    }

    private static byte[] SerializeRequest(string activationCode)
    {
        using var stream = new MemoryStream(128);
        try
        {
            using (var writer = new Utf8JsonWriter(stream))
            {
                writer.WriteStartObject();
                writer.WriteString("activation_code", activationCode);
                writer.WriteEndObject();
            }

            return stream.ToArray();
        }
        finally
        {
            if (stream.TryGetBuffer(out var buffer))
            {
                CryptographicOperations.ZeroMemory(
                    buffer.AsSpan(0, checked((int)stream.Length)));
            }
        }
    }

    private static async Task<byte[]> ReadBoundedResponseAsync(
        HttpContent content,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > MaximumResponseBytes)
        {
            throw new ServiceConfigurationException(
                "generic_client_commissioning_response_too_large");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);
        var buffer = new byte[MaximumResponseBytes + 1];
        var total = 0;
        try
        {
            while (total < buffer.Length)
            {
                var read = await stream.ReadAsync(
                        buffer.AsMemory(total, buffer.Length - total),
                        cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            if (total > MaximumResponseBytes)
            {
                throw new ServiceConfigurationException(
                    "generic_client_commissioning_response_too_large");
            }

            return buffer.AsSpan(0, total).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static GenericClientCommissioningExchange ParseResponse(
        ReadOnlyMemory<byte> response)
    {
        try
        {
            using var document = StrictJson.Parse(response, maximumDepth: 3);
            var root = StrictJson.RequireObject(
                document.RootElement,
                "Generic client commissioning response");
            RequireExactProperties(
                root,
                "commissioning_authorization",
                "expires_at",
                "kind");
            if (!string.Equals(
                    StrictJson.RequiredString(root, "kind", 128),
                    ExpectedResponseKind,
                    StringComparison.Ordinal))
            {
                throw new ServiceConfigurationException(
                    "generic_client_commissioning_response_invalid");
            }

            var authorization = StrictJson.RequiredString(
                root,
                "commissioning_authorization",
                256);
            var parsed = GenericBootstrapAuthorizationParser.Parse(authorization);
            var expiresAtText = StrictJson.RequiredString(root, "expires_at", 64);
            if (!DateTimeOffset.TryParseExact(
                    expiresAtText,
                    [
                        "yyyy-MM-dd'T'HH:mm:ss'Z'",
                        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",
                    ],
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal |
                    DateTimeStyles.AdjustToUniversal,
                    out var expiresAt) ||
                expiresAt.ToUnixTimeSeconds() != parsed.ExpiresAtUnixSeconds)
            {
                throw new ServiceConfigurationException(
                    "generic_client_commissioning_response_invalid");
            }

            return new GenericClientCommissioningExchange(
                parsed.DeviceId,
                new BootstrapAuthorization(authorization),
                expiresAt);
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or
                OidcProtocolException or FormatException or
                ArgumentException or OverflowException)
        {
            throw new ServiceConfigurationException(
                "generic_client_commissioning_response_invalid");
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
            throw new ServiceConfigurationException(
                "generic_client_commissioning_response_invalid");
        }
    }
}
