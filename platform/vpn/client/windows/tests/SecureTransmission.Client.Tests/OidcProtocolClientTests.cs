using System.Net;
using System.Text;
using System.Text.Json;
using SecureTransmission.Client.Platform.Windows.Authentication;

namespace SecureTransmission.Client.Tests;

public sealed class OidcProtocolClientTests : IDisposable
{
    private readonly TestCertificateChain _certificates =
        TestCertificateChain.Create("identity.example.test");

    [Fact]
    public async Task Discovery_RequiresExactPinnedIssuerAndEndpoints()
    {
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        using var http = JsonClient(
            request =>
            {
                AssertPinnedHttp2(request);
                return JsonResponse(DiscoveryJson(policy));
            });
        var client = new OidcProtocolClient(http, tls, policy);

        var discovery = await client.GetDiscoveryAsync(CancellationToken.None);

        Assert.Equal(policy.Issuer, discovery.Issuer);
        Assert.Equal(
            new Uri($"{policy.Issuer.AbsoluteUri}/protocol/openid-connect/auth"),
            discovery.AuthorizationEndpoint);
    }

    [Fact]
    public async Task Discovery_RejectsIssuerMismatch()
    {
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var invalid = DiscoveryJson(policy) with
        {
            Issuer = "https://identity.example.test/realms/other",
        };
        using var http = JsonClient(_ => JsonResponse(invalid));
        var client = new OidcProtocolClient(http, tls, policy);

        var exception = await Assert.ThrowsAsync<OidcProtocolException>(() =>
            client.GetDiscoveryAsync(CancellationToken.None));

        Assert.Equal("oidc_discovery_issuer_mismatch", exception.SafeCode);
    }

    [Fact]
    public async Task Discovery_RejectsEndpointOutsidePinnedOrigin()
    {
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var invalid = DiscoveryJson(policy) with
        {
            TokenEndpoint = "https://attacker.example/token",
        };
        using var http = JsonClient(_ => JsonResponse(invalid));
        var client = new OidcProtocolClient(http, tls, policy);

        var exception = await Assert.ThrowsAsync<OidcProtocolException>(() =>
            client.GetDiscoveryAsync(CancellationToken.None));

        Assert.Equal("oidc_discovery_endpoint_invalid", exception.SafeCode);
    }

    [Fact]
    public void Policy_RequiresDistinctClientAndAccessTokenAudiences()
    {
        var tls = _certificates.CreatePolicy();
        var valid = SecurityProtocolTestFixtures.Policy(tls);
        var invalid = valid with
        {
            AccessTokenAudience = valid.ClientId,
        };

        var exception = Assert.Throws<ArgumentException>(() => invalid.Validate(tls));

        Assert.Contains("must be distinct", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CodeExchange_BindsPkceClientAndExactRedirectWithoutRefreshToken()
    {
        string? requestBody = null;
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var discoveryBody = DiscoveryJson(policy);
        using var http = JsonClient(async request =>
        {
            AssertPinnedHttp2(request);
            if (request.Method == HttpMethod.Get)
            {
                return JsonResponse(discoveryBody);
            }

            requestBody = await request.Content!.ReadAsStringAsync();
            return JsonResponse(new
            {
                token_type = "Bearer",
                access_token = "access.header.signature",
                id_token = "id.header.signature",
                expires_in = 300,
            });
        });
        var client = new OidcProtocolClient(http, tls, policy);
        var discovery = await client.GetDiscoveryAsync(CancellationToken.None);
        var flow = client.CreateAuthorizationFlow(discovery);
        var authorization = flow.Begin();
        var state = ParseQuery(authorization.AuthorizationUri)["state"];
        var grant = flow.Complete(
            new Uri($"{policy.RedirectUri.AbsoluteUri}?code=one-use-code&state={state}"));

        var tokens = await client.ExchangeCodeAsync(
            discovery,
            grant,
            CancellationToken.None);

        Assert.NotNull(requestBody);
        var form = ParseQueryText(requestBody!);
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal(policy.ClientId, form["client_id"]);
        Assert.Equal("one-use-code", form["code"]);
        Assert.Equal(grant.CodeVerifier, form["code_verifier"]);
        Assert.Equal(policy.RedirectUri.AbsoluteUri, form["redirect_uri"]);
        Assert.DoesNotContain(tokens.AccessToken, tokens.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(tokens.IdToken, tokens.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CodeExchange_RejectsRefreshToken()
    {
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var discovery = Discovery(policy);
        using var http = JsonClient(_ => JsonResponse(new
        {
            token_type = "Bearer",
            access_token = "access.header.signature",
            id_token = "id.header.signature",
            refresh_token = "must-not-be-retained",
            expires_in = 300,
        }));
        var client = new OidcProtocolClient(http, tls, policy);
        var flow = client.CreateAuthorizationFlow(discovery);
        var authorization = flow.Begin();
        var state = ParseQuery(authorization.AuthorizationUri)["state"];
        var grant = flow.Complete(
            new Uri($"{policy.RedirectUri.AbsoluteUri}?code=one-use-code&state={state}"));

        var exception = await Assert.ThrowsAsync<OidcProtocolException>(() =>
            client.ExchangeCodeAsync(discovery, grant, CancellationToken.None));

        Assert.Equal("oidc_refresh_token_forbidden", exception.SafeCode);
        Assert.DoesNotContain("must-not-be-retained", exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task DiscoveryAndTokenExchange_RejectJwksMediaType()
    {
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        using var discoveryHttp = JsonClient(
            _ => JsonResponse(
                DiscoveryJson(policy),
                "application/jwk-set+json"));
        var discoveryClient = new OidcProtocolClient(discoveryHttp, tls, policy);
        var discovery = Discovery(policy);
        using var tokenHttp = JsonClient(
            _ => JsonResponse(
                new
                {
                    token_type = "Bearer",
                    access_token = "access.header.signature",
                    id_token = "id.header.signature",
                    expires_in = 300,
                },
                "application/jwk-set+json"));
        var tokenClient = new OidcProtocolClient(tokenHttp, tls, policy);
        var flow = tokenClient.CreateAuthorizationFlow(discovery);
        var authorization = flow.Begin();
        var state = ParseQuery(authorization.AuthorizationUri)["state"];
        var grant = flow.Complete(
            new Uri($"{policy.RedirectUri.AbsoluteUri}?code=one-use-code&state={state}"));

        var discoveryException = await Assert.ThrowsAsync<OidcProtocolException>(() =>
            discoveryClient.GetDiscoveryAsync(CancellationToken.None));
        var tokenException = await Assert.ThrowsAsync<OidcProtocolException>(() =>
            tokenClient.ExchangeCodeAsync(discovery, grant, CancellationToken.None));

        Assert.Equal("oidc_discovery_content_type", discoveryException.SafeCode);
        Assert.Equal("oidc_token_content_type", tokenException.SafeCode);
    }

    [Fact]
    public async Task KeySet_AllowsJwksMediaTypeOnlyForJwksEndpoint()
    {
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var discovery = Discovery(policy);
        using var signingKey = TestSigningKey.CreateRsa();
        using var http = JsonClient(
            _ => ByteJsonResponse(
                signingKey.Jwks(),
                "application/jwk-set+json"));
        var client = new OidcProtocolClient(http, tls, policy);

        var keySet = await client.GetKeySetAsync(discovery, CancellationToken.None);

        var key = keySet.GetRequired("rsa-key-1", "RS256");
        Assert.Equal("rsa-key-1", key.KeyId);
    }

    [Fact]
    public async Task Discovery_RejectsOversizedResponseWithoutEchoingBody()
    {
        const string marker = "secret-response-marker";
        var tls = _certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        using var http = new HttpClient(new DelegateHttpMessageHandler((_, _) =>
        {
            var body = Encoding.UTF8.GetBytes(
                marker + new string('X', 70 * 1024));
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(body),
            };
            response.Content.Headers.ContentType =
                new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            return Task.FromResult(response);
        }));
        var client = new OidcProtocolClient(http, tls, policy);

        var exception = await Assert.ThrowsAsync<OidcProtocolException>(() =>
            client.GetDiscoveryAsync(CancellationToken.None));

        Assert.Equal("oidc_discovery_response_too_large", exception.SafeCode);
        Assert.DoesNotContain(marker, exception.ToString(), StringComparison.Ordinal);
    }

    public void Dispose() => _certificates.Dispose();

    private static HttpClient JsonClient(
        Func<HttpRequestMessage, HttpResponseMessage> callback) =>
        JsonClient(request => Task.FromResult(callback(request)));

    private static HttpClient JsonClient(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> callback) =>
        new(new DelegateHttpMessageHandler(
            (request, _) => callback(request)))
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };

    private static void AssertPinnedHttp2(HttpRequestMessage request)
    {
        Assert.Equal(HttpVersion.Version20, request.Version);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, request.VersionPolicy);
    }

    private static HttpResponseMessage JsonResponse<T>(T value) =>
        JsonResponse(value, "application/json");

    private static HttpResponseMessage JsonResponse<T>(T value, string mediaType) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(value),
                Encoding.UTF8,
                mediaType),
        };

    private static HttpResponseMessage ByteJsonResponse(
        byte[] value,
        string mediaType)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(value),
        };
        response.Content.Headers.ContentType =
            new System.Net.Http.Headers.MediaTypeHeaderValue(mediaType);
        return response;
    }

    private static OidcDiscoveryDocument Discovery(OidcRelyingPartyPolicy policy) =>
        new(
            policy.Issuer,
            new Uri($"{policy.Issuer.AbsoluteUri}/protocol/openid-connect/auth"),
            new Uri($"{policy.Issuer.AbsoluteUri}/protocol/openid-connect/token"),
            new Uri($"{policy.Issuer.AbsoluteUri}/protocol/openid-connect/certs"));

    private static DiscoveryResponse DiscoveryJson(OidcRelyingPartyPolicy policy)
    {
        var discovery = Discovery(policy);
        return new DiscoveryResponse(
            discovery.Issuer.AbsoluteUri,
            discovery.AuthorizationEndpoint.AbsoluteUri,
            discovery.TokenEndpoint.AbsoluteUri,
            discovery.JwksUri.AbsoluteUri);
    }

    private static Dictionary<string, string> ParseQuery(Uri uri) =>
        ParseQueryText(uri.Query.TrimStart('?'));

    private static Dictionary<string, string> ParseQueryText(string value) =>
        value
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(part => part.Split('=', 2))
            .ToDictionary(
                part => Uri.UnescapeDataString(part[0].Replace("+", " ", StringComparison.Ordinal)),
                part => Uri.UnescapeDataString(part[1].Replace("+", " ", StringComparison.Ordinal)),
                StringComparer.Ordinal);

    private sealed record DiscoveryResponse(
        [property: System.Text.Json.Serialization.JsonPropertyName("issuer")]
        string Issuer,
        [property: System.Text.Json.Serialization.JsonPropertyName("authorization_endpoint")]
        string AuthorizationEndpoint,
        [property: System.Text.Json.Serialization.JsonPropertyName("token_endpoint")]
        string TokenEndpoint,
        [property: System.Text.Json.Serialization.JsonPropertyName("jwks_uri")]
        string JwksUri);
}
