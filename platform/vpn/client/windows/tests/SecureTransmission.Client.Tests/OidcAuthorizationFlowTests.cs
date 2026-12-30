using System.Security.Cryptography;
using System.Text;
using SecureTransmission.Client.Authentication;

namespace SecureTransmission.Client.Tests;

public sealed class OidcAuthorizationFlowTests
{
    [Fact]
    public void BeginAndComplete_UsesS256AndOneUseState()
    {
        var flow = CreateFlow();

        var request = flow.Begin();
        var query = ParseQuery(request.AuthorizationUri.Query);

        Assert.Equal("code", query["response_type"]);
        Assert.Equal("query", query["response_mode"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.NotEqual(query["state"], query["nonce"]);
        Assert.Equal(1, flow.OutstandingSessionCount);

        var callback = new Uri(
            $"http://127.0.0.1:48731/callback?code=one-use-code&state={Uri.EscapeDataString(query["state"])}");
        var grant = flow.Complete(callback);
        var expectedChallenge = Base64Url(
            SHA256.HashData(Encoding.ASCII.GetBytes(grant.CodeVerifier)));

        Assert.Equal("one-use-code", grant.Code);
        Assert.Equal(query["nonce"], grant.Nonce);
        Assert.Equal(query["code_challenge"], expectedChallenge);
        Assert.DoesNotContain("one-use-code", grant.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, flow.OutstandingSessionCount);
        Assert.Throws<InvalidOperationException>(() => flow.Complete(callback));
    }

    [Fact]
    public void Complete_RejectsRedirectMismatchWithoutConsumingValidState()
    {
        var flow = CreateFlow();
        var request = flow.Begin();
        var state = ParseQuery(request.AuthorizationUri.Query)["state"];

        Assert.Throws<InvalidOperationException>(() => flow.Complete(
            new Uri($"http://localhost:48731/callback?code=x&state={state}")));
        Assert.Equal(1, flow.OutstandingSessionCount);
    }

    [Fact]
    public void Complete_RejectsExpiredState()
    {
        var time = new ManualTimeProvider(
            new DateTimeOffset(2026, 7, 23, 0, 0, 0, TimeSpan.Zero));
        var flow = CreateFlow(time);
        var request = flow.Begin();
        var state = ParseQuery(request.AuthorizationUri.Query)["state"];
        time.Advance(TimeSpan.FromMinutes(6));

        Assert.Throws<InvalidOperationException>(() => flow.Complete(
            new Uri($"http://127.0.0.1:48731/callback?code=x&state={state}")));
        Assert.Equal(0, flow.OutstandingSessionCount);
    }

    [Fact]
    public void Configuration_RejectsNonLoopbackRedirectAndInsecureIssuer()
    {
        var insecureIssuer = ValidConfiguration() with
        {
            Issuer = new Uri("http://identity.example.test"),
        };
        var remoteRedirect = ValidConfiguration() with
        {
            RedirectUri = new Uri("https://client.example.test/callback"),
        };
        var hostnameRedirect = ValidConfiguration() with
        {
            RedirectUri = new Uri("http://localhost:48731/callback"),
        };

        Assert.Throws<ArgumentException>(() => new OidcAuthorizationFlow(insecureIssuer));
        Assert.Throws<ArgumentException>(() => new OidcAuthorizationFlow(remoteRedirect));
        Assert.Throws<ArgumentException>(() => new OidcAuthorizationFlow(hostnameRedirect));
    }

    private static OidcAuthorizationFlow CreateFlow(TimeProvider? timeProvider = null) =>
        new(ValidConfiguration(), timeProvider);

    private static OidcClientConfiguration ValidConfiguration() =>
        new(
            new Uri("https://identity.example.test/realms/on-prem"),
            new Uri("https://identity.example.test/realms/on-prem/protocol/openid-connect/auth"),
            "secure-transmission-windows",
            new Uri("http://127.0.0.1:48731/callback"),
            ["openid", "profile", "groups"],
            TimeSpan.FromMinutes(5));

    private static Dictionary<string, string> ParseQuery(string query) =>
        query.TrimStart('?')
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(part => part.Split('=', 2))
            .ToDictionary(
                part => Uri.UnescapeDataString(part[0]),
                part => Uri.UnescapeDataString(part[1]),
                StringComparer.Ordinal);

    private static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private sealed class ManualTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan duration) => _utcNow += duration;
    }
}
