using System.Net;
using System.Net.Sockets;
using SecureTransmission.Client.Authentication;
using SecureTransmission.Client.Platform.Windows.Authentication;

namespace SecureTransmission.Client.Tests;

public sealed class OidcLoopbackCallbackListenerTests
{
    [Fact]
    public async Task Listener_CompletesOneExactCallbackAndRejectsReplay()
    {
        var redirect = Redirect();
        var flow = Flow(redirect);
        var authorization = flow.Begin();
        var state = ParseQuery(authorization.AuthorizationUri.Query)["state"];
        var callback = new Uri(
            $"{redirect.AbsoluteUri}?code=one-use-code&state={Uri.EscapeDataString(state)}");
        var listener = new WindowsLoopbackOidcCallbackListener();
        var receive = listener.ReceiveOnceAsync(
            flow,
            redirect,
            TimeSpan.FromSeconds(10),
            CancellationToken.None);

        using var http = LoopbackHttpClient();
        using var response = await http.GetAsync(callback);
        var responseText = await response.Content.ReadAsStringAsync();
        var grant = await receive;

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("one-use-code", grant.Code);
        Assert.DoesNotContain("one-use-code", responseText, StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => flow.Complete(callback));
    }

    [Fact]
    public async Task Listener_RejectsUnknownCsrfStateWithoutConsumingValidState()
    {
        var redirect = Redirect();
        var flow = Flow(redirect);
        _ = flow.Begin();
        var listener = new WindowsLoopbackOidcCallbackListener();
        var receive = listener.ReceiveOnceAsync(
            flow,
            redirect,
            TimeSpan.FromSeconds(10),
            CancellationToken.None);
        var callback = new Uri(
            $"{redirect.AbsoluteUri}?code=must-not-echo&state=attacker-state");

        using var http = LoopbackHttpClient();
        using var response = await http.GetAsync(callback);
        var responseText = await response.Content.ReadAsStringAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(() => receive);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(1, flow.OutstandingSessionCount);
        Assert.DoesNotContain("must-not-echo", responseText, StringComparison.Ordinal);
        Assert.DoesNotContain("attacker-state", responseText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Listener_RejectsWrongPathBeforeConsumingState()
    {
        var redirect = Redirect();
        var flow = Flow(redirect);
        var authorization = flow.Begin();
        var state = ParseQuery(authorization.AuthorizationUri.Query)["state"];
        var listener = new WindowsLoopbackOidcCallbackListener();
        var receive = listener.ReceiveOnceAsync(
            flow,
            redirect,
            TimeSpan.FromSeconds(10),
            CancellationToken.None);
        var callback = new Uri(
            $"http://127.0.0.1:{redirect.Port}/other?code=x&state={state}");

        using var http = LoopbackHttpClient();
        using var response = await http.GetAsync(callback);

        await Assert.ThrowsAsync<InvalidOperationException>(() => receive);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(1, flow.OutstandingSessionCount);
    }

    private static OidcAuthorizationFlow Flow(Uri redirect) =>
        new(
            new OidcClientConfiguration(
                new Uri("https://identity.example.test/realms/on-prem"),
                new Uri(
                    "https://identity.example.test/realms/on-prem/protocol/openid-connect/auth"),
                "secure-transmission-windows",
                redirect,
                ["openid", "profile"],
                TimeSpan.FromMinutes(5)));

    private static Uri Redirect()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return new Uri($"http://127.0.0.1:{port}/callback");
    }

    private static HttpClient LoopbackHttpClient() =>
        new(
            new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                UseProxy = false,
            })
        {
            Timeout = TimeSpan.FromSeconds(10),
        };

    private static Dictionary<string, string> ParseQuery(string query) =>
        query.TrimStart('?')
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(part => part.Split('=', 2))
            .ToDictionary(
                part => Uri.UnescapeDataString(part[0]),
                part => Uri.UnescapeDataString(part[1]),
                StringComparer.Ordinal);
}
