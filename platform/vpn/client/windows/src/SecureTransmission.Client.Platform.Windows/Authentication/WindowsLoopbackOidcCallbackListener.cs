using System.Net;
using System.Net.Sockets;
using System.Text;
using SecureTransmission.Client.Authentication;

namespace SecureTransmission.Client.Platform.Windows.Authentication;

internal interface IOidcLoopbackCallbackListener
{
    Task<AuthorizationCodeGrant> ReceiveOnceAsync(
        OidcAuthorizationFlow flow,
        Uri redirectUri,
        TimeSpan timeout,
        CancellationToken cancellationToken);
}

/// <summary>
/// Listens on one literal loopback address for one bounded HTTP callback. It
/// is internal to the service-facing platform assembly and never exposes the
/// authorization code over IPC.
/// </summary>
internal sealed class WindowsLoopbackOidcCallbackListener : IOidcLoopbackCallbackListener
{
    private const int MaximumHeaderBytes = 16 * 1024;
    private const int MaximumHeaderCount = 32;

    public async Task<AuthorizationCodeGrant> ReceiveOnceAsync(
        OidcAuthorizationFlow flow,
        Uri redirectUri,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(flow);
        ValidateRedirect(redirectUri);
        if (timeout < TimeSpan.FromSeconds(5) || timeout > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentOutOfRangeException(
                nameof(timeout),
                "The OIDC callback timeout must be between five seconds and ten minutes.");
        }

        var address = IPAddress.Parse(redirectUri.Host);
        var listener = new TcpListener(address, redirectUri.Port);
        listener.Server.ExclusiveAddressUse = true;
        listener.Start(backlog: 1);
        try
        {
            using var timeoutSource =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(timeout);
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(timeoutSource.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("The OIDC loopback callback timed out.");
            }

            using (client)
            {
                if (client.Client.RemoteEndPoint is not IPEndPoint remote ||
                    !IPAddress.IsLoopback(remote.Address))
                {
                    throw new InvalidOperationException(
                        "The OIDC callback did not originate on the loopback interface.");
                }

                await using var stream = client.GetStream();
                Uri callbackUri;
                try
                {
                    callbackUri = await ReadCallbackUriAsync(
                        stream,
                        redirectUri,
                        timeoutSource.Token).ConfigureAwait(false);
                    var grant = flow.Complete(callbackUri);
                    await WriteResponseAsync(
                        stream,
                        HttpStatusCode.OK,
                        "Sign-in completed. You may close this browser window.",
                        timeoutSource.Token).ConfigureAwait(false);
                    return grant;
                }
                catch
                {
                    await BestEffortWriteFailureAsync(stream).ConfigureAwait(false);
                    throw;
                }
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task<Uri> ReadCallbackUriAsync(
        NetworkStream stream,
        Uri redirectUri,
        CancellationToken cancellationToken)
    {
        var bytes = new byte[MaximumHeaderBytes];
        var length = 0;
        var headerEnd = -1;
        while (length < bytes.Length)
        {
            var read = await stream.ReadAsync(
                bytes.AsMemory(length, bytes.Length - length),
                cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            length += read;
            headerEnd = FindHeaderEnd(bytes.AsSpan(0, length));
            if (headerEnd >= 0)
            {
                break;
            }
        }

        if (headerEnd < 0)
        {
            throw new InvalidOperationException(
                "The OIDC callback HTTP headers were incomplete or oversized.");
        }

        if (length != headerEnd)
        {
            throw new InvalidOperationException(
                "The OIDC callback contained unexpected bytes after its headers.");
        }

        var headerBytes = bytes.AsSpan(0, headerEnd);
        if (ContainsInvalidHeaderByte(headerBytes))
        {
            throw new InvalidOperationException(
                "The OIDC callback contained non-ASCII HTTP headers.");
        }

        var headerText = Encoding.ASCII.GetString(headerBytes);
        var lines = headerText.Split("\r\n", StringSplitOptions.None);
        if (lines.Length is < 2 or > MaximumHeaderCount + 2)
        {
            throw new InvalidOperationException("The OIDC callback header count is invalid.");
        }

        var requestParts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (requestParts.Length != 3 ||
            !string.Equals(requestParts[0], "GET", StringComparison.Ordinal) ||
            !string.Equals(requestParts[2], "HTTP/1.1", StringComparison.Ordinal) ||
            requestParts[1].Length == 0 ||
            requestParts[1][0] != '/' ||
            requestParts[1].StartsWith("//", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "The OIDC callback must be one HTTP/1.1 GET request in origin form.");
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            if (line.Length == 0)
            {
                continue;
            }

            if (char.IsWhiteSpace(line[0]))
            {
                throw new InvalidOperationException(
                    "Folded OIDC callback headers are not accepted.");
            }

            var separator = line.IndexOf(':');
            if (separator <= 0 ||
                !headers.TryAdd(line[..separator], line[(separator + 1)..].Trim()))
            {
                throw new InvalidOperationException(
                    "The OIDC callback contains a malformed or duplicate header.");
            }
        }

        if (!headers.TryGetValue("Host", out var host) ||
            !string.Equals(host, redirectUri.Authority, StringComparison.OrdinalIgnoreCase) ||
            (headers.TryGetValue("Content-Length", out var contentLength) &&
             !string.Equals(contentLength, "0", StringComparison.Ordinal)) ||
            headers.ContainsKey("Transfer-Encoding"))
        {
            throw new InvalidOperationException(
                "The OIDC callback Host or body framing is invalid.");
        }

        if (!Uri.TryCreate(
                $"{redirectUri.Scheme}://{redirectUri.Authority}{requestParts[1]}",
                UriKind.Absolute,
                out var callbackUri))
        {
            throw new InvalidOperationException("The OIDC callback target is invalid.");
        }

        return callbackUri;
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> bytes)
    {
        for (var index = 3; index < bytes.Length; index++)
        {
            if (bytes[index - 3] == '\r' &&
                bytes[index - 2] == '\n' &&
                bytes[index - 1] == '\r' &&
                bytes[index] == '\n')
            {
                return index + 1;
            }
        }

        return -1;
    }

    private static bool ContainsInvalidHeaderByte(ReadOnlySpan<byte> bytes)
    {
        foreach (var value in bytes)
        {
            if (value is not (9 or 10 or 13) &&
                (value < 32 || value > 126))
            {
                return true;
            }
        }

        return false;
    }

    private static async Task WriteResponseAsync(
        NetworkStream stream,
        HttpStatusCode status,
        string message,
        CancellationToken cancellationToken)
    {
        var body = Encoding.UTF8.GetBytes(message);
        var reason = status == HttpStatusCode.OK ? "OK" : "Bad Request";
        var headers = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {(int)status} {reason}\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Pragma: no-cache\r\n" +
            "Connection: close\r\n" +
            "X-Content-Type-Options: nosniff\r\n\r\n");
        await stream.WriteAsync(headers, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(body, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task BestEffortWriteFailureAsync(NetworkStream stream)
    {
        try
        {
            await WriteResponseAsync(
                stream,
                HttpStatusCode.BadRequest,
                "Sign-in could not be completed. Return to the VPN client.",
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (IOException)
        {
            // The callback is already rejected; do not mask the security error.
        }
        catch (SocketException)
        {
            // The callback is already rejected; do not mask the security error.
        }
    }

    private static void ValidateRedirect(Uri redirectUri)
    {
        ArgumentNullException.ThrowIfNull(redirectUri);
        if (!redirectUri.IsAbsoluteUri ||
            !string.Equals(redirectUri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal) ||
            !IPAddress.TryParse(redirectUri.Host, out var address) ||
            !IPAddress.IsLoopback(address) ||
            redirectUri.Port is < 1 or > ushort.MaxValue ||
            string.IsNullOrEmpty(redirectUri.AbsolutePath) ||
            redirectUri.AbsolutePath == "/" ||
            !string.IsNullOrEmpty(redirectUri.Query) ||
            !string.IsNullOrEmpty(redirectUri.Fragment) ||
            !string.IsNullOrEmpty(redirectUri.UserInfo))
        {
            throw new ArgumentException(
                "The callback listener requires an exact literal HTTP loopback redirect URI.",
                nameof(redirectUri));
        }
    }
}
