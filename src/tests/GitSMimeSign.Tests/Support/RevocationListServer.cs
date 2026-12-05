// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using System.Net.Sockets;
using System.Text;

namespace GitSMimeSign.Tests.Support;

/// <summary>A loopback HTTP server that answers every request with one certificate revocation list.</summary>
internal sealed class RevocationListServer : IAsyncDisposable
{
    /// <summary>The size of the buffer for request headers.</summary>
    private const int RequestBufferBytes = 4096;

    /// <summary>The listener.</summary>
    private readonly TcpListener _listener;

    /// <summary>Stops the accept loop.</summary>
    private readonly CancellationTokenSource _stop = new();

    /// <summary>The accept loop.</summary>
    private readonly Task _serving;

    /// <summary>The DER encoded list served; the test sets it while the server thread reads it.</summary>
    private volatile byte[] _revocationList = [];

    /// <summary>Initializes a new instance of the <see cref="RevocationListServer"/> class and starts serving.</summary>
    internal RevocationListServer()
    {
        _listener = new(IPAddress.Loopback, 0);
        _listener.Start();
        Url = new($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/root-{Guid.NewGuid():N}.crl");
        _serving = ServeAsync(_stop.Token);
    }

    /// <summary>Gets the URL of the list.</summary>
    internal Uri Url { get; }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        try
        {
            await _serving.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // Stopping ends the pending accept: Linux reports the cancellation, Windows the closed socket.
        }

        _stop.Dispose();
        _listener.Dispose();
    }

    /// <summary>Sets the list served. Certificates carry the URL, so the list is set after they are issued.</summary>
    /// <param name="revocationList">The DER encoded list.</param>
    internal void Serve(byte[] revocationList) => _revocationList = revocationList;

    /// <summary>Answers requests until stopped.</summary>
    /// <param name="cancellationToken">Stops the loop.</param>
    /// <returns>A task that completes when stopped.</returns>
    private async Task ServeAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            using var client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            var stream = client.GetStream();
            await using (stream.ConfigureAwait(false))
            {
                var buffer = new byte[RequestBufferBytes];
                _ = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                var body = _revocationList;
                var header = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
                await stream.WriteAsync(body, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
