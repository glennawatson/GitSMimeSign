// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;

using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Support;

/// <summary>
/// An in-memory HTTP timestamp server shared by a test class. The URL path picks the reply, and each request is
/// recorded by host so tests running in parallel can each find their own.
/// </summary>
[DebuggerDisplay("Stub timestamp server, {_received.Count} requests")]
public sealed class StubTimestampServer : IDisposable
{
    /// <summary>The path whose reply is a timestamp reply.</summary>
    internal const string GrantedPath = "/granted";

    /// <summary>The path whose reply is an HTTP error.</summary>
    internal const string ErrorPath = "/error";

    /// <summary>The path whose reply is HTML.</summary>
    internal const string HtmlPath = "/html";

    /// <summary>The path whose reply has no media type.</summary>
    internal const string UntypedPath = "/untyped";

    /// <summary>The path whose reply is one byte over the limit.</summary>
    internal const string OversizedPath = "/oversized";

    /// <summary>The path whose reply is exactly at the limit.</summary>
    internal const string AtLimitPath = "/at-limit";

    /// <summary>The requests received, by host.</summary>
    private readonly ConcurrentDictionary<string, ReceivedRequest> _received = new(StringComparer.Ordinal);

    /// <summary>Initializes a new instance of the <see cref="StubTimestampServer"/> class.</summary>
    public StubTimestampServer() => Client = new(new RoutingHandler(_received));

    /// <summary>Gets the reply body for a granted request.</summary>
    internal static ReadOnlyMemory<byte> ReplyBody { get; } = new byte[] { 0x30, 0x03, 0x02, 0x01, 0x00 };

    /// <summary>Gets the client that reaches the server.</summary>
    internal HttpClient Client { get; }

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Dispose() => Client.Dispose();

    /// <summary>Builds an authority URL with a unique host.</summary>
    /// <param name="path">The path that picks the reply.</param>
    /// <returns>The URL.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Uri AuthorityFor(string path) => new($"http://tsa-{Guid.NewGuid():N}.example.com{path}");

    /// <summary>Gets the request sent to an authority.</summary>
    /// <param name="authority">The authority.</param>
    /// <returns>The request.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal ReceivedRequest ReceivedFor(Uri authority) => _received[authority.Host];

    /// <summary>Answers each request with the reply its path names.</summary>
    /// <param name="received">Records the requests.</param>
    private sealed class RoutingHandler(ConcurrentDictionary<string, ReceivedRequest> received) : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            received[request.RequestUri!.Host] = new(request.Method, request.Content.Headers.ContentType?.MediaType, body);
            return request.RequestUri.AbsolutePath switch
            {
                ErrorPath => Reply(HttpStatusCode.ServiceUnavailable, [], HttpTimestampClient.ReplyMediaType),
                HtmlPath => Reply(HttpStatusCode.OK, ReplyBody.ToArray(), "text/html"),
                UntypedPath => Reply(HttpStatusCode.OK, ReplyBody.ToArray(), null),
                OversizedPath => Reply(HttpStatusCode.OK, new byte[HttpTimestampClient.MaximumReplyBytes + 1], HttpTimestampClient.ReplyMediaType),
                AtLimitPath => Reply(HttpStatusCode.OK, new byte[HttpTimestampClient.MaximumReplyBytes], HttpTimestampClient.ReplyMediaType),
                _ => Reply(HttpStatusCode.OK, ReplyBody.ToArray(), HttpTimestampClient.ReplyMediaType),
            };
        }

        /// <summary>Builds a reply.</summary>
        /// <param name="status">The HTTP status.</param>
        /// <param name="body">The body.</param>
        /// <param name="mediaType">The media type, or <see langword="null"/> for none.</param>
        /// <returns>The reply.</returns>
        private static HttpResponseMessage Reply(HttpStatusCode status, byte[] body, string? mediaType)
        {
            var content = new ByteArrayContent(body);
            content.Headers.ContentType = mediaType is null ? null : new MediaTypeHeaderValue(mediaType);
            return new(status) { Content = content };
        }
    }

    /// <summary>A request the server received.</summary>
    /// <param name="Method">The HTTP method.</param>
    /// <param name="MediaType">The body's media type.</param>
    /// <param name="Body">The body.</param>
    internal sealed record ReceivedRequest(HttpMethod Method, string? MediaType, byte[] Body);
}
