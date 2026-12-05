// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Timestamping;

/// <summary>Sends RFC 3161 requests over HTTP, as RFC 3161 section 3.4 describes.</summary>
/// <param name="httpClient">The client. The caller owns it.</param>
internal sealed class HttpTimestampClient(HttpClient httpClient) : ITimestampClient
{
    /// <summary>The media type of a timestamp request.</summary>
    internal const string QueryMediaType = "application/timestamp-query";

    /// <summary>The media type of a timestamp reply.</summary>
    internal const string ReplyMediaType = "application/timestamp-reply";

    /// <summary>The largest reply read. Real replies are a few kilobytes; the cap stops a bad server filling memory.</summary>
    internal const int MaximumReplyBytes = 1 << 20;

    /// <summary>The size of each read from the reply body.</summary>
    private const int ChunkBytes = 1 << 14;

    /// <summary>How long a whole request may take.</summary>
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);

    /// <inheritdoc/>
    public async Task<byte[]> RequestAsync(Uri authority, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
    {
        using var content = new ReadOnlyMemoryContent(request);
        content.Headers.ContentType = new(QueryMediaType);
        using var response = await httpClient.PostAsync(authority, content, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new ToolException($"The timestamp authority {authority} replied with HTTP {(int)response.StatusCode} {response.ReasonPhrase}.");
        }

        if (response.Content.Headers.ContentType?.MediaType is not ReplyMediaType)
        {
            throw new ToolException($"The timestamp authority {authority} did not reply with {ReplyMediaType}.");
        }

        return await ReadLimitedAsync(response.Content, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Creates the HTTP client used outside tests.</summary>
    /// <returns>The client, which the caller disposes.</returns>
    internal static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = RequestTimeout };
        client.DefaultRequestHeaders.UserAgent.Add(new("GitSMimeSign", typeof(HttpTimestampClient).Assembly.GetName().Version!.ToString()));
        return client;
    }

    /// <summary>Reads a reply body, refusing one larger than <see cref="MaximumReplyBytes"/>.</summary>
    /// <param name="content">The body.</param>
    /// <param name="cancellationToken">Stops the read.</param>
    /// <returns>The body bytes.</returns>
    /// <exception cref="ToolException">The body is larger than <see cref="MaximumReplyBytes"/>.</exception>
    private static async Task<byte[]> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using var buffer = new MemoryStream();
        var chunk = new byte[ChunkBytes];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaximumReplyBytes)
            {
                throw new ToolException($"The timestamp authority's reply is larger than {MaximumReplyBytes} bytes.");
            }

            await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        return buffer.ToArray();
    }
}
