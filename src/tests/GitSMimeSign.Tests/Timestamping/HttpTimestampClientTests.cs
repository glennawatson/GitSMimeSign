// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Timestamping;

/// <summary>Tests for <see cref="HttpTimestampClient"/>.</summary>
/// <param name="server">The stub server shared by the class.</param>
[ClassDataSource<StubTimestampServer>(Shared = SharedType.PerClass)]
public class HttpTimestampClientTests(StubTimestampServer server)
{
    /// <summary>A request body.</summary>
    private static readonly byte[] RequestBody = [0x30, 0x00];

    /// <summary>The request is posted as a timestamp query and the reply body is returned.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RequestAsync_TimestampReply_ReturnsBody(CancellationToken cancellationToken)
    {
        var authority = StubTimestampServer.AuthorityFor(StubTimestampServer.GrantedPath);

        var reply = await CreateClient().RequestAsync(authority, RequestBody, cancellationToken);

        var received = server.ReceivedFor(authority);
        using (Assert.Multiple())
        {
            await Assert.That(reply).IsEquivalentTo(StubTimestampServer.ReplyBody.ToArray());
            await Assert.That(received.Method).IsEqualTo(HttpMethod.Post);
            await Assert.That(received.MediaType).IsEqualTo(HttpTimestampClient.QueryMediaType);
            await Assert.That(received.Body).IsEquivalentTo(RequestBody);
        }
    }

    /// <summary>An HTTP error is reported with its status.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RequestAsync_HttpError_Throws(CancellationToken cancellationToken)
    {
        var authority = StubTimestampServer.AuthorityFor(StubTimestampServer.ErrorPath);

        var exception = await Assert.That(() => CreateClient().RequestAsync(authority, RequestBody, cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains("503");
    }

    /// <summary>A reply that is not a timestamp reply, or has no media type, is refused.</summary>
    /// <param name="path">The path that gives the reply.</param>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments(StubTimestampServer.HtmlPath)]
    [Arguments(StubTimestampServer.UntypedPath)]
    public async Task RequestAsync_WrongMediaType_Throws(string path, CancellationToken cancellationToken)
    {
        var authority = StubTimestampServer.AuthorityFor(path);

        var exception = await Assert.That(() => CreateClient().RequestAsync(authority, RequestBody, cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains(HttpTimestampClient.ReplyMediaType);
    }

    /// <summary>A reply over the size limit is refused rather than read into memory.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RequestAsync_OversizedReply_Throws(CancellationToken cancellationToken)
    {
        var authority = StubTimestampServer.AuthorityFor(StubTimestampServer.OversizedPath);

        var exception = await Assert.That(() => CreateClient().RequestAsync(authority, RequestBody, cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains("larger than");
    }

    /// <summary>A reply exactly at the size limit is read.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RequestAsync_ReplyAtLimit_IsRead(CancellationToken cancellationToken)
    {
        var authority = StubTimestampServer.AuthorityFor(StubTimestampServer.AtLimitPath);

        var reply = await CreateClient().RequestAsync(authority, RequestBody, cancellationToken);

        await Assert.That(reply.Length).IsEqualTo(HttpTimestampClient.MaximumReplyBytes);
    }

    /// <summary>The production client has a finite timeout and names the tool in its user agent.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task CreateHttpClient_SetsTimeoutAndUserAgent()
    {
        using var httpClient = HttpTimestampClient.CreateHttpClient();

        using (Assert.Multiple())
        {
            await Assert.That(httpClient.Timeout).IsNotEqualTo(Timeout.InfiniteTimeSpan);
            await Assert.That(httpClient.Timeout).IsGreaterThan(TimeSpan.Zero);
            await Assert.That(httpClient.DefaultRequestHeaders.UserAgent.ToString()).StartsWith("GitSMimeSign/");
        }
    }

    /// <summary>Creates the tool's client over the stub server.</summary>
    /// <returns>The client.</returns>
    private HttpTimestampClient CreateClient() => new(server.Client);
}
