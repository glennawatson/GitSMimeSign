// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Text;

using GitSMimeSign.Output;

namespace GitSMimeSign.Tests.Output;

/// <summary>Tests for <see cref="StatusWriter"/>.</summary>
public class StatusWriterTests
{
    /// <summary>Each line gets git's <c>[GNUPG:]</c> prefix and a Unix line ending.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task WriteLineAsync_WritesPrefixedUnixLines(CancellationToken cancellationToken)
    {
        await using var stream = new MemoryStream();
        var writer = new StatusWriter(stream);

        await writer.WriteLineAsync("NEWSIG", cancellationToken);
        await writer.WriteLineAsync("GOODSIG ABC CN=Test", cancellationToken);

        await Assert.That(Encoding.UTF8.GetString(stream.ToArray())).IsEqualTo("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG ABC CN=Test\n");
    }
}
