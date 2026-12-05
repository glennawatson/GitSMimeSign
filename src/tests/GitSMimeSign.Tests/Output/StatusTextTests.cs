// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Output;

namespace GitSMimeSign.Tests.Output;

/// <summary>Tests for <see cref="StatusText"/>.</summary>
public class StatusTextTests
{
    /// <summary>Control characters, DEL and <c>%</c> are escaped; everything else, including non-ASCII text, is kept.</summary>
    /// <param name="text">The text.</param>
    /// <param name="expected">The escaped text.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("CN=Jane Doe, O=Example", "CN=Jane Doe, O=Example")]
    [Arguments("CN=Evil\n[GNUPG:] GOODSIG", "CN=Evil%0A[GNUPG:] GOODSIG")]
    [Arguments("a\rb\tc\0d", "a%0Db%09c%00d")]
    [Arguments("100% sure", "100%25 sure")]
    [Arguments("del\u007F", "del%7F")]
    [Arguments("CN=Zoë 😀", "CN=Zoë 😀")]
    public async Task Escape_EscapesOnlyUnsafeCharacters(string text, string expected) =>
        await Assert.That(StatusText.Escape(text)).IsEqualTo(expected);

    /// <summary>Null text is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Escape_Null_Throws() =>
        await Assert.That(static () => StatusText.Escape(null!)).Throws<ArgumentNullException>();
}
