// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Configuration;

namespace GitSMimeSign.Tests.Configuration;

/// <summary>Tests for <see cref="IniReader"/>.</summary>
public class IniReaderTests
{
    /// <summary>The section the tool reads.</summary>
    private const string Section = "Certificate";

    /// <summary>The key the tool reads.</summary>
    private const string Key = "TimeAuthorityUrl";

    /// <summary>A key in its section is found, ignoring case and spaces.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task GetValue_KeyInSection_ReturnsTrimmedValue()
    {
        const string text = "[ certificate ]\n  timeauthorityurl =  http://tsa.example.com  \n";

        await Assert.That(IniReader.GetValue(text, Section, Key)).IsEqualTo("http://tsa.example.com");
    }

    /// <summary>The last value for a key wins, as in git's config files.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task GetValue_RepeatedKey_ReturnsLastValue()
    {
        const string text = "[Certificate]\nTimeAuthorityUrl=first\nTimeAuthorityUrl=second\n";

        await Assert.That(IniReader.GetValue(text, Section, Key)).IsEqualTo("second");
    }

    /// <summary>Keys outside the section, comments and malformed lines are ignored.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task GetValue_KeyOutsideSectionOrCommented_ReturnsNull()
    {
        const string text = """
            TimeAuthorityUrl=before-any-section
            [Other]
            TimeAuthorityUrl=other-section
            [Certificate
            TimeAuthorityUrl=unclosed-header
            [
            [Certificate]
            ; TimeAuthorityUrl=semicolon-comment
            # TimeAuthorityUrl=hash-comment
            =no-key
            NoEqualsSign
            OtherKey=value
            """;

        await Assert.That(IniReader.GetValue(text, Section, Key)).IsNull();
    }

    /// <summary>A key in a section after the wanted one is ignored.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task GetValue_KeyInLaterSection_IsIgnored()
    {
        const string text = "[Certificate]\nTimeAuthorityUrl=wanted\n[Other]\nTimeAuthorityUrl=unwanted\n";

        await Assert.That(IniReader.GetValue(text, Section, Key)).IsEqualTo("wanted");
    }

    /// <summary>Null text is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task GetValue_NullText_Throws() =>
        await Assert.That(static () => IniReader.GetValue(null!, "a", "b")).Throws<ArgumentNullException>();
}
