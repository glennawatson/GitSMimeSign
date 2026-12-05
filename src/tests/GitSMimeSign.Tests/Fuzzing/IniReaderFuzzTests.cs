// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

using GitSMimeSign.Configuration;

namespace GitSMimeSign.Tests.Fuzzing;

/// <summary>Fuzz tests for <see cref="IniReader"/>: any config text reads without an exception.</summary>
public class IniReaderFuzzTests
{
    /// <summary>The number of texts tried.</summary>
    private const int Iterations = 2000;

    /// <summary>The most lines in one text.</summary>
    private const int MaximumLines = 10;

    /// <summary>The longest random line.</summary>
    private const int MaximumLineLength = 20;

    /// <summary>Config-shaped lines mixed with random text, including control characters and Unicode.</summary>
    private static readonly Gen<string> Line = Gen.Frequency(
        (2, Gen.OneOf("[Certificate]", "[ certificate ]", "[Other]", "[", "]", "TimeAuthorityUrl=http://tsa", "timeauthorityurl = none", "=", "; comment", "# comment", "TimeAuthorityUrl")),
        (1, Gen.String[Gen.Char, 0, MaximumLineLength]));

    /// <summary>Any text gives no value or a trimmed single-line value.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task GetValue_AnyText_ReturnsTrimmedValueOrNull() =>
        await Assert.That(static () => Line.Array[0, MaximumLines].Select(static lines => string.Join('\n', lines)).Sample(
            static text => IniReader.GetValue(text, "Certificate", "TimeAuthorityUrl") is not { } value
                || (value.Trim() == value && !value.Contains('\n', StringComparison.Ordinal)),
            iter: Iterations,
            threads: 1)).ThrowsNothing();
}
