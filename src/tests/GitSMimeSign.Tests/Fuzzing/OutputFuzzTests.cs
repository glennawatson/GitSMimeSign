// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;
using System.Text;

using CsCheck;

using GitSMimeSign.Output;

namespace GitSMimeSign.Tests.Fuzzing;

/// <summary>Fuzz tests for <see cref="StatusText"/> and <see cref="SignatureArmor"/>, which handle text git reads back.</summary>
public class OutputFuzzTests
{
    /// <summary>The number of inputs tried.</summary>
    private const int Iterations = 3000;

    /// <summary>The longest random input.</summary>
    private const int MaximumLength = 200;

    /// <summary>The length of an escape such as <c>%0A</c>.</summary>
    private const int EscapeLength = 3;

    /// <summary>The first character that does not need escaping.</summary>
    private const char FirstPrintable = ' ';

    /// <summary>The DEL character.</summary>
    private const char Delete = '\u007F';

    /// <summary>Escaped text holds no line break or other control character, and unescapes to the original.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Escape_AnyText_IsSingleLineAndReversible() =>
        await Assert.That(static () => Gen.String[Gen.Char, 0, MaximumLength].Sample(
            static text =>
            {
                var escaped = StatusText.Escape(text);
                foreach (var character in escaped)
                {
                    if (character < FirstPrintable || character == Delete)
                    {
                        return false;
                    }
                }

                return Unescape(escaped) == text;
            },
            iter: Iterations,
            threads: 1)).ThrowsNothing();

    /// <summary>Any signature survives PEM encoding and decoding.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Armor_AnyBytes_RoundTrips() =>
        await Assert.That(static () => Gen.Byte.Array[0, MaximumLength].Sample(
            static data => SignatureArmor.Decode(SignatureArmor.Encode(data)).AsSpan().SequenceEqual(data),
            iter: Iterations,
            threads: 1)).ThrowsNothing();

    /// <summary>Decoding any bytes returns data or refuses with a tool error, never another exception.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Decode_AnyBytes_ReturnsOrRefuses()
    {
        var pemLike = Gen.Select(
            Gen.OneOf("SIGNED MESSAGE", "PKCS7", "CMS", "CERTIFICATE", string.Empty),
            Gen.String[Gen.Char[' ', '~'], 0, MaximumLength],
            static (label, body) => Encoding.UTF8.GetBytes($"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"));
        var input = Gen.Frequency((1, Gen.Byte.Array[0, MaximumLength]), (1, pemLike));

        await Assert.That(() => input.Sample(
            static data =>
            {
                try
                {
                    return SignatureArmor.Decode(data) is not null;
                }
                catch (ToolException)
                {
                    return true;
                }
            },
            iter: Iterations,
            threads: 1)).ThrowsNothing();
    }

    /// <summary>Reverses <see cref="StatusText.Escape"/>.</summary>
    /// <param name="escaped">The escaped text.</param>
    /// <returns>The original text.</returns>
    private static string Unescape(string escaped)
    {
        var bytes = new List<byte>(escaped.Length);
        for (var index = 0; index < escaped.Length; index++)
        {
            if (escaped[index] == '%')
            {
                bytes.Add(byte.Parse(escaped.AsSpan(index + 1, EscapeLength - 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                index += EscapeLength - 1;
                continue;
            }

            var end = escaped.IndexOf('%', index);
            var run = end < 0 ? escaped[index..] : escaped[index..end];
            bytes.AddRange(Encoding.UTF8.GetBytes(run));
            index += run.Length - 1;
        }

        return Encoding.UTF8.GetString([.. bytes]);
    }
}
