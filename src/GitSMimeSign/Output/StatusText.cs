// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Text;

namespace GitSMimeSign.Output;

/// <summary>
/// Escapes text for a <c>[GNUPG:]</c> status line. Git reads one status per line, so a certificate subject holding a
/// line break could otherwise forge a <c>GOODSIG</c> line. Following gpg's DETAILS file, control characters, DEL and
/// <c>%</c> are written as <c>%XX</c> using the UTF-8 bytes.
/// </summary>
internal static class StatusText
{
    /// <summary>The hex digits used for escapes.</summary>
    private const string HexDigits = "0123456789ABCDEF";

    /// <summary>The first byte that is not a control character.</summary>
    private const byte FirstPrintable = 0x20;

    /// <summary>The DEL control character.</summary>
    private const byte Delete = 0x7F;

    /// <summary>The bits of the low hex digit of a byte.</summary>
    private const int LowNibble = 0xF;

    /// <summary>The shift from the high hex digit of a byte.</summary>
    private const int NibbleBits = 4;

    /// <summary>Escapes text for a status line.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The escaped text, which holds no control characters.</returns>
    internal static string Escape(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        var builder = new StringBuilder(text.Length);
        foreach (var character in text)
        {
            if (character >= FirstPrintable && character != Delete && character != '%')
            {
                _ = builder.Append(character);
                continue;
            }

            // Only single byte characters reach here: control characters, DEL and '%'. Surrogates are above 0x20.
            var value = (byte)character;
            _ = builder.Append('%').Append(HexDigits[value >> NibbleBits]).Append(HexDigits[value & LowNibble]);
        }

        return builder.ToString();
    }
}
