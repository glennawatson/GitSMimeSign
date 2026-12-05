// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace GitSMimeSign.Output;

/// <summary>
/// Writes and reads the PEM form of a signature. Git stores x509 signatures as
/// <c>-----BEGIN SIGNED MESSAGE-----</c> blocks; other tools write <c>PKCS7</c> or <c>CMS</c>.
/// </summary>
internal static class SignatureArmor
{
    /// <summary>The PEM label git and gpgsm use for signatures.</summary>
    internal const string SignedMessageLabel = "SIGNED MESSAGE";

    /// <summary>The PEM labels accepted when reading.</summary>
    private static readonly string[] AcceptedLabels = [SignedMessageLabel, "PKCS7", "CMS"];

    /// <summary>Writes a signature as PEM text with a final line break.</summary>
    /// <param name="signature">The DER encoded signature.</param>
    /// <returns>The UTF-8 PEM text.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static byte[] Encode(ReadOnlySpan<byte> signature) =>
        Encoding.UTF8.GetBytes($"{new string(PemEncoding.Write(SignedMessageLabel, signature))}\n");

    /// <summary>Reads a signature that may be PEM text or raw DER.</summary>
    /// <param name="data">The signature as read from the file.</param>
    /// <returns>The DER encoded signature.</returns>
    /// <exception cref="ToolException">The data is PEM text with an unknown label or bad base64.</exception>
    internal static byte[] Decode(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        // DER starts with a SEQUENCE tag (0x30); only text that is not DER is searched for PEM.
        if (data.Length == 0 || data[0] == 0x30)
        {
            return data;
        }

        var text = Encoding.UTF8.GetString(data);
        if (!PemEncoding.TryFind(text, out var fields))
        {
            return data;
        }

        var label = text[fields.Label];
        if (!AcceptedLabels.Contains(label, StringComparer.Ordinal))
        {
            throw new ToolException($"The signature is PEM text labelled '{label}', not '{SignedMessageLabel}'.");
        }

        // TryFind only reports PEM whose base64 is valid, so this cannot fail.
        return Convert.FromBase64String(text[fields.Base64Data]);
    }
}
