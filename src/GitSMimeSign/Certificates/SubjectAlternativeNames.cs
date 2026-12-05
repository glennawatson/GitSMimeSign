// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;

namespace GitSMimeSign.Certificates;

/// <summary>Reads the email addresses from a subject alternative name extension (RFC 5280 section 4.2.1.6).</summary>
internal static class SubjectAlternativeNames
{
    /// <summary>The context-specific tag of an <c>rfc822Name</c> entry.</summary>
    private static readonly Asn1Tag Rfc822Name = new(TagClass.ContextSpecific, 1);

    /// <summary>Reads every <c>rfc822Name</c> in the extension.</summary>
    /// <param name="extensionValue">The DER encoded <c>GeneralNames</c> value of the extension.</param>
    /// <returns>The email addresses, or none when the value is not valid DER.</returns>
    internal static List<string> ReadEmailAddresses(ReadOnlyMemory<byte> extensionValue)
    {
        List<string> addresses = [];
        try
        {
            var reader = new AsnReader(extensionValue, AsnEncodingRules.DER);
            var names = reader.ReadSequence();
            while (names.HasData)
            {
                if (names.PeekTag().HasSameClassAndValue(Rfc822Name))
                {
                    addresses.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, Rfc822Name));
                }
                else
                {
                    _ = names.ReadEncodedValue();
                }
            }

            reader.ThrowIfNotEmpty();
        }
        catch (AsnContentException)
        {
            addresses.Clear();
        }

        return addresses;
    }
}
