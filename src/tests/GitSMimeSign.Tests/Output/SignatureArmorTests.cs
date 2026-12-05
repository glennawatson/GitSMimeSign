// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;

using GitSMimeSign.Output;

namespace GitSMimeSign.Tests.Output;

/// <summary>Tests for <see cref="SignatureArmor"/>.</summary>
public class SignatureArmorTests
{
    /// <summary>The size of a large random signature.</summary>
    private const int LargeSignatureBytes = 1000;

    /// <summary>A sample DER value: an empty SEQUENCE followed by two bytes.</summary>
    private static readonly byte[] DerSample = [0x30, 0x02, 0x05, 0x00];

    /// <summary>The PEM form uses the label git looks for and ends with a line break.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Encode_UsesSignedMessageLabel()
    {
        var text = Encoding.UTF8.GetString(SignatureArmor.Encode(DerSample));

        using (Assert.Multiple())
        {
            await Assert.That(text).StartsWith("-----BEGIN SIGNED MESSAGE-----\n");
            await Assert.That(text).EndsWith("-----END SIGNED MESSAGE-----\n");
            await Assert.That(text).DoesNotContain("\r");
        }
    }

    /// <summary>Encoding then decoding gives back the signature.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Decode_EncodedSignature_RoundTrips()
    {
        var signature = RandomNumberGenerator.GetBytes(LargeSignatureBytes);

        await Assert.That(SignatureArmor.Decode(SignatureArmor.Encode(signature))).IsEquivalentTo(signature);
    }

    /// <summary>PEM written by other tools with the PKCS7 or CMS label is accepted.</summary>
    /// <param name="label">The label.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("PKCS7")]
    [Arguments("CMS")]
    public async Task Decode_OtherAcceptedLabels_AreRead(string label)
    {
        var pem = Encoding.UTF8.GetBytes(new string(PemEncoding.Write(label, DerSample)));

        await Assert.That(SignatureArmor.Decode(pem)).IsEquivalentTo(DerSample);
    }

    /// <summary>DER, empty data and text without PEM are passed through for the CMS decoder to judge.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Decode_NonPemData_IsReturnedUnchanged()
    {
        var text = "not a signature"u8.ToArray();

        using (Assert.Multiple())
        {
            await Assert.That(SignatureArmor.Decode(DerSample)).IsSameReferenceAs(DerSample);
            await Assert.That(SignatureArmor.Decode([])).IsEmpty();
            await Assert.That(SignatureArmor.Decode(text)).IsSameReferenceAs(text);
        }
    }

    /// <summary>PEM with another label, such as a certificate, is refused with the label named.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Decode_UnexpectedLabel_Throws()
    {
        var pem = Encoding.UTF8.GetBytes(new string(PemEncoding.Write("CERTIFICATE", DerSample)));

        var exception = await Assert.That(() => SignatureArmor.Decode(pem)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains("CERTIFICATE");
    }

    /// <summary>Null data is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Decode_Null_Throws() =>
        await Assert.That(static () => SignatureArmor.Decode(null!)).Throws<ArgumentNullException>();
}
