// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Timestamping;

/// <summary>Tests for <see cref="TimestampVerifier"/>.</summary>
public class TimestampVerifierTests
{
    /// <summary>An unsigned attribute that is not a timestamp.</summary>
    private const string OtherAttributeOid = "1.2.840.113549.1.9.16.2.21";

    /// <summary>A DER NULL, the value of the unrelated attribute.</summary>
    private static readonly byte[] NullValue = [0x05, 0x00];

    /// <summary>Data other than the signature, for a timestamp that stamps the wrong thing.</summary>
    private static readonly byte[] OtherData = [0x01, 0x02, 0x03];

    /// <summary>How far apart the two timestamps are in the ordering tests.</summary>
    private static readonly TimeSpan StampGap = TimeSpan.FromMinutes(5);

    /// <summary>A signer without timestamps has none, even with other unsigned attributes.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_NoTimestamp_IsAbsent()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignWithUnsignedAttributesAsync(
            signer,
            pki.Now,
            static info => info.AddUnsignedAttribute(new(OtherAttributeOid, NullValue)));

        var check = TimestampVerifier.Verify(Decode(signature), pki.CreatePolicy());

        await Assert.That(check).IsEqualTo(new(TimestampState.Absent, null));
    }

    /// <summary>A trusted timestamp of this signature is valid and gives its time.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_TrustedTimestamp_IsValid()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var stampTime = pki.Now.AddMinutes(1);
        var signature = await TestSignatures.SignWithUnsignedAttributesAsync(signer, pki.Now, info => AddToken(info, pki, stampTime));

        var check = TimestampVerifier.Verify(Decode(signature), pki.CreatePolicy());

        await Assert.That(check).IsEqualTo(new(TimestampState.Valid, stampTime));
    }

    /// <summary>With several timestamps the earliest is used, in whatever order they appear.</summary>
    /// <param name="earliestFirst">Whether the earliest timestamp is added first.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task Verify_SeveralTimestamps_UsesEarliest(bool earliestFirst)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var early = pki.Now.AddMinutes(1);
        var late = early + StampGap;
        var signature = await TestSignatures.SignWithUnsignedAttributesAsync(signer, pki.Now, info =>
        {
            AddToken(info, pki, earliestFirst ? early : late);
            AddToken(info, pki, earliestFirst ? late : early);
        });

        var check = TimestampVerifier.Verify(Decode(signature), pki.CreatePolicy());

        await Assert.That(check).IsEqualTo(new(TimestampState.Valid, early));
    }

    /// <summary>A timestamp that does not decode, stamps other data or is untrusted makes the result invalid.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_BadTimestamp_IsInvalid()
    {
        using var pki = TestPki.Create();
        using var otherPki = TestPki.Create();
        using var signer = pki.Issue(new());
        var good = FakeTimestampAuthority.CreateToken(pki.TimestampAuthority, pki.Now, new(HashAlgorithmName.SHA256.Name!), SHA256.HashData(OtherData), null);
        byte[][] badTokens = [NullValue, good];

        foreach (var token in badTokens)
        {
            var signature = await TestSignatures.SignWithUnsignedAttributesAsync(signer, pki.Now, info => info.AddUnsignedAttribute(new(TimestampVerifier.TimeStampTokenOid, token)));

            await Assert.That(TimestampVerifier.Verify(Decode(signature), pki.CreatePolicy()).State).IsEqualTo(TimestampState.Invalid);
        }

        var untrusted = await TestSignatures.SignWithUnsignedAttributesAsync(signer, pki.Now, info => AddToken(info, otherPki, pki.Now));

        await Assert.That(TimestampVerifier.Verify(Decode(untrusted), pki.CreatePolicy()).State).IsEqualTo(TimestampState.Invalid);
    }

    /// <summary>A null signer is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_NullSigner_Throws() =>
        await Assert.That(static () => TimestampVerifier.Verify(null!, new())).Throws<ArgumentNullException>();

    /// <summary>Adds a token for the signer from a PKI's timestamp authority.</summary>
    /// <param name="info">The signer.</param>
    /// <param name="pki">The PKI.</param>
    /// <param name="time">The time in the token.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddToken(SignerInfo info, TestPki pki, DateTimeOffset time) =>
        info.AddUnsignedAttribute(new(TimestampVerifier.TimeStampTokenOid, FakeTimestampAuthority.CreateTokenFor(pki.TimestampAuthority, time, info)));

    /// <summary>Decodes a detached test signature.</summary>
    /// <param name="signature">The signature.</param>
    /// <returns>The first signer.</returns>
    private static SignerInfo Decode(byte[] signature)
    {
        var cms = new SignedCms(new ContentInfo(TestSignatures.CreateCommitText()), detached: true);
        cms.Decode(signature);
        return cms.SignerInfos[0];
    }
}
