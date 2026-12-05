// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;
using GitSMimeSign.Verification;

namespace GitSMimeSign.Tests.Verification;

/// <summary>Tests for <see cref="CmsVerification"/>.</summary>
public class CmsVerificationTests
{
    /// <summary>The CMS <c>signedData</c> content type.</summary>
    private const string SignedDataOid = "1.2.840.113549.1.7.2";

    /// <summary>The CMS <c>data</c> content type.</summary>
    private const string DataOid = "1.2.840.113549.1.7.1";

    /// <summary>The OpenPGP number for SHA-256.</summary>
    private const int Sha256Code = 8;

    /// <summary>An empty DER SET.</summary>
    private static readonly byte[] EmptySet = [0x31, 0x00];

    /// <summary>How long the short-lived test signer is valid.</summary>
    private static readonly TimeSpan ShortValidity = TimeSpan.FromDays(1);

    /// <summary>A time after the short-lived signer expires.</summary>
    private static readonly TimeSpan AfterExpiry = TimeSpan.FromDays(30);

    /// <summary>A trusted, current signer of matching data is good, with its signing time and digest.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_GoodDetachedSignature_IsGood()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var outcome = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now);

        var verdict = outcome.Signers[0];
        using (Assert.Multiple())
        {
            await Assert.That(outcome.Error).IsNull();
            await Assert.That(outcome.Signers).HasSingleItem();
            await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Good);
            await Assert.That(verdict.Certificate.Thumbprint).IsEqualTo(signer.Thumbprint);
            await Assert.That(verdict.SigningTime!.Value.ToUnixTimeSeconds()).IsEqualTo(pki.Now.ToUnixTimeSeconds());
            await Assert.That(verdict.TimestampTime).IsNull();
            await Assert.That(verdict.DigestCode).IsEqualTo(Sha256Code);
            await Assert.That(verdict.Reason).IsNull();
        }
    }

    /// <summary>An attached signature is checked against the data inside it.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_AttachedSignature_IsGood()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now, detached: false);

        var outcome = CmsVerification.Verify(signature, null, pki.CreatePolicy(), pki.Now);

        await Assert.That(outcome.Signers[0].Status).IsEqualTo(SignerStatus.Good);
    }

    /// <summary>Data that changed after signing gives a bad signature.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_ChangedData_IsBad()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now);
        var changed = TestSignatures.CreateCommitText();
        changed[0] ^= 1;

        var verdict = CmsVerification.Verify(signature, changed, pki.CreatePolicy(), pki.Now).Signers[0];

        using (Assert.Multiple())
        {
            await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Bad);
            await Assert.That(verdict.Reason).IsNotNull();
        }
    }

    /// <summary>A timestamp that is not trusted makes the signature bad even though the signature itself matches.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_UntrustedTimestamp_IsBad()
    {
        using var pki = TestPki.Create();
        using var otherPki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignWithUnsignedAttributesAsync(
            signer,
            pki.Now,
            info => info.AddUnsignedAttribute(new(TimestampVerifier.TimeStampTokenOid, FakeTimestampAuthority.CreateTokenFor(otherPki.TimestampAuthority, pki.Now, info))));

        var verdict = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now).Signers[0];

        await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Bad);
    }

    /// <summary>Without a timestamp, a certificate that has since expired gives an expired signature.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_ExpiredWithoutTimestamp_IsExpired()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { NotAfter = ShortValidity });
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var verdict = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now + AfterExpiry).Signers[0];

        await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Expired);
    }

    /// <summary>A trusted timestamp from while the certificate was valid keeps the signature good after it expires.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_ExpiredWithTrustedTimestamp_IsGoodAtTimestamp()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { NotAfter = ShortValidity });
        var signature = await TestSignatures.SignWithUnsignedAttributesAsync(
            signer,
            pki.Now,
            info => info.AddUnsignedAttribute(new(TimestampVerifier.TimeStampTokenOid, FakeTimestampAuthority.CreateTokenFor(pki.TimestampAuthority, pki.Now, info))));

        var verdict = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now + AfterExpiry).Signers[0];

        using (Assert.Multiple())
        {
            await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Good);
            await Assert.That(verdict.TimestampTime).IsEqualTo(pki.Now);
        }
    }

    /// <summary>A certificate from a root that is not trusted gives an untrusted signature.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_UntrustedRoot_IsUntrusted()
    {
        using var pki = TestPki.Create();
        using var otherPki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var verdict = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), otherPki.CreatePolicy(), pki.Now).Signers[0];

        await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Untrusted);
    }

    /// <summary>A revoked certificate gives a revoked signature.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_RevokedCertificate_IsRevoked()
    {
        using var pki = TestPki.Create();
        await using var server = new RevocationListServer();
        using var signer = pki.Issue(new() { RevocationListUrl = server.Url });
        server.Serve(pki.BuildRevocationList(signer));
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var verdict = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now).Signers[0];

        await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Revoked);
    }

    /// <summary>A signer without a signing-time attribute has no signing time.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_NoSigningTime_LeavesTimeEmpty()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());

        var verdict = CmsVerification.Verify(TestSignatures.SignWithoutSigningTime(signer), TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now).Signers[0];

        using (Assert.Multiple())
        {
            await Assert.That(verdict.Status).IsEqualTo(SignerStatus.Good);
            await Assert.That(verdict.SigningTime).IsNull();
        }
    }

    /// <summary>Bytes that are not a CMS signature are reported, not thrown.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_NotCms_ReturnsError()
    {
        var outcome = CmsVerification.Verify("not a signature"u8.ToArray(), null, new(), DateTimeOffset.UnixEpoch);

        using (Assert.Multiple())
        {
            await Assert.That(outcome.Error).Contains("not a valid CMS signature");
            await Assert.That(outcome.Signers).IsEmpty();
        }
    }

    /// <summary>A signature with no signers is reported.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_NoSigners_ReturnsError()
    {
        var outcome = CmsVerification.Verify(EncodeSignedDataWithoutSigners(), [1], new(), DateTimeOffset.UnixEpoch);

        await Assert.That(outcome.Error).Contains("no signers");
    }

    /// <summary>A signature without the signer's certificate cannot be checked and is reported.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_SignerCertificateMissing_ReturnsError()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now, includeOption: X509IncludeOption.None);

        var outcome = CmsVerification.Verify(signature, TestSignatures.CreateCommitText(), pki.CreatePolicy(), pki.Now);

        await Assert.That(outcome.Error).Contains("certificate");
    }

    /// <summary>Builds a CMS <c>SignedData</c> with no signers (RFC 5652 section 5.1).</summary>
    /// <returns>The DER encoding.</returns>
    private static byte[] EncodeSignedDataWithoutSigners()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignedDataOid);
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);
                    writer.WriteEncodedValue(EmptySet);
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(DataOid);
                    }

                    writer.WriteEncodedValue(EmptySet);
                }
            }
        }

        return writer.Encode();
    }
}
