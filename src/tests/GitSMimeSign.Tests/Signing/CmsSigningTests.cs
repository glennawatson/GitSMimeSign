// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Signing;
using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Signing;

/// <summary>Tests for <see cref="CmsSigning"/>.</summary>
public class CmsSigningTests
{
    /// <summary>The SHA-384 digest algorithm.</summary>
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";

    /// <summary>The authority the tests ask.</summary>
    private static readonly Uri Authority = new("http://tsa.example.com");

    /// <summary>A detached signature leaves the data out, checks against it, and records the signing time and a digest to suit the key.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task SignAsync_Detached_SignsWithSigningTimeAndMatchingDigest(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { Key = KeyKind.EcdsaP384 });
        var content = TestSignatures.CreateCommitText();
        var signingTime = pki.Now.AddSeconds(-1);
        var request = new SigningRequest(content, signer, true, X509IncludeOption.ExcludeRoot, null, signingTime);

        var signature = await SignAsync(request, pki, cancellationToken);

        var cms = new SignedCms(new ContentInfo(content), detached: true);
        cms.Decode(signature);
        var info = cms.SignerInfos[0];
        info.CheckSignature(verifySignatureOnly: true);
        using (Assert.Multiple())
        {
            await Assert.That(info.DigestAlgorithm.Value).IsEqualTo(Sha384Oid);
            await Assert.That(ReadSigningTime(info)).IsEqualTo(signingTime.ToUnixTimeSeconds());
            await Assert.That(info.UnsignedAttributes.Count).IsEqualTo(0);
            await Assert.That(cms.Certificates.Find(X509FindType.FindByThumbprint, signer.Thumbprint, validOnly: false)).HasSingleItem();
        }
    }

    /// <summary>An attached signature carries the data inside it.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task SignAsync_Attached_CarriesContent(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { Key = KeyKind.Rsa });
        var content = TestSignatures.CreateCommitText();

        var signature = await SignAsync(new(content, signer, false, X509IncludeOption.EndCertOnly, null, pki.Now), pki, cancellationToken);

        var cms = new SignedCms();
        cms.Decode(signature);
        cms.CheckSignature(verifySignatureOnly: true);
        await Assert.That(cms.ContentInfo.Content).IsEquivalentTo(content);
    }

    /// <summary>With an authority set, the signature carries a trusted timestamp of itself.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task SignAsync_WithAuthority_AddsTrustedTimestamp(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var content = TestSignatures.CreateCommitText();
        var authority = new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now);
        var request = new SigningRequest(content, signer, true, X509IncludeOption.ExcludeRoot, Authority, pki.Now);

        var signature = await CmsSigning.SignAsync(request, authority, pki.CreatePolicy(), cancellationToken);

        var cms = new SignedCms(new ContentInfo(content), detached: true);
        cms.Decode(signature);
        using (Assert.Multiple())
        {
            await Assert.That(authority.RequestCount).IsEqualTo(1);
            await Assert.That(TimestampVerifier.Verify(cms.SignerInfos[0], pki.CreatePolicy()).State).IsEqualTo(TimestampState.Valid);
        }
    }

    /// <summary>A certificate without a private key cannot sign, and the failure names the certificate.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task SignAsync_NoPrivateKey_Throws(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var withKey = pki.Issue(new());
        using var publicOnly = X509CertificateLoader.LoadCertificate(withKey.RawData);
        var request = new SigningRequest([1], publicOnly, true, X509IncludeOption.ExcludeRoot, null, pki.Now);

        var exception = await Assert.That(() => SignAsync(request, pki, cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains(publicOnly.Thumbprint);
    }

    /// <summary>A null request is refused.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task SignAsync_NullRequest_Throws(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();

        await Assert.That(() => SignAsync(null!, pki, cancellationToken)).Throws<ArgumentNullException>();
    }

    /// <summary>Signs with the PKI's timestamp authority and chain policy.</summary>
    /// <param name="request">What to sign.</param>
    /// <param name="pki">The PKI.</param>
    /// <param name="cancellationToken">Stops the signing.</param>
    /// <returns>The signature.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Task<byte[]> SignAsync(SigningRequest request, TestPki pki, CancellationToken cancellationToken) =>
        CmsSigning.SignAsync(request, new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now), pki.CreatePolicy(), cancellationToken);

    /// <summary>Reads the signing-time attribute.</summary>
    /// <param name="info">The signer.</param>
    /// <returns>The time in Unix seconds, or <see langword="null"/> when missing.</returns>
    private static long? ReadSigningTime(SignerInfo info)
    {
        foreach (var attribute in info.SignedAttributes)
        {
            foreach (var value in attribute.Values)
            {
                if (value is Pkcs9SigningTime time)
                {
                    return new DateTimeOffset(time.SigningTime, TimeSpan.Zero).ToUnixTimeSeconds();
                }
            }
        }

        return null;
    }
}
