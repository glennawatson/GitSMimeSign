// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Certificates;

/// <summary>Tests for <see cref="SigningCertificateSelector"/>.</summary>
public class SigningCertificateSelectorTests
{
    /// <summary>The length of a gpg long key ID.</summary>
    private const int LongKeyIdLength = 16;

    /// <summary>The length of a gpg short key ID.</summary>
    private const int ShortKeyIdLength = 8;

    /// <summary>The address the default test signer holds.</summary>
    private const string SignerEmail = "signer@example.com";

    /// <summary>A short validity period.</summary>
    private static readonly TimeSpan ShortValidity = TimeSpan.FromDays(30);

    /// <summary>A long validity period.</summary>
    private static readonly TimeSpan LongValidity = TimeSpan.FromDays(300);

    /// <summary>Each form of ID git or a user can give selects the certificate.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Select_EachIdForm_FindsCertificate()
    {
        using var pki = TestPki.Create();
        using var certificate = pki.Issue(new());
        var id = CertificateFacts.Id(certificate);
        string[] forms =
        [
            id,
            id.ToLowerInvariant(),
            $"0x{id}",
            $"  {id}  ",
            CertificateFacts.Sha256Fingerprint(certificate),
            id[^LongKeyIdLength..],
            $"0X{id[^ShortKeyIdLength..]}",
            SignerEmail,
            "SIGNER@EXAMPLE.COM",
            $"Test Signer <{SignerEmail}>",
        ];

        foreach (var form in forms)
        {
            await Assert.That(SigningCertificateSelector.Select([certificate], form, pki.Now)).IsSameReferenceAs(certificate).Because(form);
        }
    }

    /// <summary>IDs that do not match, or suffixes of the wrong length, select nothing.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Select_NonMatchingId_ReturnsNull()
    {
        using var pki = TestPki.Create();
        using var certificate = pki.Issue(new());
        var id = CertificateFacts.Id(certificate);

        using (Assert.Multiple())
        {
            await Assert.That(SigningCertificateSelector.Select([certificate], id[^(ShortKeyIdLength + 1)..], pki.Now)).IsNull();
            await Assert.That(SigningCertificateSelector.Select([certificate], "0000000000000000", pki.Now)).IsNull();
            await Assert.That(SigningCertificateSelector.Select([certificate], "other@example.com", pki.Now)).IsNull();
        }
    }

    /// <summary>A matching certificate that cannot sign email is never chosen.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Select_CertificateThatCannotSign_IsSkipped()
    {
        using var pki = TestPki.Create();
        using var withKey = pki.Issue(new() { ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.2"] });
        using var expired = pki.Issue(new() { NotBefore = -ShortValidity, NotAfter = TimeSpan.FromDays(-1) });
        using var publicOnly = X509CertificateLoader.LoadCertificate(pki.Issue(new()).RawData);

        using (Assert.Multiple())
        {
            await Assert.That(SigningCertificateSelector.Select([withKey], SignerEmail, pki.Now)).IsNull();
            await Assert.That(SigningCertificateSelector.Select([expired], SignerEmail, pki.Now)).IsNull();
            await Assert.That(SigningCertificateSelector.Select([publicOnly], CertificateFacts.Id(publicOnly), pki.Now)).IsNull();
        }
    }

    /// <summary>Of several matches, the one valid longest wins, whatever the order.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Select_SeveralMatches_ChoosesLatestExpiry()
    {
        using var pki = TestPki.Create();
        using var shorter = pki.Issue(new() { NotAfter = ShortValidity });
        using var longer = pki.Issue(new() { NotAfter = LongValidity });

        using (Assert.Multiple())
        {
            await Assert.That(SigningCertificateSelector.Select([shorter, longer], SignerEmail, pki.Now)).IsSameReferenceAs(longer);
            await Assert.That(SigningCertificateSelector.Select([longer, shorter], SignerEmail, pki.Now)).IsSameReferenceAs(longer);
        }
    }

    /// <summary>Null arguments are refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Select_NullArguments_Throw()
    {
        using (Assert.Multiple())
        {
            await Assert.That(static () => SigningCertificateSelector.Select(null!, "a", DateTimeOffset.MinValue)).Throws<ArgumentNullException>();
            await Assert.That(static () => SigningCertificateSelector.Select([], null!, DateTimeOffset.MinValue)).Throws<ArgumentNullException>();
        }
    }
}
