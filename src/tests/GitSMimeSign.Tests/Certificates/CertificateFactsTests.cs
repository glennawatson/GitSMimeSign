// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Certificates;

/// <summary>Tests for <see cref="CertificateFacts"/>.</summary>
public class CertificateFactsTests
{
    /// <summary>An address that appears in both the alternative names and the subject.</summary>
    private const string SharedEmail = "signer@example.com";

    /// <summary>The <c>commonName</c> attribute of a subject name.</summary>
    private const string CommonNameOid = "2.5.4.3";

    /// <summary>The <c>emailAddress</c> attribute of a subject name.</summary>
    private const string EmailAttributeOid = "1.2.840.113549.1.9.1";

    /// <summary>A time after the default test signer expires.</summary>
    private static readonly TimeSpan AfterExpiry = TimeSpan.FromDays(400);

    /// <summary>The ID is the SHA-1 fingerprint and the SHA-256 fingerprint is the full SHA-256 hash, both as hex.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Fingerprints_AreUpperCaseHexHashes()
    {
        using var pki = TestPki.Create();
        using var certificate = pki.Issue(new());

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.Id(certificate)).IsEqualTo(Convert.ToHexString(certificate.GetCertHash()));
            await Assert.That(CertificateFacts.Sha256Fingerprint(certificate)).IsEqualTo(Convert.ToHexString(SHA256.HashData(certificate.RawData)));
        }
    }

    /// <summary>Addresses come from the alternative names, then the subject, without repeats in any case.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task EmailAddresses_AlternativeNamesThenSubject_AreDistinct()
    {
        using var pki = TestPki.Create();
        using var same = pki.Issue(new() { Subject = "CN=Signer, E=SIGNER@example.com", AlternativeNameEmail = SharedEmail });
        using var different = pki.Issue(new() { Subject = "CN=Signer, E=other@example.com", AlternativeNameEmail = SharedEmail });

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.EmailAddresses(same)).IsEquivalentTo([SharedEmail]);
            await Assert.That(CertificateFacts.EmailAddresses(different)).IsEquivalentTo([SharedEmail, "other@example.com"]);
        }
    }

    /// <summary>A subject email is found when there are no alternative names, and no address gives an empty list.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task EmailAddresses_WithoutAlternativeNames_UsesSubjectOrNothing()
    {
        using var pki = TestPki.Create();
        using var subjectOnly = pki.Issue(new() { Subject = "CN=Signer, E=subject@example.com", AlternativeNameEmail = null });
        using var none = pki.Issue(new() { AlternativeNameEmail = null });

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.EmailAddresses(subjectOnly)).IsEquivalentTo(["subject@example.com"]);
            await Assert.That(CertificateFacts.EmailAddresses(none)).IsEmpty();
        }
    }

    /// <summary>Multi-valued subject parts and empty subject addresses are skipped.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task EmailAddresses_MultiValuedOrEmptySubjectParts_AreSkipped()
    {
        using var pki = TestPki.Create();
        using var multiValued = pki.Issue(new() { SubjectName = MultiValuedSubject(), AlternativeNameEmail = null });
        using var empty = pki.Issue(new() { Subject = "CN=Signer, E=\"\"", AlternativeNameEmail = null });

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.EmailAddresses(multiValued)).IsEmpty();
            await Assert.That(CertificateFacts.EmailAddresses(empty)).IsEmpty();
        }
    }

    /// <summary>Email protection needs that extended key usage; other usages or none do not count.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task AllowsEmailProtection_DependsOnExtendedKeyUsage()
    {
        using var pki = TestPki.Create();
        using var email = pki.Issue(new() { ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.2", TestPki.EmailProtectionOid] });
        using var clientOnly = pki.Issue(new() { ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.2"] });
        using var noUsage = pki.Issue(new() { ExtendedKeyUsages = null });

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.AllowsEmailProtection(email)).IsTrue();
            await Assert.That(CertificateFacts.AllowsEmailProtection(clientOnly)).IsFalse();
            await Assert.That(CertificateFacts.AllowsEmailProtection(noUsage)).IsFalse();
        }
    }

    /// <summary>A key may sign when the key usage allows signatures or non-repudiation, or when there is no key usage.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task AllowsDigitalSignature_DependsOnKeyUsage()
    {
        using var pki = TestPki.Create();
        using var signing = pki.Issue(new() { KeyUsage = X509KeyUsageFlags.DigitalSignature });
        using var nonRepudiation = pki.Issue(new() { KeyUsage = X509KeyUsageFlags.NonRepudiation });
        using var encryptionOnly = pki.Issue(new() { Key = KeyKind.Rsa, KeyUsage = X509KeyUsageFlags.KeyEncipherment });
        using var unrestricted = pki.Issue(new() { KeyUsage = null });

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.AllowsDigitalSignature(signing)).IsTrue();
            await Assert.That(CertificateFacts.AllowsDigitalSignature(nonRepudiation)).IsTrue();
            await Assert.That(CertificateFacts.AllowsDigitalSignature(encryptionOnly)).IsFalse();
            await Assert.That(CertificateFacts.AllowsDigitalSignature(unrestricted)).IsTrue();
        }
    }

    /// <summary>A certificate is current only between its start and end dates.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task IsCurrent_ChecksBothEnds()
    {
        using var pki = TestPki.Create();
        using var certificate = pki.Issue(new());

        using (Assert.Multiple())
        {
            await Assert.That(CertificateFacts.IsCurrent(certificate, pki.Now)).IsTrue();
            await Assert.That(CertificateFacts.IsCurrent(certificate, pki.Now.AddYears(-1))).IsFalse();
            await Assert.That(CertificateFacts.IsCurrent(certificate, pki.Now + AfterExpiry)).IsFalse();
        }
    }

    /// <summary>Builds a subject with one part holding both a common name and an email address.</summary>
    /// <returns>The subject name.</returns>
    private static X500DistinguishedName MultiValuedSubject()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSetOf())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(CommonNameOid);
                    writer.WriteCharacterString(UniversalTagNumber.UTF8String, "Signer");
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(EmailAttributeOid);
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "multi@example.com");
                }
            }
        }

        return new(writer.Encode());
    }
}
