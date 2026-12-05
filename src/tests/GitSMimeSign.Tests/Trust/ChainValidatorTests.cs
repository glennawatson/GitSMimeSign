// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Tests.Support;
using GitSMimeSign.Trust;

namespace GitSMimeSign.Tests.Trust;

/// <summary>Tests for <see cref="ChainValidator"/>.</summary>
public class ChainValidatorTests
{
    /// <summary>How long the short-lived test signer is valid.</summary>
    private static readonly TimeSpan ShortValidity = TimeSpan.FromDays(1);

    /// <summary>A time after the short-lived signer expires.</summary>
    private static readonly TimeSpan AfterExpiry = TimeSpan.FromDays(2);

    /// <summary>A certificate from a trusted root, for the right purpose, at a time it is valid, is valid.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Validate_TrustedCurrentCertificate_IsValid()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());

        await Assert.That(ChainValidator.Validate(signer, [], TestPki.EmailProtectionOid, pki.Now, pki.CreatePolicy())).IsEqualTo(ChainVerdict.Valid);
    }

    /// <summary>The same certificate checked after it expired is expired.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Validate_AfterExpiry_IsExpired()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { NotAfter = ShortValidity });

        await Assert.That(ChainValidator.Validate(signer, [], TestPki.EmailProtectionOid, pki.Now + AfterExpiry, pki.CreatePolicy())).IsEqualTo(ChainVerdict.Expired);
    }

    /// <summary>A certificate from a root the policy does not trust, or for another purpose, is untrusted.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Validate_UntrustedRootOrWrongPurpose_IsUntrusted()
    {
        using var pki = TestPki.Create();
        using var otherPki = TestPki.Create();
        using var signer = pki.Issue(new());

        using (Assert.Multiple())
        {
            await Assert.That(ChainValidator.Validate(signer, [], TestPki.EmailProtectionOid, pki.Now, otherPki.CreatePolicy())).IsEqualTo(ChainVerdict.Untrusted);
            await Assert.That(ChainValidator.Validate(signer, [], TestPki.TimeStampingOid, pki.Now, pki.CreatePolicy())).IsEqualTo(ChainVerdict.Untrusted);
        }
    }

    /// <summary>A certificate on its issuer's revocation list is revoked; one left off the list stays valid.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Validate_RevocationList_SeparatesRevokedFromValid()
    {
        using var pki = TestPki.Create();
        await using var server = new RevocationListServer();
        using var revoked = pki.Issue(new() { RevocationListUrl = server.Url });
        using var kept = pki.Issue(new() { RevocationListUrl = server.Url });
        server.Serve(pki.BuildRevocationList(revoked));

        using (Assert.Multiple())
        {
            await Assert.That(ChainValidator.Validate(revoked, [], TestPki.EmailProtectionOid, pki.Now, pki.CreatePolicy())).IsEqualTo(ChainVerdict.Revoked);
            await Assert.That(ChainValidator.Validate(kept, [], TestPki.EmailProtectionOid, pki.Now, pki.CreatePolicy())).IsEqualTo(ChainVerdict.Valid);
        }
    }

    /// <summary>The policy used outside tests checks revocation online and trusts the system's roots.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task CreateSystemPolicy_ChecksRevocationOnline()
    {
        var policy = ChainValidator.CreateSystemPolicy();

        using (Assert.Multiple())
        {
            await Assert.That(policy.RevocationMode).IsEqualTo(X509RevocationMode.Online);
            await Assert.That(policy.TrustMode).IsEqualTo(X509ChainTrustMode.System);
        }
    }

    /// <summary>A null policy is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Validate_NullPolicy_Throws()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());

        await Assert.That(() => ChainValidator.Validate(signer, [], TestPki.EmailProtectionOid, pki.Now, null!)).Throws<ArgumentNullException>();
    }
}
