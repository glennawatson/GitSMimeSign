// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;

using GitSMimeSign.Certificates;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Certificates;

/// <summary>Tests for <see cref="SignatureAlgorithms"/>.</summary>
public class SignatureAlgorithmsTests
{
    /// <summary>RSA and ECDSA keys get their OpenPGP numbers; other keys get 0.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task KeyAlgorithmCode_MapsKeyTypes()
    {
        using var pki = TestPki.Create();
        using var rsa = pki.Issue(new() { Key = KeyKind.Rsa });
        using var ecdsa = pki.Issue(new());
        using var unknown = pki.IssueUnknownKeyAlgorithm();

        using (Assert.Multiple())
        {
            await Assert.That(SignatureAlgorithms.KeyAlgorithmCode(rsa)).IsEqualTo(SignatureAlgorithms.RsaCode);
            await Assert.That(SignatureAlgorithms.KeyAlgorithmCode(ecdsa)).IsEqualTo(SignatureAlgorithms.EcdsaCode);
            await Assert.That(SignatureAlgorithms.KeyAlgorithmCode(unknown)).IsEqualTo(SignatureAlgorithms.UnknownCode);
        }
    }

    /// <summary>The digest matches the strength of an ECDSA curve, and RSA uses SHA-256.</summary>
    /// <param name="key">The key kind, as its number because the type is internal.</param>
    /// <param name="expected">The digest name.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments((int)KeyKind.EcdsaP256, "SHA256")]
    [Arguments((int)KeyKind.EcdsaP384, "SHA384")]
    [Arguments((int)KeyKind.EcdsaP521, "SHA512")]
    [Arguments((int)KeyKind.Rsa, "SHA256")]
    public async Task DigestFor_MatchesKeyStrength(int key, string expected)
    {
        using var pki = TestPki.Create();
        using var certificate = pki.Issue(new() { Key = (KeyKind)key });

        await Assert.That(SignatureAlgorithms.DigestFor(certificate).Name).IsEqualTo(expected);
    }

    /// <summary>Digest OIDs map to their OpenPGP numbers, and unknown or missing ones to 0.</summary>
    /// <param name="oid">The digest OID.</param>
    /// <param name="expected">The number.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("1.3.14.3.2.26", 2)]
    [Arguments("2.16.840.1.101.3.4.2.1", 8)]
    [Arguments("2.16.840.1.101.3.4.2.2", 9)]
    [Arguments("2.16.840.1.101.3.4.2.3", 10)]
    [Arguments("1.2.840.113549.2.5", 0)]
    [Arguments(null, 0)]
    public async Task DigestCode_MapsOids(string? oid, int expected) =>
        await Assert.That(SignatureAlgorithms.DigestCode(oid)).IsEqualTo(expected);

    /// <summary>A digest name maps to its OID.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task DigestOid_MapsNameToOid() =>
        await Assert.That(SignatureAlgorithms.DigestOid(HashAlgorithmName.SHA384).Value).IsEqualTo("2.16.840.1.101.3.4.2.2");
}
