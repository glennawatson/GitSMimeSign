// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Certificates;

/// <summary>
/// Picks the digest for a signing key, and maps keys and digests to the OpenPGP algorithm numbers (RFC 9580 section 9)
/// that gpgsm's status lines carry.
/// </summary>
internal static class SignatureAlgorithms
{
    /// <summary>The OpenPGP number for RSA.</summary>
    internal const int RsaCode = 1;

    /// <summary>The OpenPGP number for ECDSA.</summary>
    internal const int EcdsaCode = 19;

    /// <summary>The OpenPGP number for an unknown algorithm.</summary>
    internal const int UnknownCode = 0;

    /// <summary>The OID of an RSA public key.</summary>
    private const string RsaKeyOid = "1.2.840.113549.1.1.1";

    /// <summary>The OID of an elliptic curve public key.</summary>
    private const string EcKeyOid = "1.2.840.10045.2.1";

    /// <summary>The ECDSA key size that pairs with SHA-384.</summary>
    private const int P384KeySize = 384;

    /// <summary>The ECDSA key size that pairs with SHA-512.</summary>
    private const int P521KeySize = 521;

    /// <summary>The OpenPGP number for SHA-1.</summary>
    private const int Sha1Code = 2;

    /// <summary>The OpenPGP number for SHA-256.</summary>
    private const int Sha256Code = 8;

    /// <summary>The OpenPGP number for SHA-384.</summary>
    private const int Sha384Code = 9;

    /// <summary>The OpenPGP number for SHA-512.</summary>
    private const int Sha512Code = 10;

    /// <summary>Gets the OpenPGP number of the certificate's key algorithm.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The number, or <see cref="UnknownCode"/>.</returns>
    internal static int KeyAlgorithmCode(X509Certificate2 certificate) => certificate.PublicKey.Oid.Value switch
    {
        RsaKeyOid => RsaCode,
        EcKeyOid => EcdsaCode,
        _ => UnknownCode,
    };

    /// <summary>Picks the digest that matches the key's strength: SHA-384 for P-384, SHA-512 for P-521, else SHA-256.</summary>
    /// <param name="certificate">The signing certificate.</param>
    /// <returns>The digest.</returns>
    internal static HashAlgorithmName DigestFor(X509Certificate2 certificate)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();
        return ecdsa?.KeySize switch
        {
            P384KeySize => HashAlgorithmName.SHA384,
            P521KeySize => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };
    }

    /// <summary>Gets the OID of a digest.</summary>
    /// <param name="digest">The digest.</param>
    /// <returns>The OID.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Oid DigestOid(HashAlgorithmName digest) => Oid.FromFriendlyName(digest.Name!, OidGroup.HashAlgorithm);

    /// <summary>Gets the OpenPGP number of a digest given by OID.</summary>
    /// <param name="digestOid">The digest OID.</param>
    /// <returns>The number, or <see cref="UnknownCode"/>.</returns>
    internal static int DigestCode(string? digestOid) => digestOid switch
    {
        "1.3.14.3.2.26" => Sha1Code,
        "2.16.840.1.101.3.4.2.1" => Sha256Code,
        "2.16.840.1.101.3.4.2.2" => Sha384Code,
        "2.16.840.1.101.3.4.2.3" => Sha512Code,
        _ => UnknownCode,
    };
}
