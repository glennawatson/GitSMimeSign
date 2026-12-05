// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Tests.Support;

/// <summary>A throwaway certificate authority and timestamp authority, trusted only by <see cref="CreatePolicy"/>.</summary>
internal sealed class TestPki : IDisposable
{
    /// <summary>The extended key usage for email protection.</summary>
    internal const string EmailProtectionOid = "1.3.6.1.5.5.7.3.4";

    /// <summary>The extended key usage for timestamping.</summary>
    internal const string TimeStampingOid = "1.3.6.1.5.5.7.3.8";

    /// <summary>The size of certificate serial numbers.</summary>
    private const int SerialBytes = 16;

    /// <summary>The size of test RSA keys.</summary>
    private const int RsaKeyBits = 2048;

    /// <summary>The size of a made-up Ed25519 public key.</summary>
    private const int Ed25519KeyBytes = 32;

    /// <summary>The Ed25519 key algorithm, which the tool does not map to a gpg algorithm number.</summary>
    private const string Ed25519Oid = "1.3.101.112";

    /// <summary>How long the root stays valid either side of <see cref="Now"/>.</summary>
    private static readonly TimeSpan RootValidity = TimeSpan.FromDays(3650);

    /// <summary>How long the timestamp authority stays valid after <see cref="Now"/>.</summary>
    private static readonly TimeSpan TimestampAuthorityValidity = TimeSpan.FromDays(3000);

    /// <summary>How long a revocation list stays current.</summary>
    private static readonly TimeSpan RevocationListLifetime = TimeSpan.FromDays(7);

    /// <summary>Initializes a new instance of the <see cref="TestPki"/> class.</summary>
    /// <param name="root">The root certificate with its private key.</param>
    /// <param name="now">The time certificates are issued around.</param>
    private TestPki(X509Certificate2 root, DateTimeOffset now)
    {
        Root = root;
        Now = now;
        TimestampAuthority = Issue(new() { Subject = "CN=Test Timestamp Authority", AlternativeNameEmail = null, ExtendedKeyUsages = [TimeStampingOid], NotAfter = TimestampAuthorityValidity });
    }

    /// <summary>Gets the root certificate.</summary>
    internal X509Certificate2 Root { get; }

    /// <summary>Gets the timestamp authority's certificate, with its private key.</summary>
    internal X509Certificate2 TimestampAuthority { get; }

    /// <summary>Gets the time the certificates are issued around.</summary>
    internal DateTimeOffset Now { get; }

    /// <inheritdoc/>
    public void Dispose()
    {
        Root.Dispose();
        TimestampAuthority.Dispose();
    }

    /// <summary>Creates a new authority.</summary>
    /// <returns>The authority.</returns>
    internal static TestPki Create()
    {
        // Timestamp tokens keep whole seconds, so a whole-second clock lets tests compare times exactly.
        var clock = TimeProvider.System.GetUtcNow();
        var now = new DateTimeOffset(clock.Ticks - (clock.Ticks % TimeSpan.TicksPerSecond), TimeSpan.Zero);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=GitSMimeSign Test Root {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        return new(request.CreateSelfSigned(now - RootValidity, now + RootValidity), now);
    }

    /// <summary>
    /// Creates the tool's production chain policy, trusting only this authority's root. Certificates without a
    /// revocation list URL have an unknown revocation status, which that policy ignores.
    /// </summary>
    /// <returns>The policy.</returns>
    internal X509ChainPolicy CreatePolicy()
    {
        var policy = GitSMimeSign.Trust.ChainValidator.CreateSystemPolicy();
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        _ = policy.CustomTrustStore.Add(Root);
        return policy;
    }

    /// <summary>Issues a certificate with its private key.</summary>
    /// <param name="options">How to issue it.</param>
    /// <returns>The certificate.</returns>
    internal X509Certificate2 Issue(SignerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        using var key = CreateKey(options.Key);
        var subject = options.SubjectName ?? new X500DistinguishedName(options.Subject);
        var request = key is RSA rsa
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA256);
        AddExtensions(request, options);

        // The root signs with ECDSA whatever the new key is, so the generator overload is needed for RSA keys.
        using var rootKey = Root.GetECDsaPrivateKey()!;
        var generator = X509SignatureGenerator.CreateForECDsa(rootKey);
        using var issued = request.Create(Root.SubjectName, generator, Now + options.NotBefore, Now + options.NotAfter, RandomNumberGenerator.GetBytes(SerialBytes));
        using var withKey = key is RSA rsaKey ? issued.CopyWithPrivateKey(rsaKey) : issued.CopyWithPrivateKey((ECDsa)key);

        // A PKCS#12 round trip gives a key that CMS signing can use on every platform.
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>Issues a certificate whose key algorithm the tool does not know, without a private key.</summary>
    /// <returns>The certificate.</returns>
    internal X509Certificate2 IssueUnknownKeyAlgorithm()
    {
        var publicKey = new PublicKey(new(Ed25519Oid), null, new AsnEncodedData(RandomNumberGenerator.GetBytes(Ed25519KeyBytes)));
        var request = new CertificateRequest(new("CN=Unknown Key"), publicKey, HashAlgorithmName.SHA256);
        using var rootKey = Root.GetECDsaPrivateKey()!;
        return request.Create(Root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), Now.AddDays(-1), Now.AddDays(1), RandomNumberGenerator.GetBytes(SerialBytes));
    }

    /// <summary>Builds a revocation list that revokes certificates.</summary>
    /// <param name="revoked">The certificates to revoke.</param>
    /// <returns>The DER encoded list.</returns>
    internal byte[] BuildRevocationList(params X509Certificate2[] revoked)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var certificate in revoked)
        {
            builder.AddEntry(certificate, Now.AddHours(-1));
        }

        return builder.Build(Root, crlNumber: 1, nextUpdate: Now + RevocationListLifetime, HashAlgorithmName.SHA256, thisUpdate: Now.AddHours(-1));
    }

    /// <summary>Creates a key.</summary>
    /// <param name="kind">The kind of key.</param>
    /// <returns>The key.</returns>
    private static AsymmetricAlgorithm CreateKey(KeyKind kind) => kind switch
    {
        KeyKind.Rsa => RSA.Create(RsaKeyBits),
        KeyKind.EcdsaP384 => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        KeyKind.EcdsaP521 => ECDsa.Create(ECCurve.NamedCurves.nistP521),
        _ => ECDsa.Create(ECCurve.NamedCurves.nistP256),
    };

    /// <summary>Adds the extensions the options ask for.</summary>
    /// <param name="request">The request.</param>
    /// <param name="options">The options.</param>
    private void AddExtensions(CertificateRequest request, SignerOptions options)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        if (options.AlternativeNameEmail is { } email)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddEmailAddress(email);
            names.AddDnsName("example.com");
            request.CertificateExtensions.Add(names.Build());
        }

        if (options.ExtendedKeyUsages is { } usages)
        {
            var oids = new OidCollection();
            foreach (var usage in usages)
            {
                _ = oids.Add(new(usage));
            }

            // RFC 3161 section 2.3 requires a timestamp authority's extended key usage to be critical.
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: Array.IndexOf(usages, TimeStampingOid) >= 0));
        }

        if (options.KeyUsage is { } keyUsage)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));
        }

        if (options.RevocationListUrl is { } url)
        {
            request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([url.AbsoluteUri]));
        }
    }
}
