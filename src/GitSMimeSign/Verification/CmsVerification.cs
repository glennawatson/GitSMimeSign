// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Timestamping;
using GitSMimeSign.Trust;

namespace GitSMimeSign.Verification;

/// <summary>
/// Verifies CMS signatures. Each signer's signature is checked against the data, then its timestamps, then its
/// certificate chain for email protection: at the trusted timestamp time when there is one, otherwise now.
/// </summary>
internal static class CmsVerification
{
    /// <summary>Verifies a signature.</summary>
    /// <param name="signature">The DER encoded <c>SignedData</c>.</param>
    /// <param name="detachedContent">The signed data for a detached signature, or <see langword="null"/> when it is inside.</param>
    /// <param name="policy">The trust, revocation and flag settings for certificate chains.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The verdicts, or why the signature could not be read.</returns>
    internal static VerificationOutcome Verify(byte[] signature, byte[]? detachedContent, X509ChainPolicy policy, DateTimeOffset now)
    {
        var cms = detachedContent is null ? new SignedCms() : new SignedCms(new ContentInfo(detachedContent), detached: true);
        try
        {
            cms.Decode(signature);
            return VerifySigners(cms, policy, now);
        }
        catch (Exception ex) when (UntrustedDataErrors.IsReadFailure(ex))
        {
            // SignedCms reads the embedded certificates only when first asked, so a corrupt one fails here, not in Decode.
            return new([], $"The signature is not a valid CMS signature: {ex.Message}");
        }
    }

    /// <summary>Verifies every signer of a decoded signature.</summary>
    /// <param name="cms">The decoded signature.</param>
    /// <param name="policy">The chain policy.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The verdicts, or why they could not be reached.</returns>
    /// <exception cref="CryptographicException">An embedded certificate is corrupt.</exception>
    /// <exception cref="ArgumentException">An embedded certificate is corrupt, on Windows.</exception>
    private static VerificationOutcome VerifySigners(SignedCms cms, X509ChainPolicy policy, DateTimeOffset now)
    {
        if (cms.SignerInfos.Count == 0)
        {
            return new([], "The signature has no signers.");
        }

        List<SignerVerdict> verdicts = [];
        foreach (var signerInfo in cms.SignerInfos)
        {
            if (signerInfo.Certificate is not { } certificate)
            {
                return new([], "The signature does not include the signer's certificate.");
            }

            verdicts.Add(VerifySigner(signerInfo, certificate, cms.Certificates, policy, now));
        }

        return new(verdicts, null);
    }

    /// <summary>Verifies one signer.</summary>
    /// <param name="signerInfo">The signer.</param>
    /// <param name="certificate">The signer's certificate.</param>
    /// <param name="includedCertificates">The certificates the signature carries.</param>
    /// <param name="policy">The chain policy.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The verdict.</returns>
    private static SignerVerdict VerifySigner(
        SignerInfo signerInfo,
        X509Certificate2 certificate,
        X509Certificate2Collection includedCertificates,
        X509ChainPolicy policy,
        DateTimeOffset now)
    {
        var signingTime = ReadSigningTime(signerInfo);
        var digestCode = SignatureAlgorithms.DigestCode(signerInfo.DigestAlgorithm.Value);
        try
        {
            signerInfo.CheckSignature(verifySignatureOnly: true);
        }
        catch (Exception ex) when (UntrustedDataErrors.IsReadFailure(ex))
        {
            return new(SignerStatus.Bad, certificate, signingTime, null, digestCode, ex.Message);
        }

        var timestamp = TimestampVerifier.Verify(signerInfo, policy);
        if (timestamp.State == TimestampState.Invalid)
        {
            return new(SignerStatus.Bad, certificate, signingTime, null, digestCode, "The signature's timestamp is not valid or not trusted.");
        }

        var verdict = ChainValidator.Validate(certificate, includedCertificates, CertificateFacts.EmailProtectionOid, timestamp.Time ?? now, policy);
        return verdict switch
        {
            ChainVerdict.Valid => new(SignerStatus.Good, certificate, signingTime, timestamp.Time, digestCode, null),
            ChainVerdict.Expired => new(SignerStatus.Expired, certificate, signingTime, timestamp.Time, digestCode, "The certificate has expired."),
            ChainVerdict.Revoked => new(SignerStatus.Revoked, certificate, signingTime, timestamp.Time, digestCode, "The certificate is revoked."),
            _ => new(SignerStatus.Untrusted, certificate, signingTime, timestamp.Time, digestCode, "The certificate does not chain to a trusted root for email protection."),
        };
    }

    /// <summary>Reads the signer's claimed signing time.</summary>
    /// <param name="signerInfo">The signer.</param>
    /// <returns>The time, or <see langword="null"/> when the attribute is missing.</returns>
    private static DateTimeOffset? ReadSigningTime(SignerInfo signerInfo)
    {
        foreach (var attribute in signerInfo.SignedAttributes)
        {
            foreach (var value in attribute.Values)
            {
                if (value is Pkcs9SigningTime signingTime)
                {
                    return new DateTimeOffset(signingTime.SigningTime, TimeSpan.Zero);
                }
            }
        }

        return null;
    }
}
