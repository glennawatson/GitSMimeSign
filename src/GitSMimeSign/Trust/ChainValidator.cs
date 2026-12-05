// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Trust;

/// <summary>Builds certificate chains for a purpose, at a point in time, under a base policy.</summary>
internal static class ChainValidator
{
    /// <summary>How long to wait for each certificate revocation list or OCSP response.</summary>
    private static readonly TimeSpan RevocationTimeout = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Creates the policy used outside tests: the system's trusted roots, and online revocation checks that are skipped
    /// rather than failed when a revocation server cannot be reached.
    /// </summary>
    /// <returns>The policy.</returns>
    internal static X509ChainPolicy CreateSystemPolicy() => new()
    {
        RevocationMode = X509RevocationMode.Online,
        RevocationFlag = X509RevocationFlag.ExcludeRoot,
        UrlRetrievalTimeout = RevocationTimeout,
        VerificationFlags = X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown
            | X509VerificationFlags.IgnoreCtlSignerRevocationUnknown,
        TrustMode = X509ChainTrustMode.System,
    };

    /// <summary>Builds a certificate's chain.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="extraCertificates">Intermediate certificates that came with the signature.</param>
    /// <param name="usageOid">The extended key usage the whole chain must allow.</param>
    /// <param name="time">The time the chain must be valid at.</param>
    /// <param name="basePolicy">The trust, revocation and flag settings to start from.</param>
    /// <returns>The verdict.</returns>
    internal static ChainVerdict Validate(
        X509Certificate2 certificate,
        X509Certificate2Collection extraCertificates,
        string usageOid,
        DateTimeOffset time,
        X509ChainPolicy basePolicy)
    {
        ArgumentNullException.ThrowIfNull(basePolicy);

        using var chain = new X509Chain();
        var policy = basePolicy.Clone();
        _ = policy.ApplicationPolicy.Add(new(usageOid));
        policy.ExtraStore.AddRange(extraCertificates);
        policy.VerificationTime = time.UtcDateTime;
        policy.VerificationTimeIgnored = false;
        chain.ChainPolicy = policy;

        if (chain.Build(certificate))
        {
            return ChainVerdict.Valid;
        }

        var flags = X509ChainStatusFlags.NoError;
        foreach (var status in chain.ChainStatus)
        {
            flags |= status.Status;
        }

        if ((flags & X509ChainStatusFlags.Revoked) != 0)
        {
            return ChainVerdict.Revoked;
        }

        return (flags & X509ChainStatusFlags.NotTimeValid) != 0 ? ChainVerdict.Expired : ChainVerdict.Untrusted;
    }
}
