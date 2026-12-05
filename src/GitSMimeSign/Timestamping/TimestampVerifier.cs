// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Trust;

namespace GitSMimeSign.Timestamping;

/// <summary>
/// Checks the RFC 3161 timestamp tokens in a signer's unsigned attributes (RFC 3161 appendix A). A token counts only
/// when it decodes, it timestamps this signer's signature, and its authority's certificate chains to a trusted root
/// for timestamping at the stamped time.
/// </summary>
internal static class TimestampVerifier
{
    /// <summary>The <c>id-aa-signatureTimeStampToken</c> attribute.</summary>
    internal const string TimeStampTokenOid = "1.2.840.113549.1.9.16.2.14";

    /// <summary>Checks every timestamp on a signer.</summary>
    /// <param name="signerInfo">The signer.</param>
    /// <param name="policy">The chain policy for the authority's certificate.</param>
    /// <returns>The result.</returns>
    internal static TimestampCheck Verify(SignerInfo signerInfo, X509ChainPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(signerInfo);

        // No real timestamp is at the end of time, so MaxValue means none was found.
        var earliest = DateTimeOffset.MaxValue;
        foreach (var attribute in signerInfo.UnsignedAttributes)
        {
            if (attribute.Oid.Value != TimeStampTokenOid)
            {
                continue;
            }

            foreach (var value in attribute.Values)
            {
                if (CheckToken(value.RawData, signerInfo, policy) is not { } time)
                {
                    return new(TimestampState.Invalid, null);
                }

                if (time < earliest)
                {
                    earliest = time;
                }
            }
        }

        return earliest == DateTimeOffset.MaxValue ? new(TimestampState.Absent, null) : new(TimestampState.Valid, earliest);
    }

    /// <summary>Checks one timestamp token.</summary>
    /// <param name="encodedToken">The DER encoded token.</param>
    /// <param name="signerInfo">The signer the token should timestamp.</param>
    /// <param name="policy">The chain policy for the authority's certificate.</param>
    /// <returns>The stamped time, or <see langword="null"/> when the token does not count.</returns>
    internal static DateTimeOffset? CheckToken(byte[] encodedToken, SignerInfo signerInfo, X509ChainPolicy policy)
    {
        // An attribute value is always one complete DER value, so there are never trailing bytes to check for.
        if (!Rfc3161TimestampToken.TryDecode(encodedToken, out var token, out _))
        {
            return null;
        }

        if (!token.VerifySignatureForSignerInfo(signerInfo, out var authorityCertificate))
        {
            return null;
        }

        using (authorityCertificate)
        {
            var time = token.TokenInfo.Timestamp;
            var verdict = ChainValidator.Validate(authorityCertificate, token.AsSignedCms().Certificates, CertificateFacts.TimeStampingOid, time, policy);
            return verdict == ChainVerdict.Valid ? time : null;
        }
    }
}
