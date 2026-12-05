// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net.Mail;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Certificates;

/// <summary>
/// Chooses the certificate to sign with. Git passes <c>user.signingkey</c>, or the committer as
/// <c>Name &lt;email&gt;</c> when no key is set, so the value can be a fingerprint, a gpg-style key ID or an email.
/// </summary>
internal static class SigningCertificateSelector
{
    /// <summary>The length of a gpg long key ID: the last 16 hex digits of the fingerprint.</summary>
    private const int LongKeyIdLength = 16;

    /// <summary>The length of a gpg short key ID: the last 8 hex digits of the fingerprint.</summary>
    private const int ShortKeyIdLength = 8;

    /// <summary>The prefix gpg allows before a key ID.</summary>
    private const string HexPrefix = "0x";

    /// <summary>Chooses the matching certificate that can sign now and stays valid longest.</summary>
    /// <param name="certificates">The candidate certificates.</param>
    /// <param name="localUser">The certificate ID, key ID, email address or <c>Name &lt;email&gt;</c>.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The certificate, or <see langword="null"/> when none matches.</returns>
    internal static X509Certificate2? Select(IEnumerable<X509Certificate2> certificates, string localUser, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        ArgumentNullException.ThrowIfNull(localUser);

        var email = MailAddress.TryCreate(localUser.Trim(), out var address) ? address.Address : null;
        var id = NormaliseId(localUser);
        X509Certificate2? best = null;
        foreach (var certificate in certificates)
        {
            var matches = email is null ? MatchesId(certificate, id) : MatchesEmail(certificate, email);
            if (matches && CanSign(certificate, now) && (best is null || certificate.NotAfter > best.NotAfter))
            {
                best = certificate;
            }
        }

        return best;
    }

    /// <summary>Checks that a certificate can make an S/MIME signature now.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="now">The current time.</param>
    /// <returns>Whether it can sign.</returns>
    internal static bool CanSign(X509Certificate2 certificate, DateTimeOffset now) =>
        certificate.HasPrivateKey
        && CertificateFacts.AllowsEmailProtection(certificate)
        && CertificateFacts.AllowsDigitalSignature(certificate)
        && CertificateFacts.IsCurrent(certificate, now);

    /// <summary>Removes an optional <c>0x</c> prefix and surrounding space from an ID.</summary>
    /// <param name="value">The ID.</param>
    /// <returns>The bare ID.</returns>
    private static string NormaliseId(string value)
    {
        var trimmed = value.Trim();
        return trimmed.StartsWith(HexPrefix, StringComparison.OrdinalIgnoreCase) ? trimmed[HexPrefix.Length..] : trimmed;
    }

    /// <summary>Checks a certificate against a full fingerprint or a gpg long or short key ID.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="id">The bare ID.</param>
    /// <returns>Whether the certificate matches.</returns>
    private static bool MatchesId(X509Certificate2 certificate, string id)
    {
        var fingerprint = CertificateFacts.Id(certificate);
        return fingerprint.Equals(id, StringComparison.OrdinalIgnoreCase)
            || CertificateFacts.Sha256Fingerprint(certificate).Equals(id, StringComparison.OrdinalIgnoreCase)
            || (id.Length is LongKeyIdLength or ShortKeyIdLength && fingerprint.EndsWith(id, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Checks a certificate against an email address.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="email">The address.</param>
    /// <returns>Whether the certificate names the address.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool MatchesEmail(X509Certificate2 certificate, string email) =>
        CertificateFacts.ContainsIgnoringCase(CertificateFacts.EmailAddresses(certificate), email);
}
