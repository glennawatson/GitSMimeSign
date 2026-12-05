// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Certificates;

/// <summary>Reads the facts about a certificate that decide whether it can sign email and how it is named.</summary>
internal static class CertificateFacts
{
    /// <summary>The extended key usage for email protection (S/MIME).</summary>
    internal const string EmailProtectionOid = "1.3.6.1.5.5.7.3.4";

    /// <summary>The extended key usage for RFC 3161 timestamping.</summary>
    internal const string TimeStampingOid = "1.3.6.1.5.5.7.3.8";

    /// <summary>The subject alternative name extension.</summary>
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    /// <summary>The <c>emailAddress</c> attribute of a subject name, written <c>E=</c>.</summary>
    private const string SubjectEmailOid = "1.2.840.113549.1.9.1";

    /// <summary>Gets the SHA-1 fingerprint that git, gpgsm and <c>--list-keys</c> use as the certificate ID.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The fingerprint as upper case hex.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static string Id(X509Certificate2 certificate) => certificate.Thumbprint;

    /// <summary>Gets the SHA-256 fingerprint, which can also select a certificate.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The fingerprint as upper case hex.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static string Sha256Fingerprint(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);

    /// <summary>Gets every email address the certificate names, from its alternative names and then its subject.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The distinct addresses, in the order found.</returns>
    internal static List<string> EmailAddresses(X509Certificate2 certificate)
    {
        List<string> addresses = [];
        if (certificate.Extensions[SubjectAlternativeNameOid] is { } alternativeNames)
        {
            addresses.AddRange(SubjectAlternativeNames.ReadEmailAddresses(alternativeNames.RawData));
        }

        // GetNameInfo(EmailName) prefers the alternative names, so the subject's E= parts are read directly.
        foreach (var name in certificate.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (name.HasMultipleElements || name.GetSingleElementType().Value != SubjectEmailOid)
            {
                continue;
            }

            var subjectEmail = name.GetSingleElementValue();
            if (!string.IsNullOrEmpty(subjectEmail) && !ContainsIgnoringCase(addresses, subjectEmail))
            {
                addresses.Add(subjectEmail);
            }
        }

        return addresses;
    }

    /// <summary>Checks whether a list holds an address, ignoring case.</summary>
    /// <param name="addresses">The addresses.</param>
    /// <param name="address">The address to find.</param>
    /// <returns>Whether the list holds the address.</returns>
    internal static bool ContainsIgnoringCase(List<string> addresses, string address)
    {
        foreach (var candidate in addresses)
        {
            if (candidate.Equals(address, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Checks that the certificate's extended key usage includes email protection.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>Whether the certificate may protect email.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool AllowsEmailProtection(X509Certificate2 certificate) => HasExtendedKeyUsage(certificate, EmailProtectionOid);

    /// <summary>Checks that the certificate's extended key usage includes a purpose.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="usageOid">The purpose.</param>
    /// <returns>Whether the certificate has the purpose.</returns>
    internal static bool HasExtendedKeyUsage(X509Certificate2 certificate, string usageOid)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension is not X509EnhancedKeyUsageExtension usages)
            {
                continue;
            }

            foreach (var usage in usages.EnhancedKeyUsages)
            {
                if (usage.Value == usageOid)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Checks that the key usage, when present, allows digital signatures.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>Whether the key may sign.</returns>
    internal static bool AllowsDigitalSignature(X509Certificate2 certificate)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509KeyUsageExtension usage)
            {
                return (usage.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation)) != 0;
            }
        }

        return true;
    }

    /// <summary>Checks that a time falls within the certificate's validity period.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="now">The time.</param>
    /// <returns>Whether the certificate is valid at that time.</returns>
    internal static bool IsCurrent(X509Certificate2 certificate, DateTimeOffset now) =>
        now >= certificate.NotBefore.ToUniversalTime() && now <= certificate.NotAfter.ToUniversalTime();
}
