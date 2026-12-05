// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using GitSMimeSign.Certificates;

namespace GitSMimeSign.Commands;

/// <summary>Lists the certificates that can sign email, with the IDs to put in <c>user.signingkey</c>.</summary>
internal static class ListKeysCommand
{
    /// <summary>Writes the listing to standard output.</summary>
    /// <param name="environment">The tool's surroundings.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The exit code, always 0.</returns>
    internal static async Task<int> RunAsync(ToolEnvironment environment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(environment);

        var now = environment.Time.GetUtcNow();
        var certificates = environment.LoadCertificates();
        var listing = new StringBuilder();
        foreach (var certificate in certificates)
        {
            using (certificate)
            {
                if (!SigningCertificateSelector.CanSign(certificate, now))
                {
                    continue;
                }

                // A blank line separates certificates.
                _ = listing.Append(listing.Length > 0 ? "\n" : string.Empty).Append(Describe(certificate));
            }
        }

        if (listing.Length == 0)
        {
            await UserMessages.WriteAsync(environment.StandardError, "No certificate with a private key can sign email right now.", cancellationToken).ConfigureAwait(false);
            return 0;
        }

        await environment.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(listing.ToString()), cancellationToken).ConfigureAwait(false);
        await environment.StandardOutput.FlushAsync(cancellationToken).ConfigureAwait(false);
        return 0;
    }

    /// <summary>Describes a certificate.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The description, one field per line.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static string Describe(X509Certificate2 certificate) =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"""
            ID: {CertificateFacts.Id(certificate)}
            SHA-256: {CertificateFacts.Sha256Fingerprint(certificate)}
            S/N: {certificate.SerialNumber}
            Algorithm: {certificate.SignatureAlgorithm.FriendlyName}
            Validity: {certificate.NotBefore.ToUniversalTime():O} - {certificate.NotAfter.ToUniversalTime():O}
            Issuer: {certificate.Issuer}
            Subject: {certificate.Subject}
            Emails: {string.Join(", ", CertificateFacts.EmailAddresses(certificate))}

            """).ReplaceLineEndings("\n");
}
