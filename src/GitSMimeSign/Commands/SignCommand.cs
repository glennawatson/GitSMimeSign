// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Cli;
using GitSMimeSign.Configuration;
using GitSMimeSign.Output;
using GitSMimeSign.Signing;

namespace GitSMimeSign.Commands;

/// <summary>Signs data the way <c>gpgsm -bsau KEY</c> does for git.</summary>
internal static class SignCommand
{
    /// <summary>Signs the data and writes the signature to standard output.</summary>
    /// <param name="arguments">The parsed command line.</param>
    /// <param name="environment">The tool's surroundings.</param>
    /// <param name="status">Receives the status lines git reads.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The exit code: 0 when signed.</returns>
    /// <exception cref="ToolException">No certificate matches, or signing fails.</exception>
    internal static async Task<int> RunAsync(ToolArguments arguments, ToolEnvironment environment, StatusWriter status, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(status);

        var authority = await TimestampAuthorityResolver.ResolveAsync(arguments.TimestampAuthority, environment.ConfigPath, cancellationToken).ConfigureAwait(false);
        var now = environment.Time.GetUtcNow();
        var certificates = environment.LoadCertificates();
        try
        {
            var certificate = SigningCertificateSelector.Select(certificates, arguments.LocalUser!, now)
                ?? throw new ToolException($"No certificate that can sign email matches '{arguments.LocalUser}'. Run 'gitsmimesign --list-keys' to see the certificates that can.");

            var content = await InputReader.ReadAllAsync(arguments.Files.Count == 0 ? null : arguments.Files[0], environment, cancellationToken).ConfigureAwait(false);

            // Git looks for "\n[GNUPG:] SIG_CREATED ", so a status line must come before it. gpg writes BEGIN_SIGNING.
            await status.WriteLineAsync("BEGIN_SIGNING", cancellationToken).ConfigureAwait(false);
            if (authority is not null)
            {
                await UserMessages.WriteAsync(environment.StandardError, $"Timestamping with {authority}", cancellationToken).ConfigureAwait(false);
            }

            var request = new SigningRequest(content, certificate, arguments.Detached, arguments.IncludeOption, authority, now);
            var signature = await CmsSigning.SignAsync(request, environment.TimestampClient, environment.ChainPolicy, cancellationToken).ConfigureAwait(false);

            await status.WriteLineAsync(SignatureCreatedLine(arguments.Detached, certificate, now), cancellationToken).ConfigureAwait(false);
            var output = arguments.Armor ? SignatureArmor.Encode(signature) : signature;
            await environment.StandardOutput.WriteAsync(output, cancellationToken).ConfigureAwait(false);
            await environment.StandardOutput.FlushAsync(cancellationToken).ConfigureAwait(false);
            await UserMessages.WriteAsync(environment.StandardError, $"Signed with certificate ID 0x{CertificateFacts.Id(certificate)}", cancellationToken).ConfigureAwait(false);
            return 0;
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>
    /// Builds <c>SIG_CREATED &lt;type&gt; &lt;pk_algo&gt; &lt;hash_algo&gt; &lt;class&gt; &lt;timestamp&gt; &lt;keyfpr&gt;</c>,
    /// where the type is D for detached or S for standard and the class is 00, as gpgsm writes.
    /// </summary>
    /// <param name="detached">Whether the signature is detached.</param>
    /// <param name="certificate">The signing certificate.</param>
    /// <param name="signingTime">The signing time.</param>
    /// <returns>The status line without its prefix.</returns>
    internal static string SignatureCreatedLine(bool detached, X509Certificate2 certificate, DateTimeOffset signingTime)
    {
        var type = detached ? 'D' : 'S';
        var keyCode = SignatureAlgorithms.KeyAlgorithmCode(certificate);
        var digestCode = SignatureAlgorithms.DigestCode(SignatureAlgorithms.DigestOid(SignatureAlgorithms.DigestFor(certificate)).Value);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"SIG_CREATED {type} {keyCode} {digestCode} 00 {signingTime.ToUnixTimeSeconds()} {CertificateFacts.Id(certificate)}");
    }
}
