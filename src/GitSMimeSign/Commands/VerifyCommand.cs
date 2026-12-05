// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;

using GitSMimeSign.Certificates;
using GitSMimeSign.Cli;
using GitSMimeSign.Output;
using GitSMimeSign.Verification;

namespace GitSMimeSign.Commands;

/// <summary>
/// Verifies a signature the way <c>gpgsm --verify SIGFILE -</c> does for git. Git counts a signature as good when the
/// exit code is 0 and a <c>GOODSIG</c> or <c>EXPKEYSIG</c> line follows a line break, so <c>NEWSIG</c> comes first.
/// </summary>
internal static class VerifyCommand
{
    /// <summary>The <c>ERRSIG</c> line for a signature that cannot be read: no key ID, unknown algorithms, error code 4.</summary>
    internal const string ErrorSignatureLine = "ERRSIG 0000000000000000 0 0 00 0 4";

    /// <summary>Verifies the signature.</summary>
    /// <param name="arguments">The parsed command line: the signature file, then the data file for a detached signature.</param>
    /// <param name="environment">The tool's surroundings.</param>
    /// <param name="status">Receives the status lines git reads.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The exit code: 0 when every signer is good, untrusted or expired, as gpg does; 1 otherwise.</returns>
    /// <exception cref="ToolException">Both operands ask for standard input.</exception>
    internal static async Task<int> RunAsync(ToolArguments arguments, ToolEnvironment environment, StatusWriter status, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(status);

        var files = arguments.Files;
        if (files.Count == 2 && files[0] == ToolArgumentParser.StandardInput && files[1] == ToolArgumentParser.StandardInput)
        {
            throw new ToolException("The signature and the data cannot both come from standard input.");
        }

        await status.WriteLineAsync("NEWSIG", cancellationToken).ConfigureAwait(false);
        var signature = SignatureArmor.Decode(await InputReader.ReadAllAsync(files[0], environment, cancellationToken).ConfigureAwait(false));
        var content = files.Count == 2 ? await InputReader.ReadAllAsync(files[1], environment, cancellationToken).ConfigureAwait(false) : null;

        var outcome = CmsVerification.Verify(signature, content, environment.ChainPolicy, environment.Time.GetUtcNow());
        if (outcome.Error is not null)
        {
            await status.WriteLineAsync(ErrorSignatureLine, cancellationToken).ConfigureAwait(false);
            await UserMessages.WriteAsync(environment.StandardError, outcome.Error, cancellationToken).ConfigureAwait(false);
            return 1;
        }

        var exitCode = 0;
        foreach (var verdict in outcome.Signers)
        {
            await ReportAsync(verdict, environment.StandardError, status, cancellationToken).ConfigureAwait(false);
            exitCode = verdict.Status is SignerStatus.Bad or SignerStatus.Revoked ? 1 : exitCode;
        }

        return exitCode;
    }

    /// <summary>Writes the status lines and user messages for one signer.</summary>
    /// <param name="verdict">The signer's verdict.</param>
    /// <param name="messages">Receives the user messages.</param>
    /// <param name="status">Receives the status lines.</param>
    /// <param name="cancellationToken">Stops the writes.</param>
    /// <returns>A task that completes when everything is written.</returns>
    private static async Task ReportAsync(SignerVerdict verdict, TextWriter messages, StatusWriter status, CancellationToken cancellationToken)
    {
        var certificate = verdict.Certificate;
        var id = CertificateFacts.Id(certificate);
        var subject = StatusText.Escape(certificate.Subject);

        await status.WriteLineAsync($"{SignatureKeyword(verdict.Status)} {id} {subject}", cancellationToken).ConfigureAwait(false);
        if (verdict.Status != SignerStatus.Bad)
        {
            await status.WriteLineAsync(ValidSignatureLine(verdict), cancellationToken).ConfigureAwait(false);
            await status.WriteLineAsync(verdict.Status == SignerStatus.Good ? "TRUST_FULLY 0 shell" : "TRUST_UNDEFINED", cancellationToken).ConfigureAwait(false);
        }

        if (verdict.SigningTime is { } signingTime)
        {
            await UserMessages.WriteAsync(messages, string.Create(CultureInfo.InvariantCulture, $"Signature made {signingTime:O}"), cancellationToken).ConfigureAwait(false);
        }

        if (verdict.TimestampTime is { } timestampTime)
        {
            await UserMessages.WriteAsync(messages, string.Create(CultureInfo.InvariantCulture, $"Timestamped by a trusted authority at {timestampTime:O}"), cancellationToken).ConfigureAwait(false);
        }

        await UserMessages.WriteAsync(messages, $"Certificate ID 0x{id}, issued by '{certificate.Issuer}'", cancellationToken).ConfigureAwait(false);
        var summary = verdict.Status == SignerStatus.Good
            ? $"Good signature from '{certificate.Subject}'"
            : $"{verdict.Status} signature from '{certificate.Subject}': {verdict.Reason}";
        await UserMessages.WriteAsync(messages, summary, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Gets the gpg status keyword for a verdict.</summary>
    /// <param name="status">The verdict.</param>
    /// <returns>The keyword.</returns>
    private static string SignatureKeyword(SignerStatus status) => status switch
    {
        SignerStatus.Bad => "BADSIG",
        SignerStatus.Expired => "EXPKEYSIG",
        SignerStatus.Revoked => "REVKEYSIG",
        _ => "GOODSIG",
    };

    /// <summary>
    /// Builds the <c>VALIDSIG</c> line: fingerprint, date, timestamp, expiry, version, reserved, key algorithm,
    /// digest algorithm, class and primary fingerprint. Git reads the first and tenth fields.
    /// </summary>
    /// <param name="verdict">The signer's verdict.</param>
    /// <returns>The status line without its prefix.</returns>
    private static string ValidSignatureLine(SignerVerdict verdict)
    {
        var certificate = verdict.Certificate;
        var id = CertificateFacts.Id(certificate);
        var time = verdict.TimestampTime ?? verdict.SigningTime ?? DateTimeOffset.UnixEpoch;
        var keyCode = SignatureAlgorithms.KeyAlgorithmCode(certificate);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"VALIDSIG {id} {time:yyyy-MM-dd} {time.ToUnixTimeSeconds()} 0 0 0 {keyCode} {verdict.DigestCode} 00 {id}");
    }
}
