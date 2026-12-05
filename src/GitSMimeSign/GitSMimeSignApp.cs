// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Reflection;
using System.Security.Cryptography;

using GitSMimeSign.Cli;
using GitSMimeSign.Commands;
using GitSMimeSign.Output;

namespace GitSMimeSign;

/// <summary>Runs the tool: parses the command line, runs the command, and turns failures into messages and exit codes.</summary>
internal static class GitSMimeSignApp
{
    /// <summary>The exit code for a command line that cannot be read.</summary>
    internal const int UsageExitCode = 2;

    /// <summary>The exit code for a failed command.</summary>
    internal const int FailureExitCode = 1;

    /// <summary>The usage text.</summary>
    internal const string Usage = """
        Usage: gitsmimesign [options] [files]

        Signs and verifies git commits and tags with S/MIME X.509 certificates. Set it up with:
          git config --global gpg.format x509
          git config --global gpg.x509.program gitsmimesign

        Commands:
          -s, --sign                 Sign the file, or standard input.
          -b, --detach-sign          Make a detached signature (implies --sign).
              --verify SIG [DATA]    Verify SIG; DATA (or '-' for standard input) for a detached signature.
          -K, --list-keys            List the certificates that can sign, with their IDs.
          -h, --help                 Show this text.
              --version              Show the version.

        Options:
          -u, --local-user ID        Sign with the certificate whose ID, SHA-256 fingerprint, key ID or email matches.
          -a, --armor                Write the signature as PEM text.
          -t, --timestamp-authority URL
                                     The RFC 3161 timestamp authority, or 'none'. The default comes from
                                     ~/.gitsmimesignconfig, then http://timestamp.digicert.com.
              --include-certs N      -2 the chain without the root (default), -1 the whole chain, 0 none, 1 the signer.
              --status-fd N          Write [GNUPG:] status lines to file descriptor N.
              --keyid-format FORMAT  Accepted for gpgsm compatibility; IDs are always full fingerprints.

        """;

    /// <summary>Gets the tool's version.</summary>
    internal static string Version =>
        typeof(GitSMimeSignApp).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;

    /// <summary>Runs the tool.</summary>
    /// <param name="args">The command line.</param>
    /// <param name="environment">The tool's surroundings.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The exit code: 0 for success, 1 for a failed command, 2 for a bad command line.</returns>
    internal static async Task<int> RunAsync(IReadOnlyList<string> args, ToolEnvironment environment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(environment);

        var parsed = ToolArgumentParser.Parse(args);
        if (parsed.Arguments is not { } arguments)
        {
            await UserMessages.WriteAsync(environment.StandardError, $"{parsed.Error} Run 'gitsmimesign --help' for usage.", cancellationToken).ConfigureAwait(false);
            return UsageExitCode;
        }

        try
        {
            return await RunCommandAsync(arguments, environment, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is ToolException or CryptographicException or IOException or UnauthorizedAccessException or HttpRequestException or TaskCanceledException)
        {
            // Only the message is shown: stack traces add nothing for the user and can leak local paths.
            await UserMessages.WriteAsync(environment.StandardError, ex.Message, cancellationToken).ConfigureAwait(false);
            return FailureExitCode;
        }
    }

    /// <summary>Runs the chosen command.</summary>
    /// <param name="arguments">The parsed command line.</param>
    /// <param name="environment">The tool's surroundings.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <returns>The exit code.</returns>
    private static async Task<int> RunCommandAsync(ToolArguments arguments, ToolEnvironment environment, CancellationToken cancellationToken)
    {
        switch (arguments.Command)
        {
            case ToolCommand.Help:
            {
                return await WriteTextAsync(environment, Usage.ReplaceLineEndings("\n"), cancellationToken).ConfigureAwait(false);
            }

            case ToolCommand.Version:
            {
                return await WriteTextAsync(environment, $"gitsmimesign {Version}\n", cancellationToken).ConfigureAwait(false);
            }

            case ToolCommand.ListKeys:
            {
                return await ListKeysCommand.RunAsync(environment, cancellationToken).ConfigureAwait(false);
            }

            default:
            {
                var status = new StatusWriter(OpenStatus(arguments.StatusFileDescriptor, environment));
                return arguments.Command == ToolCommand.Sign
                    ? await SignCommand.RunAsync(arguments, environment, status, cancellationToken).ConfigureAwait(false)
                    : await VerifyCommand.RunAsync(arguments, environment, status, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Opens the status stream.</summary>
    /// <param name="descriptor">The <c>--status-fd</c> value, or <see langword="null"/> for none.</param>
    /// <param name="environment">Opens descriptors.</param>
    /// <returns>The stream; <see cref="Stream.Null"/> when no descriptor was given.</returns>
    /// <exception cref="ToolException">The descriptor cannot be used on this system.</exception>
    private static Stream OpenStatus(int? descriptor, ToolEnvironment environment) =>
        descriptor is not { } number
            ? Stream.Null
            : environment.OpenStatusStream(number) ?? throw new ToolException($"Status file descriptor {number} cannot be used on this system; use 1 or 2.");

    /// <summary>Writes text to standard output.</summary>
    /// <param name="environment">The tool's surroundings.</param>
    /// <param name="text">The text.</param>
    /// <param name="cancellationToken">Stops the write.</param>
    /// <returns>The exit code, 0.</returns>
    private static async Task<int> WriteTextAsync(ToolEnvironment environment, string text, CancellationToken cancellationToken)
    {
        await environment.StandardOutput.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text), cancellationToken).ConfigureAwait(false);
        await environment.StandardOutput.FlushAsync(cancellationToken).ConfigureAwait(false);
        return 0;
    }
}
