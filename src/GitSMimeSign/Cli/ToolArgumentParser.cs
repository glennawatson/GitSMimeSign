// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.CommandLine;
using System.CommandLine.Parsing;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Cli;

/// <summary>
/// Reads a gpgsm-style command line with System.CommandLine. Git runs the tool as
/// <c>gitsmimesign --status-fd=2 -bsau KEY</c> to sign and <c>gitsmimesign --status-fd=1 --verify SIGFILE -</c> to
/// verify, so bundled short options, <c>--name=value</c>, a lone <c>-</c> for standard input and <c>--</c> to end the
/// options are all accepted.
/// </summary>
internal static class ToolArgumentParser
{
    /// <summary>The operand that means standard input.</summary>
    internal const string StandardInput = "-";

    /// <summary>The <c>--include-certs</c> value that includes the chain except the root.</summary>
    private const string ExcludeRootCertificates = "-2";

    /// <summary>The <c>--include-certs</c> value that includes the whole chain.</summary>
    private const string WholeChainCertificates = "-1";

    /// <summary>The <c>--include-certs</c> value that includes no certificates.</summary>
    private const string NoCertificates = "0";

    /// <summary>The <c>--include-certs</c> value that includes only the signer's certificate.</summary>
    private const string SignerCertificateOnly = "1";

    /// <summary>The most operands <c>--verify</c> takes: the signature and the signed data.</summary>
    private const int MaximumVerifyOperands = 2;

    /// <summary>The <c>--sign</c> option.</summary>
    private static readonly Option<bool> SignOption = new("--sign", "-s");

    /// <summary>The <c>--detach-sign</c> option, which also signs.</summary>
    private static readonly Option<bool> DetachSignOption = new("--detach-sign", "-b", "--detached-sign");

    /// <summary>The <c>--armor</c> option.</summary>
    private static readonly Option<bool> ArmorOption = new("--armor", "-a", "--armour");

    /// <summary>The <c>--verify</c> option.</summary>
    private static readonly Option<bool> VerifyOption = new("--verify");

    /// <summary>The <c>--list-keys</c> option.</summary>
    private static readonly Option<bool> ListKeysOption = new("--list-keys", "-K", "--list-secret-keys");

    /// <summary>The <c>--help</c> option.</summary>
    private static readonly Option<bool> HelpOption = new("--help", "-h");

    /// <summary>The <c>--version</c> option.</summary>
    private static readonly Option<bool> VersionOption = new("--version");

    /// <summary>The <c>--local-user</c> option.</summary>
    private static readonly Option<string> LocalUserOption = new("--local-user", "-u");

    /// <summary>The <c>--status-fd</c> option.</summary>
    private static readonly Option<int?> StatusFdOption = new("--status-fd");

    /// <summary>The <c>--timestamp-authority</c> option.</summary>
    private static readonly Option<string> TimestampAuthorityOption = new("--timestamp-authority", "-t");

    /// <summary>The <c>--include-certs</c> option.</summary>
    private static readonly Option<string> IncludeCertsOption = new("--include-certs");

    /// <summary>The <c>--keyid-format</c> option, accepted for gpgsm compatibility; IDs are always full fingerprints.</summary>
    private static readonly Option<string> KeyIdFormatOption = new("--keyid-format");

    /// <summary>The file operands.</summary>
    private static readonly Argument<string[]> FilesArgument = new("files") { Arity = ArgumentArity.ZeroOrMore };

    /// <summary>
    /// The parser settings. Response files are off so an operand such as <c>@file</c> stays a file name instead of
    /// pulling more arguments from disk.
    /// </summary>
    private static readonly ParserConfiguration Configuration = new() { ResponseFileTokenReplacer = null };

    /// <summary>The command, without System.CommandLine's own help and version handling.</summary>
    private static readonly Command ToolCommandLine = new("gitsmimesign")
    {
        SignOption,
        DetachSignOption,
        ArmorOption,
        VerifyOption,
        ListKeysOption,
        HelpOption,
        VersionOption,
        LocalUserOption,
        StatusFdOption,
        TimestampAuthorityOption,
        IncludeCertsOption,
        KeyIdFormatOption,
        FilesArgument,
    };

    /// <summary>Parses the command line.</summary>
    /// <param name="args">The arguments.</param>
    /// <returns>The arguments, or the reason they could not be read.</returns>
    internal static ParseOutcome Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);

        var result = ToolCommandLine.Parse(args, Configuration);
        if (result.Errors.Count > 0)
        {
            return new(null, result.Errors[0].Message);
        }

        if (FindUnknownOption(result) is { } unknown)
        {
            return new(null, $"Unknown option '{unknown}'.");
        }

        if (result.GetValue(StatusFdOption) is <= 0)
        {
            return new(null, "The status file descriptor must be a positive number.");
        }

        if (ReadIncludeOption(result.GetValue(IncludeCertsOption)) is not { } includeOption)
        {
            return new(null, "The --include-certs value must be -2, -1, 0 or 1.");
        }

        var arguments = new ToolArguments(
            ChooseCommand(result),
            result.GetValue(LocalUserOption),
            result.GetValue(DetachSignOption),
            result.GetValue(ArmorOption),
            result.GetValue(StatusFdOption),
            result.GetValue(TimestampAuthorityOption),
            includeOption,
            result.GetRequiredValue(FilesArgument));

        return Check(arguments);
    }

    /// <summary>
    /// Finds an operand that looks like an option. System.CommandLine passes unknown options through as operands, so
    /// any operand before <c>--</c> that starts with <c>-</c>, other than a lone <c>-</c>, is an unknown option.
    /// </summary>
    /// <param name="result">The parse result.</param>
    /// <returns>The unknown option, or <see langword="null"/>.</returns>
    private static string? FindUnknownOption(ParseResult result)
    {
        if (result.GetResult(FilesArgument) is not { } files)
        {
            return null;
        }

        foreach (var token in result.Tokens)
        {
            if (token.Type == TokenType.DoubleDash)
            {
                return null;
            }

            if (token.Value.Length > 1 && token.Value[0] == '-' && ContainsToken(files.Tokens, token))
            {
                return token.Value;
            }
        }

        return null;
    }

    /// <summary>Checks whether a token list holds this exact token.</summary>
    /// <param name="tokens">The tokens.</param>
    /// <param name="token">The token.</param>
    /// <returns>Whether the list holds the token itself, not just an equal one.</returns>
    private static bool ContainsToken(IReadOnlyList<Token> tokens, Token token)
    {
        foreach (var candidate in tokens)
        {
            if (ReferenceEquals(candidate, token))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Reads an <c>--include-certs</c> value.</summary>
    /// <param name="value">The value, or <see langword="null"/> when not given.</param>
    /// <returns>The include option, or <see langword="null"/> when the value is not valid.</returns>
    private static X509IncludeOption? ReadIncludeOption(string? value) => value switch
    {
        null or ExcludeRootCertificates => X509IncludeOption.ExcludeRoot,
        WholeChainCertificates => X509IncludeOption.WholeChain,
        NoCertificates => X509IncludeOption.None,
        SignerCertificateOnly => X509IncludeOption.EndCertOnly,
        _ => null,
    };

    /// <summary>Chooses the command. Help wins over everything; more than one other command is a conflict.</summary>
    /// <param name="result">The parse result.</param>
    /// <returns>The command.</returns>
    private static ToolCommand ChooseCommand(ParseResult result)
    {
        if (result.GetValue(HelpOption))
        {
            return ToolCommand.Help;
        }

        var command = ToolCommand.None;
        command = Combine(command, result.GetValue(SignOption) || result.GetValue(DetachSignOption), ToolCommand.Sign);
        command = Combine(command, result.GetValue(VerifyOption), ToolCommand.Verify);
        command = Combine(command, result.GetValue(ListKeysOption), ToolCommand.ListKeys);
        return Combine(command, result.GetValue(VersionOption), ToolCommand.Version);
    }

    /// <summary>Adds a command to the one chosen so far.</summary>
    /// <param name="current">The command chosen so far.</param>
    /// <param name="given">Whether the option for <paramref name="next"/> was given.</param>
    /// <param name="next">The command.</param>
    /// <returns>The chosen command, or <see cref="ToolCommand.Conflict"/>.</returns>
    private static ToolCommand Combine(ToolCommand current, bool given, ToolCommand next)
    {
        if (!given)
        {
            return current;
        }

        return current == ToolCommand.None ? next : ToolCommand.Conflict;
    }

    /// <summary>Checks that the command has the operands and options it needs.</summary>
    /// <param name="arguments">The arguments.</param>
    /// <returns>The arguments, or the reason they are not valid.</returns>
    private static ParseOutcome Check(ToolArguments arguments) =>
        FindProblem(arguments) is { } error ? new(null, error) : new(arguments, null);

    /// <summary>
    /// Finds why the arguments cannot run. Comparisons are used rather than a switch on the command, whose jump
    /// table would add a branch for command values that cannot occur.
    /// </summary>
    /// <param name="arguments">The arguments.</param>
    /// <returns>The reason, or <see langword="null"/> when the arguments can run.</returns>
    private static string? FindProblem(ToolArguments arguments)
    {
        var command = arguments.Command;
        if (command == ToolCommand.None)
        {
            return "Choose one of --sign, --detach-sign, --verify or --list-keys.";
        }

        if (command == ToolCommand.Conflict)
        {
            return "Only one of --sign, --verify, --list-keys or --version can be given.";
        }

        if (command == ToolCommand.Sign)
        {
            return FindSignProblem(arguments);
        }

        return command == ToolCommand.Verify && arguments.Files.Count is 0 or > MaximumVerifyOperands
            ? "Verifying takes a signature file, and the signed data file for a detached signature."
            : null;
    }

    /// <summary>Finds why signing arguments cannot run.</summary>
    /// <param name="arguments">The arguments.</param>
    /// <returns>The reason, or <see langword="null"/> when they can run.</returns>
    private static string? FindSignProblem(ToolArguments arguments)
    {
        if (arguments.LocalUser is null)
        {
            return "Signing needs --local-user with a certificate ID or email address.";
        }

        return arguments.Files.Count > 1 ? "Signing takes at most one file." : null;
    }
}
