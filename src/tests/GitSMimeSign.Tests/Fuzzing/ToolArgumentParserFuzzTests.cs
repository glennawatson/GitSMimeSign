// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

using GitSMimeSign.Cli;

namespace GitSMimeSign.Tests.Fuzzing;

/// <summary>Fuzz tests for <see cref="ToolArgumentParser"/>: any command line gives arguments or an error, never an exception.</summary>
public class ToolArgumentParserFuzzTests
{
    /// <summary>The number of command lines tried.</summary>
    private const int Iterations = 2000;

    /// <summary>The most arguments in one command line.</summary>
    private const int MaximumArguments = 8;

    /// <summary>The longest random argument.</summary>
    private const int MaximumArgumentLength = 12;

    /// <summary>Real options, values and separators, so the parser's paths are reached.</summary>
    private static readonly string[] KnownArguments =
    [
        "-s", "-b", "-a", "-u", "-t", "-K", "-h", "-bsau", "-suKEY", "--sign", "--detach-sign", "--verify", "--armor",
        "--local-user", "--status-fd", "--status-fd=2", "--status-fd=0", "--status-fd=x", "--include-certs",
        "--include-certs=-2", "--include-certs=9", "--keyid-format=long", "--timestamp-authority", "--list-keys",
        "--version", "--help", "--", "-", "@file", "KEY", "-2", "1", string.Empty,
    ];

    /// <summary>Known arguments mixed with random text.</summary>
    private static readonly Gen<string> Argument = Gen.Frequency(
        (3, Gen.OneOf(KnownArguments)),
        (1, Gen.String[Gen.Char[' ', '~'], 0, MaximumArgumentLength]));

    /// <summary>Every command line gives exactly one of arguments or an error, and accepted arguments can run.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_AnyCommandLine_ReturnsArgumentsOrError() =>
        await Assert.That(static () => Argument.Array[0, MaximumArguments].Sample(
            static args =>
            {
                var outcome = ToolArgumentParser.Parse(args);
                return outcome.Arguments is null
                    ? outcome.Error is { Length: > 0 }
                    : outcome.Error is null && outcome.Arguments.Command is not ToolCommand.None and not ToolCommand.Conflict;
            },
            iter: Iterations,
            threads: 1)).ThrowsNothing();
}
