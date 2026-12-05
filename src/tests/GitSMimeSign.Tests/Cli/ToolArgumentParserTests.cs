// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Cli;

namespace GitSMimeSign.Tests.Cli;

/// <summary>Tests for <see cref="ToolArgumentParser"/>.</summary>
public class ToolArgumentParserTests
{
    /// <summary>The status descriptor git passes when signing.</summary>
    private const int GitStatusDescriptor = 2;

    /// <summary>The verify option.</summary>
    private const string Verify = "--verify";

    /// <summary>Git's signing command line, from <c>sign_buffer_gpg</c> in git's <c>gpg-interface.c</c>, is read in full.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_GitSignCommandLine_ReadsDetachedArmoredSign()
    {
        var arguments = ParseValid($"--status-fd={GitStatusDescriptor}", "-bsau", "Jane Doe <jane@example.com>");

        using (Assert.Multiple())
        {
            await Assert.That(arguments.Command).IsEqualTo(ToolCommand.Sign);
            await Assert.That(arguments.Detached).IsTrue();
            await Assert.That(arguments.Armor).IsTrue();
            await Assert.That(arguments.StatusFileDescriptor).IsEqualTo(GitStatusDescriptor);
            await Assert.That(arguments.LocalUser).IsEqualTo("Jane Doe <jane@example.com>");
            await Assert.That(arguments.Files).IsEmpty();
            await Assert.That(arguments.IncludeOption).IsEqualTo(X509IncludeOption.ExcludeRoot);
            await Assert.That(arguments.TimestampAuthority).IsNull();
        }
    }

    /// <summary>Git's verify command line, from <c>verify_gpg_signed_buffer</c>, reads the signature file and standard input.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_GitVerifyCommandLine_ReadsSignatureAndStandardInput()
    {
        var arguments = ParseValid("--status-fd=1", Verify, "/tmp/.git_vtag_tmpABC", "-");

        using (Assert.Multiple())
        {
            await Assert.That(arguments.Command).IsEqualTo(ToolCommand.Verify);
            await Assert.That(arguments.StatusFileDescriptor).IsEqualTo(1);
            await Assert.That(arguments.Files).IsEquivalentTo(["/tmp/.git_vtag_tmpABC", "-"]);
        }
    }

    /// <summary>A value glued to a short option bundle is read as that option's value.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_ValueGluedToBundle_ReadsLocalUser()
    {
        var arguments = ParseValid("-suKEYID");

        await Assert.That(arguments.LocalUser).IsEqualTo("KEYID");
    }

    /// <summary>Long options and gpgsm's older spellings are accepted.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_LongOptionSpellings_AreAccepted()
    {
        var arguments = ParseValid(
            "--detached-sign",
            "--armour",
            "--local-user",
            "KEY",
            "--keyid-format=long",
            "--timestamp-authority",
            "https://tsa.example.com",
            "--include-certs=-1",
            "data.txt");

        using (Assert.Multiple())
        {
            await Assert.That(arguments.Command).IsEqualTo(ToolCommand.Sign);
            await Assert.That(arguments.Detached).IsTrue();
            await Assert.That(arguments.Armor).IsTrue();
            await Assert.That(arguments.TimestampAuthority).IsEqualTo("https://tsa.example.com");
            await Assert.That(arguments.IncludeOption).IsEqualTo(X509IncludeOption.WholeChain);
            await Assert.That(arguments.Files).IsEquivalentTo(["data.txt"]);
        }
    }

    /// <summary>Each <c>--include-certs</c> number maps to the matching include option.</summary>
    /// <param name="value">The number.</param>
    /// <param name="expected">The include option.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("-2", X509IncludeOption.ExcludeRoot)]
    [Arguments("-1", X509IncludeOption.WholeChain)]
    [Arguments("0", X509IncludeOption.None)]
    [Arguments("1", X509IncludeOption.EndCertOnly)]
    public async Task Parse_IncludeCerts_MapsToIncludeOption(string value, X509IncludeOption expected)
    {
        var arguments = ParseValid("-s", "-u", "KEY", "--include-certs", value);

        await Assert.That(arguments.IncludeOption).IsEqualTo(expected);
    }

    /// <summary>The commands that take no operands are read.</summary>
    /// <param name="option">The option.</param>
    /// <param name="expected">The command, as its number because the type is internal.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("--list-keys", (int)ToolCommand.ListKeys)]
    [Arguments("--list-secret-keys", (int)ToolCommand.ListKeys)]
    [Arguments("-K", (int)ToolCommand.ListKeys)]
    [Arguments("--version", (int)ToolCommand.Version)]
    [Arguments("--help", (int)ToolCommand.Help)]
    [Arguments("-h", (int)ToolCommand.Help)]
    public async Task Parse_CommandOption_ChoosesCommand(string option, int expected)
    {
        var arguments = ParseValid(option);

        await Assert.That(arguments.Command).IsEqualTo((ToolCommand)expected);
    }

    /// <summary>Help wins over any other command, even conflicting ones.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_HelpWithOtherCommands_ChoosesHelp()
    {
        var arguments = ParseValid("--sign", "--verify", "--help");

        await Assert.That(arguments.Command).IsEqualTo(ToolCommand.Help);
    }

    /// <summary>Operands after <c>--</c> are files, even when they look like options.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_AfterDoubleDash_TreatsOptionLikeTextAsFiles()
    {
        var arguments = ParseValid(Verify, "--", "-signature.p7s", "--data");

        await Assert.That(arguments.Files).IsEquivalentTo(["-signature.p7s", "--data"]);
    }

    /// <summary>An operand starting with <c>@</c> is a file name, not a response file.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_AtSignOperand_IsAFileName()
    {
        var arguments = ParseValid(Verify, "@signature");

        await Assert.That(arguments.Files).IsEquivalentTo(["@signature"]);
    }

    /// <summary>Command lines that cannot be used are refused with a reason.</summary>
    /// <param name="args">The command line, split on spaces.</param>
    /// <param name="expectedError">Text the error must contain.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("", "Choose one of")]
    [Arguments("--sign --verify", "Only one of")]
    [Arguments("--list-keys --version", "Only one of")]
    [Arguments("--sign", "needs --local-user")]
    [Arguments("-su KEY a b", "at most one file")]
    [Arguments("--verify", "signature file")]
    [Arguments("--verify a b c", "signature file")]
    [Arguments("--bogus", "Unknown option '--bogus'")]
    [Arguments("-s -u KEY -x", "Unknown option '-x'")]
    [Arguments("--verify sig --status-fd=0", "positive number")]
    [Arguments("--verify sig --status-fd=-3", "positive number")]
    [Arguments("--verify sig --include-certs=7", "-2, -1, 0 or 1")]
    [Arguments("--verify sig --status-fd=abc", "abc")]
    [Arguments("--verify sig --local-user", "--local-user")]
    public async Task Parse_InvalidCommandLine_ReturnsError(string args, string expectedError)
    {
        var outcome = ToolArgumentParser.Parse(args.Split(' ', StringSplitOptions.RemoveEmptyEntries));

        using (Assert.Multiple())
        {
            await Assert.That(outcome.Arguments).IsNull();
            await Assert.That(outcome.Error).Contains(expectedError);
        }
    }

    /// <summary>A null argument list is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Parse_NullArguments_Throws() =>
        await Assert.That(static () => ToolArgumentParser.Parse(null!)).Throws<ArgumentNullException>();

    /// <summary>Parses a command line that must be valid.</summary>
    /// <param name="args">The command line.</param>
    /// <returns>The arguments.</returns>
    /// <exception cref="InvalidOperationException">The command line is not valid.</exception>
    private static ToolArguments ParseValid(params string[] args)
    {
        var outcome = ToolArgumentParser.Parse(args);
        return outcome.Arguments ?? throw new InvalidOperationException(outcome.Error);
    }
}
