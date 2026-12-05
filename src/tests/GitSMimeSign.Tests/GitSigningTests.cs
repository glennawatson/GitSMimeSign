// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Configuration;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests;

/// <summary>
/// Runs real git against the built tool, configured the way the README says, to prove the command line, status lines
/// and signature format are what git expects. Each run gets its own home folder, so the tool reads a private
/// certificate store and config file.
/// </summary>
public class GitSigningTests
{
    /// <summary>The git command that sets an option.</summary>
    private const string Config = "config";

    /// <summary>The folder of the current user's personal certificate store.</summary>
    private const string PersonalStore = "my";

    /// <summary>The folder of the current user's trusted root store.</summary>
    private const string RootStore = "root";

    /// <summary>The longest a git command may take.</summary>
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromMinutes(2);

    /// <summary>Git signs a commit through the tool, and verifies it as a good, fully trusted signature.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Git_CommitSignedByTool_VerifiesAsGood(CancellationToken cancellationToken)
    {
        // .NET keeps the current user's certificate stores under the home folder only on Linux.
        Skip.When(!OperatingSystem.IsLinux(), "A private certificate store can only be set up through the home folder on Linux.");

        var home = Directory.CreateTempSubdirectory("gitsmimesign-home-");
        try
        {
            using var pki = TestPki.Create();
            using var signer = pki.Issue(new() { Subject = "CN=Test Signer" });
            using var rootCertificate = X509CertificateLoader.LoadCertificate(pki.Root.RawData);
            WriteStoreCertificate(home.FullName, PersonalStore, signer);
            WriteStoreCertificate(home.FullName, RootStore, rootCertificate);
            await File.WriteAllTextAsync(Path.Combine(home.FullName, TimestampAuthorityResolver.ConfigFileName), "[Certificate]\nTimeAuthorityUrl = none\n", cancellationToken);

            var repository = Directory.CreateDirectory(Path.Combine(home.FullName, "repository")).FullName;
            await GitAsync(home.FullName, repository, cancellationToken, "init", "-q");
            await GitAsync(home.FullName, repository, cancellationToken, Config, "user.name", "Test Signer");
            await GitAsync(home.FullName, repository, cancellationToken, Config, "user.email", "signer@example.com");
            await GitAsync(home.FullName, repository, cancellationToken, Config, "gpg.format", "x509");
            await GitAsync(home.FullName, repository, cancellationToken, Config, "gpg.x509.program", Path.Combine(AppContext.BaseDirectory, "GitSMimeSign"));
            await GitAsync(home.FullName, repository, cancellationToken, Config, "commit.gpgsign", "true");

            var commit = await GitAsync(home.FullName, repository, cancellationToken, "commit", "--allow-empty", "-q", "-m", "A signed commit");
            var verify = await GitAsync(home.FullName, repository, cancellationToken, "verify-commit", "HEAD");
            var status = await GitAsync(home.FullName, repository, cancellationToken, "log", "-1", "--format=%G?|%GK");
            var raw = await GitAsync(home.FullName, repository, cancellationToken, "cat-file", "commit", "HEAD");

            using (Assert.Multiple())
            {
                await Assert.That(commit.ExitCode).IsEqualTo(0).Because(commit.Error);
                await Assert.That(raw.Output).Contains("gpgsig -----BEGIN SIGNED MESSAGE-----");
                await Assert.That(verify.ExitCode).IsEqualTo(0).Because(verify.Error);
                await Assert.That(status.Output.Trim()).IsEqualTo($"G|{signer.Thumbprint}");
            }
        }
        finally
        {
            home.Delete(recursive: true);
        }
    }

    /// <summary>Puts a certificate in a store under a home folder, where .NET on Linux looks for it.</summary>
    /// <param name="home">The home folder.</param>
    /// <param name="storeName">The store's folder name.</param>
    /// <param name="certificate">The certificate.</param>
    private static void WriteStoreCertificate(string home, string storeName, X509Certificate2 certificate)
    {
        var store = Directory.CreateDirectory(Path.Combine(home, ".dotnet", "corefx", "cryptography", "x509stores", storeName));
        File.WriteAllBytes(Path.Combine(store.FullName, $"{certificate.Thumbprint}.pfx"), certificate.Export(X509ContentType.Pkcs12));
    }

    /// <summary>Runs git with a private home folder.</summary>
    /// <param name="home">The home folder.</param>
    /// <param name="workingDirectory">The repository.</param>
    /// <param name="cancellationToken">Stops git.</param>
    /// <param name="arguments">Git's arguments.</param>
    /// <returns>The exit code and output.</returns>
    private static async Task<GitResult> GitAsync(string home, string workingDirectory, CancellationToken cancellationToken, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo("git") { WorkingDirectory = workingDirectory, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        startInfo.Environment["HOME"] = home;
        startInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        startInfo.Environment["GIT_TERMINAL_PROMPT"] = "0";

        // The tool's launcher finds the runtime through DOTNET_ROOT, which the moved home folder would otherwise hide.
        startInfo.Environment["DOTNET_ROOT"] = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(CommandTimeout);
        using var process = Process.Start(startInfo)!;
        var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var error = process.StandardError.ReadToEndAsync(timeout.Token);
        var exitCode = await ProcessExit.WaitAsync(process, timeout.Token);
        return new(exitCode, await output, await error);
    }

    /// <summary>The result of a git command.</summary>
    /// <param name="ExitCode">The exit code.</param>
    /// <param name="Output">Standard output.</param>
    /// <param name="Error">Standard error.</param>
    private sealed record GitResult(int ExitCode, string Output, string Error);
}
