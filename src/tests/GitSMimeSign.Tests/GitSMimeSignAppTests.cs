// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;

using GitSMimeSign.Commands;
using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests;

/// <summary>Tests for <see cref="GitSMimeSignApp"/>.</summary>
public class GitSMimeSignAppTests
{
    /// <summary>The address the default test signer holds.</summary>
    private const string SignerEmail = "signer@example.com";

    /// <summary>The sign option.</summary>
    private const string Sign = "-s";

    /// <summary>The local user option.</summary>
    private const string LocalUser = "-u";

    /// <summary>A command line that cannot be read gives exit code 2 and points to the help.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_BadCommandLine_ReturnsUsageExitCode()
    {
        using var harness = new ToolHarness();

        var exitCode = await harness.RunAsync("--bogus");

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(GitSMimeSignApp.UsageExitCode);
            await Assert.That(harness.Errors.ToString()).StartsWith($"{UserMessages.Prefix}Unknown option '--bogus'.");
            await Assert.That(harness.Errors.ToString()).Contains("--help");
        }
    }

    /// <summary>Help prints the usage, including the git setup, with Unix line endings.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_Help_PrintsUsage()
    {
        using var harness = new ToolHarness();

        var exitCode = await harness.RunAsync("--help");

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(harness.OutputText).Contains("git config --global gpg.x509.program gitsmimesign");
            await Assert.That(harness.OutputText).DoesNotContain("\r");
        }
    }

    /// <summary>The version is printed.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_Version_PrintsVersion()
    {
        using var harness = new ToolHarness();

        var exitCode = await harness.RunAsync("--version");

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(harness.OutputText).IsEqualTo($"gitsmimesign {GitSMimeSignApp.Version}\n");
        }
    }

    /// <summary>A status descriptor this system cannot open fails the command before anything is signed.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_UnusableStatusDescriptor_Fails()
    {
        using var harness = new ToolHarness();

        var exitCode = await harness.RunAsync("--status-fd=7", "--verify", "signature");

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(GitSMimeSignApp.FailureExitCode);
            await Assert.That(harness.Errors.ToString()).Contains("Status file descriptor 7 cannot be used");
        }
    }

    /// <summary>Expected failures become a one-line message and exit code 1, never a stack trace.</summary>
    /// <param name="kind">The kind of failure the timestamp client throws.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("tool")]
    [Arguments("crypto")]
    [Arguments("io")]
    [Arguments("access")]
    [Arguments("http")]
    [Arguments("timeout")]
    public async Task RunAsync_ExpectedFailure_PrintsMessageOnly(string kind)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        using var harness = CreateSigningHarness(pki, signer, new ThrowingTimestampClient(kind));

        var exitCode = await harness.RunAsync(Sign, LocalUser, SignerEmail);

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(GitSMimeSignApp.FailureExitCode);
            await Assert.That(harness.Errors.ToString()).Contains($"{UserMessages.Prefix}{kind} failure\n");
            await Assert.That(harness.Errors.ToString()).DoesNotContain(" at ");
        }
    }

    /// <summary>An unexpected failure is a bug and is not hidden.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_UnexpectedFailure_Propagates()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        using var harness = CreateSigningHarness(pki, signer, new ThrowingTimestampClient("bug"));

        await Assert.That(() => harness.RunAsync(Sign, LocalUser, SignerEmail)).Throws<InvalidOperationException>();
    }

    /// <summary>Without <c>--status-fd</c>, signing still works and writes no status lines anywhere.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_NoStatusDescriptor_SignsWithoutStatus()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        using var harness = CreateSigningHarness(pki, signer, new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now));

        var exitCode = await harness.RunAsync(Sign, "-a", LocalUser, SignerEmail);

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(harness.Status.Length).IsEqualTo(0);
            await Assert.That(harness.OutputText).DoesNotContain("[GNUPG:]");
        }
    }

    /// <summary>A null environment is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_NullEnvironment_Throws() =>
        await Assert.That(static () => GitSMimeSignApp.RunAsync([], null!, CancellationToken.None)).Throws<ArgumentNullException>();

    /// <summary>Creates a harness that signs the test commit text.</summary>
    /// <param name="pki">The PKI.</param>
    /// <param name="signer">The signing certificate.</param>
    /// <param name="client">The timestamp client.</param>
    /// <returns>The harness.</returns>
    private static ToolHarness CreateSigningHarness(TestPki pki, System.Security.Cryptography.X509Certificates.X509Certificate2 signer, ITimestampClient client)
    {
        var harness = new ToolHarness { ChainPolicy = pki.CreatePolicy(), Now = pki.Now, TimestampClient = client };
        harness.AddCertificates(signer);
        harness.SetInput(TestSignatures.CreateCommitText());
        return harness;
    }

    /// <summary>A timestamp client that fails with a chosen kind of exception.</summary>
    /// <param name="kind">The kind of exception.</param>
    private sealed class ThrowingTimestampClient(string kind) : ITimestampClient
    {
        /// <inheritdoc/>
        public Task<byte[]> RequestAsync(Uri authority, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            var message = $"{kind} failure";
            Exception exception = kind switch
            {
                "tool" => new ToolException(message),
                "crypto" => new CryptographicException(message),
                "io" => new IOException(message),
                "access" => new UnauthorizedAccessException(message),
                "http" => new HttpRequestException(message),
                "timeout" => new TaskCanceledException(message),
                _ => new InvalidOperationException(message),
            };

            return Task.FromException<byte[]>(exception);
        }
    }
}
