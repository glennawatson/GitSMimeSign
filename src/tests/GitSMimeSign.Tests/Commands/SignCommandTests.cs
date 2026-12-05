// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.Pkcs;

using GitSMimeSign.Certificates;
using GitSMimeSign.Cli;
using GitSMimeSign.Commands;
using GitSMimeSign.Configuration;
using GitSMimeSign.Output;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Commands;

/// <summary>Tests for <see cref="SignCommand"/>, run the way git runs the tool.</summary>
public class SignCommandTests
{
    /// <summary>The address the default test signer holds.</summary>
    private const string SignerEmail = "signer@example.com";

    /// <summary>The status descriptor git passes when signing.</summary>
    private const string GitStatusOption = "--status-fd=2";

    /// <summary>The option that turns timestamps off.</summary>
    private const string NoTimestamp = "--timestamp-authority=none";

    /// <summary>The contents of a file to sign.</summary>
    private static readonly byte[] SampleData = [1, 2, 3];

    /// <summary>
    /// Git's signing command writes a PEM signature to standard output and <c>SIG_CREATED</c> to the status stream,
    /// timestamped by the default authority.
    /// </summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_GitSignCommandLine_WritesArmoredSignatureAndSigCreated()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        using var harness = CreateHarness(pki, signer);
        var authority = new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now);
        harness.TimestampClient = authority;

        var exitCode = await harness.RunAsync(GitStatusOption, "-bsau", $"Test Signer <{SignerEmail}>");

        var id = CertificateFacts.Id(signer);
        var cms = new SignedCms(new ContentInfo(TestSignatures.CreateCommitText()), detached: true);
        cms.Decode(SignatureArmor.Decode(harness.Output.ToArray()));
        cms.CheckSignature(verifySignatureOnly: true);
        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(harness.OutputText).StartsWith("-----BEGIN SIGNED MESSAGE-----\n");
            await Assert.That(harness.StatusText).IsEqualTo($"[GNUPG:] BEGIN_SIGNING\n[GNUPG:] SIG_CREATED D 19 8 00 {pki.Now.ToUnixTimeSeconds()} {id}\n");
            await Assert.That(authority.LastAuthority).IsEqualTo(new(TimestampAuthorityResolver.DefaultAuthority));
            await Assert.That(harness.Errors.ToString()).Contains($"Signed with certificate ID 0x{id}");
        }
    }

    /// <summary>Without <c>--armor</c> or a timestamp, an attached DER signature is written and marked as a standard signature.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_AttachedWithoutArmor_WritesDer()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { Key = KeyKind.Rsa });
        using var harness = CreateHarness(pki, signer);

        var exitCode = await harness.RunAsync(GitStatusOption, "-s", "-u", CertificateFacts.Id(signer), NoTimestamp);

        var cms = new SignedCms();
        cms.Decode(harness.Output.ToArray());
        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(cms.ContentInfo.Content).IsEquivalentTo(TestSignatures.CreateCommitText());
            await Assert.That(harness.StatusText).Contains("SIG_CREATED S 1 8 00 ");
            await Assert.That(harness.Errors.ToString()).DoesNotContain("Timestamping");
        }
    }

    /// <summary>A file operand is signed instead of standard input.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_FileOperand_SignsFile(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        using var harness = CreateHarness(pki, signer);
        harness.IsInputRedirected = false;
        var path = Path.Combine(Path.GetTempPath(), $"gitsmimesign-{Guid.NewGuid():N}.txt");
        await File.WriteAllBytesAsync(path, SampleData, cancellationToken);
        try
        {
            var exitCode = await harness.RunAsync("-s", "-u", SignerEmail, NoTimestamp, path);

            var cms = new SignedCms();
            cms.Decode(harness.Output.ToArray());
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(cms.ContentInfo.Content).IsEquivalentTo(SampleData);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>When no certificate matches, the user is told how to list the usable ones and nothing is signed.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_NoMatchingCertificate_Fails()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        using var harness = CreateHarness(pki, signer);

        var exitCode = await harness.RunAsync(GitStatusOption, "-bsau", "nobody@example.com");

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(GitSMimeSignApp.FailureExitCode);
            await Assert.That(harness.Errors.ToString()).Contains("--list-keys");
            await Assert.That(harness.Output.Length).IsEqualTo(0);
            await Assert.That(harness.StatusText).IsEmpty();
        }
    }

    /// <summary>Null arguments are refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_NullArguments_Throw()
    {
        using var harness = new ToolHarness();
        var environment = harness.CreateEnvironment();
        var arguments = ToolArgumentParser.Parse(["-su", "KEY"]).Arguments!;
        var status = new StatusWriter(Stream.Null);

        using (Assert.Multiple())
        {
            await Assert.That(() => SignCommand.RunAsync(null!, environment, status, CancellationToken.None)).Throws<ArgumentNullException>();
            await Assert.That(() => SignCommand.RunAsync(arguments, null!, status, CancellationToken.None)).Throws<ArgumentNullException>();
            await Assert.That(() => SignCommand.RunAsync(arguments, environment, null!, CancellationToken.None)).Throws<ArgumentNullException>();
        }
    }

    /// <summary>Creates a harness that signs the test commit text with one certificate at the PKI's time.</summary>
    /// <param name="pki">The PKI.</param>
    /// <param name="signer">The certificate.</param>
    /// <returns>The harness.</returns>
    private static ToolHarness CreateHarness(TestPki pki, System.Security.Cryptography.X509Certificates.X509Certificate2 signer)
    {
        var harness = new ToolHarness { ChainPolicy = pki.CreatePolicy(), Now = pki.Now };
        harness.AddCertificates(signer);
        harness.SetInput(TestSignatures.CreateCommitText());
        return harness;
    }
}
