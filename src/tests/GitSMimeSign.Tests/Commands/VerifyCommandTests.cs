// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Certificates;
using GitSMimeSign.Cli;
using GitSMimeSign.Commands;
using GitSMimeSign.Output;
using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Commands;

/// <summary>
/// Tests for <see cref="VerifyCommand"/>, run the way git runs the tool. Git counts a signature as good when the exit
/// code is 0 and the status output holds <c>\n[GNUPG:] GOODSIG </c> or <c>\n[GNUPG:] EXPKEYSIG </c>.
/// </summary>
public class VerifyCommandTests
{
    /// <summary>The status descriptor git passes when verifying.</summary>
    private const string GitStatusOption = "--status-fd=1";

    /// <summary>The verify option.</summary>
    private const string Verify = "--verify";

    /// <summary>The operand for standard input.</summary>
    private const string StandardInput = "-";

    /// <summary>The marker git looks for in a good signature.</summary>
    private const string GitGoodMarker = "\n[GNUPG:] GOODSIG ";

    /// <summary>How long the short-lived test signer is valid.</summary>
    private static readonly TimeSpan ShortValidity = TimeSpan.FromDays(1);

    /// <summary>A time after the short-lived signer expires.</summary>
    private static readonly TimeSpan AfterExpiry = TimeSpan.FromDays(30);

    /// <summary>A good signature gives the status lines git needs: NEWSIG, GOODSIG, VALIDSIG and TRUST_FULLY.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_GoodSignature_WritesGitStatusLines(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = SignatureArmor.Encode(await TestSignatures.SignAsync(signer, pki.Now));

        var (exitCode, harness) = await VerifyAsync(pki, signature, pki.Now, cancellationToken);

        using (harness)
        {
            var id = CertificateFacts.Id(signer);
            var date = pki.Now.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(harness.OutputText).IsEqualTo(
                    $"[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG {id} CN=Test Signer\n[GNUPG:] VALIDSIG {id} {date} {pki.Now.ToUnixTimeSeconds()} 0 0 0 19 8 00 {id}\n[GNUPG:] TRUST_FULLY 0 shell\n");
                await Assert.That(harness.Errors.ToString()).Contains("Good signature from 'CN=Test Signer'");
                await Assert.That(harness.Errors.ToString()).Contains("Signature made ");
            }
        }
    }

    /// <summary>A signature whose data changed is BADSIG with exit code 1 and no VALIDSIG.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_BadSignature_WritesBadSig(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var (exitCode, harness) = await VerifyAsync(pki, signature, pki.Now, cancellationToken, "changed data"u8.ToArray());

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(1);
                await Assert.That(harness.OutputText).Contains($"\n[GNUPG:] BADSIG {CertificateFacts.Id(signer)} ");
                await Assert.That(harness.OutputText).DoesNotContain("VALIDSIG");
                await Assert.That(harness.Errors.ToString()).Contains("Bad signature from");
            }
        }
    }

    /// <summary>An expired certificate is EXPKEYSIG with undefined trust; git still accepts the signature.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_ExpiredCertificate_WritesExpKeySig(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new() { NotAfter = ShortValidity });
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var (exitCode, harness) = await VerifyAsync(pki, signature, pki.Now + AfterExpiry, cancellationToken);

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(harness.OutputText).Contains("\n[GNUPG:] EXPKEYSIG ");
                await Assert.That(harness.OutputText).EndsWith("[GNUPG:] TRUST_UNDEFINED\n");
            }
        }
    }

    /// <summary>A certificate from an untrusted root is GOODSIG with undefined trust, so git's minimum trust level decides.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_UntrustedCertificate_WritesGoodSigWithUndefinedTrust(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var otherPki = TestPki.Create();
        using var signer = otherPki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var (exitCode, harness) = await VerifyAsync(pki, signature, pki.Now, cancellationToken);

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(harness.OutputText).Contains(GitGoodMarker);
                await Assert.That(harness.OutputText).EndsWith("[GNUPG:] TRUST_UNDEFINED\n");
                await Assert.That(harness.Errors.ToString()).Contains("Untrusted signature from");
            }
        }
    }

    /// <summary>A revoked certificate is REVKEYSIG with exit code 1.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_RevokedCertificate_WritesRevKeySig(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        await using var server = new RevocationListServer();
        using var signer = pki.Issue(new() { RevocationListUrl = server.Url });
        server.Serve(pki.BuildRevocationList(signer));
        var signature = await TestSignatures.SignAsync(signer, pki.Now);

        var (exitCode, harness) = await VerifyAsync(pki, signature, pki.Now, cancellationToken);

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(1);
                await Assert.That(harness.OutputText).Contains("\n[GNUPG:] REVKEYSIG ");
            }
        }
    }

    /// <summary>A timestamped signature reports the authority's time, and VALIDSIG carries it.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_TimestampedSignature_ReportsTimestamp(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var stampTime = pki.Now.AddMinutes(1);
        var signature = await TestSignatures.SignWithUnsignedAttributesAsync(
            signer,
            pki.Now,
            info => info.AddUnsignedAttribute(new(TimestampVerifier.TimeStampTokenOid, FakeTimestampAuthority.CreateTokenFor(pki.TimestampAuthority, stampTime, info))));

        var (exitCode, harness) = await VerifyAsync(pki, signature, pki.Now, cancellationToken);

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(harness.OutputText).Contains($" {stampTime.ToUnixTimeSeconds()} 0 0 0 ");
                await Assert.That(harness.Errors.ToString()).Contains("Timestamped by a trusted authority");
            }
        }
    }

    /// <summary>A signer without a signing time still gets a well-formed VALIDSIG line.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_NoSigningTime_WritesEpochValidSig(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());

        var (exitCode, harness) = await VerifyAsync(pki, TestSignatures.SignWithoutSigningTime(signer), pki.Now, cancellationToken);

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(harness.OutputText).Contains(" 1970-01-01 0 0 0 0 ");
                await Assert.That(harness.Errors.ToString()).DoesNotContain("Signature made");
            }
        }
    }

    /// <summary>An attached signature is verified from the signature file alone.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_AttachedSignature_VerifiesWithoutData(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var path = await WriteTempAsync(await TestSignatures.SignAsync(signer, pki.Now, detached: false), cancellationToken);
        using var harness = new ToolHarness { ChainPolicy = pki.CreatePolicy(), Now = pki.Now };
        try
        {
            var exitCode = await harness.RunAsync(GitStatusOption, Verify, path);

            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(0);
                await Assert.That(harness.OutputText).Contains(GitGoodMarker);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>A file that is not a signature gives ERRSIG and exit code 1.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_NotASignature_WritesErrSig(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();

        var (exitCode, harness) = await VerifyAsync(pki, "garbage"u8.ToArray(), pki.Now, cancellationToken);

        using (harness)
        {
            using (Assert.Multiple())
            {
                await Assert.That(exitCode).IsEqualTo(1);
                await Assert.That(harness.OutputText).IsEqualTo($"[GNUPG:] NEWSIG\n[GNUPG:] {VerifyCommand.ErrorSignatureLine}\n");
                await Assert.That(harness.Errors.ToString()).Contains("not a valid CMS signature");
            }
        }
    }

    /// <summary>The signature and the data cannot both come from standard input.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_BothFromStandardInput_Fails()
    {
        using var harness = new ToolHarness();

        var exitCode = await harness.RunAsync(Verify, StandardInput, StandardInput);

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(1);
            await Assert.That(harness.Errors.ToString()).Contains("cannot both come from standard input");
        }
    }

    /// <summary>Null arguments are refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_NullArguments_Throw()
    {
        using var harness = new ToolHarness();
        var environment = harness.CreateEnvironment();
        var arguments = ToolArgumentParser.Parse([Verify, "sig"]).Arguments!;
        var status = new StatusWriter(Stream.Null);

        using (Assert.Multiple())
        {
            await Assert.That(() => VerifyCommand.RunAsync(null!, environment, status, CancellationToken.None)).Throws<ArgumentNullException>();
            await Assert.That(() => VerifyCommand.RunAsync(arguments, null!, status, CancellationToken.None)).Throws<ArgumentNullException>();
            await Assert.That(() => VerifyCommand.RunAsync(arguments, environment, null!, CancellationToken.None)).Throws<ArgumentNullException>();
        }
    }

    /// <summary>Runs git's verify command line against a detached signature, with the test commit text on standard input.</summary>
    /// <param name="pki">The PKI whose root is trusted.</param>
    /// <param name="signature">The signature file's contents.</param>
    /// <param name="now">The time to verify at.</param>
    /// <param name="cancellationToken">Stops the work.</param>
    /// <param name="data">The data on standard input; the test commit text by default.</param>
    /// <returns>The exit code and the harness, which the caller disposes.</returns>
    private static async Task<(int ExitCode, ToolHarness Harness)> VerifyAsync(TestPki pki, byte[] signature, DateTimeOffset now, CancellationToken cancellationToken, byte[]? data = null)
    {
        var path = await WriteTempAsync(signature, cancellationToken);
        var harness = new ToolHarness { ChainPolicy = pki.CreatePolicy(), Now = now };
        harness.SetInput(data ?? TestSignatures.CreateCommitText());
        try
        {
            return (await harness.RunAsync(GitStatusOption, Verify, path, StandardInput), harness);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>Writes bytes to a new temporary file, as git does with the signature.</summary>
    /// <param name="data">The bytes.</param>
    /// <param name="cancellationToken">Stops the write.</param>
    /// <returns>The path.</returns>
    private static async Task<string> WriteTempAsync(byte[] data, CancellationToken cancellationToken)
    {
        var path = Path.Combine(Path.GetTempPath(), $".git_vtag_tmp{Guid.NewGuid():N}");
        await File.WriteAllBytesAsync(path, data, cancellationToken);
        return path;
    }
}
