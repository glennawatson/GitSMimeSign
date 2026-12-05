// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Certificates;
using GitSMimeSign.Commands;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Commands;

/// <summary>Tests for <see cref="ListKeysCommand"/>.</summary>
public class ListKeysCommandTests
{
    /// <summary>The list-keys option.</summary>
    private const string ListKeys = "--list-keys";

    /// <summary>Only certificates that can sign email are listed, separated by a blank line, with the IDs git accepts.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_ListsOnlySigningCertificates()
    {
        using var pki = TestPki.Create();
        using var first = pki.Issue(new() { Subject = "CN=First" });
        using var second = pki.Issue(new() { Subject = "CN=Second", AlternativeNameEmail = "second@example.com" });
        using var notForEmail = pki.Issue(new() { Subject = "CN=Server", ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1"] });
        using var harness = new ToolHarness { Now = pki.Now };
        harness.AddCertificates(first, notForEmail, second);

        var exitCode = await harness.RunAsync(ListKeys);

        var output = harness.OutputText;
        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(output).StartsWith($"ID: {CertificateFacts.Id(first)}\nSHA-256: {CertificateFacts.Sha256Fingerprint(first)}\n");
            await Assert.That(output).Contains($"\n\nID: {CertificateFacts.Id(second)}\n");
            await Assert.That(output).Contains("Emails: second@example.com\n");
            await Assert.That(output).DoesNotContain("CN=Server");
            await Assert.That(output).DoesNotContain("\r");
        }
    }

    /// <summary>With nothing to list, the user is told on standard error and the exit code is still 0.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Run_NoSigningCertificates_SaysSo()
    {
        using var harness = new ToolHarness();

        var exitCode = await harness.RunAsync(ListKeys);

        using (Assert.Multiple())
        {
            await Assert.That(exitCode).IsEqualTo(0);
            await Assert.That(harness.Output.Length).IsEqualTo(0);
            await Assert.That(harness.Errors.ToString()).Contains("No certificate");
        }
    }

    /// <summary>A null environment is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task RunAsync_NullEnvironment_Throws() =>
        await Assert.That(static () => ListKeysCommand.RunAsync(null!, CancellationToken.None)).Throws<ArgumentNullException>();
}
