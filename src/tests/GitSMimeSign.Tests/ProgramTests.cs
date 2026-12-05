// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Tests;

/// <summary>
/// Tests for <see cref="Program"/>, which wires the tool to the real console, certificate store, network and clock.
/// They write to this process's console, so they run one at a time.
/// </summary>
[NotInParallel(nameof(Console))]
public class ProgramTests
{
    /// <summary>The version command runs against the real console.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Main_Version_Succeeds() =>
        await Assert.That(await Program.Main(["--version"])).IsEqualTo(0);

    /// <summary>A bad command line gives the usage exit code.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Main_BadCommandLine_ReturnsUsageExitCode() =>
        await Assert.That(await Program.Main(["--bogus"])).IsEqualTo(GitSMimeSignApp.UsageExitCode);

    /// <summary>Listing keys reads the current user's real certificate store.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Main_ListKeys_ReadsUserStore() =>
        await Assert.That(await Program.Main(["--list-keys"])).IsEqualTo(0);

    /// <summary>Verifying opens the real status stream and reports a missing signature file as a failure.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Main_VerifyMissingFile_Fails()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gitsmimesign-missing-{Guid.NewGuid():N}");

        await Assert.That(await Program.Main(["--status-fd=2", "--verify", path])).IsEqualTo(GitSMimeSignApp.FailureExitCode);
    }
}
