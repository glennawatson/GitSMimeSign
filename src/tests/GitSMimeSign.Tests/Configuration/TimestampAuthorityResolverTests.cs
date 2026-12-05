// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;

using GitSMimeSign.Configuration;

namespace GitSMimeSign.Tests.Configuration;

/// <summary>Tests for <see cref="TimestampAuthorityResolver"/>.</summary>
public class TimestampAuthorityResolverTests
{
    /// <summary>The command line value wins over the config file.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ResolveAsync_CommandLineValue_WinsOverConfig(CancellationToken cancellationToken)
    {
        var path = await WriteConfigAsync("[Certificate]\nTimeAuthorityUrl=http://config.example.com\n", cancellationToken);
        try
        {
            var authority = await TimestampAuthorityResolver.ResolveAsync("https://cli.example.com/tsa", path, cancellationToken);

            await Assert.That(authority).IsEqualTo(new("https://cli.example.com/tsa"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>The config file's value is used when the command line gives none.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ResolveAsync_ConfigValue_IsUsed(CancellationToken cancellationToken)
    {
        var path = await WriteConfigAsync("[Certificate]\nTimeAuthorityUrl=http://config.example.com\n", cancellationToken);
        try
        {
            var authority = await TimestampAuthorityResolver.ResolveAsync(null, path, cancellationToken);

            await Assert.That(authority).IsEqualTo(new("http://config.example.com"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>A config file without a usable value falls back to the default authority.</summary>
    /// <param name="contents">The config file.</param>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("[Certificate]\nTimeAuthorityUrl=\n")]
    [Arguments("[Certificate]\nOther=value\n")]
    public async Task ResolveAsync_ConfigWithoutValue_UsesDefault(string contents, CancellationToken cancellationToken)
    {
        var path = await WriteConfigAsync(contents, cancellationToken);
        try
        {
            var authority = await TimestampAuthorityResolver.ResolveAsync(null, path, cancellationToken);

            await Assert.That(authority).IsEqualTo(new(TimestampAuthorityResolver.DefaultAuthority));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>A missing config file falls back to the default authority.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ResolveAsync_NoConfigFile_UsesDefault(CancellationToken cancellationToken)
    {
        var authority = await TimestampAuthorityResolver.ResolveAsync(null, MissingPath(), cancellationToken);

        await Assert.That(authority).IsEqualTo(new(TimestampAuthorityResolver.DefaultAuthority));
    }

    /// <summary><c>none</c> turns timestamping off, in any case.</summary>
    /// <param name="value">The value.</param>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("none")]
    [Arguments("NONE")]
    public async Task ResolveAsync_None_DisablesTimestamps(string value, CancellationToken cancellationToken)
    {
        var authority = await TimestampAuthorityResolver.ResolveAsync(value, MissingPath(), cancellationToken);

        await Assert.That(authority).IsNull();
    }

    /// <summary>Values that are not absolute http or https URLs are refused with their source.</summary>
    /// <param name="value">The value.</param>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("not a url")]
    [Arguments("/relative/path")]
    [Arguments("ftp://tsa.example.com")]
    [Arguments("file:///etc/passwd")]
    public async Task ResolveAsync_InvalidCommandLineValue_Throws(string value, CancellationToken cancellationToken)
    {
        var exception = await Assert.That(() => TimestampAuthorityResolver.ResolveAsync(value, MissingPath(), cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains("--timestamp-authority");
    }

    /// <summary>An invalid config value is refused and names the config file.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ResolveAsync_InvalidConfigValue_ThrowsNamingFile(CancellationToken cancellationToken)
    {
        var path = await WriteConfigAsync("[Certificate]\nTimeAuthorityUrl=gopher://old\n", cancellationToken);
        try
        {
            var exception = await Assert.That(() => TimestampAuthorityResolver.ResolveAsync(null, path, cancellationToken)).Throws<ToolException>();

            await Assert.That(exception!.Message).Contains(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>Writes a config file to a new temporary path.</summary>
    /// <param name="contents">The contents.</param>
    /// <param name="cancellationToken">Stops the write.</param>
    /// <returns>The path.</returns>
    private static async Task<string> WriteConfigAsync(string contents, CancellationToken cancellationToken)
    {
        var path = Path.Combine(Path.GetTempPath(), $"gitsmimesign-{Guid.NewGuid():N}.ini");
        await File.WriteAllTextAsync(path, contents, cancellationToken);
        return path;
    }

    /// <summary>Gets a config path that does not exist.</summary>
    /// <returns>The path.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static string MissingPath() => Path.Combine(Path.GetTempPath(), $"gitsmimesign-missing-{Guid.NewGuid():N}.ini");
}
