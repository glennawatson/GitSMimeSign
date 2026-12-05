// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Commands;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Commands;

/// <summary>Tests for <see cref="InputReader"/>.</summary>
public class InputReaderTests
{
    /// <summary>The data piped in.</summary>
    private static readonly byte[] SampleData = [1, 2, 3];

    /// <summary>Piped data is read for <c>-</c> and for no operand.</summary>
    /// <param name="operand">The operand.</param>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("-")]
    [Arguments(null)]
    public async Task ReadAllAsync_StandardInput_ReadsPipe(string? operand, CancellationToken cancellationToken)
    {
        using var harness = new ToolHarness();
        harness.SetInput(SampleData);

        var data = await InputReader.ReadAllAsync(operand, harness.CreateEnvironment(), cancellationToken);

        await Assert.That(data).IsEquivalentTo(SampleData);
    }

    /// <summary>A terminal on standard input is refused instead of waiting for typing.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ReadAllAsync_Terminal_Throws(CancellationToken cancellationToken)
    {
        using var harness = new ToolHarness { IsInputRedirected = false };

        await Assert.That(() => InputReader.ReadAllAsync(null, harness.CreateEnvironment(), cancellationToken)).Throws<ToolException>();
    }

    /// <summary>A missing file is reported as an I/O error.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ReadAllAsync_MissingFile_Throws(CancellationToken cancellationToken)
    {
        using var harness = new ToolHarness();
        var path = Path.Combine(Path.GetTempPath(), $"gitsmimesign-missing-{Guid.NewGuid():N}");

        await Assert.That(() => InputReader.ReadAllAsync(path, harness.CreateEnvironment(), cancellationToken)).Throws<FileNotFoundException>();
    }

    /// <summary>A null environment is refused.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ReadAllAsync_NullEnvironment_Throws() =>
        await Assert.That(static () => InputReader.ReadAllAsync(null, null!, CancellationToken.None)).Throws<ArgumentNullException>();
}
