// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using GitSMimeSign.Cli;

namespace GitSMimeSign.Commands;

/// <summary>Reads a file operand, where <c>-</c> or no operand means standard input.</summary>
internal static class InputReader
{
    /// <summary>Reads all the bytes of an operand.</summary>
    /// <param name="operand">The file path, <c>-</c>, or <see langword="null"/>.</param>
    /// <param name="environment">The standard input to read from.</param>
    /// <param name="cancellationToken">Stops the read.</param>
    /// <returns>The bytes.</returns>
    /// <exception cref="ToolException">Standard input is a terminal, so there is nothing to read.</exception>
    internal static async Task<byte[]> ReadAllAsync(string? operand, ToolEnvironment environment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(environment);

        if (operand is not null and not ToolArgumentParser.StandardInput)
        {
            return await File.ReadAllBytesAsync(operand, cancellationToken).ConfigureAwait(false);
        }

        if (!environment.IsInputRedirected)
        {
            throw new ToolException("Nothing to read: give a file, or pipe the data to standard input.");
        }

        await using var buffer = new MemoryStream();
        await environment.StandardInput.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer.ToArray();
    }
}
