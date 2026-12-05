// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Text;

namespace GitSMimeSign.Output;

/// <summary>Writes gpg <c>[GNUPG:]</c> status lines, which git reads to learn the result of signing and verifying.</summary>
/// <param name="destination">The stream that receives the lines. The writer does not own it.</param>
internal sealed class StatusWriter(Stream destination)
{
    /// <summary>The prefix git looks for on each status line.</summary>
    internal const string Prefix = "[GNUPG:] ";

    /// <summary>Writes one status line and flushes it, so git sees it even if a later step fails.</summary>
    /// <param name="line">The status keyword and its arguments. Text from certificates must already be escaped.</param>
    /// <param name="cancellationToken">Stops the write.</param>
    /// <returns>A task that completes when the line is written.</returns>
    internal async Task WriteLineAsync(string line, CancellationToken cancellationToken)
    {
        var bytes = Encoding.UTF8.GetBytes($"{Prefix}{line}\n");
        await destination.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
