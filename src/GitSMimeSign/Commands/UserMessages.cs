// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Commands;

/// <summary>Writes messages for the user to standard error. Git shows them when signing or verifying fails.</summary>
internal static class UserMessages
{
    /// <summary>The prefix on each message, which tells the user which tool wrote it.</summary>
    internal const string Prefix = "[GitSMimeSign:] ";

    /// <summary>Writes one message line. Git expects Unix line endings.</summary>
    /// <param name="writer">The standard error writer.</param>
    /// <param name="message">The message.</param>
    /// <param name="cancellationToken">Stops the write.</param>
    /// <returns>A task that completes when the line is written.</returns>
    internal static async Task WriteAsync(TextWriter writer, string message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(writer);

        await writer.WriteAsync($"{Prefix}{message}\n".AsMemory(), cancellationToken).ConfigureAwait(false);
        await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
