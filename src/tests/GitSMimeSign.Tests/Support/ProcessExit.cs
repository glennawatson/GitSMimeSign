// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;

namespace GitSMimeSign.Tests.Support;

/// <summary>Waits for a child process and reads how it ended.</summary>
internal static class ProcessExit
{
    /// <summary>The code reported when a process was ended by a signal rather than exiting.</summary>
    internal const int KilledBySignal = -1;

    /// <summary>Waits for a process to end.</summary>
    /// <param name="process">The process.</param>
    /// <param name="cancellationToken">Stops the wait.</param>
    /// <returns>The exit code, or <see cref="KilledBySignal"/> when a signal ended it.</returns>
    internal static async Task<int> WaitAsync(Process process, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(process);

#if NET11_0_OR_GREATER
        var status = await process.WaitForExitStatusAsync(cancellationToken).ConfigureAwait(false);
        return status is { Signal: null, ExitCode: var code } ? code : KilledBySignal;
#else
        // .NET 10 has no exit status type, so a signal shows only as an unusual exit code.
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return process.ExitCode;
#endif
    }
}
