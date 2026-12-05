// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using Microsoft.Win32.SafeHandles;

namespace GitSMimeSign.Commands;

/// <summary>
/// Opens the stream for <c>--status-fd</c>. Git uses descriptor 2 when signing and 1 when verifying. Other
/// descriptors are inherited handles on Unix; Windows has no numbered descriptors, so only 1 and 2 work there.
/// </summary>
internal static class StatusStreams
{
    /// <summary>The standard output descriptor.</summary>
    private const int StandardOutputDescriptor = 1;

    /// <summary>The standard error descriptor.</summary>
    private const int StandardErrorDescriptor = 2;

    /// <summary>Opens the stream for a descriptor.</summary>
    /// <param name="descriptor">The descriptor.</param>
    /// <param name="standardOutput">The standard output stream.</param>
    /// <param name="standardError">The standard error stream.</param>
    /// <param name="isWindows">Whether the tool runs on Windows.</param>
    /// <returns>The stream, or <see langword="null"/> when the descriptor cannot be used here.</returns>
    internal static Stream? Open(int descriptor, Stream standardOutput, Stream standardError, bool isWindows) => descriptor switch
    {
        StandardOutputDescriptor => standardOutput,
        StandardErrorDescriptor => standardError,
        _ when isWindows => null,
        _ => new FileStream(new SafeFileHandle(descriptor, ownsHandle: false), FileAccess.Write, bufferSize: 0),
    };
}
