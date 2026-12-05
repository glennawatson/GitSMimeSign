// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;
using System.IO.Pipes;

using GitSMimeSign.Commands;

namespace GitSMimeSign.Tests.Commands;

/// <summary>Tests for <see cref="StatusStreams"/>.</summary>
public class StatusStreamsTests
{
    /// <summary>The standard error descriptor.</summary>
    private const int StandardErrorDescriptor = 2;

    /// <summary>A descriptor other than 1 or 2.</summary>
    private const int OtherDescriptor = 3;

    /// <summary>A status line.</summary>
    private static readonly byte[] StatusLine = "[GNUPG:] NEWSIG\n"u8.ToArray();

    /// <summary>Descriptors 1 and 2 are standard output and standard error on every system.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Open_StandardDescriptors_ReturnStandardStreams()
    {
        await using var output = new MemoryStream();
        await using var error = new MemoryStream();

        using (Assert.Multiple())
        {
            await Assert.That(StatusStreams.Open(1, output, error, isWindows: true)).IsSameReferenceAs(output);
            await Assert.That(StatusStreams.Open(StandardErrorDescriptor, output, error, isWindows: false)).IsSameReferenceAs(error);
        }
    }

    /// <summary>Windows has no other numbered descriptors.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Open_OtherDescriptorOnWindows_ReturnsNull() =>
        await Assert.That(StatusStreams.Open(OtherDescriptor, Stream.Null, Stream.Null, isWindows: true)).IsNull();

    /// <summary>On Unix another descriptor is opened as an inherited handle, without taking ownership of it.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Open_OtherDescriptorOnUnix_WritesToDescriptor(CancellationToken cancellationToken)
    {
        Skip.When(OperatingSystem.IsWindows(), "Windows has no numbered file descriptors.");

        // A pipe's client end is a numbered descriptor, as git's status pipe is.
        await using var pipe = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.None);
        var descriptor = int.Parse(pipe.GetClientHandleAsString(), CultureInfo.InvariantCulture);

        var status = StatusStreams.Open(descriptor, Stream.Null, Stream.Null, isWindows: false)!;
        await using (status)
        {
            await status.WriteAsync(StatusLine, cancellationToken);
        }

        pipe.DisposeLocalCopyOfClientHandle();
        var received = new byte[StatusLine.Length];
        await pipe.ReadExactlyAsync(received, cancellationToken);

        await Assert.That(received).IsEquivalentTo(StatusLine);
    }
}
