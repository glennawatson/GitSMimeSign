// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Timestamping;

namespace GitSMimeSign;

/// <summary>Everything the tool reads from or writes to outside itself, so tests can supply their own.</summary>
/// <param name="StandardInput">The data git pipes in.</param>
/// <param name="IsInputRedirected">Whether standard input is a pipe or file rather than a terminal.</param>
/// <param name="StandardOutput">Receives signatures and listings; git reads signatures from here.</param>
/// <param name="StandardError">Receives messages for the user.</param>
/// <param name="OpenStatusStream">Opens the stream for a status file descriptor, or returns <see langword="null"/> when it cannot.</param>
/// <param name="LoadCertificates">Loads the certificates that may sign. The caller disposes them.</param>
/// <param name="TimestampClient">Sends RFC 3161 timestamp requests.</param>
/// <param name="ChainPolicy">The trust, revocation and flag settings for certificate chains.</param>
/// <param name="Time">The clock.</param>
/// <param name="ConfigPath">The path of the <c>.gitsmimesignconfig</c> file.</param>
internal sealed record ToolEnvironment(
    Stream StandardInput,
    bool IsInputRedirected,
    Stream StandardOutput,
    TextWriter StandardError,
    Func<int, Stream?> OpenStatusStream,
    Func<X509Certificate2Collection> LoadCertificates,
    ITimestampClient TimestampClient,
    X509ChainPolicy ChainPolicy,
    TimeProvider Time,
    string ConfigPath);
