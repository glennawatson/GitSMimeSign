// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Cli;

/// <summary>The parsed command line.</summary>
/// <param name="Command">The action to perform.</param>
/// <param name="LocalUser">The certificate ID or email address to sign with, from <c>--local-user</c>.</param>
/// <param name="Detached">Whether to make a detached signature.</param>
/// <param name="Armor">Whether to write the signature as PEM text.</param>
/// <param name="StatusFileDescriptor">The file descriptor that receives the <c>[GNUPG:]</c> status lines, or <see langword="null"/> for none.</param>
/// <param name="TimestampAuthority">The RFC 3161 timestamp authority given on the command line, or <see langword="null"/> when not given.</param>
/// <param name="IncludeOption">Which certificates of the signer's chain go into the signature.</param>
/// <param name="Files">The file operands, where <c>-</c> means standard input.</param>
internal sealed record ToolArguments(
    ToolCommand Command,
    string? LocalUser,
    bool Detached,
    bool Armor,
    int? StatusFileDescriptor,
    string? TimestampAuthority,
    X509IncludeOption IncludeOption,
    IReadOnlyList<string> Files);
