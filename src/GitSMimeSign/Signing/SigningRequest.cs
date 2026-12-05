// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Signing;

/// <summary>What to sign and how.</summary>
/// <param name="Content">The data to sign.</param>
/// <param name="Certificate">The signing certificate, with its private key.</param>
/// <param name="Detached">Whether the signature leaves the data out.</param>
/// <param name="IncludeOption">Which certificates of the chain go into the signature.</param>
/// <param name="TimestampAuthority">The RFC 3161 authority, or <see langword="null"/> for no timestamp.</param>
/// <param name="SigningTime">The time recorded in the signing-time attribute.</param>
internal sealed record SigningRequest(
    byte[] Content,
    X509Certificate2 Certificate,
    bool Detached,
    X509IncludeOption IncludeOption,
    Uri? TimestampAuthority,
    DateTimeOffset SigningTime);
