// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Verification;

/// <summary>The verdict on one signer of a signature.</summary>
/// <param name="Status">The verdict.</param>
/// <param name="Certificate">The signer's certificate.</param>
/// <param name="SigningTime">The time the signer claims, from the signing-time attribute.</param>
/// <param name="TimestampTime">The time a trusted timestamp authority vouches for.</param>
/// <param name="DigestCode">The OpenPGP number of the digest.</param>
/// <param name="Reason">Why the verdict is not <see cref="SignerStatus.Good"/>.</param>
internal sealed record SignerVerdict(
    SignerStatus Status,
    X509Certificate2 Certificate,
    DateTimeOffset? SigningTime,
    DateTimeOffset? TimestampTime,
    int DigestCode,
    string? Reason);
