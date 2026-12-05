// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Verification;

/// <summary>The verdict on one signer.</summary>
internal enum SignerStatus
{
    /// <summary>The signature is valid and the certificate chains to a trusted root for email protection.</summary>
    Good = 0,

    /// <summary>The signature is valid but the certificate is not trusted for email protection.</summary>
    Untrusted = 1,

    /// <summary>The signature is valid but the certificate was expired at the signing or timestamp time.</summary>
    Expired = 2,

    /// <summary>The signature is valid but the certificate is revoked.</summary>
    Revoked = 3,

    /// <summary>The signature does not match the data, or its timestamp is not valid.</summary>
    Bad = 4,
}
