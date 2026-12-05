// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Timestamping;

/// <summary>Whether a signer carries a trustworthy RFC 3161 timestamp.</summary>
internal enum TimestampState
{
    /// <summary>The signer has no timestamp.</summary>
    Absent = 0,

    /// <summary>Every timestamp matches the signature and comes from a trusted timestamp authority.</summary>
    Valid = 1,

    /// <summary>A timestamp does not match the signature or does not come from a trusted authority.</summary>
    Invalid = 2,
}
