// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Trust;

/// <summary>The result of building a certificate's chain.</summary>
internal enum ChainVerdict
{
    /// <summary>The chain is complete, trusted and valid for the purpose.</summary>
    Valid = 0,

    /// <summary>A certificate in the chain was not valid at the time checked.</summary>
    Expired = 1,

    /// <summary>A certificate in the chain is revoked.</summary>
    Revoked = 2,

    /// <summary>The chain is not trusted or not valid for the purpose.</summary>
    Untrusted = 3,
}
