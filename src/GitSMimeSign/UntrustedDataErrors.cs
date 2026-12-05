// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace GitSMimeSign;

/// <summary>Recognises the exceptions .NET throws when signature or certificate data from outside is corrupt.</summary>
internal static class UntrustedDataErrors
{
    /// <summary>Checks whether an exception means the data could not be read.</summary>
    /// <param name="exception">The exception.</param>
    /// <returns>Whether the data is unreadable.</returns>
    /// <remarks>
    /// Most corrupt data gives <see cref="CryptographicException"/>. On Windows, a certificate with a corrupt extension
    /// gives <see cref="ArgumentException"/> instead, from the platform layer that reads the extension.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsReadFailure(Exception exception) => exception is CryptographicException or ArgumentException;
}
