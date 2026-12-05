// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Tests.Support;

/// <summary>The kind of key a test certificate holds.</summary>
internal enum KeyKind
{
    /// <summary>An ECDSA key on the NIST P-256 curve.</summary>
    EcdsaP256 = 0,

    /// <summary>An ECDSA key on the NIST P-384 curve.</summary>
    EcdsaP384 = 1,

    /// <summary>An ECDSA key on the NIST P-521 curve.</summary>
    EcdsaP521 = 2,

    /// <summary>A 2048-bit RSA key.</summary>
    Rsa = 3,
}
