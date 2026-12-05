// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Certificates;

/// <summary>Reads the certificates in a certificate store, such as the current user's personal store.</summary>
internal static class CertificateStoreReader
{
    /// <summary>Reads every certificate in a store. A store that does not exist yet holds no certificates.</summary>
    /// <param name="storeName">The store name, such as <c>My</c>.</param>
    /// <param name="location">The store location.</param>
    /// <returns>The certificates, which the caller disposes.</returns>
    internal static X509Certificate2Collection Read(string storeName, StoreLocation location)
    {
        using var store = new X509Store(storeName, location);
        try
        {
            store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
        }
        catch (CryptographicException)
        {
            return [];
        }

        return store.Certificates;
    }
}
