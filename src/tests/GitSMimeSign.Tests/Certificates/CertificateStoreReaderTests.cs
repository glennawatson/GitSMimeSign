// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Tests.Support;

namespace GitSMimeSign.Tests.Certificates;

/// <summary>Tests for <see cref="CertificateStoreReader"/>.</summary>
public class CertificateStoreReaderTests
{
    /// <summary>A store that does not exist reads as empty instead of being created.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Read_MissingStore_ReturnsEmpty()
    {
        var certificates = CertificateStoreReader.Read($"GitSMimeSignMissing{Guid.NewGuid():N}", StoreLocation.CurrentUser);

        await Assert.That(certificates).IsEmpty();
    }

    /// <summary>The certificates in an existing store are returned.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Read_ExistingStore_ReturnsCertificates()
    {
        // macOS only allows the built-in stores, so a private test store cannot be made there.
        Skip.When(OperatingSystem.IsMacOS(), "macOS does not support custom certificate stores.");

        var storeName = $"GitSMimeSignTest{Guid.NewGuid():N}";
        using var pki = TestPki.Create();
        using var certificate = X509CertificateLoader.LoadCertificate(pki.Root.RawData);
        using (var store = new X509Store(storeName, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Add(certificate);
        }

        try
        {
            var certificates = CertificateStoreReader.Read(storeName, StoreLocation.CurrentUser);

            await Assert.That(certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, validOnly: false)).HasSingleItem();
        }
        finally
        {
            using var store = new X509Store(storeName, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            store.Remove(certificate);
        }
    }
}
