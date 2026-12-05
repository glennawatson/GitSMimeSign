// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Tests.Support;

/// <summary>How to issue a test signing certificate.</summary>
internal sealed record SignerOptions
{
    /// <summary>How long a signer stays valid by default.</summary>
    private static readonly TimeSpan DefaultValidity = TimeSpan.FromDays(365);

    /// <summary>Gets the subject name.</summary>
    internal string Subject { get; init; } = "CN=Test Signer";

    /// <summary>Gets the subject name as DER, which wins over <see cref="Subject"/> when set.</summary>
    internal X500DistinguishedName? SubjectName { get; init; }

    /// <summary>Gets the email address put in the subject alternative names, or <see langword="null"/> for none.</summary>
    internal string? AlternativeNameEmail { get; init; } = "signer@example.com";

    /// <summary>Gets the extended key usages, or <see langword="null"/> to leave the extension out.</summary>
    internal string[]? ExtendedKeyUsages { get; init; } = [TestPki.EmailProtectionOid];

    /// <summary>Gets the key usage, or <see langword="null"/> to leave the extension out.</summary>
    internal X509KeyUsageFlags? KeyUsage { get; init; } = X509KeyUsageFlags.DigitalSignature;

    /// <summary>Gets when the certificate starts being valid, relative to <see cref="TestPki.Now"/>.</summary>
    internal TimeSpan NotBefore { get; init; } = TimeSpan.FromDays(-1);

    /// <summary>Gets when the certificate stops being valid, relative to <see cref="TestPki.Now"/>.</summary>
    internal TimeSpan NotAfter { get; init; } = DefaultValidity;

    /// <summary>Gets the kind of key.</summary>
    internal KeyKind Key { get; init; } = KeyKind.EcdsaP256;

    /// <summary>Gets the URL of a revocation list for the certificate, or <see langword="null"/> for none.</summary>
    internal Uri? RevocationListUrl { get; init; }
}
