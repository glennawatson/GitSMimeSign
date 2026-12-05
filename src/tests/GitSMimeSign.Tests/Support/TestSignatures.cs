// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Signing;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Support;

/// <summary>Makes signatures for verification tests.</summary>
internal static class TestSignatures
{
    /// <summary>Creates a copy of the text the tests sign, shaped like a git commit.</summary>
    /// <returns>The text as UTF-8.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static byte[] CreateCommitText() =>
        """
        tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904
        author Test Signer <signer@example.com> 1700000000 +0000
        committer Test Signer <signer@example.com> 1700000000 +0000

        A signed commit

        """u8.ToArray();

    /// <summary>Signs data with the tool's signing code and no timestamp.</summary>
    /// <param name="certificate">The signing certificate.</param>
    /// <param name="signingTime">The signing time.</param>
    /// <param name="detached">Whether to leave the data out of the signature.</param>
    /// <param name="includeOption">Which certificates to include.</param>
    /// <returns>The DER encoded signature.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Task<byte[]> SignAsync(X509Certificate2 certificate, DateTimeOffset signingTime, bool detached = true, X509IncludeOption includeOption = X509IncludeOption.ExcludeRoot) =>
        CmsSigning.SignAsync(new(CreateCommitText(), certificate, detached, includeOption, null, signingTime), new NoTimestampClient(), new(), CancellationToken.None);

    /// <summary>Signs data with a plain <see cref="CmsSigner"/>, without a signing-time attribute.</summary>
    /// <param name="certificate">The signing certificate.</param>
    /// <returns>The DER encoded detached signature.</returns>
    internal static byte[] SignWithoutSigningTime(X509Certificate2 certificate)
    {
        var cms = new SignedCms(new ContentInfo(CreateCommitText()), detached: true);
        cms.ComputeSignature(new(SubjectIdentifierType.IssuerAndSerialNumber, certificate), silent: true);
        return cms.Encode();
    }

    /// <summary>Signs data and adds unsigned attributes to the signer.</summary>
    /// <param name="certificate">The signing certificate.</param>
    /// <param name="signingTime">The signing time.</param>
    /// <param name="addAttributes">Adds the attributes, given the signer.</param>
    /// <returns>The DER encoded detached signature.</returns>
    internal static async Task<byte[]> SignWithUnsignedAttributesAsync(X509Certificate2 certificate, DateTimeOffset signingTime, Action<SignerInfo> addAttributes)
    {
        ArgumentNullException.ThrowIfNull(addAttributes);

        var cms = new SignedCms(new ContentInfo(CreateCommitText()), detached: true);
        cms.Decode(await SignAsync(certificate, signingTime));
        addAttributes(cms.SignerInfos[0]);
        return cms.Encode();
    }

    /// <summary>A timestamp client for signatures made without a timestamp.</summary>
    private sealed class NoTimestampClient : ITimestampClient
    {
        /// <inheritdoc/>
        public Task<byte[]> RequestAsync(Uri authority, ReadOnlyMemory<byte> request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("No timestamp was asked for.");
    }
}
