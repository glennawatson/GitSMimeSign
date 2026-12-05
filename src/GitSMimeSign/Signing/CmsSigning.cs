// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Signing;

/// <summary>Makes CMS (RFC 5652) signatures, the format gpgsm writes for git.</summary>
internal static class CmsSigning
{
    /// <summary>Signs data.</summary>
    /// <param name="request">What to sign and how.</param>
    /// <param name="timestampClient">Sends the timestamp request when an authority is set.</param>
    /// <param name="policy">The chain policy the timestamp authority's certificate must meet.</param>
    /// <param name="cancellationToken">Stops the timestamp request.</param>
    /// <returns>The DER encoded <c>SignedData</c>.</returns>
    /// <exception cref="ToolException">The key cannot sign, or the timestamp fails.</exception>
    internal static async Task<byte[]> SignAsync(SigningRequest request, ITimestampClient timestampClient, X509ChainPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var cms = new SignedCms(new ContentInfo(request.Content), request.Detached);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, request.Certificate)
        {
            IncludeOption = request.IncludeOption,
            DigestAlgorithm = SignatureAlgorithms.DigestOid(SignatureAlgorithms.DigestFor(request.Certificate)),
        };
        _ = signer.SignedAttributes.Add(new Pkcs9SigningTime(request.SigningTime.UtcDateTime));

        try
        {
            // silent: false lets a smart card such as a YubiKey ask for its PIN.
            cms.ComputeSignature(signer, silent: false);
        }
        catch (CryptographicException ex)
        {
            throw new ToolException($"The certificate {CertificateFacts.Id(request.Certificate)} could not sign: {ex.Message}", ex);
        }

        if (request.TimestampAuthority is { } authority)
        {
            await Timestamper.StampAsync(cms.SignerInfos[0], authority, timestampClient, policy, cancellationToken).ConfigureAwait(false);
        }

        return cms.Encode();
    }
}
