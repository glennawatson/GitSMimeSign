// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace GitSMimeSign.Timestamping;

/// <summary>Adds an RFC 3161 timestamp to a new signature, so it can be checked after the signing certificate expires.</summary>
internal static class Timestamper
{
    /// <summary>The size of the random nonce that ties the reply to this request.</summary>
    private const int NonceBytes = 8;

    /// <summary>Asks an authority to timestamp a signer's signature and stores the token on the signer.</summary>
    /// <param name="signerInfo">The new signer. Its unsigned attributes receive the token.</param>
    /// <param name="authority">The authority's URL.</param>
    /// <param name="client">Sends the request.</param>
    /// <param name="policy">The chain policy the authority's certificate must meet.</param>
    /// <param name="cancellationToken">Stops the request.</param>
    /// <returns>A task that completes when the token is stored.</returns>
    /// <exception cref="ToolException">The reply is not a valid, trusted timestamp for this signature.</exception>
    internal static async Task StampAsync(SignerInfo signerInfo, Uri authority, ITimestampClient client, X509ChainPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signerInfo);
        ArgumentNullException.ThrowIfNull(client);

        var request = Rfc3161TimestampRequest.CreateFromSignerInfo(
            signerInfo,
            HashAlgorithmName.SHA256,
            requestSignerCertificates: true,
            nonce: RandomNumberGenerator.GetBytes(NonceBytes));

        var reply = await client.RequestAsync(authority, request.Encode(), cancellationToken).ConfigureAwait(false);

        Rfc3161TimestampToken token;
        try
        {
            // Checks the reply's status, nonce, digest and requested certificates against the request.
            token = request.ProcessResponse(reply, out _);
        }
        catch (Exception ex) when (UntrustedDataErrors.IsReadFailure(ex))
        {
            throw new ToolException($"The timestamp authority {authority} sent a reply that does not match the request: {ex.Message}", ex);
        }

        var encodedToken = token.AsSignedCms().Encode();
        if (TimestampVerifier.CheckToken(encodedToken, signerInfo, policy) is null)
        {
            throw new ToolException($"The timestamp from {authority} is not signed by a trusted timestamp authority.");
        }

        // AddUnsignedAttribute writes through to the parent SignedCms; UnsignedAttributes returns a copy (issue #66).
        signerInfo.AddUnsignedAttribute(new(TimestampVerifier.TimeStampTokenOid, encodedToken));
    }
}
