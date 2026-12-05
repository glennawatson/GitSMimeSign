// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Support;

/// <summary>An in-memory RFC 3161 timestamp authority that answers requests with real, signed tokens.</summary>
/// <param name="certificate">The authority's certificate, with its private key.</param>
/// <param name="time">The time put in every token.</param>
internal sealed class FakeTimestampAuthority(X509Certificate2 certificate, DateTimeOffset time) : ITimestampClient
{
    /// <summary>The <c>id-ct-TSTInfo</c> content type.</summary>
    internal const string TstInfoContentType = "1.2.840.113549.1.9.16.1.4";

    /// <summary>The <c>id-aa-signingCertificateV2</c> attribute.</summary>
    private const string SigningCertificateV2Oid = "1.2.840.113549.1.9.16.2.47";

    /// <summary>A made-up timestamp policy.</summary>
    private const string PolicyOid = "1.3.6.1.4.1.99999.1";

    /// <summary>The size of token serial numbers.</summary>
    private const int SerialBytes = 8;

    /// <summary>Keeps the low six bits of a serial number's first byte.</summary>
    private const int SerialTopByteMask = 0x3F;

    /// <summary>Sets the second-highest bit of a serial number's first byte.</summary>
    private const int SerialTopByteBit = 0x40;

    /// <summary>Gets the PKI status put in replies; 0 grants the request and 2 rejects it.</summary>
    internal int Status { get; init; }

    /// <summary>Gets the authority URL of the last request.</summary>
    internal Uri? LastAuthority { get; private set; }

    /// <summary>Gets the number of requests answered.</summary>
    internal int RequestCount { get; private set; }

    /// <inheritdoc/>
    public Task<byte[]> RequestAsync(Uri authority, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
    {
        LastAuthority = authority;
        RequestCount++;
        if (!Rfc3161TimestampRequest.TryDecode(request, out var parsed, out _))
        {
            throw new InvalidOperationException("The tool sent a request that is not a TimeStampReq.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(Status);
            }

            if (Status == 0)
            {
                writer.WriteEncodedValue(CreateToken(certificate, time, parsed.HashAlgorithmId, parsed.GetMessageHash(), parsed.GetNonce()));
            }
        }

        return Task.FromResult(writer.Encode());
    }

    /// <summary>Builds a signed timestamp token.</summary>
    /// <param name="authority">The authority's certificate, with its private key.</param>
    /// <param name="time">The time in the token.</param>
    /// <param name="hashAlgorithm">The algorithm of <paramref name="hash"/>.</param>
    /// <param name="hash">The hash being timestamped.</param>
    /// <param name="nonce">The request's nonce, or <see langword="null"/>.</param>
    /// <returns>The DER encoded token.</returns>
    internal static byte[] CreateToken(X509Certificate2 authority, DateTimeOffset time, Oid hashAlgorithm, ReadOnlyMemory<byte> hash, ReadOnlyMemory<byte>? nonce)
    {
        ArgumentNullException.ThrowIfNull(authority);

        var serial = RandomNumberGenerator.GetBytes(SerialBytes);

        // DER integers must be positive here and have no redundant leading byte, so the top two bits are fixed to 01.
        serial[0] = (byte)((serial[0] & SerialTopByteMask) | SerialTopByteBit);
        var info = new Rfc3161TimestampTokenInfo(new(PolicyOid), hashAlgorithm, hash, serial, time, nonce: nonce);
        var cms = new SignedCms(new ContentInfo(new(TstInfoContentType), info.Encode()));
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, authority) { IncludeOption = X509IncludeOption.EndCertOnly };
        _ = signer.SignedAttributes.Add(SigningCertificateAttribute(authority));
        cms.ComputeSignature(signer, silent: true);
        return cms.Encode();
    }

    /// <summary>Builds a token for a signer's signature, as an authority would.</summary>
    /// <param name="authority">The authority's certificate, with its private key.</param>
    /// <param name="time">The time in the token.</param>
    /// <param name="signerInfo">The signer to timestamp.</param>
    /// <returns>The DER encoded token.</returns>
    internal static byte[] CreateTokenFor(X509Certificate2 authority, DateTimeOffset time, SignerInfo signerInfo)
    {
        ArgumentNullException.ThrowIfNull(signerInfo);

        var hash = SHA256.HashData(signerInfo.GetSignature());
        return CreateToken(authority, time, new(HashAlgorithmName.SHA256.Name!), hash, null);
    }

    /// <summary>Builds the <c>SigningCertificateV2</c> attribute that RFC 3161 tokens must carry (RFC 5816).</summary>
    /// <param name="authorityCertificate">The authority's certificate.</param>
    /// <returns>The attribute.</returns>
    private static AsnEncodedData SigningCertificateAttribute(X509Certificate2 authorityCertificate)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    // The hash algorithm is left out because SHA-256 is the default.
                    writer.WriteOctetString(SHA256.HashData(authorityCertificate.RawData));
                }
            }
        }

        return new(SigningCertificateV2Oid, writer.Encode());
    }
}
