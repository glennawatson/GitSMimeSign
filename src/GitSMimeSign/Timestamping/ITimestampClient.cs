// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Timestamping;

/// <summary>Sends RFC 3161 timestamp requests to a timestamp authority.</summary>
internal interface ITimestampClient
{
    /// <summary>Sends a request and returns the authority's reply.</summary>
    /// <param name="authority">The authority's URL.</param>
    /// <param name="request">The DER encoded <c>TimeStampReq</c>.</param>
    /// <param name="cancellationToken">Stops the request.</param>
    /// <returns>The DER encoded <c>TimeStampResp</c>.</returns>
    Task<byte[]> RequestAsync(Uri authority, ReadOnlyMemory<byte> request, CancellationToken cancellationToken);
}
