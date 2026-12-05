// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.Pkcs;

using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Timestamping;

/// <summary>Tests for <see cref="Timestamper"/>.</summary>
public class TimestamperTests
{
    /// <summary>The PKI status an authority sends to reject a request.</summary>
    private const int RejectedStatus = 2;

    /// <summary>The authority the tests ask.</summary>
    private static readonly Uri Authority = new("http://tsa.example.com");

    /// <summary>A trusted reply is stored on the signer and survives encoding.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task StampAsync_TrustedReply_AddsToken(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var cms = await SignAsync(signer, pki);
        var authority = new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now);

        await Timestamper.StampAsync(cms.SignerInfos[0], Authority, authority, pki.CreatePolicy(), cancellationToken);

        var reread = new SignedCms(new ContentInfo(TestSignatures.CreateCommitText()), detached: true);
        reread.Decode(cms.Encode());
        using (Assert.Multiple())
        {
            await Assert.That(authority.LastAuthority).IsEqualTo(Authority);
            await Assert.That(TimestampVerifier.Verify(reread.SignerInfos[0], pki.CreatePolicy())).IsEqualTo(new(TimestampState.Valid, pki.Now));
        }
    }

    /// <summary>A rejected request is reported.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task StampAsync_RejectedRequest_Throws(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var cms = await SignAsync(signer, pki);
        var authority = new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now) { Status = RejectedStatus };

        var exception = await Assert.That(() => Timestamper.StampAsync(cms.SignerInfos[0], Authority, authority, pki.CreatePolicy(), cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains("does not match the request");
    }

    /// <summary>A reply from an authority that is not trusted is refused.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task StampAsync_UntrustedAuthority_Throws(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var otherPki = TestPki.Create();
        using var signer = pki.Issue(new());
        var cms = await SignAsync(signer, pki);
        var authority = new FakeTimestampAuthority(otherPki.TimestampAuthority, pki.Now);

        var exception = await Assert.That(() => Timestamper.StampAsync(cms.SignerInfos[0], Authority, authority, pki.CreatePolicy(), cancellationToken)).Throws<ToolException>();

        await Assert.That(exception!.Message).Contains("not signed by a trusted");
    }

    /// <summary>Null arguments are refused.</summary>
    /// <param name="cancellationToken">Stops the test.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task StampAsync_NullArguments_Throw(CancellationToken cancellationToken)
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var cms = await SignAsync(signer, pki);
        var authority = new FakeTimestampAuthority(pki.TimestampAuthority, pki.Now);

        using (Assert.Multiple())
        {
            await Assert.That(() => Timestamper.StampAsync(null!, Authority, authority, new(), cancellationToken)).Throws<ArgumentNullException>();
            await Assert.That(() => Timestamper.StampAsync(cms.SignerInfos[0], Authority, null!, new(), cancellationToken)).Throws<ArgumentNullException>();
        }
    }

    /// <summary>Signs the test data.</summary>
    /// <param name="signer">The signing certificate.</param>
    /// <param name="pki">The PKI.</param>
    /// <returns>The signed message, decoded.</returns>
    private static async Task<SignedCms> SignAsync(System.Security.Cryptography.X509Certificates.X509Certificate2 signer, TestPki pki)
    {
        var cms = new SignedCms(new ContentInfo(TestSignatures.CreateCommitText()), detached: true);
        cms.Decode(await TestSignatures.SignAsync(signer, pki.Now));
        return cms;
    }
}
