// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.Pkcs;

using CsCheck;

using GitSMimeSign.Tests.Support;
using GitSMimeSign.Timestamping;
using GitSMimeSign.Verification;

namespace GitSMimeSign.Tests.Fuzzing;

/// <summary>
/// Fuzz tests for <see cref="CmsVerification"/> and <see cref="TimestampVerifier"/>, which read signatures from commits
/// anyone can write. Any bytes must give a verdict or an error, never an exception.
/// </summary>
public class CmsVerificationFuzzTests
{
    /// <summary>The number of random inputs tried.</summary>
    private const int RandomIterations = 2000;

    /// <summary>The number of mutated signatures tried; each builds a certificate chain, so fewer are run.</summary>
    private const int MutationIterations = 300;

    /// <summary>The longest random input.</summary>
    private const int MaximumBytes = 256;

    /// <summary>The DER encoding of the CMS <c>signedData</c> content type.</summary>
    private static readonly byte[] SignedDataOid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

    /// <summary>Random bytes, and random bytes behind a CMS ContentInfo header so the decoder goes further.</summary>
    private static readonly Gen<byte[]> Input = Gen.Frequency(
        (1, Gen.Byte.Array[0, MaximumBytes]),
        (1, Gen.Byte.Array[0, MaximumBytes].Select(static body => (byte[])[0x30, 0x82, (byte)(body.Length >> 8), (byte)body.Length, .. SignedDataOid, .. body])));

    /// <summary>Random bytes give an error or verdicts, never an exception.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_AnyBytes_GivesVerdictOrError() =>
        await Assert.That(static () => Input.Sample(
            static data => IsConsistent(CmsVerification.Verify(data, data, new(), DateTimeOffset.UnixEpoch)),
            iter: RandomIterations,
            threads: 1)).ThrowsNothing();

    /// <summary>A real signature with one byte changed gives an error or verdicts, never an exception.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Verify_MutatedSignature_GivesVerdictOrError()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var signature = await TestSignatures.SignAsync(signer, pki.Now);
        var content = TestSignatures.CreateCommitText();
        var policy = pki.CreatePolicy();

        var failure = FuzzFailure.Describe(() => Gen.Select(Gen.Int[0, signature.Length - 1], Gen.Byte[1, byte.MaxValue]).Sample(
            mutation =>
            {
                var mutated = (byte[])signature.Clone();
                mutated[mutation.Item1] ^= mutation.Item2;
                return IsConsistent(CmsVerification.Verify(mutated, content, policy, pki.Now));
            },
            iter: MutationIterations,
            threads: 1));
        await Assert.That(failure).IsNull();
    }

    /// <summary>Random timestamp tokens are refused without an exception.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task CheckToken_AnyBytes_IsRefused()
    {
        using var pki = TestPki.Create();
        using var signer = pki.Issue(new());
        var cms = new SignedCms(new ContentInfo(TestSignatures.CreateCommitText()), detached: true);
        cms.Decode(await TestSignatures.SignAsync(signer, pki.Now));
        var signerInfo = cms.SignerInfos[0];
        var policy = pki.CreatePolicy();

        await Assert.That(() => Input.Sample(
            data => TimestampVerifier.CheckToken(data, signerInfo, policy) is null,
            iter: RandomIterations,
            threads: 1)).ThrowsNothing();
    }

    /// <summary>Checks that an outcome has an error or verdicts, not both and not neither.</summary>
    /// <param name="outcome">The outcome.</param>
    /// <returns>Whether it is consistent.</returns>
    private static bool IsConsistent(VerificationOutcome outcome) =>
        outcome.Error is null ? outcome.Signers.Count > 0 : outcome.Signers.Count == 0;
}
