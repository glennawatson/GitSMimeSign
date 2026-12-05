// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Verification;

/// <summary>The result of verifying a signature: a verdict per signer, or the reason it could not be read.</summary>
/// <param name="Signers">The verdicts, empty when <paramref name="Error"/> is set.</param>
/// <param name="Error">Why the signature could not be checked, or <see langword="null"/>.</param>
internal sealed record VerificationOutcome(IReadOnlyList<SignerVerdict> Signers, string? Error);
