// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace GitSMimeSign.Tests;

/// <summary>Tests for <see cref="UntrustedDataErrors"/>.</summary>
public class UntrustedDataErrorsTests
{
    /// <summary>Cryptographic and argument errors mean the data could not be read.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task IsReadFailure_CorruptDataErrors_AreRecognised()
    {
        using (Assert.Multiple())
        {
            await Assert.That(UntrustedDataErrors.IsReadFailure(new CryptographicException())).IsTrue();
            await Assert.That(UntrustedDataErrors.IsReadFailure(new ArgumentException())).IsTrue();
        }
    }

    /// <summary>Other errors are not about the data and are left to the caller.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task IsReadFailure_OtherErrors_AreNotRecognised() =>
        await Assert.That(UntrustedDataErrors.IsReadFailure(new InvalidOperationException())).IsFalse();
}
