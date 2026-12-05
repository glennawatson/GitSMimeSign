// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using CsCheck;

using GitSMimeSign.Certificates;

namespace GitSMimeSign.Tests.Fuzzing;

/// <summary>Fuzz tests for <see cref="SubjectAlternativeNames"/>, which reads DER from certificates it does not trust.</summary>
public class SubjectAlternativeNamesFuzzTests
{
    /// <summary>The number of inputs tried.</summary>
    private const int Iterations = 3000;

    /// <summary>The longest random input.</summary>
    private const int MaximumBytes = 64;

    /// <summary>The most addresses in one extension.</summary>
    private const int MaximumAddresses = 5;

    /// <summary>The longest random address part.</summary>
    private const int MaximumPartLength = 10;

    /// <summary>Random bytes, and random bytes behind a SEQUENCE header so the inner loop is reached.</summary>
    private static readonly Gen<byte[]> Extension = Gen.Frequency(
        (1, Gen.Byte.Array[0, MaximumBytes]),
        (1, Gen.Byte.Array[0, MaximumBytes].Select(static body => (byte[])[0x30, (byte)body.Length, .. body])));

    /// <summary>Any bytes read without an exception.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ReadEmailAddresses_AnyBytes_DoesNotThrow() =>
        await Assert.That(static () => Extension.Sample(
            static data => SubjectAlternativeNames.ReadEmailAddresses(data) is not null,
            iter: Iterations,
            threads: 1)).ThrowsNothing();

    /// <summary>Addresses written by .NET's builder are read back in order.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ReadEmailAddresses_BuiltExtension_RoundTrips()
    {
        var part = Gen.String[Gen.Char.AlphaNumeric, 1, MaximumPartLength];
        var address = Gen.Select(part, part, static (user, host) => $"{user}@{host}.example");

        await Assert.That(() => address.Array[0, MaximumAddresses].Sample(
            static addresses =>
            {
                var builder = new SubjectAlternativeNameBuilder();
                foreach (var item in addresses)
                {
                    builder.AddEmailAddress(item);
                }

                return SubjectAlternativeNames.ReadEmailAddresses(builder.Build().RawData).SequenceEqual(addresses);
            },
            iter: Iterations,
            threads: 1)).ThrowsNothing();
    }
}
