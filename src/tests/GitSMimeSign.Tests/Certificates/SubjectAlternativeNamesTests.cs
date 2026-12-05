// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;

using GitSMimeSign.Certificates;

namespace GitSMimeSign.Tests.Certificates;

/// <summary>Tests for <see cref="SubjectAlternativeNames"/>.</summary>
public class SubjectAlternativeNamesTests
{
    /// <summary>Email names are read in order and other kinds of name are skipped.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task ReadEmailAddresses_MixedNames_ReturnsEmailsInOrder()
    {
        var builder = new SubjectAlternativeNameBuilder();
        builder.AddEmailAddress("first@example.com");
        builder.AddDnsName("example.com");
        builder.AddEmailAddress("second@example.com");

        var addresses = SubjectAlternativeNames.ReadEmailAddresses(builder.Build().RawData);

        await Assert.That(addresses).IsEquivalentTo(["first@example.com", "second@example.com"]);
    }

    /// <summary>Data that is not a DER sequence of names, or has bytes after it, gives no addresses.</summary>
    /// <param name="hex">The extension value as hex.</param>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    [Arguments("")]
    [Arguments("04 00")]
    [Arguments("30 05 81 03 61 40 62 00")]
    [Arguments("30 03 81 05 61")]
    public async Task ReadEmailAddresses_MalformedData_ReturnsEmpty(string hex)
    {
        var data = Convert.FromHexString(hex.Replace(" ", string.Empty, StringComparison.Ordinal));

        await Assert.That(SubjectAlternativeNames.ReadEmailAddresses(data)).IsEmpty();
    }
}
