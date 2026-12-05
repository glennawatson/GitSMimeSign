// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Tests;

/// <summary>Tests for <see cref="ToolException"/>.</summary>
public class ToolExceptionTests
{
    /// <summary>A message.</summary>
    private const string Message = "message";

    /// <summary>The message and inner exception are kept by each constructor.</summary>
    /// <returns>A task that completes when the test is done.</returns>
    [Test]
    public async Task Constructors_KeepMessageAndInnerException()
    {
        var inner = new InvalidOperationException("inner");

        using (Assert.Multiple())
        {
            await Assert.That(new ToolException().Message).IsNotEmpty();
            await Assert.That(new ToolException(Message).Message).IsEqualTo(Message);
            await Assert.That(new ToolException(Message, inner).InnerException).IsSameReferenceAs(inner);
        }
    }
}
