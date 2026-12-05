// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign;

/// <summary>A failure whose message is safe and useful to show the user as it stands.</summary>
public sealed class ToolException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="ToolException"/> class.</summary>
    public ToolException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ToolException"/> class.</summary>
    /// <param name="message">The message to show the user.</param>
    public ToolException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ToolException"/> class.</summary>
    /// <param name="message">The message to show the user.</param>
    /// <param name="innerException">The underlying failure.</param>
    public ToolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
