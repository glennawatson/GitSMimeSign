// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Cli;

/// <summary>The action the tool was asked to perform.</summary>
internal enum ToolCommand
{
    /// <summary>No action was given.</summary>
    None = 0,

    /// <summary>Print the usage text.</summary>
    Help = 1,

    /// <summary>Print the tool version.</summary>
    Version = 2,

    /// <summary>List the certificates that can sign.</summary>
    ListKeys = 3,

    /// <summary>Sign data.</summary>
    Sign = 4,

    /// <summary>Verify a signature.</summary>
    Verify = 5,

    /// <summary>More than one action was given.</summary>
    Conflict = 6,
}
