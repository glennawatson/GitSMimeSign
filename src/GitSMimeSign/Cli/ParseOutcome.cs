// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Cli;

/// <summary>The result of parsing the command line: the arguments, or the reason they could not be read.</summary>
/// <param name="Arguments">The parsed arguments, or <see langword="null"/> when parsing failed.</param>
/// <param name="Error">The reason parsing failed, or <see langword="null"/> when it succeeded.</param>
internal sealed record ParseOutcome(ToolArguments? Arguments, string? Error);
