// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace GitSMimeSign.Tests.Support;

/// <summary>Runs a CsCheck sample and describes how it failed, including the exception the property threw.</summary>
internal static class FuzzFailure
{
    /// <summary>Runs a sample.</summary>
    /// <param name="sample">The sample to run.</param>
    /// <returns><see langword="null"/> when every case passed, otherwise the seed and the property's exception.</returns>
    internal static string? Describe(Action sample)
    {
        ArgumentNullException.ThrowIfNull(sample);

        try
        {
            sample();
            return null;
        }
        catch (CsCheckException ex)
        {
            // CsCheck's own message names only the seed; the exception the property threw is the inner one.
            return $"{ex.Message}{Environment.NewLine}{ex.InnerException}";
        }
    }
}
