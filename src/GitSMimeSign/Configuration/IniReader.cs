// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Configuration;

/// <summary>
/// Reads a value from INI text. Section and key names match without regard to case, <c>;</c> and <c>#</c> start
/// comment lines, and the last matching key wins, as in git's own config files.
/// </summary>
internal static class IniReader
{
    /// <summary>Finds the value of a key in a section.</summary>
    /// <param name="text">The INI text.</param>
    /// <param name="section">The section name.</param>
    /// <param name="key">The key name.</param>
    /// <returns>The trimmed value, or <see langword="null"/> when the key is not in the section.</returns>
    internal static string? GetValue(string text, string section, string key)
    {
        ArgumentNullException.ThrowIfNull(text);

        string? value = null;
        var inSection = false;
        foreach (var rawLine in text.AsSpan().EnumerateLines())
        {
            var line = rawLine.Trim();
            if (line.IsEmpty || line[0] is ';' or '#')
            {
                continue;
            }

            if (line[0] == '[')
            {
                inSection = IsSectionHeader(line, section);
                continue;
            }

            if (inSection && ReadValue(line, key) is { } found)
            {
                value = found;
            }
        }

        return value;
    }

    /// <summary>Checks whether a <c>[section]</c> line names a section.</summary>
    /// <param name="line">The trimmed line, which starts with <c>[</c>.</param>
    /// <param name="section">The section name.</param>
    /// <returns>Whether the line opens that section.</returns>
    private static bool IsSectionHeader(ReadOnlySpan<char> line, string section) =>
        line.Length > 1 && line[^1] == ']' && line[1..^1].Trim().Equals(section, StringComparison.OrdinalIgnoreCase);

    /// <summary>Reads the value of a <c>key = value</c> line.</summary>
    /// <param name="line">The trimmed line.</param>
    /// <param name="key">The key name.</param>
    /// <returns>The trimmed value, or <see langword="null"/> when the line does not set the key.</returns>
    private static string? ReadValue(ReadOnlySpan<char> line, string key)
    {
        var equals = line.IndexOf('=');
        return equals > 0 && line[..equals].Trim().Equals(key, StringComparison.OrdinalIgnoreCase)
            ? line[(equals + 1)..].Trim().ToString()
            : null;
    }
}
