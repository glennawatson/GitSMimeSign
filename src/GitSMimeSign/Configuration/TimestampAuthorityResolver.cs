// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Configuration;

/// <summary>
/// Chooses the RFC 3161 timestamp authority: the command line wins, then the <c>.gitsmimesignconfig</c> file in the
/// user's home folder, then DigiCert's public authority. The value <c>none</c> turns timestamping off.
/// </summary>
internal static class TimestampAuthorityResolver
{
    /// <summary>The name of the configuration file in the user's home folder.</summary>
    internal const string ConfigFileName = ".gitsmimesignconfig";

    /// <summary>The authority used when none is configured.</summary>
    internal const string DefaultAuthority = "http://timestamp.digicert.com";

    /// <summary>The value that turns timestamping off.</summary>
    internal const string Disabled = "none";

    /// <summary>The configuration section that holds the authority.</summary>
    private const string Section = "Certificate";

    /// <summary>The configuration key that holds the authority.</summary>
    private const string Key = "TimeAuthorityUrl";

    /// <summary>Chooses the authority.</summary>
    /// <param name="commandLineValue">The value given on the command line, or <see langword="null"/>.</param>
    /// <param name="configPath">The path of the configuration file.</param>
    /// <param name="cancellationToken">Stops reading the configuration file.</param>
    /// <returns>The authority, or <see langword="null"/> when timestamping is off.</returns>
    /// <exception cref="ToolException">The chosen value is not an absolute http or https URL.</exception>
    internal static async Task<Uri?> ResolveAsync(string? commandLineValue, string configPath, CancellationToken cancellationToken)
    {
        if (commandLineValue is not null)
        {
            return Parse(commandLineValue, "--timestamp-authority");
        }

        if (File.Exists(configPath))
        {
            var text = await File.ReadAllTextAsync(configPath, cancellationToken).ConfigureAwait(false);
            if (IniReader.GetValue(text, Section, Key) is { Length: > 0 } configured)
            {
                return Parse(configured, configPath);
            }
        }

        return new(DefaultAuthority);
    }

    /// <summary>Reads an authority value.</summary>
    /// <param name="value">The value.</param>
    /// <param name="source">Where the value came from, for errors.</param>
    /// <returns>The authority, or <see langword="null"/> for <see cref="Disabled"/>.</returns>
    /// <exception cref="ToolException">The value is not an absolute http or https URL.</exception>
    private static Uri? Parse(string value, string source)
    {
        if (value.Equals(Disabled, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
        {
            return uri;
        }

        throw new ToolException($"The timestamp authority '{value}' from {source} must be an absolute http or https URL, or 'none'.");
    }
}
