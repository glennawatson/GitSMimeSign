// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;
using System.Text;

using GitSMimeSign.Certificates;
using GitSMimeSign.Commands;
using GitSMimeSign.Configuration;
using GitSMimeSign.Timestamping;
using GitSMimeSign.Trust;

namespace GitSMimeSign;

/// <summary>The entry point: connects the tool to the real console, certificate store, network and clock.</summary>
internal static class Program
{
    /// <summary>Runs the tool.</summary>
    /// <param name="args">The command line.</param>
    /// <returns>The exit code.</returns>
    internal static async Task<int> Main(string[] args)
    {
        using var httpClient = HttpTimestampClient.CreateHttpClient();
        var standardOutput = Console.OpenStandardOutput();
        var standardErrorStream = Console.OpenStandardError();
        var standardError = new StreamWriter(standardErrorStream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), leaveOpen: true) { NewLine = "\n" };
        await using (standardError.ConfigureAwait(false))
        {
            var environment = new ToolEnvironment(
                Console.OpenStandardInput(),
                Console.IsInputRedirected,
                standardOutput,
                standardError,
                descriptor => StatusStreams.Open(descriptor, standardOutput, standardErrorStream, OperatingSystem.IsWindows()),
                static () => CertificateStoreReader.Read(nameof(StoreName.My), StoreLocation.CurrentUser),
                new HttpTimestampClient(httpClient),
                ChainValidator.CreateSystemPolicy(),
                TimeProvider.System,
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), TimestampAuthorityResolver.ConfigFileName));

            // Ctrl+C ends the process, which is all a short-lived signing tool needs.
            return await GitSMimeSignApp.RunAsync(args, environment, CancellationToken.None).ConfigureAwait(false);
        }
    }
}
