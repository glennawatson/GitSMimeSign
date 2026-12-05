// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using GitSMimeSign.Timestamping;

namespace GitSMimeSign.Tests.Support;

/// <summary>
/// Runs the tool against in-memory streams. Descriptor 1 is standard output and descriptor 2 is a separate status
/// stream, so tests can read signatures and status lines apart.
/// </summary>
internal sealed class ToolHarness : IDisposable
{
    /// <summary>The standard output descriptor.</summary>
    private const int StandardOutputDescriptor = 1;

    /// <summary>The descriptor git uses for status lines when signing.</summary>
    private const int StatusDescriptor = 2;

    /// <summary>The certificates the tool may sign with; each load gets copies, because the tool disposes them.</summary>
    private readonly List<X509Certificate2> _certificates = [];

    /// <summary>Gets standard input.</summary>
    internal MemoryStream Input { get; } = new();

    /// <summary>Gets standard output.</summary>
    internal MemoryStream Output { get; } = new();

    /// <summary>Gets the stream behind descriptor 2.</summary>
    internal MemoryStream Status { get; } = new();

    /// <summary>Gets standard error.</summary>
    internal StringWriter Errors { get; } = new() { NewLine = "\n" };

    /// <summary>Gets or sets a value indicating whether standard input is a pipe.</summary>
    internal bool IsInputRedirected { get; set; } = true;

    /// <summary>Gets or sets the timestamp client.</summary>
    internal ITimestampClient? TimestampClient { get; set; }

    /// <summary>Gets or sets the chain policy.</summary>
    internal X509ChainPolicy ChainPolicy { get; set; } = new();

    /// <summary>Gets or sets the clock's time.</summary>
    internal DateTimeOffset Now { get; set; } = TimeProvider.System.GetUtcNow();

    /// <summary>Gets or sets the config file path; by default a file that does not exist.</summary>
    internal string ConfigPath { get; set; } = Path.Combine(Path.GetTempPath(), $"gitsmimesign-missing-{Guid.NewGuid():N}.ini");

    /// <summary>Gets the text written to standard output.</summary>
    internal string OutputText => Encoding.UTF8.GetString(Output.ToArray());

    /// <summary>Gets the text written to descriptor 2.</summary>
    internal string StatusText => Encoding.UTF8.GetString(Status.ToArray());

    /// <inheritdoc/>
    public void Dispose()
    {
        Input.Dispose();
        Output.Dispose();
        Status.Dispose();
        Errors.Dispose();
    }

    /// <summary>Adds certificates the tool may sign with.</summary>
    /// <param name="certificates">The certificates.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void AddCertificates(params X509Certificate2[] certificates) => _certificates.AddRange(certificates);

    /// <summary>Sets standard input.</summary>
    /// <param name="data">The data.</param>
    internal void SetInput(byte[] data)
    {
        Input.SetLength(0);
        Input.Write(data);
        Input.Position = 0;
    }

    /// <summary>Builds the environment.</summary>
    /// <returns>The environment.</returns>
    internal ToolEnvironment CreateEnvironment() => new(
        Input,
        IsInputRedirected,
        Output,
        Errors,
        descriptor => descriptor switch
        {
            StandardOutputDescriptor => Output,
            StatusDescriptor => Status,
            _ => null,
        },
        LoadCertificates,
        TimestampClient ?? new UnusedTimestampClient(),
        ChainPolicy,
        new FixedTimeProvider(Now),
        ConfigPath);

    /// <summary>Runs the tool.</summary>
    /// <param name="args">The command line.</param>
    /// <returns>The exit code.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Task<int> RunAsync(params string[] args) => GitSMimeSignApp.RunAsync(args, CreateEnvironment(), CancellationToken.None);

    /// <summary>Loads copies of the certificates.</summary>
    /// <returns>The copies.</returns>
    private X509Certificate2Collection LoadCertificates()
    {
        var copies = new X509Certificate2Collection();
        foreach (var certificate in _certificates)
        {
            _ = copies.Add(new(certificate));
        }

        return copies;
    }

    /// <summary>A timestamp client for tests that must not reach one.</summary>
    private sealed class UnusedTimestampClient : ITimestampClient
    {
        /// <inheritdoc/>
        public Task<byte[]> RequestAsync(Uri authority, ReadOnlyMemory<byte> request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("This test does not expect a timestamp request.");
    }
}
