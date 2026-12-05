// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace GitSMimeSign.Timestamping;

/// <summary>The result of checking a signer's timestamps.</summary>
/// <param name="State">Whether the timestamps are present and trustworthy.</param>
/// <param name="Time">The earliest trusted time, when <paramref name="State"/> is <see cref="TimestampState.Valid"/>.</param>
internal sealed record TimestampCheck(TimestampState State, DateTimeOffset? Time);
