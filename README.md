# GitSMimeSign

<img src="icons/GitSMimeSignIcon.png" alt="GitSMimeSign logo" width="128" align="right">

Sign and check git commits and tags with your S/MIME email certificate. GitSMimeSign is a .NET tool that git runs in place of `gpgsm`. It works with certificates in your operating system's certificate store, including ones on a smart card such as a YubiKey.

Signed commits show as **Verified** on GitHub when the certificate comes from a certificate authority GitHub trusts.

## Get started

You need the [.NET 10 runtime](https://dotnet.microsoft.com/download) or later, and an S/MIME certificate with its private key in your certificate store. The certificate must allow email protection.

1. Install the tool.

   ```sh
   dotnet tool install --global GitSMimeSign
   ```

2. Tell git to use it.

   ```sh
   git config --global gpg.format x509
   git config --global gpg.x509.program gitsmimesign
   ```

3. Sign every commit and tag, if you want that by default.

   ```sh
   git config --global commit.gpgsign true
   git config --global tag.gpgsign true
   ```

Use `--local` in place of `--global` inside a repository to set it up for that repository only.

Git passes your committer email to the tool, and the tool picks the matching certificate. When several certificates match, it picks the one that stays valid longest.

## Choose a certificate

List the certificates that can sign:

```sh
gitsmimesign --list-keys
```

Each entry shows the certificate's ID, its SHA-256 fingerprint, who issued it, its dates and its email addresses. To always sign with one certificate, give git its ID:

```sh
git config --global user.signingkey 0123456789ABCDEF0123456789ABCDEF01234567
```

The tool also accepts the SHA-256 fingerprint, the last 16 or 8 characters of the ID, or an email address.

## Timestamps

Each signature gets a trusted timestamp from a timestamp authority (RFC 3161). The timestamp proves when you signed, so the signature still checks out after your certificate expires. The tool checks the authority's reply before it uses it.

The default authority is `http://timestamp.digicert.com`. To use another, or to turn timestamps off, create `.gitsmimesignconfig` in your home folder:

```ini
[Certificate]
TimeAuthorityUrl = https://timestamp.example.com
```

Set `TimeAuthorityUrl = none` to sign without a timestamp. The `--timestamp-authority` option overrides the file for one run.

## How signatures are checked

When git checks a signature (`git log --show-signature`, `git verify-commit`), the tool checks:

| Check | Result when it fails |
|---|---|
| The signature matches the commit | Bad signature |
| Any timestamp matches the signature and comes from a trusted authority | Bad signature |
| The certificate chains to a root your system trusts, for email protection | Good signature with unknown trust |
| The certificate was valid when signed (the timestamp time) or is valid now | Expired certificate |
| The certificate is not revoked | Revoked certificate |

Git shows a good, trusted signature as `G` in `%G?`. Set `gpg.minTrustLevel` if git should refuse signatures with unknown trust.

## Commands

| Command | Does |
|---|---|
| `--list-keys`, `-K` | Lists the certificates that can sign |
| `--sign`, `-s` | Signs a file or standard input |
| `--detach-sign`, `-b` | Makes a signature that leaves the data out, as git uses |
| `--verify SIG [DATA]` | Checks a signature; give the data for a detached signature, or `-` for standard input |
| `--local-user ID`, `-u ID` | Chooses the certificate |
| `--armor`, `-a` | Writes the signature as text |
| `--timestamp-authority URL`, `-t URL` | Chooses the timestamp authority, or `none` |
| `--include-certs N` | `-2` the chain without the root (default), `-1` the whole chain, `0` none, `1` the signer only |
| `--status-fd N` | Writes the status lines git reads to file descriptor N |
| `--help`, `-h` / `--version` | Shows help / the version |

## Limits

- On Windows, `--status-fd` takes only `1` (standard output) or `2` (standard error), because Windows has no other numbered descriptors. Git uses only these.
- Revocation is checked online. If a revocation server cannot be reached, the check is skipped instead of failing the signature.
- Each signature holds one signer. Git does not support signatures with more than one.

## Report a problem

Report a problem with the [bug form](https://github.com/glennawatson/GitSMimeSign/issues/new?template=bugs.yml). Suggest a change with the [feature form](https://github.com/glennawatson/GitSMimeSign/issues/new?template=features.yml). Report a security problem privately, as the [security policy](SECURITY.md) explains.

## For developers

See the [contributor guide](CONTRIBUTING.md) to run tests and submit a change.

```sh
dotnet build src/GitSMimeSign.slnx
dotnet test --project src/tests/GitSMimeSign.Tests/GitSMimeSign.Tests.csproj
```

The tests include a run of real git against the built tool on Linux, and CsCheck fuzz tests for everything that reads untrusted input.

## License

[MIT](LICENSE).
