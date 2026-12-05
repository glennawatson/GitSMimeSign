# Contributing to GitSMimeSign

## Where to find things

- [README](https://github.com/glennawatson/GitSMimeSign#readme): what the tool does, with usage examples.
- [NuGet packages](https://www.nuget.org/packages/GitSMimeSign): [GitSMimeSign](https://www.nuget.org/packages/GitSMimeSign).
- [Releases](https://github.com/glennawatson/GitSMimeSign/releases): version notes for each release.
- [Discussions](https://github.com/glennawatson/GitSMimeSign/discussions): questions, ideas and help with using the tool.

## Report a bug or request a feature

For a bug, include the version, your operating system, and the command you ran and the smallest project or solution that show the problem. Describe what you expected and what happened. For a feature request, describe the task you want to complete and give an example of the result you need. [Open a bug report or feature request](https://github.com/glennawatson/GitSMimeSign/issues/new/choose).

If you suspect a security vulnerability, report it privately. [Security policy](SECURITY.md).

## Build and test

Install the .NET 11 SDK and the .NET 10 runtime to build and test both target frameworks. Start in the root of your checkout.

```sh
cd src
dotnet build GitSMimeSign.slnx -c Release
dotnet test --project tests/GitSMimeSign.Tests/GitSMimeSign.Tests.csproj -c Release
```

Add automated tests for major new functionality. For a bug fix, add or extend a test that reproduces the reported behaviour and passes with the fix. Keep it alongside tests for the same part of the tool. [Tests](src/tests/GitSMimeSign.Tests).

## Submit a pull request

1. Fork the repository and create a branch from `main`.
2. Keep the change focused and follow the repository’s [editor settings](.editorconfig). If the change affects a public API or command line option, update the README.
3. Open a pull request against `main`. Describe what changes for users, link any related issue, and list the checks you ran.
