# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue: open the repository's
[Security tab](https://github.com/gauravch-code/dependency-track-mcp/security) and choose **Report a vulnerability**.
Only the maintainer sees it.

Useful to include: the version, how you run the server, and the steps that show the problem. Please leave out real API
keys and project names. If a key was exposed, revoke it in Dependency-Track first.

This is a one-person project, so there is no guaranteed response time. You will be credited when the fix is published, unless you would rather not be.

## What counts

For example:

- A triage decision is saved without the user approving it, or something other than what the preview showed is saved.
- The API key ends up in a tool result, an error message, a log, or a request to anything but your Dependency-Track server.
- Code search reads a file outside `DT_CODE_PATH`.
- Something leaves your machine that [the README](README.md#what-leaves-your-machine) doesn't list.

A wrong or incomplete answer is a normal bug, so an [issue](https://github.com/gauravch-code/dependency-track-mcp/issues/new/choose) is fine for that.
For vulnerabilities in Dependency-Track itself, see [its own policy](https://github.com/DependencyTrack/dependency-track/security/policy).

## Supported versions

Fixes go into the latest release only.
