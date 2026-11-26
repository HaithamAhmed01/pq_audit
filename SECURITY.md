# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's
**Security → Report a vulnerability** on this repository. Do not open a
public issue. You should receive a reply within 7 days.

In scope:

- The scanner reading or reporting files outside the scan root.
- Source text, secrets or credentials appearing in CBOM, SARIF or terminal
  output.
- Crashes, hangs or unbounded memory/CPU on a crafted repository.
- Terminal escape or injection through file or package names.
- A false *negative* on an API this README says is detected.

Out of scope: detection gaps listed under "Limits" in the README (please
open a normal issue or a pull request for those).

## Supported versions

Only the latest published version receives fixes.

## Release integrity

Releases are published to pub.dev from GitHub Actions with OIDC (no
long-lived publishing token), from tags created on the default branch.
