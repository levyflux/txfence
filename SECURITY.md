# Security Policy

txfence sits in front of a signer. A mistake here can let an agent move funds the policy was meant to stop. Please report suspected vulnerabilities privately.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.4 | Yes |
| 0.1.3 and older | No. Upgrade to 0.1.4. |

0.1.2, 0.1.3 and 0.1.4 were security releases. Check [CHANGELOG.md](CHANGELOG.md) and the [GitHub releases](https://github.com/levyflux/txfence/releases) before reporting a problem against an older tag.

## Reporting a vulnerability

Do not open a public issue, pull request, or discussion that includes vulnerability details, proofs of concept, or steps that move funds.

Report it privately:

1. Open the repository [Security](https://github.com/levyflux/txfence/security) tab and choose **Report a vulnerability**, if that button is available.
2. If it is not available, open a public issue that only asks for a private contact. Do not include the details there.

Include the txfence version, whether you used the library or the MCP server, whether a simulator was configured, and the policy fields that matter. A report against current `main` or the latest npm release is more useful than one against an older tag.

## What to expect

The maintainer will confirm the report, say whether it is already fixed, and keep the details private until a fix is released or the report is shown to be out of date.
