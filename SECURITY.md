# Security Policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub: **Security** tab of this repository -> **Report a vulnerability** (private vulnerability reporting).

Include, when possible:

- Affected file and version or commit.
- Description and impact (e.g. secret not masked by the collector, a way to make the agent run a write command, prompt injection that bypasses the read-only rules).
- Steps to reproduce, using **synthetic data only**. Never send real secrets, snapshots or reports from your machine.

You can expect an acknowledgment within 7 days. Fixes are released as a new tagged version and described in the [CHANGELOG](CHANGELOG.md).

## Scope

In scope:

- `collect.ps1` leaking secrets or reading credential file contents.
- Any path that makes the agent or the scripts change the system, download or run the assessed software.
- Prompt injection that bypasses the agent's rules.

Out of scope:

- Findings reported by the audit about your own machine (that is the tool working as intended).
- Issues in Claude Code itself (report them to Anthropic).
