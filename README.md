# security-auditor

A Claude Code plugin that adds a **read-only** security specialist for Windows workstations.

- **`/security-auditor:evaluate-installable`** assesses a tool *before* you install it (installers, npm/pip/winget packages, browser and VS Code extensions, MCP servers, Claude Code plugins, Docker images, `curl | sh` scripts) and returns **Approve / Approve with conditions / Reject**, with evidence.
- **`/security-auditor:audit-pc`** audits the security posture of the computer on demand and shows **what changed since the previous run**.

> **Disclaimer.** This is an assistive tool. It does not replace an EDR, a vulnerability scanner or your security team. Findings are produced by an AI model from collected evidence and may be incomplete or wrong. Review them before acting. Provided "as is", without warranty (see [LICENSE](LICENSE)).

## What it never does

- Installs, removes or changes anything on the system. Fixes are returned as recommendations with a suggested command for **you** to run.
- Runs, opens, extracts or downloads the software under assessment.
- Uploads files to external services (reputation is checked by hash; you get the VirusTotal link).
- Prints secret values. The collector masks secrets and never reads credential file contents.

## Requirements

- Windows 10 or 11, Windows PowerShell 5.1 (built in) or PowerShell 7+.
- [Claude Code](https://code.claude.com) with plugin support.
- No administrator rights needed. Some checks are more complete when elevated and are reported as "Not verified" otherwise.

## Install

**Try it without installing** (loads the plugin for one session):

```powershell
git clone https://github.com/brunopereira-dev/security-auditor.git
claude --plugin-dir ./security-auditor
```

**Install** (the repository is also a marketplace):

```
/plugin marketplace add brunopereira-dev/security-auditor
/plugin install security-auditor@security-auditor-marketplace
```

Pin a release tag for reproducibility, e.g. `/plugin marketplace add brunopereira-dev/security-auditor#v0.1.0`. Third-party marketplaces have auto-update off by default. Keep it that way and review each new version before updating, as you would for any code that runs on your machine.

## Usage

```
/security-auditor:evaluate-installable 7-Zip
/security-auditor:evaluate-installable C:\Users\you\Downloads\installer.exe
/security-auditor:evaluate-installable npm:@modelcontextprotocol/server-filesystem
/security-auditor:audit-pc
/security-auditor:audit-pc -SkipWinget
```

- `evaluate-installable` can also be triggered automatically when you ask "is it safe to install X?".
- `audit-pc` only runs when you call it. Run it regularly (e.g. weekly, or after installing something); each run is compared with the previous one.
- The agent asks for approval before running commands. To reduce prompts, you can allow only the read-only ones in your `~/.claude/settings.json`:

```json
{
  "permissions": {
    "allow": [
      "PowerShell(Get-FileHash *)",
      "PowerShell(Get-AuthenticodeSignature *)",
      "PowerShell(powershell.exe -NoProfile -ExecutionPolicy Bypass -File *collect.ps1*)",
      "PowerShell(powershell.exe -NoProfile -ExecutionPolicy Bypass -File *compare.ps1*)"
    ]
  }
}
```

Do not add global `deny` rules for commands such as `npm install`: they apply to all your sessions. Note that denying `Bash` also disables the PowerShell tool in Claude Code.

## How it works

```
security-auditor/
├── .claude-plugin/
│   ├── plugin.json                  # plugin manifest
│   └── marketplace.json             # makes the repo installable as a marketplace
├── agents/
│   └── security-auditor.md          # the specialist: rules, sources, severity scale
└── skills/
    ├── evaluate-installable/
    │   ├── SKILL.md                 # procedure and verdict format
    │   └── references/checklist.md  # criteria per target type
    └── audit-pc/
        ├── SKILL.md                 # procedure and report format
        ├── references/controls.md   # controls, expected values, severity
        └── scripts/
            ├── collect.ps1          # read-only JSON snapshot
            └── compare.ps1          # diff between snapshots
```

Both skills run in the `security-auditor` subagent (`context: fork`). It has read and research tools only (`Read`, `Grep`, `Glob`, `PowerShell`, `WebSearch`, `WebFetch`); write and edit tools are disallowed.

`audit-pc` uses deterministic scripts for collection and leaves the judgment to the agent:

1. `collect.ps1` gathers about 30 sections: Defender, firewall, BitLocker, Secure Boot, UAC, Credential Guard, SMBv1, RDP, SmartScreen, local admins, proxy, hosts, installed software, pending winget upgrades, startup items, scheduled tasks, services and their signatures, listening ports, browser and editor extensions, global npm/pip packages, MCP servers (Claude Code, Claude Desktop, VS Code, Cursor), Claude Code hooks and permissions, and the presence of credential files.
2. `compare.ps1` diffs it against the previous snapshot.
3. The agent assesses the snapshot against `controls.md` and writes the report.

## Data and privacy

| Item | Location |
|---|---|
| Snapshots | `%LOCALAPPDATA%\security-auditor\snapshots` |

- Snapshots are kept **outside cloud-synced folders** on purpose: they map your machine's attack surface (software, services, ports, extensions, MCP servers, project paths).
- Secrets are masked at collection (`<redacted>`). Credential files are never read; only their existence is recorded, plus a boolean for plaintext tokens in two cases.
- Snapshots may contain project paths and names. Do not share them; anonymize before sending them to anyone.
- Nothing leaves the machine except web research by the agent (URLs, package names, CVE ids) and, unless `-SkipWinget` is used, the `winget upgrade` query.
- There is no automatic retention: delete old snapshots when you no longer need them.

## Design decisions

| Decision | Rationale | Trade-off |
|---|---|---|
| Plugin with a subagent and skills | The subagent isolates context (collection output is large) and restricts tools; skills standardize the procedure; the plugin is the shareable unit. | A persona/output style would neither isolate context nor restrict tools. |
| Script collection, agent analysis | Deterministic, auditable and diffable collection; judgment stays with the model. | Collection by the agent itself would not be reproducible. |
| Read-only | The agent reads untrusted content (READMEs, web pages, manifests) that may contain prompt injection. | Fixes require manual action. |
| `-ExecutionPolicy Bypass`, process scope | Windows client default policy (`Restricted`) blocks scripts; Bypass applies to that single run only. | It does not override Group Policy (`MachinePolicy`/`UserPolicy`). In `AllSigned` environments, sign the scripts with your own code signing certificate. |
| No `--accept-source-agreements` for winget | Accepting terms is the user's decision. | If winget was never used interactively, that section reports an error until you accept the terms once. |

## Known limitations

- Windows only.
- Without admin rights: Defender exclusions are not visible, and BitLocker uses a Shell fallback whose raw value mapping (1 = on, 2 = off, ...) may vary by build.
- Severity rules are heuristics; context (managed devices, internal environments) may change them. The agent is instructed to ask.

## Contributing

Issues and pull requests are welcome. Please:

- Keep the collector read-only and dependency-free (Windows PowerShell 5.1 compatible).
- Never commit snapshots or reports.
- Use synthetic data in tests and examples.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[Apache License 2.0](LICENSE)
