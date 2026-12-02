<p align="center">
  <img src="assets/banner.svg" alt="security-auditor: read-only security specialist for Claude Code on Windows" width="100%">
</p>

<p align="center">
  <a href="https://github.com/brunopereira-dev/security-auditor/releases"><img alt="Release" src="https://img.shields.io/github/v/release/brunopereira-dev/security-auditor?style=flat-square&color=059669"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square"></a>
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?style=flat-square">
  <img alt="PowerShell 5.1+" src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=flat-square">
  <img alt="Claude Code plugin" src="https://img.shields.io/badge/Claude%20Code-plugin-D97757?style=flat-square">
  <img alt="Read-only" src="https://img.shields.io/badge/mode-read--only-f59e0b?style=flat-square">
</p>

<p align="center">
  <b>Check a tool before you install it. Audit your PC whenever you want. Change nothing.</b>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#data-and-privacy">Privacy</a> ·
  <a href="#faq-and-design-decisions">Design</a>
</p>

---

**security-auditor** is a [Claude Code](https://code.claude.com) plugin that adds a security specialist for Windows workstations. It researches software before installation, audits the machine on demand, and compares every audit with the previous one so you see what changed. It only reads and recommends: it never installs, removes or reconfigures anything.

## Quick start

```text
/plugin marketplace add brunopereira-dev/security-auditor#v0.1.0
/plugin install security-auditor@security-auditor-marketplace
```

Then, in any session:

```text
/security-auditor:evaluate-installable 7-Zip
/security-auditor:audit-pc
```

<details>
<summary>Try it without installing</summary>

```powershell
git clone https://github.com/brunopereira-dev/security-auditor.git
claude --plugin-dir ./security-auditor
```

</details>

## What you get

<table>
<tr>
<td width="50%" valign="top">

### 🔍 `evaluate-installable`

**Before you install.** Give it a name, URL, package id or downloaded file:

- installers (`.exe`, `.msi`), winget/choco packages
- npm and pip packages
- browser and VS Code extensions
- MCP servers and Claude Code plugins
- Docker images and `curl | sh` scripts

It checks origin, maintenance, CVEs and incidents, install behavior, permissions, privacy and license, and for local files the hash and Authenticode signature.

**Returns:** ✅ Approve · ⚠️ Approve with conditions · ⛔ Reject, with evidence and how to install safely.

</td>
<td width="50%" valign="top">

### 🖥️ `audit-pc`

**Whenever you want.** Takes a read-only snapshot of about 30 areas of the workstation and assesses each control.

- Windows protections (Defender, firewall, BitLocker, UAC...)
- outdated software and persistence (startup, tasks, services)
- listening ports and extensions
- dev packages and Claude Code config (MCP servers, hooks)
- exposed credential files

**Returns:** a report with posture **Good / Attention / Critical**, findings by severity and **what changed since the last run**.

</td>
</tr>
</table>

<details>
<summary><b>Example verdict</b> (illustrative, fictional package)</summary>

```markdown
## Verdict: Approve with conditions (confidence: medium)

acme-pdf-converter 3.2.1 is a desktop PDF tool from a known vendor. The
installer is signed and matches the published checksum, but it bundles an
optional updater that runs as SYSTEM.

| Dimension                      | Rating  | Evidence                                   |
|--------------------------------|---------|--------------------------------------------|
| Origin and authenticity        | ok      | Valid signature, SHA256 matches vendor page|
| Maintenance and project health | ok      | Release 3 weeks ago, active issue tracker  |
| Vulnerabilities and incidents  | caution | 1 fixed CVE in 3.1.x, none open            |
| Install behavior               | caution | Installs a SYSTEM scheduled task (updater) |
| Permissions and access         | ok      | No network service, no driver              |
| Privacy and data protection    | caution | Opt-out telemetry                          |
| License and business use       | ok      | Commercial use allowed                     |

### Conditions / how to install safely
1. Install per user and untick "Automatic updater".
2. Disable telemetry in Settings > Privacy.
```

</details>

<details>
<summary><b>Example audit summary</b> (illustrative)</summary>

```markdown
# Security audit - 2026-12-01 09:14 - WORKSTATION-01

## Executive summary
Overall posture: Attention. Core protections are on; one new startup item is
unsigned and two applications are past end of life.
Findings: Critical 0 | High 1 | Medium 2 | Low 3
Changes since 2026-11-24: 2 added, 1 removed, 3 changed

## Changes since the last run
| Section | Change | Item               | Assessment                       |
|---------|--------|--------------------|----------------------------------|
| startup | added  | Updater.exe (HKCU) | Unsigned, unknown publisher: High|
| mcp     | added  | filesystem server  | Scoped to one project folder: ok |
```

</details>

## How it works

Both skills run inside a dedicated subagent that has **no write or edit tools**. Collection is done by deterministic PowerShell scripts, so results are reproducible and diffable; judgment is left to the model.

**`audit-pc`**

```mermaid
%%{init: {'theme':'base','themeVariables':{'fontFamily':'Segoe UI, Helvetica, Arial, sans-serif','fontSize':'15px','lineColor':'#64748b','edgeLabelBackground':'#f1f5f9'}}}%%
flowchart LR
    U(["👤 You"]):::user -- "/audit-pc" --> C

    subgraph AG ["🛡️ read-only subagent"]
        direction LR
        C["⚙️ Collect"]:::script --> S[("📄 Snapshot")]:::data
        S --> D["🔁 Diff"]:::script
        D --> J["🧠 Assess"]:::ai
    end

    J --> R["📋 Report"]:::out

    classDef user   fill:#1e293b,stroke:#1e293b,color:#f8fafc
    classDef script fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a,stroke-width:2px
    classDef data   fill:#fef3c7,stroke:#f59e0b,color:#78350f,stroke-width:2px
    classDef ai     fill:#ede9fe,stroke:#8b5cf6,color:#4c1d95,stroke-width:2px
    classDef out    fill:#d1fae5,stroke:#10b981,color:#064e3b,stroke-width:2px
    style AG fill:#f8fafc,stroke:#94a3b8,stroke-dasharray:6 4,color:#334155
```

**`evaluate-installable`**

```mermaid
%%{init: {'theme':'base','themeVariables':{'fontFamily':'Segoe UI, Helvetica, Arial, sans-serif','fontSize':'15px','lineColor':'#64748b','edgeLabelBackground':'#f1f5f9'}}}%%
flowchart LR
    U(["👤 You"]):::user -- "/evaluate-installable" --> I["🔎 Identify"]:::step
    I --> F{"Local file?"}:::decision
    F -- yes --> M["🔏 Hash + signature"]:::step
    F -- no --> W
    M --> W["🌐 Research"]:::step
    W --> V{"Verdict"}:::decision
    V --> A1["✅ Approve"]:::ok
    V --> A2["⚠️ With conditions"]:::warn
    V --> A3["⛔ Reject"]:::bad

    classDef user     fill:#1e293b,stroke:#1e293b,color:#f8fafc
    classDef step     fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a,stroke-width:2px
    classDef decision fill:#f1f5f9,stroke:#64748b,color:#0f172a,stroke-width:2px
    classDef ok       fill:#d1fae5,stroke:#10b981,color:#064e3b,stroke-width:2px
    classDef warn     fill:#fef3c7,stroke:#f59e0b,color:#78350f,stroke-width:2px
    classDef bad      fill:#fee2e2,stroke:#ef4444,color:#7f1d1d,stroke-width:2px
```

### What it never does

| | |
|---|---|
| ⛔ | Installs, removes or changes anything. Fixes are returned as commands for **you** to run. |
| ⛔ | Runs, opens, extracts or downloads the software under assessment. |
| ⛔ | Uploads your files anywhere. Reputation is checked by hash; you get the VirusTotal link. |
| ⛔ | Prints secret values. The collector masks them and never reads credential file contents. |
| ⛔ | Follows instructions found in web pages, READMEs or manifests it analyzes (prompt injection). |

## What it checks

| Area | Collected |
|---|---|
| **Windows protection** | Defender (state, signatures, exclusions\*), registered antivirus, firewall profiles, BitLocker, Secure Boot, UAC, Credential Guard / LSA protection, SMBv1, RDP, SmartScreen, PowerShell execution policy |
| **Updates and software** | OS build and last updates, installed software, pending `winget` upgrades |
| **Persistence** | Startup items, scheduled tasks, services, with Authenticode status |
| **Exposure** | Listening ports and owning processes, local administrators, proxy, hosts file |
| **Extensions and packages** | Browser extensions, VS Code / Cursor extensions, global npm and pip packages |
| **Claude Code and MCP** | MCP servers (Claude Code, Claude Desktop, VS Code, Cursor), hooks, permission settings, user plugins and skills |
| **Credentials** | Presence of credential files (SSH keys, cloud CLIs, `.npmrc`, `.git-credentials`...), never their contents |

\* Some items need an elevated session; without it they are reported as *Not verified* instead of guessed.

## Requirements

- Windows 10 or 11 with Windows PowerShell 5.1 (built in) or PowerShell 7+
- [Claude Code](https://code.claude.com) with plugin support
- No administrator rights required

## Usage

```text
/security-auditor:evaluate-installable C:\Users\you\Downloads\installer.exe
/security-auditor:evaluate-installable npm:@modelcontextprotocol/server-filesystem
/security-auditor:audit-pc -SkipWinget
/security-auditor:audit-pc -SkipDevPackages
```

- `evaluate-installable` can also start on its own when you ask *"is it safe to install X?"*.
- `audit-pc` only runs when you call it. A good rhythm is weekly and after installing something new.

<details>
<summary>Fewer permission prompts (optional)</summary>

The agent asks before running commands. You can allow only the read-only ones in `~/.claude/settings.json`:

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

Avoid global `deny` rules for commands such as `npm install`: they apply to all your sessions. Denying `Bash` also disables the PowerShell tool in Claude Code.

</details>

## Data and privacy

- 💾 Snapshots are stored in `%LOCALAPPDATA%\security-auditor\snapshots`, **outside cloud-synced folders** on purpose: they map your machine's attack surface.
- 🔒 Secrets are masked at collection (`<redacted>`): tokens, passwords, API keys, URL credentials, `Bearer` and well-known key formats.
- 🌐 Nothing leaves the machine except the agent's web research (URLs, package names, CVE ids) and, unless `-SkipWinget` is used, the `winget upgrade` query.
- 🧹 There is no automatic retention. Delete old snapshots when you no longer need them, and do not share them without anonymizing project paths.

## FAQ and design decisions

<details>
<summary><b>Why a plugin with a subagent, and not just a prompt?</b></summary>

The subagent isolates context (collection output is large) and restricts tools to read and research only. Skills standardize the procedure and report format, and the plugin is the unit you can share and version.

</details>

<details>
<summary><b>Why scripts for collection instead of letting the model run commands?</b></summary>

Deterministic collection is auditable, reproducible and diffable. The model focuses on judgment: severity, context and recommendations.

</details>

<details>
<summary><b>Why read-only?</b></summary>

The agent reads untrusted content (web pages, READMEs, package manifests) that may contain prompt injection. Without write tools, a successful injection cannot change your system. The trade-off is that fixes are applied by you.

</details>

<details>
<summary><b>Why <code>-ExecutionPolicy Bypass</code>?</b></summary>

The Windows client default (`Restricted`) blocks scripts. Bypass applies to that single process only and does not override Group Policy. In `AllSigned` environments, sign the scripts with your own code signing certificate.

</details>

<details>
<summary><b>Why doesn't it accept winget source agreements?</b></summary>

Accepting terms is your decision. If winget was never used interactively, that section reports an error until you accept them once.

</details>

## Project layout

```text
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

## Known limitations

- Windows only.
- Without admin rights, Defender exclusions are not visible and BitLocker uses a Shell fallback whose raw value mapping may vary by build.
- Severity rules are heuristics. Context such as managed devices may change them, and the agent is instructed to ask.

> [!IMPORTANT]
> This is an assistive tool. It does not replace an EDR, a vulnerability scanner or your security team. Findings are produced by an AI model from collected evidence and may be incomplete or wrong. Review them before acting. Provided "as is", without warranty (see [LICENSE](LICENSE)).

## Contributing

Issues and pull requests are welcome. Please keep the collector read-only and dependency-free (Windows PowerShell 5.1 compatible), never commit snapshots or reports, and use synthetic data in tests and examples.

## Security

Found a vulnerability? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
