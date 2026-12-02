---
name: evaluate-installable
description: Assesses the security of a tool BEFORE installing it (.exe/.msi installer, npm/pip/winget/choco package, browser or VS Code extension, MCP server, Claude Code plugin/skill, Docker image, "curl | sh" script) and issues an Approve / Approve with conditions / Reject verdict. Use when the user asks whether something is safe to install, use or add.
argument-hint: <name | URL | path to downloaded file> [usage context]
context: fork
agent: security-auditor:security-auditor
---

# Installable assessment

Target given by the user: **$ARGUMENTS**

Detailed checklist per target type: [references/checklist.md](references/checklist.md). Read it before starting.

## Procedure

1. **Identify the target.** Determine the type (local installer, registry package, extension, MCP server, Claude plugin, container, remote script, SaaS/web app) and the exact identity: canonical name, vendor, version, official source. If the name is ambiguous or look-alike variants exist (typosquatting), list them and determine which one is legitimate.

2. **If it is a local file** (existing path), collect metadata only, without opening or extracting it:
   - `Get-Item -LiteralPath '<file>' | Select-Object FullName, Length, CreationTime, LastWriteTime`
   - `Get-FileHash -LiteralPath '<file>' -Algorithm SHA256`
   - `Get-AuthenticodeSignature -LiteralPath '<file>' | Select-Object Status, StatusMessage, @{n='Signer';e={$_.SignerCertificate.Subject}}, @{n='Issuer';e={$_.SignerCertificate.Issuer}}, @{n='NotAfter';e={$_.SignerCertificate.NotAfter}}`
   - `Get-Content -LiteralPath '<file>' -Stream Zone.Identifier -ErrorAction SilentlyContinue` (download origin URL, if any)
   - Compare the SHA256 with the checksum published by the vendor and provide the VirusTotal link by hash.

3. **Research reputation and risk** following the checklist for the type: origin and publisher, maintenance, CVEs and incidents, install behavior, permissions, data sent to third parties, license.

4. **Rate each dimension** with evidence (table below). One confirmed red flag leads to Reject, regardless of the other dimensions.

5. **Issue the verdict** and, if approved, describe **how to install safely** (pinned version, hash verification, per-user instead of per-machine scope, least privilege, Windows Sandbox or a container for testing, what to monitor afterwards).

## Response format

```
## Verdict: <Approve | Approve with conditions | Reject> (<confidence: high/medium/low>)

<2 to 4 lines: what it is, why this verdict, main risk>

| Dimension | Rating | Evidence |
|---|---|---|
| Origin and authenticity | ok / caution / risk | ... |
| Maintenance and project health | ... | ... |
| Vulnerabilities and incidents | ... | ... |
| Install behavior | ... | ... |
| Permissions and access | ... | ... |
| Privacy and data protection | ... | ... |
| License and business use | ... | ... |

### Red flags
- ... (or "none identified")

### Conditions / how to install safely
1. ...

### Alternatives
- ... (when the verdict is not Approve)

### Gaps
- What could not be verified and how the user can verify it.
```

Never run, download or install the target under any circumstances.
