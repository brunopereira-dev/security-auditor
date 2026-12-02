---
name: audit-pc
description: Read-only, on-demand security posture audit of this Windows workstation (Defender, firewall, BitLocker, UAC, updates, outdated software, persistence, listening ports, extensions, dev packages, Claude Code MCP servers and hooks, exposed credentials), with a diff against the previous run.
argument-hint: [-SkipWinget] [-SkipDevPackages]
disable-model-invocation: true
context: fork
agent: security-auditor:security-auditor
---

# Workstation security audit

Extra parameters passed to the collector: `$ARGUMENTS`

Assessment criteria: [references/controls.md](references/controls.md). Read it before analyzing.

## Procedure

1. **Collection.** Run exactly this (the script is read-only and writes the snapshot to `%LOCALAPPDATA%\security-auditor\snapshots`):

   ```
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "${CLAUDE_SKILL_DIR}/scripts/collect.ps1" $ARGUMENTS
   ```

   The last line of the output is the path of the generated snapshot.

2. **Diff against the previous run:**

   ```
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "${CLAUDE_SKILL_DIR}/scripts/compare.ps1" -Current "<snapshot path>"
   ```

   - If `firstRun` is `true`, state that this run becomes the baseline.
   - If `listingError` is set, do **not** treat it as a first run: report under "Not verified" that the diff was not performed, with the error and `snapshotsFound`.
   - Sections in `skippedSections` were skipped on purpose (`-SkipWinget`, `-SkipDevPackages`); mention them only in "Not verified".
   - Read the snapshot section by section (Grep for the section name, then Read with offset/limit); do not reread the whole file several times.

3. **Analysis.** Assess every control in `controls.md` against the snapshot.
   - **New or changed** items in the diff get priority: check signature and publisher and, if unknown, research their reputation.
   - Sections with `ok: false` go to "Not verified", with the reason (usually missing administrator rights).
   - For potentially outdated or end-of-life software, confirm with sources (endoflife.date, vendor, OSV) before stating it.

4. **Report.** Answer in the format below. Change nothing on the system; fixes are recommendations with the suggested command for the user to run.

## Report format

```
# Security audit - <date/time> - <computer>

## Executive summary
Overall posture: <Good | Attention | Critical>. <2 to 3 lines.>
Findings: Critical N | High N | Medium N | Low N
Changes since <previous run date>: <N added, N removed, N changed | first run>

## Changes since the last run
| Section | Change | Item | Assessment |
|---|---|---|---|

## Findings
### [CRITICAL] <title>
- Evidence: ...
- Risk: ...
- Recommendation: ... (suggested command, not executed)

(sorted by severity)

## Compliant controls
Short list of what is fine.

## Not verified
| Section | Reason | How to verify |
|---|---|---|

## Files
- Snapshot: <path>
- Compared with: <path or "n/a">
```

Never include secret values in the report; the snapshot already masks them and you must not read credential files.
