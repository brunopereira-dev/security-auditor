<#
.SYNOPSIS
    Compares two snapshots produced by collect.ps1 and prints the diff as JSON (stdout).

.DESCRIPTION
    Read-only: reads the snapshots and writes the result to stdout. Writes no files.

    Without parameters, compares the most recent snapshot in -SnapshotsDir with the previous one.
    With -Current, compares it with the most recent snapshot OLDER than it, in the same folder.
    If there is no previous snapshot, returns firstRun = true.
    If the folder cannot be listed, returns listingError (it never silently claims a first run).

    List sections: added, removed and changed (same id, different fingerprint).
    Object sections: fields whose value changed.

.PARAMETER Current
    Newer snapshot. Default: the most recent one in -SnapshotsDir.

.PARAMETER Previous
    Baseline snapshot. Default: the most recent one older than -Current.

.PARAMETER SnapshotsDir
    Default: the folder of -Current, or %LOCALAPPDATA%\security-auditor\snapshots.
#>
[CmdletBinding()]
param(
    [string]$Current,
    [string]$Previous,
    [string]$SnapshotsDir = (Join-Path $env:LOCALAPPDATA 'security-auditor\snapshots')
)

$ErrorActionPreference = 'Stop'

# Identity (id) and fingerprint of each item per section.
# Same id with a different fingerprint = changed item (e.g. software with a new version).
$rules = @{
    software             = @{ id = { '{0} [{1}]' -f $_.name, $_.scope }; fingerprint = { [string]$_.version } }
    services             = @{ id = { [string]$_.name }; fingerprint = { '{0}|{1}|{2}|{3}' -f $_.path, $_.startMode, $_.runAs, $_.signature.status } }
    scheduledTasks       = @{ id = { '{0}{1}' -f $_.path, $_.name }; fingerprint = { (@($_.actions) | ForEach-Object { '{0} {1} [{2}]' -f $_.executable, $_.arguments, $_.signature.status }) -join ' ; ' } }
    startup              = @{ id = { '{0}|{1}' -f $_.location, $_.name }; fingerprint = { '{0} [{1}]' -f $_.command, $_.signature.status } }
    listeningPorts       = @{ id = { '{0}|{1}|{2}' -f $_.protocol, $_.address, $_.port }; fingerprint = { '{0}|{1}' -f $_.process, $_.path } }
    browserExtensions    = @{ id = { '{0}|{1}|{2}' -f $_.browser, $_.profile, $_.id }; fingerprint = { '{0}|{1}' -f $_.version, (@($_.permissions) -join ',') } }
    editorExtensions     = @{ id = { '{0}|{1}' -f $_.editor, $_.id }; fingerprint = { [string]$_.version } }
    npmGlobalPackages    = @{ id = { [string]$_.name }; fingerprint = { [string]$_.version } }
    pipPackages          = @{ id = { [string]$_.name }; fingerprint = { [string]$_.version } }
    mcpServers           = @{ id = { '{0}|{1}|{2}' -f $_.source, $_.scope, $_.name }; fingerprint = { '{0} {1} {2} env:{3}' -f $_.command, (@($_.args) -join ' '), $_.url, (@($_.envKeys) -join ',') } }
    claudeHooks          = @{ id = { '{0}|{1}|{2}' -f $_.event, $_.matcher, $_.command }; fingerprint = { '' } }
    localAdministrators  = @{ id = { [string]$_.name }; fingerprint = { [string]$_.type } }
    sensitiveFiles       = @{ id = { [string]$_.target }; fingerprint = { '{0}|{1}' -f $_.exists, $_.note } }
    claudeUserExtensions = @{ id = { '{0}|{1}' -f $_.type, $_.name }; fingerprint = { [string]$_.modifiedAt } }
}
# Sections without a rule (hosts, updates, winget...): the content itself is the identity.
$defaultRule = @{ id = { ConvertTo-Json -InputObject $_ -Compress -Depth 8 }; fingerprint = { '' } }

function Get-PropertyNames {
    param($Object)
    if ($null -eq $Object) { return @() }
    return @($Object.PSObject.Properties | ForEach-Object { $_.Name })
}

function ConvertTo-Map {
    param($Items, $Rule)
    $map = @{}
    foreach ($i in @($Items)) {
        if ($null -eq $i) { continue }
        $id = [string]($i | ForEach-Object $Rule.id)
        $fp = [string]($i | ForEach-Object $Rule.fingerprint)
        if (-not $map.ContainsKey($id)) {
            $map[$id] = @{ fingerprints = New-Object System.Collections.Generic.List[string]; item = $i }
        }
        $map[$id].fingerprints.Add($fp)
    }
    foreach ($k in @($map.Keys)) {
        # Same id repeated (e.g. two versions of an extension side by side): combined fingerprint.
        $map[$k].fp = (@($map[$k].fingerprints | Sort-Object -Unique)) -join ' || '
    }
    return $map
}

function Compare-List {
    param($Before, $After, $Rule)
    $a = ConvertTo-Map $Before $Rule
    $b = ConvertTo-Map $After $Rule
    $added = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[object]
    $changed = New-Object System.Collections.Generic.List[object]
    foreach ($k in $b.Keys) {
        if (-not $a.ContainsKey($k)) { $added.Add($b[$k].item) }
        elseif ($a[$k].fp -ne $b[$k].fp) {
            $changed.Add([ordered]@{ id = $k; before = $a[$k].fp; after = $b[$k].fp; item = $b[$k].item })
        }
    }
    foreach ($k in $a.Keys) {
        if (-not $b.ContainsKey($k)) { $removed.Add($a[$k].item) }
    }
    return [ordered]@{
        added   = $added.ToArray()
        removed = $removed.ToArray()
        changed = $changed.ToArray()
    }
}

function Compare-ObjectSection {
    param($Before, $After)
    $fields = @(@(Get-PropertyNames $Before) + @(Get-PropertyNames $After) | Sort-Object -Unique)
    $diffs = New-Object System.Collections.Generic.List[object]
    foreach ($f in $fields) {
        $va = $null; $vb = $null
        if ($null -ne $Before) { $va = $Before.$f }
        if ($null -ne $After) { $vb = $After.$f }
        $ja = ConvertTo-Json -InputObject $va -Compress -Depth 8
        $jb = ConvertTo-Json -InputObject $vb -Compress -Depth 8
        if ($ja -ne $jb) { $diffs.Add([ordered]@{ field = $f; before = $va; after = $vb }) }
    }
    return , $diffs.ToArray()
}

function Read-Snapshot {
    param([string]$Path)
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

# --- Snapshot selection ------------------------------------------------------

$listingError = $null
$found = $null
if (-not $Current -or -not $Previous) {
    # With -Current, the natural reference is its own folder.
    if ($Current -and -not $PSBoundParameters.ContainsKey('SnapshotsDir')) {
        $SnapshotsDir = Split-Path -Parent $Current
    }
    $files = @()
    try {
        $files = @(Get-ChildItem -LiteralPath $SnapshotsDir -Filter 'snapshot-*.json' -File -ErrorAction Stop)
    }
    catch {
        # A listing failure must never turn into a silent "first run".
        $listingError = $_.Exception.Message
        try { $files = @([IO.Directory]::GetFiles($SnapshotsDir, 'snapshot-*.json') | ForEach-Object { Get-Item -LiteralPath $_ }) }
        catch { $listingError += ' | fallback: ' + $_.Exception.Message }
    }
    $files = @($files | Sort-Object Name -Descending)
    $found = $files.Count
    if (-not $Current) {
        if ($files.Count -lt 1) { throw "No snapshot found in $SnapshotsDir. $listingError" }
        $Current = $files[0].FullName
    }
    if (-not $Previous) {
        $currentName = Split-Path -Leaf $Current
        # Only snapshots older than the current one (the file name holds the timestamp).
        $older = @($files | Where-Object { $_.Name -lt $currentName })
        if ($older.Count -ge 1) { $Previous = $older[0].FullName }
    }
}

if (-not $Previous) {
    [ordered]@{
        firstRun       = ($null -eq $listingError)
        diffPerformed  = $false
        current        = $Current
        snapshotsDir   = $SnapshotsDir
        snapshotsFound = $found
        listingError   = $listingError
    } | ConvertTo-Json
    return
}

# --- Comparison --------------------------------------------------------------

$sa = Read-Snapshot $Previous
$sb = Read-Snapshot $Current

$result = [ordered]@{
    firstRun                = $false
    diffPerformed           = $true
    previous                = $Previous
    current                 = $Current
    previousCollectedAt     = $sa.collectedAt
    currentCollectedAt      = $sb.collectedAt
    schemaWarning           = $null
    sectionsWithErrors      = New-Object System.Collections.Generic.List[object]
    skippedSections         = New-Object System.Collections.Generic.List[string]
    sectionsWithoutBaseline = New-Object System.Collections.Generic.List[string]
    changes                 = [ordered]@{}
}
if ($sa.schemaVersion -ne $sb.schemaVersion) {
    $result.schemaWarning = "Different schema versions ($($sa.schemaVersion) -> $($sb.schemaVersion)); the diff may be noisy."
}

$names = @(@(Get-PropertyNames $sa.sections) + @(Get-PropertyNames $sb.sections) | Sort-Object -Unique)
foreach ($n in $names) {
    $xa = $sa.sections.$n
    $xb = $sb.sections.$n
    if ($null -eq $xb) { continue }
    if (-not $xb.ok) {
        # A section skipped by parameter (-SkipWinget, -SkipDevPackages) is not an error.
        if ([string]$xb.error -like 'skipped*') { $result.skippedSections.Add($n) }
        else { $result.sectionsWithErrors.Add([ordered]@{ section = $n; error = $xb.error }) }
        continue
    }
    if ($null -eq $xa -or -not $xa.ok) { $result.sectionsWithoutBaseline.Add($n); continue }

    if ($xb.kind -eq 'list') {
        $rule = $rules[$n]
        if ($null -eq $rule) { $rule = $defaultRule }
        $r = Compare-List $xa.data $xb.data $rule
        if (($r.added.Count + $r.removed.Count + $r.changed.Count) -gt 0) { $result.changes[$n] = $r }
    }
    else {
        $d = Compare-ObjectSection $xa.data $xb.data
        if ($d.Count -gt 0) { $result.changes[$n] = $d }
    }
}

$result | ConvertTo-Json -Depth 10
