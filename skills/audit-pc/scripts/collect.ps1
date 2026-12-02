<#
.SYNOPSIS
    READ-ONLY collection of the security posture of a Windows 10/11 workstation.
    Produces a JSON snapshot for analysis and comparison with previous runs.

.DESCRIPTION
    Guarantees:
      - Does not change system settings, install or remove anything.
      - Does not send data off the machine (only exception: 'winget upgrade' queries the
        winget source to find outdated packages; use -SkipWinget to avoid it).
      - Never reads or writes the contents of credential files. For those it records only
        existence and, in a few cases, a boolean telling whether a plaintext token exists.
      - Arguments/values that look like secrets are masked as <redacted>.
      - Only disk side effect: creates the output folder and writes the JSON snapshot.

    Runs without administrator rights. Some sections are more complete when elevated
    (e.g. Defender exclusions); when access is missing the section records ok=false and the error.

    Compatible with Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER OutputDir
    Folder where the snapshot is written. Default: %LOCALAPPDATA%\security-auditor\snapshots
    (intentionally outside cloud-synced folders such as OneDrive).

.PARAMETER SkipWinget
    Do not run 'winget upgrade' (avoids a network query and speeds up collection).

.PARAMETER SkipDevPackages
    Do not list global npm and pip packages.

.OUTPUTS
    Full path of the generated snapshot.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path $env:LOCALAPPDATA 'security-auditor\snapshots'),
    [switch]$SkipWinget,
    [switch]$SkipDevPackages
)

$ErrorActionPreference = 'Stop'
$SchemaVersion = 1

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Invoke-Collection {
    # Runs a collection block isolating failures. A failing section does not stop the others.
    param(
        [Parameter(Mandatory)][ValidateSet('list', 'object')][string]$Kind,
        [Parameter(Mandatory)][scriptblock]$Block
    )
    try {
        if ($Kind -eq 'list') { $data = @(& $Block) } else { $data = & $Block }
        return [ordered]@{ kind = $Kind; ok = $true; data = $data }
    }
    catch {
        return [ordered]@{ kind = $Kind; ok = $false; error = $_.Exception.Message }
    }
}

function Format-Date {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToString('o') }
    return [string]$Value
}

$SecretKeyPattern = '(?i)(token|secret|passw|pwd|api[_-]?key|apikey|auth|credential|bearer|private[_-]?key|connection[_-]?string|client[_-]?secret)'

function Hide-SecretText {
    # Masks common secret patterns inside free text (command lines, URLs).
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = $Text
    $t = $t -replace '(?i)(://[^/\s:@]+:)[^@\s]+@', '$1<redacted>@'
    $t = $t -replace '(?i)([?&](?:token|key|apikey|api_key|access_token|secret|sig|signature|password)=)[^&\s"]+', '$1<redacted>'
    $t = $t -replace '(?i)\b(sk-[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|xox[abpr]-[A-Za-z0-9\-]{8,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{20,})', '<redacted>'
    # Stops at '&' (query string) and does not re-mask values already redacted.
    $t = $t -replace '(?i)((?:--?)?(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|client[_-]?secret)\s*[=:]\s*)(?!<redacted>)("[^"]*"|[^\s&]+)', '$1<redacted>'
    # Flag followed by a space-separated value: --api-key VALUE / --token "VALUE"
    $t = $t -replace '(?i)(--?(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|client[_-]?secret|auth[_-]?token|access[_-]?token)\s+)("[^"]*"|[^\s\-<]\S*)', '$1<redacted>'
    $t = $t -replace '(?i)(bearer\s+)[A-Za-z0-9\._\-~+/]+=*', '$1<redacted>'
    return $t
}

function Hide-SecretArguments {
    # Masks secrets in an argument list (e.g. MCP server args).
    param($Arguments)
    $out = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Arguments) { return , $out.ToArray() }
    $hideNext = $false
    foreach ($a in @($Arguments)) {
        $s = [string]$a
        if ($hideNext) { $out.Add('<redacted>'); $hideNext = $false; continue }
        if ($s -match '^(--?[^=\s]+)=(.+)$') {
            # Keep the flag before the next -match, which overwrites $Matches.
            $flag = $Matches[1]
            if ($flag -match $SecretKeyPattern) { $out.Add("$flag=<redacted>"); continue }
        }
        if ($s -match '^--?[A-Za-z]' -and $s -match $SecretKeyPattern) {
            $out.Add($s); $hideNext = $true; continue
        }
        $out.Add((Hide-SecretText $s))
    }
    return , $out.ToArray()
}

function Get-ExecutablePath {
    # Extracts the executable path from a command line.
    param([string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    $l = [Environment]::ExpandEnvironmentVariables($Line.Trim())
    if ($l.StartsWith('"')) {
        $end = $l.IndexOf('"', 1)
        if ($end -gt 1) { return $l.Substring(1, $end - 1) }
    }
    if ($l -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|com|scr|msi))(\s|$|,)') { return $Matches[1] }
    return ($l -split '\s+')[0]
}

$SignatureCache = @{}
function Get-Signature {
    # Authenticode status (Valid, NotSigned, HashMismatch...) and signer of a file.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    if ($SignatureCache.ContainsKey($Path)) { return $SignatureCache[$Path] }
    $r = $null
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            $r = [ordered]@{ status = 'FileNotFound'; signer = $null }
        }
        else {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path
            $signer = $null
            if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
            $r = [ordered]@{ status = [string]$sig.Status; signer = $signer }
        }
    }
    catch {
        # Tell known causes apart to avoid false alarms during analysis.
        $status = 'VerificationError'
        if ($Path -like '*\WindowsApps\*') { $status = 'StorePackage' }
        elseif ($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)access.*denied|acesso negado') { $status = 'AccessDenied' }
        $r = [ordered]@{ status = $status; signer = $null; error = $_.Exception.Message }
    }
    $SignatureCache[$Path] = $r
    return $r
}

function Get-RegistryValue {
    param([string]$Key, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch { return $null }
}

function Read-JsonSafe {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
    catch { return $null }
}

function Get-PropertyNames {
    param($Object)
    if ($null -eq $Object) { return @() }
    return @($Object.PSObject.Properties | ForEach-Object { $_.Name })
}

function ConvertTo-McpEntry {
    # Normalizes an MCP server entry WITHOUT env/header values.
    param([string]$Source, [string]$Scope, [string]$Name, $Server)
    return [ordered]@{
        source     = $Source
        scope      = $Scope
        name       = $Name
        type       = [string]$Server.type
        command    = [string]$Server.command
        args       = Hide-SecretArguments $Server.args
        url        = Hide-SecretText ([string]$Server.url)
        envKeys    = Get-PropertyNames $Server.env
        headerKeys = Get-PropertyNames $Server.headers
    }
}

function Get-McpServers {
    param([string]$Path, [string]$Source, [string]$Key = 'mcpServers', [string]$Scope = 'user')
    $json = Read-JsonSafe $Path
    if ($null -eq $json -or $null -eq $json.$Key) { return @() }
    $list = @()
    foreach ($p in $json.$Key.PSObject.Properties) { $list += ConvertTo-McpEntry $Source $Scope $p.Name $p.Value }
    return $list
}

$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
catch { }

$sections = [ordered]@{}

# ---------------------------------------------------------------------------
# System posture
# ---------------------------------------------------------------------------

$sections.system = Invoke-Collection -Kind object -Block {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [ordered]@{
        name           = $os.Caption
        version        = $os.Version
        build          = $os.BuildNumber
        displayVersion = Get-RegistryValue $cv 'DisplayVersion'
        ubr            = Get-RegistryValue $cv 'UBR'
        lastBoot       = Format-Date $os.LastBootUpTime
        architecture   = $os.OSArchitecture
    }
}

$sections.updates = Invoke-Collection -Kind list -Block {
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 | ForEach-Object {
        [ordered]@{ id = $_.HotFixID; description = $_.Description; installedOn = Format-Date $_.InstalledOn }
    }
}

$sections.defender = Invoke-Collection -Kind object -Block {
    $s = Get-MpComputerStatus
    $exclusions = $null
    try {
        $p = Get-MpPreference
        $exclusions = [ordered]@{
            paths      = @($p.ExclusionPath)
            processes  = @($p.ExclusionProcess)
            extensions = @($p.ExclusionExtension)
        }
    }
    catch { $exclusions = 'unavailable: ' + $_.Exception.Message }
    [ordered]@{
        runningMode          = [string]$s.AMRunningMode
        serviceEnabled       = $s.AMServiceEnabled
        antivirusEnabled     = $s.AntivirusEnabled
        realTimeProtection   = $s.RealTimeProtectionEnabled
        behaviorMonitor      = $s.BehaviorMonitorEnabled
        downloadProtection   = $s.IoavProtectionEnabled
        networkInspection    = $s.NISEnabled
        tamperProtection     = $s.IsTamperProtected
        signatureUpdatedAt   = Format-Date $s.AntivirusSignatureLastUpdated
        signatureAgeDays     = $s.AntivirusSignatureAge
        daysSinceQuickScan   = $s.QuickScanAge
        daysSinceFullScan    = $s.FullScanAge
        exclusions           = $exclusions
    }
}

$sections.registeredAntivirus = Invoke-Collection -Kind list -Block {
    Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | ForEach-Object {
        [ordered]@{ name = $_.displayName; productState = $_.productState; executable = $_.pathToSignedProductExe }
    }
}

$sections.firewall = Invoke-Collection -Kind list -Block {
    Get-NetFirewallProfile | ForEach-Object {
        [ordered]@{
            profile         = $_.Name
            enabled         = [string]$_.Enabled
            defaultInbound  = [string]$_.DefaultInboundAction
            defaultOutbound = [string]$_.DefaultOutboundAction
            notifyOnListen  = [string]$_.NotifyOnListen
        }
    }
}

$sections.bitlocker = Invoke-Collection -Kind object -Block {
    $r = [ordered]@{ drive = $env:SystemDrive; source = $null; protection = $null; detail = $null }
    try {
        $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
        $r.source = 'Get-BitLockerVolume'
        $r.protection = [string]$v.ProtectionStatus
        $r.detail = [ordered]@{ status = [string]$v.VolumeStatus; method = [string]$v.EncryptionMethod; percentage = $v.EncryptionPercentage }
    }
    catch {
        # Non-admin fallback: Shell property. Raw value: 1=on, 2=off, 3=encrypting,
        # 4=decrypting, 5=suspended, 6=on/locked (mapping to be confirmed per build).
        $shell = New-Object -ComObject Shell.Application
        $r.source = 'Shell.Application (non-admin)'
        $r.protection = $shell.NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
    }
    $r
}

$sections.secureBoot = Invoke-Collection -Kind object -Block {
    [ordered]@{ uefiSecureBootEnabled = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled' }
}

$sections.uac = Invoke-Collection -Kind object -Block {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    [ordered]@{
        enableLUA                  = Get-RegistryValue $k 'EnableLUA'
        consentPromptBehaviorAdmin = Get-RegistryValue $k 'ConsentPromptBehaviorAdmin'
        promptOnSecureDesktop      = Get-RegistryValue $k 'PromptOnSecureDesktop'
    }
}

$sections.credentialProtection = Invoke-Collection -Kind object -Block {
    $dg = $null
    try {
        $d = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
        $dg = [ordered]@{
            servicesConfigured = @($d.SecurityServicesConfigured)
            servicesRunning    = @($d.SecurityServicesRunning)
            vbsStatus          = $d.VirtualizationBasedSecurityStatus
        }
    }
    catch { $dg = 'unavailable: ' + $_.Exception.Message }
    [ordered]@{
        lsaRunAsPPL = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
        deviceGuard = $dg
    }
}

$sections.smb1 = Invoke-Collection -Kind object -Block {
    $drv = Get-Service -Name 'mrxsmb10' -ErrorAction SilentlyContinue
    [ordered]@{
        serverRegistryValue = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
        clientDriver        = $(if ($drv) { [string]$drv.Status } else { 'absent' })
    }
}

$sections.rdp = Invoke-Collection -Kind object -Block {
    [ordered]@{
        fDenyTSConnections = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
        nlaRequired        = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    }
}

$sections.smartScreen = Invoke-Collection -Kind object -Block {
    [ordered]@{
        policyEnableSmartScreen = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
        explorerSmartScreen     = Get-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    }
}

$sections.powershellExecutionPolicy = Invoke-Collection -Kind list -Block {
    Get-ExecutionPolicy -List | ForEach-Object { [ordered]@{ scope = [string]$_.Scope; policy = [string]$_.ExecutionPolicy } }
}

$sections.localAdministrators = Invoke-Collection -Kind list -Block {
    Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object {
        [ordered]@{ name = [string]$_.Name; type = [string]$_.ObjectClass; source = [string]$_.PrincipalSource }
    }
}

$sections.proxy = Invoke-Collection -Kind object -Block {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    [ordered]@{
        enabled = Get-RegistryValue $k 'ProxyEnable'
        server  = Get-RegistryValue $k 'ProxyServer'
        pac     = Hide-SecretText ([string](Get-RegistryValue $k 'AutoConfigURL'))
    }
}

$sections.hosts = Invoke-Collection -Kind list -Block {
    Get-Content -LiteralPath (Join-Path $env:windir 'System32\drivers\etc\hosts') |
        Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' } |
        ForEach-Object { $_.Trim() }
}

# ---------------------------------------------------------------------------
# Installed software
# ---------------------------------------------------------------------------

$sections.software = Invoke-Collection -Kind list -Block {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $seen = @{}
    foreach ($k in $keys) {
        $scope = $(if ($k -like 'HKCU:*') { 'user' } else { 'machine' })
        Get-ItemProperty -Path $k -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and ($_.SystemComponent -ne 1) } |
            ForEach-Object {
                $key = '{0}|{1}' -f $_.DisplayName, $_.DisplayVersion
                if (-not $seen.ContainsKey($key)) {
                    $seen[$key] = $true
                    [ordered]@{
                        name        = [string]$_.DisplayName
                        version     = [string]$_.DisplayVersion
                        publisher   = [string]$_.Publisher
                        installDate = [string]$_.InstallDate
                        scope       = $scope
                    }
                }
            }
    }
}

$sections.wingetPendingUpgrades = $(if ($SkipWinget) {
        [ordered]@{ kind = 'list'; ok = $false; error = 'skipped (-SkipWinget)' }
    }
    else {
        Invoke-Collection -Kind list -Block {
            if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget not found' }
            # On Windows PowerShell 5.1, native stderr with 'Stop' becomes an exception.
            $ErrorActionPreference = 'Continue'
            $enc = [Console]::OutputEncoding
            try {
                [Console]::OutputEncoding = [Text.Encoding]::UTF8
                # No --accept-source-agreements: accepting terms is the user's decision.
                $lines = & winget upgrade --include-unknown --disable-interactivity 2>&1
            }
            finally { [Console]::OutputEncoding = $enc }
            $lines | ForEach-Object { [string]$_ } |
                Where-Object { $_.Trim() -and $_ -notmatch '^[\s\-\\|/]+$' }
        }
    })

# ---------------------------------------------------------------------------
# Persistence: startup, scheduled tasks, services, listening ports
# ---------------------------------------------------------------------------

$sections.startup = Invoke-Collection -Kind list -Block {
    Get-CimInstance Win32_StartupCommand | ForEach-Object {
        $exe = Get-ExecutablePath $_.Command
        [ordered]@{
            name       = [string]$_.Name
            command    = Hide-SecretText ([string]$_.Command)
            location   = [string]$_.Location
            user       = [string]$_.User
            executable = $exe
            signature  = Get-Signature $exe
        }
    }
}

$sections.scheduledTasks = Invoke-Collection -Kind list -Block {
    Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
        $task = $_
        $actions = @($task.Actions | Where-Object { $_.Execute } | ForEach-Object {
                $exe = Get-ExecutablePath ('"' + $_.Execute.Trim('"') + '"')
                [ordered]@{
                    executable = $exe
                    arguments  = Hide-SecretText ([string]$_.Arguments)
                    signature  = Get-Signature $exe
                }
            })
        [ordered]@{
            path    = [string]$task.TaskPath
            name    = [string]$task.TaskName
            state   = [string]$task.State
            author  = [string]$task.Author
            actions = $actions
        }
    }
}

$sections.services = Invoke-Collection -Kind list -Block {
    $windir = $env:windir.TrimEnd('\') + '\'
    Get-CimInstance Win32_Service | ForEach-Object {
        $exe = Get-ExecutablePath ([string]$_.PathName)
        if ($exe -and -not $exe.StartsWith($windir, [StringComparison]::OrdinalIgnoreCase)) {
            [ordered]@{
                name        = [string]$_.Name
                displayName = [string]$_.DisplayName
                state       = [string]$_.State
                startMode   = [string]$_.StartMode
                runAs       = [string]$_.StartName
                path        = Hide-SecretText ([string]$_.PathName)
                signature   = Get-Signature $exe
            }
        }
    }
}

$sections.listeningPorts = Invoke-Collection -Kind list -Block {
    $seen = @{}
    Get-NetTCPConnection -State Listen | ForEach-Object {
        $key = '{0}|{1}' -f $_.LocalAddress, $_.LocalPort
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            $path = $null
            if ($proc) { try { $path = $proc.Path } catch { } }
            [ordered]@{
                protocol = 'TCP'
                address  = [string]$_.LocalAddress
                port     = $_.LocalPort
                process  = $(if ($proc) { $proc.ProcessName } else { $null })
                path     = $path
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Browser and editor extensions
# ---------------------------------------------------------------------------

$sections.browserExtensions = Invoke-Collection -Kind list -Block {
    $browsers = [ordered]@{
        Chrome = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'
        Edge   = Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data'
        Brave  = Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data'
    }
    foreach ($browser in $browsers.Keys) {
        $root = $browsers[$browser]
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $profiles = Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }
        foreach ($prof in $profiles) {
            $extDir = Join-Path $prof.FullName 'Extensions'
            if (-not (Test-Path -LiteralPath $extDir)) { continue }
            foreach ($ext in Get-ChildItem -LiteralPath $extDir -Directory -ErrorAction SilentlyContinue) {
                $ver = Get-ChildItem -LiteralPath $ext.FullName -Directory -ErrorAction SilentlyContinue |
                    Sort-Object Name -Descending | Select-Object -First 1
                if (-not $ver) { continue }
                $m = Read-JsonSafe (Join-Path $ver.FullName 'manifest.json')
                if ($null -eq $m) { continue }
                $name = [string]$m.name
                if ($name -match '^__MSG_(.+)__$') {
                    $msgKey = $Matches[1]
                    $locale = $(if ($m.default_locale) { $m.default_locale } else { 'en' })
                    $msgs = Read-JsonSafe (Join-Path $ver.FullName "_locales\$locale\messages.json")
                    if ($msgs -and $msgs.$msgKey) { $name = [string]$msgs.$msgKey.message }
                }
                [ordered]@{
                    browser         = $browser
                    profile         = $prof.Name
                    id              = $ext.Name
                    name            = $name
                    version         = [string]$m.version
                    manifestVersion = $m.manifest_version
                    updateUrl       = [string]$m.update_url
                    permissions     = @(@($m.permissions) + @($m.host_permissions) | Where-Object { $_ -is [string] })
                }
            }
        }
    }
    $ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path -LiteralPath $ffRoot) {
        foreach ($prof in Get-ChildItem -LiteralPath $ffRoot -Directory) {
            $j = Read-JsonSafe (Join-Path $prof.FullName 'extensions.json')
            if ($null -eq $j) { continue }
            foreach ($a in @($j.addons)) {
                if ($a.type -ne 'extension' -or $a.location -eq 'app-builtin' -or $a.location -eq 'app-system-defaults') { continue }
                [ordered]@{
                    browser     = 'Firefox'
                    profile     = $prof.Name
                    id          = [string]$a.id
                    name        = [string]$a.defaultLocale.name
                    version     = [string]$a.version
                    active      = $a.active
                    signedState = $a.signedState
                    permissions = @($a.userPermissions.permissions) + @($a.userPermissions.origins)
                }
            }
        }
    }
}

$sections.editorExtensions = Invoke-Collection -Kind list -Block {
    $editors = [ordered]@{
        'VS Code'          = Join-Path $HOME '.vscode\extensions'
        'VS Code Insiders' = Join-Path $HOME '.vscode-insiders\extensions'
        'Cursor'           = Join-Path $HOME '.cursor\extensions'
        'Windsurf'         = Join-Path $HOME '.windsurf\extensions'
    }
    foreach ($ed in $editors.Keys) {
        $root = $editors[$ed]
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -match '^(?<id>.+?)-(?<ver>\d+\.\d+\.\d+.*)$') {
                [ordered]@{ editor = $ed; id = $Matches['id']; version = $Matches['ver'] }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Global development packages
# ---------------------------------------------------------------------------

if ($SkipDevPackages) {
    $sections.npmGlobalPackages = [ordered]@{ kind = 'list'; ok = $false; error = 'skipped (-SkipDevPackages)' }
    $sections.pipPackages = [ordered]@{ kind = 'list'; ok = $false; error = 'skipped (-SkipDevPackages)' }
}
else {
    $sections.npmGlobalPackages = Invoke-Collection -Kind list -Block {
        if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw 'npm not found' }
        $ErrorActionPreference = 'Continue'
        $j = (& npm ls -g --depth=0 --json 2>$null | Out-String) | ConvertFrom-Json
        foreach ($p in $j.dependencies.PSObject.Properties) {
            [ordered]@{ name = $p.Name; version = [string]$p.Value.version }
        }
    }
    $sections.pipPackages = Invoke-Collection -Kind list -Block {
        $py = Get-Command python -ErrorAction SilentlyContinue
        if (-not $py -or $py.Source -like '*\WindowsApps\*') { throw 'python not found (or only the Microsoft Store alias)' }
        # -I: isolated mode, does not import modules from the current directory.
        $ErrorActionPreference = 'Continue'
        $j = (& $py.Source -I -m pip list --format=json --disable-pip-version-check 2>$null | Out-String) | ConvertFrom-Json
        foreach ($p in @($j)) { [ordered]@{ name = [string]$p.name; version = [string]$p.version } }
    }
}

# ---------------------------------------------------------------------------
# AI tooling: Claude Code, Claude Desktop, MCP in editors
# ---------------------------------------------------------------------------

$claudeDir = Join-Path $HOME '.claude'
$claudeSettings = Read-JsonSafe (Join-Path $claudeDir 'settings.json')

$sections.mcpServers = Invoke-Collection -Kind list -Block {
    # @(...) keeps an empty result from becoming a $null item in the list.
    $all = @()
    $all += @(Get-McpServers -Path (Join-Path $HOME '.claude.json') -Source 'Claude Code' -Scope 'user')
    $cfg = Read-JsonSafe (Join-Path $HOME '.claude.json')
    if ($cfg -and $cfg.projects) {
        foreach ($proj in $cfg.projects.PSObject.Properties) {
            if ($null -eq $proj.Value.mcpServers) { continue }
            foreach ($p in $proj.Value.mcpServers.PSObject.Properties) {
                $all += ConvertTo-McpEntry 'Claude Code' ('local:' + $proj.Name) $p.Name $p.Value
            }
        }
    }
    $all += @(Get-McpServers -Path (Join-Path $env:APPDATA 'Claude\claude_desktop_config.json') -Source 'Claude Desktop')
    $all += @(Get-McpServers -Path (Join-Path $env:APPDATA 'Code\User\mcp.json') -Source 'VS Code' -Key 'servers')
    $all += @(Get-McpServers -Path (Join-Path $HOME '.cursor\mcp.json') -Source 'Cursor')
    $all
}

$sections.claudeHooks = Invoke-Collection -Kind list -Block {
    if ($null -eq $claudeSettings -or $null -eq $claudeSettings.hooks) { return }
    foreach ($evt in $claudeSettings.hooks.PSObject.Properties) {
        foreach ($group in @($evt.Value)) {
            foreach ($h in @($group.hooks)) {
                [ordered]@{
                    event   = $evt.Name
                    matcher = [string]$group.matcher
                    type    = [string]$h.type
                    command = Hide-SecretText ([string]$h.command)
                }
            }
        }
    }
}

$sections.claudeSettings = Invoke-Collection -Kind object -Block {
    if ($null -eq $claudeSettings) { throw 'user settings.json not found' }
    $perm = $claudeSettings.permissions
    [ordered]@{
        defaultMode         = $(if ($perm) { [string]$perm.defaultMode } else { $null })
        allow               = $(if ($perm) { @($perm.allow) } else { @() })
        deny                = $(if ($perm) { @($perm.deny) } else { @() })
        ask                 = $(if ($perm) { @($perm.ask) } else { @() })
        enabledPlugins      = Get-PropertyNames $claudeSettings.enabledPlugins
        extraMarketplaces   = Get-PropertyNames $claudeSettings.extraKnownMarketplaces
        envVariableNames    = Get-PropertyNames $claudeSettings.env
    }
}

$sections.claudeUserExtensions = Invoke-Collection -Kind list -Block {
    foreach ($type in 'agents', 'skills', 'commands') {
        $d = Join-Path $claudeDir $type
        if (Test-Path -LiteralPath $d) {
            Get-ChildItem -LiteralPath $d -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{ type = $type; name = $_.Name; modifiedAt = Format-Date $_.LastWriteTime }
            }
        }
    }
    $mk = Join-Path $claudeDir 'plugins\marketplaces'
    if (Test-Path -LiteralPath $mk) {
        Get-ChildItem -LiteralPath $mk -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{ type = 'marketplace'; name = $_.Name; modifiedAt = Format-Date $_.LastWriteTime }
        }
    }
}

# ---------------------------------------------------------------------------
# Sensitive files: EXISTENCE ONLY (contents are never read or written)
# ---------------------------------------------------------------------------

$sections.sensitiveFiles = Invoke-Collection -Kind list -Block {
    $targets = [ordered]@{
        'ssh (directory)'          = Join-Path $HOME '.ssh'
        'aws credentials'          = Join-Path $HOME '.aws\credentials'
        'azure cli'                = Join-Path $HOME '.azure'
        'gcloud'                   = Join-Path $env:APPDATA 'gcloud'
        'oci config'               = Join-Path $HOME '.oci\config'
        'kube config'              = Join-Path $HOME '.kube\config'
        'docker config'            = Join-Path $HOME '.docker\config.json'
        'git-credentials (plain)'  = Join-Path $HOME '.git-credentials'
        'npmrc'                    = Join-Path $HOME '.npmrc'
        'pypirc'                   = Join-Path $HOME '.pypirc'
        'netrc'                    = Join-Path $HOME '_netrc'
    }
    foreach ($name in $targets.Keys) {
        $p = $targets[$name]
        $exists = Test-Path -LiteralPath $p
        $note = $null
        if ($exists) {
            # Boolean checks only: the secret value never leaves this function.
            switch ($name) {
                'npmrc' { if (Select-String -LiteralPath $p -Pattern '_authToken\s*=\s*[^$\s{]' -Quiet) { $note = 'plaintext token' } }
                'docker config' { if (Select-String -LiteralPath $p -Pattern '"auth"\s*:\s*"[^"]+' -Quiet) { $note = 'inline credential (no credsStore)' } }
                'ssh (directory)' {
                    $note = 'files: ' + ((Get-ChildItem -LiteralPath $p -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', ')
                }
            }
        }
        [ordered]@{ target = $name; path = $p; exists = $exists; note = $note }
    }
    $helper = $null
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $ErrorActionPreference = 'Continue'
        # All levels (system, global) with origin. -C $HOME avoids picking up a repo config from the current directory.
        $lines = @(& git -C $HOME config --show-origin --get-all credential.helper 2>$null)
        $helper = (($lines | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ }) -join ' ; ')
    }
    [ordered]@{ target = 'git credential.helper'; path = $null; exists = [bool]$helper; note = $helper }
}

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

$snapshot = [ordered]@{
    schemaVersion = $SchemaVersion
    collectedAt   = (Get-Date).ToString('o')
    computer      = $env:COMPUTERNAME
    runAsAdmin    = $isAdmin
    sections      = $sections
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$file = Join-Path $OutputDir ('snapshot-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$json = $snapshot | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText($file, $json, (New-Object System.Text.UTF8Encoding($false)))

Write-Output $file
