# Controls assessed by the audit

Severities are a starting point; adjust them to the context (e.g. a third-party antivirus is registered, the machine is managed by IT). Each row names the snapshot section that holds the evidence.

## System protection

| Control | Section | Expected | Deviation -> severity |
|---|---|---|---|
| Real-time antivirus | `defender`, `registeredAntivirus` | `realTimeProtection = true` or another active AV registered | Disabled with no replacement -> Critical |
| Tamper Protection | `defender.tamperProtection` | `true` | High |
| AV signatures | `defender.signatureAgeDays` | <= 2 days | 3 to 7 -> Medium; > 7 -> High |
| Defender exclusions | `defender.exclusions` | None, or only justified ones | Exclusion of a user-writable folder (Downloads, Temp, AppData, drive root) or of an interpreter (powershell.exe, node.exe, python.exe) -> Critical; others -> High, for review. A value of `N/A: Must be an administrator...` or "unavailable" means not verified (requires admin), not an exclusion |
| Firewall | `firewall` | All profiles `enabled = True` | Profile disabled -> High; `Public` with inbound `Allow` -> High |
| BitLocker on the system drive | `bitlocker` | Protection on | Off -> High (laptop holding personal or customer data: flag data protection impact) |
| Secure Boot | `secureBoot.uefiSecureBootEnabled` | `1` | Medium |
| UAC | `uac` | `enableLUA = 1`, `consentPromptBehaviorAdmin` 2 or 5, `promptOnSecureDesktop = 1` | `enableLUA = 0` -> Critical; `consentPromptBehaviorAdmin = 0` -> High |
| LSA protection | `credentialProtection.lsaRunAsPPL` | `1` or `2` | Absent -> Low |
| Credential Guard / VBS | `credentialProtection.deviceGuard` | `servicesRunning` contains `1` (Credential Guard) | Absent -> Medium (Info if the hardware does not support it) |
| SMBv1 | `smb1` | Client driver absent or stopped, `serverRegistryValue` not 1 | Enabled -> High |
| RDP | `rdp` | `fDenyTSConnections = 1` | Enabled -> Medium; enabled with `nlaRequired = 0` -> High |
| SmartScreen | `smartScreen` | Not disabled by policy nor by `explorerSmartScreen = Off` | Medium |
| PowerShell execution policy | `powershellExecutionPolicy` | `RemoteSigned`, `AllSigned` or `Restricted` at LocalMachine/CurrentUser | Persistent `Unrestricted`/`Bypass` -> Medium |
| Admin account for daily use | `localAdministrators`, `runAsAdmin` | Daily-use account outside the local Administrators group | Medium (Info if mandated by organizational policy) |
| Proxy | `proxy` | Disabled, or a known corporate proxy/PAC | Unknown proxy/PAC -> High; PAC over plain HTTP -> Medium |
| hosts file | `hosts` | No entries, or only known ones | Redirection of bank, Microsoft, Google, updater or antivirus domains -> High (confirm with the user whether entries are intentional, e.g. internal environments) |

## Updates and lifecycle

| Control | Section | Expected | Deviation -> severity |
|---|---|---|---|
| Windows updates | `updates`, `system` | Last update less than 30 days ago; supported Windows version | 30 to 45 days -> Medium; > 45 -> High; unsupported version -> High |
| Outdated software | `wingetPendingUpgrades` | No relevant pending upgrades | Outdated browser, runtime (Java, .NET, Node, Python), VPN or remote access client, PDF reader, archiver -> High; others -> Low |
| End-of-life software | `software` | None | Confirm at endoflife.date -> High when EOL with known CVEs; Medium otherwise |
| Remote access/tunnel software | `software`, `services`, `listeningPorts` | Only IT-approved ones | Unapproved AnyDesk, TeamViewer, RustDesk, ngrok, cloudflared, Tailscale/ZeroTier -> High (investigate) |

## Persistence and execution

| Control | Section | Expected | Deviation -> severity |
|---|---|---|---|
| Signature of persistent binaries | `startup`, `scheduledTasks`, `services` | `signature.status = Valid` | `NotSigned` -> Medium; `HashMismatch`/`NotTrusted` -> High; unsigned in a user-writable folder -> High. `AccessDenied` (e.g. Defender platform without admin) and `StorePackage` (alias under `WindowsApps`, signature managed by the Store) -> Info, not verified; `VerificationError` -> investigate |
| Executable location | same | Program Files, Windows | `AppData`, `Temp`, `Downloads`, `Users\Public`, writable `ProgramData` -> Medium to High depending on signature |
| LOLBins with suspicious arguments | same | Absent | `powershell -enc`/`-EncodedCommand`, `-w hidden` combined with a download, `mshta http`, `rundll32` with a URL or JavaScript, `regsvr32 /i:http`, `certutil -urlcache`, `wscript`/`cscript` in a temp folder, `bitsadmin /transfer` -> Critical |
| Missing file | same | Absent | `FileNotFound` -> Low (uninstall leftover; hijack risk if the path is writable) |
| Listening ports | `listeningPorts` | Expected services; dev tools bound to `127.0.0.1` | Non-system process on `0.0.0.0`/`::` -> Medium; unknown or remote access -> High |

## Development and AI ecosystem

| Control | Section | Expected | Deviation -> severity |
|---|---|---|---|
| Browser extensions | `browserExtensions` | From the official store, known publisher | `updateUrl` other than Chrome Web Store/Edge Add-ons (sideloaded) -> High; broad permissions (`<all_urls>`, `webRequest`, `cookies`, `debugger`, `nativeMessaging`, `proxy`, `management`) without justification -> Medium |
| Editor extensions | `editorExtensions` | Known publishers | Name similar to a popular extension or unknown publisher -> research; confirmed malicious -> Critical |
| Global npm/pip packages | `npmGlobalPackages`, `pipPackages` | No known vulnerabilities | Known malicious package -> Critical; high CVE -> High |
| MCP servers | `mcpServers` | Known origin, pinned version, HTTPS | `npx -y` without a version or `@latest` -> Medium; non-local `http://` URL -> High; unknown author -> research; secrets in `env` of the config file (`envKeys` with TOKEN/KEY/SECRET/PAT) -> Medium (prefer environment variables or a vault) |
| Claude Code hooks | `claudeHooks` | Known, reviewed commands | Hook that accesses the network or reads credentials -> High; unknown hook -> Medium |
| Claude Code permissions | `claudeSettings` | Specific `allow` rules | `defaultMode = bypassPermissions` -> High; `Bash(*)`, `PowerShell(*)` or broad tools in `allow` -> High |
| User plugins, skills and agents | `claudeSettings.enabledPlugins`, `claudeUserExtensions` | Known origin | New item in the diff with unknown origin -> Medium (suggest /security-auditor:evaluate-installable) |

## Credentials on disk

| Control | Section | Expected | Deviation -> severity |
|---|---|---|---|
| Plaintext Git credential store | `sensitiveFiles` (`git-credentials`, `credential.helper`) | `manager` (Git Credential Manager) | `.git-credentials` present or `store` helper -> High |
| Plaintext npm token | `sensitiveFiles` (`npmrc`) | No `note` | Plaintext token -> High |
| Inline Docker auth | `sensitiveFiles` (`docker config`) | `credsStore` configured | Inline credential -> Medium |
| Static cloud keys | `aws credentials`, `azure cli`, `gcloud`, `oci config` | Prefer SSO/temporary credentials | Static key file present -> Medium (Info if managed) |
| SSH keys | `ssh (directory)` | Passphrase-protected keys, ssh-agent | Present -> Info; recommend passphrases and per-purpose keys |

## Checks that require administrator rights

When `runAsAdmin = false`, these sections may be incomplete: Defender exclusions, `Get-BitLockerVolume` (there is a non-admin fallback), some process paths in `listeningPorts`. List them under "Not verified", suggesting to run the collector from an elevated PowerShell if the user wants.
