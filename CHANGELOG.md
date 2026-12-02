# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-01

### Added

- `security-auditor` subagent: read-only Windows security specialist with research sources, severity scale and prompt injection rules.
- `evaluate-installable` skill: pre-installation assessment with an Approve / Approve with conditions / Reject verdict and a checklist per target type.
- `audit-pc` skill: on-demand workstation audit with about 30 collected sections, controls reference and report format.
- `collect.ps1`: read-only collector with secret masking and signature classification (`AccessDenied`, `StorePackage`, `VerificationError`).
- `compare.ps1`: diff between snapshots that reports listing errors explicitly and separates skipped sections from errors.
