# Changelog

Documented changes across the historical Linux Audit Tool versions. Release tags preserve their original snapshots; documentation updates after a release do not change those tags.

## Unreleased — 4.1

- Classify password fields without collecting hashes; do not confuse locked passwords with empty fields.
- Omit environment values and reduce raw log, cron, process argument and authorized-key output.
- Create uniquely named private temporary and report directories with restrictive permissions.
- Correct format selection and add non-interactive mode, plus functional quiet and verbose progress modes.
- Report inaccessible metrics as unknown and show an incomplete-assessment indicator.
- Improve HTML/PDF safety, and add synthetic tests and static validation. Full privileged runtime testing remains pending.

## [4.0](https://github.com/MokshSharma2006/Linux-Audit-Tool/releases/tag/v4.0)

- Expanded audit coverage to 50 system, 22 network and 8 port-scanning checks.
- Added an interactive HTML dashboard, summary metrics and heuristic risk score.
- Provided TXT and PDF report output with multiple PDF generation paths.
- Added optional dependency installation and distribution-aware tool detection.

## [3.0](https://github.com/MokshSharma2006/Linux-Audit-Tool/releases/tag/v3.0)

- Added TXT and PDF report options and improved report formatting.
- Improved audit workflows and tool detection.

## [2.0](https://github.com/MokshSharma2006/Linux-Audit-Tool/releases/tag/v2.0)

- Expanded system and network auditing.
- Added Nmap-based port and service analysis with fallback checks.
- Added structured audit summaries and progress reporting.

## [1.0](https://github.com/MokshSharma2006/Linux-Audit-Tool/releases/tag/v1.0)

- Initial Bash-based Linux audit for accounts, SSH, system permissions, firewall, logging and package status.
- Generated timestamped plaintext reports.
