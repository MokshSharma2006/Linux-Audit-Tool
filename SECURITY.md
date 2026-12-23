# Security policy

## Supported versions

The legacy v1.0, v2.0 and v3.0 releases are preserved for historical reference. The latest published release is v4.0; v4.1 hardening is under development on main. All published versions have known limitations, particularly around report confidentiality; use only on authorized systems.

## Reporting a vulnerability

Use the repository's Security tab and private vulnerability reporting option if available. If that option is unavailable, contact the maintainer through their [GitHub profile](https://github.com/MokshSharma2006) and request a private channel. Do not publish exploit details, secrets or complete audit reports in public issues.

Include the affected version, a description of the issue, a minimal safe reproduction, impact and a proposed mitigation if available. Redact credentials, usernames, addresses and sensitive host details.

## Safe usage

- Generated reports from v1.0–v4.0 may include password hashes, environment variables and other sensitive host data. Do not share them publicly.
- v4.1 development omits raw password hashes and environment variable values, stores output in mode-700 directories with mode-600 files, and uses secure temporary directories. Other report fields can still contain sensitive host metadata. Do not assume all possible secrets are redacted.
- Run privileged audits only when necessary and in an authorized environment. Store reports in a private directory with restricted permissions.
- Optional dependency installation makes changes to the system.
- The HTML dashboard loads Chart.js from an external CDN; use a locally hosted copy if required by your security policy.
- Validate findings manually. The historical risk score is a heuristic and not a compliance guarantee.
