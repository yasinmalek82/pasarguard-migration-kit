# Changelog

## 1.0.0 - 2026-08-12

- Read-only 3x-ui SQLite inventory and integrity checks.
- Mandatory expiring preflight report with a verified non-overwriting SQLite backup.
- Explicit `limit_ip` policy with validated PasarGuard HWID/device-limit mapping.
- Hard blockers for unsupported protocols, periodic resets, ambiguous access and unsafe identity collisions.
- Selected-user pilot migration with rollback.
- Resumable bulk migration with mode-0600 journal files.
- Deterministic balanced distribution and source-group mapping.
- Explicit target-authoritative conflict handling.
- Safe aliases for source usernames shorter than three characters.
- Final synchronization of quota, expiry and status.
- Interrupted final-sync invalidation and stale final-sync rejection before Gateway generation.
- Nginx subscription gateway generation with TLS verification.
- End-to-end gateway verification for every subscription path.
- Secure installer, uninstaller, tests and GitHub Actions workflow.
