# Changelog

## 1.2.1 - 2026-08-14

- Prevented renewal reconciliation from disabling a PasarGuard user based on an inactive legacy source record.
- Preserved all group changes managed directly in PasarGuard instead of restoring stale Journal assignments.
- Restricted automatic renewal detection to active source users with a real status or expiry transition.
- Added readable current-to-desired status, expiry and quota details to the dry-run.

## 1.2.0 - 2026-08-14

- Added PLAN_ID-gated reconciliation for renewals performed in the legacy 3x-ui panel.
- Added entitlement audit checks for status, expiry, remaining quota, groups and device limits.
- Preserved PasarGuard traffic counters while matching the customer-safe remaining quota from the current 3x-ui period.
- Excluded deleted targets, UUID conflicts, stale identities and target-authoritative users from automated writes.
- Added batch rollback, post-write verification and a private Journal maintenance record.

## 1.1.2 - 2026-08-14

- Fixed the remaining Manager audit failure on legacy SQLite databases by reading source text as raw bytes before field-level validation.
- Kept malformed legacy data isolated from unrelated users while preserving exact, privacy-safe field diagnostics for required values.
- Disabled HTTP content encoding for API JSON and converted malformed response encoding into a controlled per-user API error.

## 1.1.1 - 2026-08-14

- Fixed Manager audits failing when an unused legacy 3x-ui text column contains non-UTF-8 bytes.
- Source inventory now selects only required columns and decodes identity fields explicitly.
- Added privacy-safe diagnostics that identify the exact required field without displaying its contents.
- Added clear file/type diagnostics for invalid Journal, Gateway map and generated Nginx config inputs.

## 1.1.0 - 2026-08-14

- Added an interactive and scriptable post-migration manager.
- Added redacted Gateway inventory and source/target/map reconciliation.
- Added transactional recovery for accidentally deleted PasarGuard users.
- Preserved UUID, groups, remaining quota, expiry, status and HWID policy during recovery.
- Added atomic Journal and Nginx map updates with rollback and post-recovery verification.
- Added opt-in privacy-safe Gateway activity monitoring without IPs, tokens, URIs or User-Agents.
- Added old-Xray traffic snapshots and stop/uninstall readiness gates.
- Added optional `PASARGUARD_TEST_HWID` forwarding for device-policy verification.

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
