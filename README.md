# PasarGuard Migration Kit

[![test](https://github.com/yasinmalek82/pasarguard-migration-kit/actions/workflows/test.yml/badge.svg)](https://github.com/yasinmalek82/pasarguard-migration-kit/actions/workflows/test.yml)

A dependency-free, safety-focused toolkit for migrating users from a SQLite-based 3x-ui installation to PasarGuard while preserving existing subscription URLs through an Nginx gateway.

> This is an independent community project. It is not an official PasarGuard or 3x-ui component.

## What it provides

- read-only source inventory and integrity validation;
- mandatory, expiring preflight reports backed by a verified SQLite backup;
- selected-user pilot migration with rollback;
- resumable bulk migration with explicit `PLAN_ID` authorization;
- deterministic group mapping or balanced distribution;
- quota, expiry, status and VLESS UUID preservation;
- explicit handling for target-authoritative conflicts and stale external links;
- final synchronization immediately before cutover;
- an Nginx gateway that keeps old `/sub/<token>` URLs working;
- byte-for-byte verification of every gateway response;
- an interactive post-migration manager for audits, deleted-user recovery and retirement monitoring;
- opt-in privacy-safe Gateway refresh activity without logging IPs, tokens, URIs or User-Agents;
- old-Xray traffic snapshots for evidence-based stop and uninstall readiness;
- no third-party Python dependencies.

## Requirements

- Linux with Python 3.11 or newer;
- a 3x-ui SQLite database, normally `/etc/x-ui/x-ui.db`;
- HTTPS access to a compatible PasarGuard API;
- a temporary PasarGuard API key with the required user/group permissions;
- Nginx and a valid certificate only when using the subscription gateway.

## Installation

From a release archive:

```bash
curl -fLO https://github.com/yasinmalek82/pasarguard-migration-kit/releases/latest/download/pasarguard-migration-kit.tar.gz
curl -fLO https://github.com/yasinmalek82/pasarguard-migration-kit/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf pasarguard-migration-kit.tar.gz
cd pasarguard-migration-kit-*
sudo ./install.sh
```

From Git:

```bash
git clone https://github.com/yasinmalek82/pasarguard-migration-kit.git
cd pasarguard-migration-kit
sudo ./install.sh
```

Installed commands:

| Command | Purpose |
|---|---|
| `pasarguard-preflight` | Create a backup and block unsafe source/target scenarios |
| `pasarguard-pilot-migrate` | Migrate and verify selected pilot users |
| `pasarguard-bulk-migrate` | Inventory, plan, migrate, resume and final-sync |
| `pasarguard-gateway-build` | Build private Nginx mapping/configuration files |
| `pasarguard-gateway-verify` | Compare every old URL with its direct PasarGuard response |
| `pasarguard-manager` | Audit mappings, recover deleted target users and monitor retirement readiness |

## Safe workflow

Create a verified backup and an expiring preflight report before any bulk write:

```bash
sudo pasarguard-preflight \
  --panel 'https://panel.example.com:8000' \
  --backup /root/x-ui-before-migration.db \
  --report /root/pasarguard-preflight.json \
  --ip-limit-policy device
```

`--ip-limit-policy device` maps positive 3x-ui `limit_ip` values to PasarGuard `hwid_limit`, validates live HWID settings and explicitly opts unlimited users out. Use `ignore` only when dropping that policy is intentional; the default `block` refuses to guess.

Every bulk dry-run and write must use the same group choices and IP-limit policy. Writes additionally require the READY report:

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --balance-groups 'standard,premium' \
  --ip-limit-policy device \
  --preflight-report /root/pasarguard-preflight.json \
  --apply \
  --wave-size 10
```

Run a real pilot with an HWID-capable client before using device limits in bulk. See the Persian guide and scenario matrix for conflict resolution, final-sync, Gateway verification and rollback.

## Post-migration manager

Run `sudo pasarguard-manager` for the interactive terminal menu. It shows a redacted Gateway table, audits source/target/map and entitlement consistency, reconciles renewal changes made in 3x-ui, recovers a deleted PasarGuard user with the original VLESS UUID, rebuilds installed maps atomically, and measures whether old Xray traffic stayed quiet long enough for a stop test.

`entitlement-reconcile` is dry-run by default and requires its exact `PLAN_ID` before writing. It only treats an active source user with a real status or expiry transition as a renewal, never resets PasarGuard usage, and preserves all target-managed groups. For a limited plan it preserves the target counter and adjusts the target limit so its remaining quota matches the current 3x-ui period. Inactive source users, deleted targets, UUID conflicts, stale journal identities and target-authoritative users are reported but never modified by this command.

The optional activity monitor records only timestamp, an opaque path fingerprint, HTTP status and response size. It never logs client IPs, subscription tokens, request URIs or User-Agents. A real HWID-capable client test is still required when PasarGuard returns a device challenge.

## Safety model

- The source database is always opened read-only.
- Dry-run is the default.
- Target writes require the exact printed `PLAN_ID`.
- Bulk writes also require a fresh `READY` preflight report and verified mode-0600 backup.
- Journals and generated maps use mode `0600`.
- API keys and subscription URLs are never command-line arguments in the documented workflow.
- Gateway TLS verification remains enabled.
- The toolkit never automatically deletes source users, detaches source inbounds, changes DNS, stops x-ui or edits firewall rules.
- Periodic traffic resets, unsupported protocols, unresolved identity collisions, unacknowledged flow/IP-limit differences and ambiguous external links are hard blockers.

## Documentation

- [راهنمای کامل فارسی](docs/README.fa.md)
- [ماتریس سناریوهای ایمن](docs/SCENARIOS.fa.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Uninstall

```bash
sudo ./uninstall.sh
```

Uninstalling does not remove migration journals, database backups or Nginx configuration.

## License

MIT
