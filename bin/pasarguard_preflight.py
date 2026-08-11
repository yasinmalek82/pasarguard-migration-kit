#!/usr/bin/env python3
"""Create a private safety report before a 3x-ui to PasarGuard migration."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pasarguard_bulk_migrate import (
    BulkApi,
    BulkError,
    read_source_users,
    resolve_target_groups,
    source_identity_fingerprint,
    target_username_from_source,
    validate_target_usernames,
)
from pasarguard_pilot_migrate import ApiError, PilotError, integer, open_source_db, write_journal


DEFAULT_DB = "/etc/x-ui/x-ui.db"
DEFAULT_PANEL = os.environ.get("PASARGUARD_PANEL_URL", "")
DEFAULT_REPORT = "/root/pasarguard-preflight.json"


class PreflightError(PilotError):
    pass


BLOCKER_GUIDANCE = {
    "unknown_target_authoritative": "remove unknown names from --allow-target-authoritative",
    "source_access_requires_manual_resolution": "attach one valid source or external subscription per listed user",
    "external_links_not_acknowledged": "verify external subscriptions, then add --ack-external-links",
    "ip_limit_policy_required": "choose --ip-limit-policy device or ignore",
    "target_hwid_settings_unavailable": "grant settings read permission or choose --ip-limit-policy ignore",
    "target_hwid_is_not_enabled": "enable HWID in PasarGuard settings and rerun preflight",
    "source_ip_limit_below_target_hwid_min": "lower target HWID minimum or resolve the listed users",
    "source_ip_limit_above_target_hwid_max": "raise target HWID maximum or resolve the listed users",
    "flow_mapping_not_acknowledged": "test target flows with pilots, then add --ack-flow-mapping",
    "unsupported_active_protocols": "migrate these protocols manually or add a supported adapter",
    "periodic_traffic_reset_not_supported": "resolve reset semantics before migration",
    "target_identity_collision": "decide source or target authority for the listed user",
    "unnecessary_target_authoritative_allowance": "remove allowances that do not match a UUID collision",
}


def create_backup(source_path: str, backup_path: str) -> dict[str, Any]:
    source = Path(source_path).expanduser().resolve(strict=True)
    target = Path(backup_path).expanduser()
    if target.exists():
        raise PreflightError(f"Backup already exists; choose a new path: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    source_db = sqlite3.connect(f"file:{quote(str(source), safe='/')}?mode=ro", uri=True)
    try:
        target_db = sqlite3.connect(str(target))
        try:
            source_db.backup(target_db)
        finally:
            target_db.close()
    finally:
        source_db.close()
    os.chmod(target, 0o600)
    with sqlite3.connect(f"file:{quote(str(target.resolve()), safe='/')}?mode=ro", uri=True) as check:
        integrity = str(check.execute("PRAGMA integrity_check").fetchone()[0])
    if integrity != "ok":
        raise PreflightError(f"Created backup failed integrity check: {integrity}")
    return {"path": str(target.resolve()), "bytes": target.stat().st_size, "integrity": integrity}


def inspect_source_semantics(db: sqlite3.Connection) -> dict[str, Any]:
    client_columns = {str(row[1]) for row in db.execute("PRAGMA table_info(clients)")}
    reset_counts: dict[str, int] = {}
    if "reset" in client_columns:
        reset_counts = {
            str(row[0]): integer(row[1])
            for row in db.execute("SELECT COALESCE(reset, 0), COUNT(*) FROM clients GROUP BY COALESCE(reset, 0)")
        }
    protocol_counts = {
        str(row[0] or "missing").lower(): integer(row[1])
        for row in db.execute(
            """
            SELECT i.protocol, COUNT(*)
            FROM client_inbounds ci
            LEFT JOIN inbounds i ON i.id = ci.inbound_id
            WHERE i.enable = 1
            GROUP BY i.protocol
            """
        )
    }
    return {"reset_counts": reset_counts, "active_protocol_relations": protocol_counts}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Mandatory safety preflight for PasarGuard bulk migration")
    parser.add_argument("--db", default=DEFAULT_DB)
    parser.add_argument("--panel", default=DEFAULT_PANEL)
    parser.add_argument("--backup", required=True, help="New SQLite backup path; existing files are never overwritten")
    parser.add_argument("--report", default=DEFAULT_REPORT, help="Private JSON report used by bulk migration")
    parser.add_argument(
        "--ip-limit-policy",
        choices=("block", "device", "ignore"),
        default="block",
        help="block, map limit_ip to PasarGuard hwid_limit, or explicitly ignore",
    )
    parser.add_argument("--ack-flow-mapping", action="store_true", help="Acknowledge target inbound flow was tested")
    parser.add_argument("--ack-external-links", action="store_true", help="Acknowledge external-only subscriptions")
    parser.add_argument(
        "--allow-target-authoritative",
        action="append",
        default=[],
        metavar="USERNAME",
        help="Allow a named existing PasarGuard user to remain authoritative",
    )
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--ca-file")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.panel:
        raise PreflightError("Set --panel or PASARGUARD_PANEL_URL")
    api_key = os.environ.get("PASARGUARD_API_KEY") or getpass.getpass("Temporary PasarGuard API key: ")
    if not api_key.startswith("pg_key_"):
        raise PreflightError("API key format is invalid")

    source_path = str(Path(args.db).expanduser().resolve(strict=True))
    api = BulkApi(args.panel, api_key, args.timeout, args.ca_file)
    _, target_groups = resolve_target_groups(api)
    with open_source_db(source_path) as db:
        source_users = read_source_users(db)
        semantics = inspect_source_semantics(db)
    validate_target_usernames(source_users)

    blockers: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    allowed_target = {name.strip() for name in args.allow_target_authoritative if name.strip()}
    source_names = {user.username for user in source_users}
    unknown_allowed = sorted(allowed_target - source_names)
    if unknown_allowed:
        blockers.append({"code": "unknown_target_authoritative", "users": unknown_allowed})

    statuses = Counter(user.source_status for user in source_users)
    manual_access = sorted(user.username for user in source_users if user.source_status in {"no_access", "external_multi"})
    if manual_access:
        blockers.append({"code": "source_access_requires_manual_resolution", "users": manual_access})

    external = sorted(user.username for user in source_users if user.source_status == "external_only")
    if external and not args.ack_external_links:
        blockers.append({"code": "external_links_not_acknowledged", "count": len(external)})
    elif external:
        warnings.append({"code": "external_links_require_live_verification", "count": len(external)})

    limited_ip = sorted(user.username for user in source_users if user.limit_ip > 0)
    hwid_settings: dict[str, Any] | None = None
    if limited_ip and args.ip_limit_policy == "block":
        blockers.append(
            {
                "code": "ip_limit_policy_required",
                "count": len(limited_ip),
                "choices": ["device", "ignore"],
            }
        )
    elif limited_ip and args.ip_limit_policy == "ignore":
        warnings.append({"code": "ip_limit_explicitly_ignored", "count": len(limited_ip)})
    elif limited_ip and args.ip_limit_policy == "device":
        settings_error = False
        try:
            settings = api.request("GET", "/api/settings")
            hwid_settings = settings.get("hwid") if isinstance(settings, dict) else None
        except ApiError as exc:
            settings_error = True
            blockers.append(
                {
                    "code": "target_hwid_settings_unavailable",
                    "http_status": exc.status,
                    "action": "grant read access to settings or choose ignore",
                }
            )
        if not settings_error and (not isinstance(hwid_settings, dict) or not hwid_settings.get("enabled")):
            blockers.append({"code": "target_hwid_is_not_enabled"})
        elif not settings_error:
            minimum = integer(hwid_settings.get("min_limit"), 0)
            maximum = integer(hwid_settings.get("max_limit"), 0)
            below = sorted(user.username for user in source_users if 0 < user.limit_ip < minimum)
            above = sorted(user.username for user in source_users if maximum > 0 and user.limit_ip > maximum)
            if below:
                blockers.append({"code": "source_ip_limit_below_target_hwid_min", "users": below})
            if above:
                blockers.append({"code": "source_ip_limit_above_target_hwid_max", "users": above})
            if hwid_settings.get("forced"):
                warnings.append(
                    {
                        "code": "target_hwid_header_is_forced",
                        "action": "pilot with an HWID-capable client before bulk migration",
                    }
                )

    special_flow = sorted(
        user.username
        for user in source_users
        if len(user.flows) > 1 or any(flow not in {"none", "xtls-rprx-vision"} for flow in user.flows)
    )
    if special_flow and not args.ack_flow_mapping:
        blockers.append({"code": "flow_mapping_not_acknowledged", "count": len(special_flow)})
    elif special_flow:
        warnings.append({"code": "flow_mapping_acknowledged", "count": len(special_flow)})

    unsupported_protocols = {
        protocol: count
        for protocol, count in semantics["active_protocol_relations"].items()
        if protocol != "vless"
    }
    if unsupported_protocols:
        blockers.append({"code": "unsupported_active_protocols", "protocols": unsupported_protocols})

    nonzero_resets = {
        reset: count for reset, count in semantics["reset_counts"].items() if reset not in {"0", "None"}
    }
    if nonzero_resets:
        blockers.append({"code": "periodic_traffic_reset_not_supported", "values": nonzero_resets})

    collisions: list[dict[str, Any]] = []
    for index, user in enumerate(source_users, start=1):
        if user.source_status == "external_only":
            continue
        existing = api.user_by_username(target_username_from_source(user.username))
        if existing is None:
            continue
        target_uuid = str((((existing.get("proxy_settings") or {}).get("vless") or {}).get("id")) or "")
        uuid_matches = target_uuid.lower() == user.vless_uuid.lower()
        decision = "source-compatible" if uuid_matches else "target-authoritative-required"
        collisions.append({"username": user.username, "uuid_matches": uuid_matches, "decision": decision})
        if not uuid_matches and user.username not in allowed_target:
            blockers.append({"code": "target_identity_collision", "user": user.username})
        if index % 25 == 0:
            print(f"checked-target-users: {index}/{len(source_users)}", file=sys.stderr)

    unused_allowed = sorted(
        name for name in allowed_target if not any(item["username"] == name and not item["uuid_matches"] for item in collisions)
    )
    if unused_allowed:
        blockers.append({"code": "unnecessary_target_authoritative_allowance", "users": unused_allowed})

    backup = create_backup(source_path, args.backup)
    report = {
        "schema": 1,
        "created_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
        "panel": api.base_url,
        "source_db": source_path,
        "source_identity_fingerprint": source_identity_fingerprint(source_users),
        "source_total": len(source_users),
        "source_statuses": dict(sorted(statuses.items())),
        "target_groups": [
            {
                "id": integer(group.get("id")),
                "name": str(group.get("name", "")),
                "disabled": bool(group.get("is_disabled")),
                "inbound_tags": len(group.get("inbound_tags") or []),
            }
            for group in target_groups
        ],
        "target_collisions": collisions,
        "allowed_target_authoritative": sorted(allowed_target),
        "ip_limit_policy": args.ip_limit_policy,
        "device_limit_users": {
            user.username: user.limit_ip for user in source_users if args.ip_limit_policy == "device" and user.limit_ip > 0
        },
        "target_hwid_settings": hwid_settings,
        "acknowledgements": {
            "flow_mapping": bool(args.ack_flow_mapping),
            "external_links": bool(args.ack_external_links),
        },
        "source_semantics": semantics,
        "backup": backup,
        "warnings": warnings,
        "blockers": blockers,
        "ready": not blockers,
    }
    write_journal(args.report, report)

    print("=== PASARGUARD MIGRATION PREFLIGHT ===")
    print(f"source-users: {len(source_users)}")
    print("statuses: " + " ".join(f"{key}={value}" for key, value in sorted(statuses.items())))
    print(f"target-collisions: {len(collisions)}")
    print(f"warnings: {len(warnings)}")
    print(f"blockers: {len(blockers)}")
    for item in blockers:
        guidance = BLOCKER_GUIDANCE.get(str(item["code"]), "inspect the private report for details")
        print(f"BLOCKER: {item['code']} -> {guidance}")
    print(f"backup: {backup['path']} (mode 0600, integrity ok)")
    print(f"report: {args.report} (mode 0600)")
    if blockers:
        print("PREFLIGHT BLOCKED: resolve every blocker and create a new report")
        return 2
    print("PREFLIGHT READY: use this report with pasarguard-bulk-migrate --preflight-report")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PreflightError, BulkError, PilotError, ApiError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
