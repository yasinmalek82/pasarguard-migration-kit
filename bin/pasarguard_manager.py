#!/usr/bin/env python3
"""Post-migration reconciliation, recovery and retirement monitoring."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pasarguard_bulk_migrate import (
    BulkApi,
    BulkError,
    SourceUser,
    absolute_subscription,
    create_payload,
    expected_final_status,
    expected_hwid_limit,
    finalize_inactive_user,
    parse_expire,
    read_source_users,
    target_expire,
    target_username_from_source,
    validate_fresh_target,
    validate_live_hwid_settings,
)
from pasarguard_gateway_build import (
    activity_fingerprint,
    extract_mappings,
    render_activity_map,
    render_map,
    render_server,
    write_private,
)
from pasarguard_gateway_verify import fetch_gateway, fetch_target, responses_match
from pasarguard_pilot_migrate import ApiError, canonical_json, fingerprint, integer, open_source_db, write_journal


DEFAULT_DB = "/etc/x-ui/x-ui.db"
DEFAULT_JOURNAL = "/root/pasarguard-bulk-journal.json"
DEFAULT_STATE = "/root/pasarguard-manager-state.json"
DEFAULT_MAP = "/etc/nginx/pasarguard-gateway/subscription-map.conf"
DEFAULT_ACTIVITY_MAP = "/etc/nginx/pasarguard-gateway/subscription-activity-map.conf"
DEFAULT_ACTIVITY_LOG = "/var/log/nginx/pasarguard-gateway-activity.log"
DEFAULT_SERVER_CONFIG = "/etc/nginx/conf.d/pasarguard-subscription-gateway.conf"
MAP_LINE = re.compile(r'^\s*"([^"\\]+)"\s+"([^"\\]+)";\s*$')


class ManagerError(RuntimeError):
    pass


@dataclass(frozen=True)
class AuditRow:
    username: str
    target_username: str
    source_state: str
    target_state: str
    gateway_state: str
    last_refresh: str
    issues: tuple[str, ...]

    @property
    def state(self) -> str:
        return self.issues[0] if self.issues else "OK"


@dataclass(frozen=True)
class EntitlementChange:
    username: str
    target_id: int
    desired: dict[str, Any]
    rollback: dict[str, Any]
    fields: tuple[str, ...]


def now_utc() -> datetime:
    return datetime.now(tz=UTC)


def parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def read_utf8_text(path: Path, label: str) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ManagerError(f"Cannot read {label} at {path}: {exc}") from exc
    binary_type = None
    if raw.startswith(b"SQLite format 3\x00"):
        binary_type = "this is a SQLite database"
    elif raw.startswith(b"\x1f\x8b"):
        binary_type = "this is gzip-compressed data"
    elif raw.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        binary_type = "this is a ZIP archive"
    if binary_type:
        raise ManagerError(
            f"{label} at {path} is invalid: {binary_type} (first-bytes={raw[:8].hex()}). "
            "Do not overwrite it; select the real migration journal with --journal."
        )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        magic = raw[:8].hex() or "empty"
        hints = []
        if raw.startswith(b"{") or raw.startswith(b"["):
            hints.append("the JSON-like file contains non-UTF-8 bytes")
        detail = "; ".join(hints) or "this is not UTF-8 text"
        raise ManagerError(
            f"{label} at {path} is invalid: {detail} (first-bytes={magic}). "
            "Do not overwrite it; select the real migration journal with --journal."
        ) from exc


def load_private_json(path: str, label: str) -> dict[str, Any]:
    target = Path(path).expanduser().resolve(strict=True)
    if target.stat().st_mode & 0o077:
        raise ManagerError(f"{label} permissions are unsafe; require mode 0600")
    try:
        value = json.loads(read_utf8_text(target, label))
    except json.JSONDecodeError as exc:
        raise ManagerError(
            f"{label} at {target} is not valid JSON (line {exc.lineno}, column {exc.colno})"
        ) from exc
    if not isinstance(value, dict):
        raise ManagerError(f"{label} must contain a JSON object")
    return value


def load_journal(path: str) -> dict[str, Any]:
    journal = load_private_json(path, "Migration journal")
    if not isinstance(journal.get("users"), dict) or not journal.get("complete"):
        raise ManagerError("Migration journal is incomplete")
    if not str(journal.get("panel", "")).startswith("https://"):
        raise ManagerError("Migration journal has an invalid PasarGuard panel URL")
    return journal


def load_source_index(path: str) -> dict[str, SourceUser]:
    with open_source_db(path, raw_text=True) as db:
        users = read_source_users(db)
    return {user.username: user for user in users}


def load_installed_map(path: str) -> dict[str, str]:
    target = Path(path).expanduser()
    if not target.exists():
        return {}
    if target.stat().st_mode & 0o077:
        raise ManagerError("Installed Gateway map permissions are unsafe; require mode 0600")
    result: dict[str, str] = {}
    for line in read_utf8_text(target, "Installed Gateway map").splitlines():
        match = MAP_LINE.match(line)
        if match:
            old_path, new_path = match.groups()
            if old_path in result:
                raise ManagerError("Installed Gateway map contains a duplicate old path")
            result[old_path] = new_path
    return result


def load_activity(path: str) -> dict[str, dict[str, Any]]:
    target = Path(path).expanduser()
    candidates = [item for item in (target.with_name(target.name + ".1"), target) if item.exists()]
    if not candidates:
        return {}
    result: dict[str, dict[str, Any]] = {}
    for candidate in candidates:
        with candidate.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) != 4 or parts[1] == "unknown":
                    continue
                stamp = parse_time(parts[0])
                if stamp is None:
                    continue
                try:
                    status = int(parts[2])
                    byte_count = int(parts[3])
                except ValueError:
                    continue
                if status != 200 or byte_count <= 0:
                    continue
                previous = result.get(parts[1])
                if previous is None or stamp > previous["at"]:
                    result[parts[1]] = {"at": stamp, "bytes": byte_count}
    return result


def api_for(args: argparse.Namespace, journal: dict[str, Any]) -> BulkApi:
    key = os.environ.get("PASARGUARD_API_KEY") or getpass.getpass("Temporary PasarGuard API key: ")
    if not key:
        raise ManagerError("PasarGuard API key is required")
    panel = args.panel or str(journal["panel"])
    return BulkApi(panel, key, args.timeout, args.ca_file)


def optional_target_by_id(api: BulkApi, user_id: int) -> dict[str, Any] | None:
    try:
        return api.user_by_id(user_id)
    except ApiError as exc:
        if exc.status == 404:
            return None
        raise


def resolve_target(api: BulkApi, entry: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    user_id = integer(entry.get("target_user_id"), 0)
    target = optional_target_by_id(api, user_id) if user_id else None
    if target is not None:
        return target, False
    username = str(entry.get("target_username") or "")
    return (api.user_by_username(username) if username else None), bool(username)


def desired_entitlement(
    user: SourceUser,
    entry: dict[str, Any],
    target: dict[str, Any],
    ip_limit_policy: str,
) -> dict[str, Any]:
    target_used = max(integer(target.get("used_traffic")), 0)
    if user.total == 0:
        data_limit = 0
    else:
        # PasarGuard has already counted traffic since migration. Preserve that
        # counter and make its remaining quota equal the current 3x-ui period.
        data_limit = max(target_used + user.remaining, 1)
    payload: dict[str, Any] = {
        "status": expected_final_status(user),
        "expire": target_expire(user),
        "data_limit": data_limit,
        # Group membership is managed in PasarGuard after migration. Renewal
        # reconciliation must never restore a stale Journal assignment.
        "group_ids": sorted(set(map(int, target.get("group_ids") or []))),
        "note": (
            f"3x-ui renewal reconcile; source_id={user.client_id}; source_status={user.source_status}; "
            f"source_remaining={user.remaining}; target_used={target_used}; uuid_fp={user.uuid_fingerprint}"
        )[:500],
    }
    if user.source_status == "on_hold":
        payload["expire"] = 0
        payload["on_hold_expire_duration"] = max(abs(user.expiry_ms) // 1000, 1)
    hwid = expected_hwid_limit(user, ip_limit_policy)
    if hwid is not None:
        payload["hwid_limit"] = hwid
    return payload


def entitlement_fields(
    user: SourceUser,
    target: dict[str, Any],
    desired: dict[str, Any],
    ip_limit_policy: str,
    include_quota: bool = True,
) -> tuple[str, ...]:
    changed: list[str] = []
    if str(target.get("status")) != str(desired["status"]):
        changed.append("status")
    if include_quota and integer(target.get("data_limit"), -1) != integer(desired["data_limit"]):
        changed.append("quota")
    if set(map(int, target.get("group_ids") or [])) != set(map(int, desired["group_ids"])):
        changed.append("groups")
    expected_hwid = expected_hwid_limit(user, ip_limit_policy)
    if expected_hwid is not None and integer(target.get("hwid_limit"), -1) != expected_hwid:
        changed.append("device")
    actual_expire = parse_expire(target.get("expire"))
    expected_expire = parse_expire(desired.get("expire"))
    if abs(actual_expire - expected_expire) > 1000:
        changed.append("expiry")
    return tuple(changed)


def entitlement_rollback(target: dict[str, Any], desired: dict[str, Any]) -> dict[str, Any]:
    rollback = {
        "status": target.get("status"),
        "expire": target.get("expire") or 0,
        "data_limit": integer(target.get("data_limit")),
        "group_ids": list(map(int, target.get("group_ids") or [])),
        "note": target.get("note") or "",
    }
    if "hwid_limit" in desired:
        rollback["hwid_limit"] = integer(target.get("hwid_limit"))
    if target.get("status") == "on_hold" and target.get("on_hold_expire_duration") is not None:
        rollback["on_hold_expire_duration"] = integer(target.get("on_hold_expire_duration"))
    return rollback


def renewal_trigger_fields(target: dict[str, Any], desired: dict[str, Any]) -> tuple[str, ...]:
    changed: list[str] = []
    if str(target.get("status")) != str(desired["status"]):
        changed.append("status")
    if abs(parse_expire(target.get("expire")) - parse_expire(desired.get("expire"))) > 1000:
        changed.append("expiry")
    return tuple(changed)


def audit_gateway_users(
    api: BulkApi,
    journal: dict[str, Any],
    source: dict[str, SourceUser],
    installed_map: dict[str, str],
    activity: dict[str, dict[str, Any]],
    workers: int = 8,
) -> list[AuditRow]:
    users = {
        name: entry
        for name, entry in journal["users"].items()
        if not entry.get("skip_gateway")
    }
    source_only = sorted(set(source) - set(journal["users"]))
    query_entries = dict(users)
    for username in source_only:
        query_entries[username] = {
            "target_user_id": None,
            "target_username": target_username_from_source(username),
        }
    targets: dict[str, tuple[dict[str, Any] | None, bool] | Exception] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        future_names = {executor.submit(resolve_target, api, entry): name for name, entry in query_entries.items()}
        for future in as_completed(future_names):
            name = future_names[future]
            try:
                targets[name] = future.result()
            except Exception as exc:
                targets[name] = exc

    rows: list[AuditRow] = []
    for username, entry in sorted(users.items()):
        issues: list[str] = []
        source_user = source.get(username)
        source_state = source_user.source_status.upper() if source_user else "MISSING"
        if source_user is None:
            source_state = "MISSING"
        elif (
            source_user.sub_id != str(entry.get("source_sub_id", ""))
            or source_user.uuid_fingerprint != str(entry.get("source_uuid_fingerprint", ""))
        ):
            source_state = "IDENTITY_CHANGED"
            issues.append("SOURCE_IDENTITY_CHANGED")

        target_result = targets[username]
        if isinstance(target_result, Exception):
            target = None
            recovered_by_name = False
            target_state = "API_ERROR"
            issues.append("TARGET_API_ERROR")
        else:
            target, recovered_by_name = target_result
            target_state = str(target.get("status") or "PRESENT").upper() if target else "MISSING"
            if target is None:
                issues.append("TARGET_MISSING")
            else:
                actual_uuid = str((((target.get("proxy_settings") or {}).get("vless") or {}).get("id")) or "")
                if entry.get("target_authoritative"):
                    target_state = "AUTH:" + target_state
                elif fingerprint(actual_uuid) != str(entry.get("source_uuid_fingerprint", "")):
                    target_state = "UUID_CONFLICT"
                    issues.append("TARGET_UUID_CONFLICT")
                elif recovered_by_name or integer(target.get("id")) != integer(entry.get("target_user_id")):
                    target_state = "REPLACED"
                    issues.append("JOURNAL_TARGET_STALE")
                if (
                    source_user is not None
                    and source_state != "IDENTITY_CHANGED"
                    and not entry.get("target_authoritative")
                    and "TARGET_UUID_CONFLICT" not in issues
                ):
                    desired = desired_entitlement(
                        source_user,
                        entry,
                        target,
                        str(journal.get("ip_limit_policy") or "block"),
                    )
                    trigger_fields = (
                        renewal_trigger_fields(target, desired)
                        if source_user.source_status == "active"
                        else ()
                    )
                    if trigger_fields:
                        issues.extend(
                            "ENTITLEMENT_" + field.upper() + "_MISMATCH"
                            for field in entitlement_fields(
                                source_user,
                                target,
                                desired,
                                str(journal.get("ip_limit_policy") or "block"),
                            )
                        )

        old_path = "/sub/" + str(entry.get("source_sub_id", ""))
        expected_target = ""
        target_url = str(entry.get("target_subscription_url") or "")
        if "/sub/" in target_url:
            expected_target = "/sub/" + target_url.rsplit("/sub/", 1)[1]
        mapped_target = installed_map.get(old_path)
        if not installed_map:
            gateway_state = "MAP_UNAVAILABLE"
            issues.append("GATEWAY_MAP_UNAVAILABLE")
        elif mapped_target is None:
            gateway_state = "MISSING"
            issues.append("GATEWAY_MAPPING_MISSING")
        elif mapped_target != expected_target:
            gateway_state = "STALE"
            issues.append("GATEWAY_MAPPING_STALE")
        else:
            gateway_state = "MAPPED"

        event = activity.get(activity_fingerprint(old_path))
        last_refresh = event["at"].isoformat(timespec="minutes") if event else "never/unknown"
        rows.append(
            AuditRow(
                username=username,
                target_username=str(entry.get("target_username") or "-"),
                source_state=source_state,
                target_state=target_state,
                gateway_state=gateway_state,
                last_refresh=last_refresh,
                issues=tuple(issues),
            )
        )
    for username in source_only:
        source_user = source[username]
        target_result = targets[username]
        target_state = "MISSING"
        issues = ["NEW_SOURCE_USER"]
        if isinstance(target_result, Exception):
            target_state = "API_ERROR"
            issues.append("TARGET_API_ERROR")
        else:
            target, _by_name = target_result
            if target is not None:
                actual_uuid = str((((target.get("proxy_settings") or {}).get("vless") or {}).get("id")) or "")
                target_state = (
                    str(target.get("status") or "PRESENT").upper()
                    if actual_uuid.lower() == source_user.vless_uuid.lower()
                    else "UUID_CONFLICT"
                )
                if target_state == "UUID_CONFLICT":
                    issues.append("TARGET_UUID_CONFLICT")
        rows.append(
            AuditRow(
                username=username,
                target_username=target_username_from_source(username),
                source_state="NEW:" + source_user.source_status.upper(),
                target_state=target_state,
                gateway_state="NOT_MAPPED",
                last_refresh="never/unknown",
                issues=tuple(issues),
            )
        )
    rows.sort(key=lambda row: row.username)
    return rows


def print_rows(rows: list[AuditRow], only_problems: bool = False) -> None:
    selected = [row for row in rows if row.issues] if only_problems else rows
    print(f"{'SOURCE USER':<26} {'TARGET':<26} {'SRC':<17} {'PG':<14} {'GW':<16} STATE")
    print("-" * 115)
    for row in selected:
        print(
            f"{row.username[:25]:<26} {row.target_username[:25]:<26} "
            f"{row.source_state:<17} {row.target_state:<14} {row.gateway_state:<16} {row.state}"
        )
    print(f"\nusers={len(rows)} shown={len(selected)} problems={sum(bool(row.issues) for row in rows)}")


def print_gateway_list(journal: dict[str, Any], activity: dict[str, dict[str, Any]]) -> None:
    print(f"{'SOURCE USER':<28} {'TARGET USER':<28} {'TARGET ID':<10} LAST GATEWAY REFRESH")
    print("-" * 92)
    count = 0
    for username, entry in sorted(journal["users"].items()):
        if entry.get("skip_gateway"):
            continue
        old_path = "/sub/" + str(entry.get("source_sub_id", ""))
        event = activity.get(activity_fingerprint(old_path))
        last = event["at"].isoformat(timespec="minutes") if event else "never/unknown"
        print(
            f"{username[:27]:<28} {str(entry.get('target_username') or '-')[:27]:<28} "
            f"{str(entry.get('target_user_id') or '-'):<10} {last}"
        )
        count += 1
    print(f"\nGateway users: {count}; tokens, IPs and User-Agents were not displayed.")


def load_state(path: str) -> dict[str, Any]:
    target = Path(path).expanduser()
    if not target.exists():
        return {"schema": 1, "snapshots": []}
    value = load_private_json(path, "Manager state")
    if value.get("schema") != 1 or not isinstance(value.get("snapshots"), list):
        raise ManagerError("Manager state has an unsupported format")
    return value


def append_snapshot(state: dict[str, Any], source: dict[str, SourceUser]) -> dict[str, Any]:
    snapshot = {
        "at": now_utc().isoformat(timespec="seconds"),
        "users": {
            name: {
                "used": user.used,
                "total": user.total,
                "expiry_ms": user.expiry_ms,
                "enabled": user.enabled,
            }
            for name, user in sorted(source.items())
        },
        "total_used": sum(user.used for user in source.values()),
    }
    snapshots = list(state.get("snapshots") or [])
    snapshots.append(snapshot)
    state["snapshots"] = snapshots[-128:]
    return snapshot


def save_state(path: str, state: dict[str, Any]) -> None:
    write_journal(path, state)


def format_bytes(value: int) -> str:
    amount = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if amount < 1024 or unit == "TiB":
            return f"{amount:.2f} {unit}"
        amount /= 1024
    return f"{value} B"


def service_state(name: str) -> str:
    if not shutil.which("systemctl"):
        return "unknown"
    result = subprocess.run(
        ["systemctl", "is-active", name],
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    value = result.stdout.strip()
    return value or "unknown"


def readiness(
    args: argparse.Namespace,
    journal: dict[str, Any],
    source: dict[str, SourceUser],
    rows: list[AuditRow],
    state: dict[str, Any],
) -> bool:
    current_time = now_utc()
    cutoff = current_time - timedelta(hours=args.quiet_hours)
    prior_snapshots = list(state.get("snapshots") or [])
    baseline = None
    for item in prior_snapshots:
        stamp = parse_time(item.get("at"))
        if stamp and stamp <= cutoff and (baseline is None or stamp > parse_time(baseline.get("at"))):
            baseline = item
    current = append_snapshot(state, source)

    blockers = [
        row
        for row in rows
        if any(
            issue.startswith(("TARGET_", "GATEWAY_"))
            or issue in {"NEW_SOURCE_USER", "SOURCE_IDENTITY_CHANGED"}
            for issue in row.issues
        )
    ]
    traffic_users: list[tuple[str, int]] = []
    traffic_delta = 0
    counter_changes: list[str] = []
    if baseline:
        old = baseline.get("users") or {}
        for username, user in source.items():
            if username not in old:
                counter_changes.append(f"new source user: {username}")
                continue
            previous_value = old.get(username)
            previous = integer(previous_value.get("used")) if isinstance(previous_value, dict) else integer(previous_value)
            if isinstance(previous_value, dict) and (
                integer(previous_value.get("total")) != user.total
                or integer(previous_value.get("expiry_ms")) != user.expiry_ms
                or bool(previous_value.get("enabled")) != user.enabled
            ):
                counter_changes.append(f"source plan/status changed: {username}")
                continue
            if user.used < previous:
                counter_changes.append(f"traffic counter reset/decreased: {username}")
                continue
            delta = user.used - previous
            if delta:
                traffic_users.append((username, delta))
                traffic_delta += delta

    legacy = service_state(args.legacy_service)
    inactive_since = parse_time(state.get("legacy_inactive_since"))
    if legacy == "active":
        state.pop("legacy_inactive_since", None)
        inactive_since = None
    elif legacy == "inactive" and inactive_since is None:
        inactive_since = current_time
        state["legacy_inactive_since"] = current_time.isoformat(timespec="seconds")

    print("=== 3x-ui RETIREMENT READINESS ===")
    print(f"legacy-service: {args.legacy_service} = {legacy}")
    print(f"audited-users: {len(rows)}")
    print(f"broken-target-or-mapping: {len(blockers)}")
    print(f"quiet-window: {args.quiet_hours:g} hours")
    if baseline:
        print(f"baseline: {baseline['at']}")
        print(f"old-xray-traffic-delta: {format_bytes(traffic_delta)} across {len(traffic_users)} users")
    else:
        print("baseline: not old enough; current counters were saved")

    if blockers:
        print("\nNOT READY: PasarGuard users or Gateway mappings are broken.")
        for row in blockers[:20]:
            print(f"  {row.username}: {','.join(row.issues)}")
        return False
    if baseline is None:
        print(f"\nNOT READY: run this check again after {args.quiet_hours:g} hours.")
        return False
    if counter_changes:
        print("\nNOT READY: the source population or counters changed; a fresh observation window is required.")
        for item in counter_changes[:20]:
            print(f"  {item}")
        return False
    if traffic_delta:
        print("\nNOT READY: clients are still transferring traffic through old Xray.")
        for username, delta in sorted(traffic_users, key=lambda item: item[1], reverse=True)[:20]:
            print(f"  {username}: +{format_bytes(delta)}")
        return False
    if legacy == "active":
        print("\nREADY FOR STOP TEST: no old Xray traffic grew during the observation window.")
        print("Stop the legacy service without uninstalling it, then keep monitoring.")
        return True
    if legacy == "inactive":
        elapsed = current_time - inactive_since if inactive_since else timedelta(0)
        required = timedelta(hours=args.stop_test_hours)
        if elapsed < required:
            remaining = required - elapsed
            print(f"\nSTOP TEST RUNNING: observe for another {remaining.total_seconds() / 3600:.1f} hours.")
            return False
        print("\nREADY FOR UNINSTALL: stop test and traffic quiet-window both passed.")
        return True
    print("\nTRAFFIC GATE PASSED, but service state is unknown; verify it manually before uninstalling.")
    return False


def build_entitlement_plan(
    api: BulkApi,
    journal: dict[str, Any],
    source: dict[str, SourceUser],
    workers: int,
) -> tuple[str, list[EntitlementChange], dict[str, str]]:
    policy = str(journal.get("ip_limit_policy") or "block")
    candidates = {
        username: entry
        for username, entry in journal["users"].items()
        if isinstance(entry, dict) and not entry.get("skip_gateway")
    }
    targets: dict[str, tuple[dict[str, Any] | None, bool] | Exception] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        futures = {
            executor.submit(resolve_target, api, entry): username
            for username, entry in candidates.items()
        }
        for future in as_completed(futures):
            username = futures[future]
            try:
                targets[username] = future.result()
            except Exception as exc:
                targets[username] = exc

    changes: list[EntitlementChange] = []
    skipped: dict[str, str] = {}
    for username, entry in sorted(candidates.items()):
        user = source.get(username)
        if user is None:
            skipped[username] = "SOURCE_MISSING"
            continue
        if entry.get("target_authoritative"):
            skipped[username] = "TARGET_AUTHORITATIVE"
            continue
        if user.source_status != "active":
            skipped[username] = "INACTIVE_SOURCE_REQUIRES_REVIEW"
            continue
        if (
            user.sub_id != str(entry.get("source_sub_id") or "")
            or user.uuid_fingerprint != str(entry.get("source_uuid_fingerprint") or "")
        ):
            skipped[username] = "SOURCE_IDENTITY_CHANGED"
            continue
        target_result = targets[username]
        if isinstance(target_result, Exception):
            skipped[username] = "TARGET_API_ERROR"
            continue
        target, recovered_by_name = target_result
        if target is None:
            skipped[username] = "TARGET_MISSING"
            continue
        actual_uuid = str((((target.get("proxy_settings") or {}).get("vless") or {}).get("id")) or "")
        if actual_uuid.lower() != user.vless_uuid.lower():
            skipped[username] = "TARGET_UUID_CONFLICT"
            continue
        if recovered_by_name or integer(target.get("id")) != integer(entry.get("target_user_id")):
            skipped[username] = "JOURNAL_TARGET_STALE"
            continue
        desired = desired_entitlement(user, entry, target, policy)
        trigger_fields = renewal_trigger_fields(target, desired)
        if not trigger_fields:
            continue
        fields = entitlement_fields(user, target, desired, policy)
        changes.append(
            EntitlementChange(
                username=username,
                target_id=integer(target["id"]),
                desired=desired,
                rollback=entitlement_rollback(target, desired),
                fields=fields,
            )
        )
    material = {
        "schema": 1,
        "action": "renewal-entitlement-reconcile",
        "panel": api.base_url,
        "policy": policy,
        "changes": [
            {
                "username": change.username,
                "target_id": change.target_id,
                "fields": change.fields,
                "desired": change.desired,
            }
            for change in changes
        ],
        "skipped": skipped,
    }
    plan_id = hashlib.sha256(canonical_json(material).encode()).hexdigest()[:20]
    return plan_id, changes, skipped


def reconcile_entitlements(
    args: argparse.Namespace,
    api: BulkApi,
    journal: dict[str, Any],
    source: dict[str, SourceUser],
) -> None:
    plan_id, changes, skipped = build_entitlement_plan(api, journal, source, args.workers)
    print("=== RENEWAL ENTITLEMENT RECONCILE ===")
    print("authority: current 3x-ui subscription period")
    print("quota-policy: preserve PasarGuard usage; match 3x-ui remaining quota")
    for change in changes:
        current_expire = parse_expire(change.rollback.get("expire"))
        desired_expire = parse_expire(change.desired.get("expire"))
        current_expire_text = (
            datetime.fromtimestamp(current_expire / 1000, tz=UTC).date().isoformat()
            if current_expire > 0
            else "none"
        )
        desired_expire_text = (
            datetime.fromtimestamp(desired_expire / 1000, tz=UTC).date().isoformat()
            if desired_expire > 0
            else "none"
        )
        print(
            f"UPDATE {change.username}: fields={','.join(change.fields)} "
            f"status={change.rollback.get('status')}->{change.desired.get('status')} "
            f"expiry={current_expire_text}->{desired_expire_text} "
            f"target-limit={format_bytes(integer(change.desired['data_limit']))}"
        )
    for username, reason in skipped.items():
        print(f"SKIP {username}: {reason}")
    print(f"changes={len(changes)} skipped={len(skipped)}")
    print(f"PLAN_ID={plan_id}")
    if not args.apply and getattr(args, "interactive_apply", False):
        entered = input("Paste PLAN_ID to apply all UPDATE rows, or press Enter to cancel: ").strip()
        if not entered:
            print("NO WRITES SENT")
            return
        args.apply = True
        args.plan_id = entered
    if not args.apply:
        print("NO WRITES SENT")
        return
    if args.plan_id != plan_id:
        raise ManagerError("--plan-id does not match this entitlement plan")
    if not changes:
        print("NO ENTITLEMENT CHANGES REQUIRED")
        return
    policy = str(journal.get("ip_limit_policy") or "block")
    if policy == "device":
        validate_live_hwid_settings(api, [source[change.username] for change in changes])

    applied: list[EntitlementChange] = []
    journal_path = Path(args.journal).expanduser()
    journal_backup = backup_private(journal_path)
    try:
        for change in changes:
            updated = api.modify_user(change.target_id, change.desired)
            applied.append(change)
            remaining = entitlement_fields(
                source[change.username],
                updated,
                change.desired,
                policy,
            )
            if remaining:
                raise ManagerError(
                    f"Entitlement verification failed for {change.username}: {','.join(remaining)}"
                )
        journal["last_entitlement_reconcile"] = {
            "at": now_utc().isoformat(timespec="seconds"),
            "plan_id": plan_id,
            "updated_users": [change.username for change in changes],
            "skipped": skipped,
        }
        journal["maintenance_updated_at"] = now_utc().isoformat(timespec="seconds")
        journal["maintenance_revision"] = integer(journal.get("maintenance_revision")) + 1
        write_journal(args.journal, journal)
    except Exception:
        for change in reversed(applied):
            try:
                api.modify_user(change.target_id, change.rollback)
            except Exception as rollback_error:
                print(f"ROLLBACK FAILED for {change.username}: {rollback_error}", file=sys.stderr)
        shutil.copy2(journal_backup, journal_path)
        os.chmod(journal_path, 0o600)
        raise
    print(f"RECONCILED+VERIFIED: users={len(applied)}")
    print(f"journal-backup: {journal_backup}")


def recovery_plan(
    api: BulkApi,
    journal: dict[str, Any],
    source: dict[str, SourceUser],
    username: str,
) -> tuple[str, SourceUser, dict[str, Any], dict[str, Any]]:
    entry = journal["users"].get(username)
    if not isinstance(entry, dict) or entry.get("skip_gateway") or not entry.get("target_user_id"):
        raise ManagerError(f"{username} is not a recoverable migrated Gateway user")
    if entry.get("target_authoritative"):
        raise ManagerError(
            "This user was target-authoritative and the original target UUID was not stored; automatic recovery is unsafe"
        )
    user = source.get(username)
    if user is None:
        raise ManagerError("Source user is absent; retry with --db pointing to a verified pre-migration backup")
    if user.sub_id != str(entry.get("source_sub_id")) or user.uuid_fingerprint != str(
        entry.get("source_uuid_fingerprint")
    ):
        raise ManagerError("Source identity no longer matches the migration journal")
    target, _replaced = resolve_target(api, entry)
    if target is not None:
        raise ManagerError("A target user already exists; recovery refuses to overwrite it")
    target_name = str(entry.get("target_username") or target_username_from_source(username))
    if api.user_by_username(target_name) is not None:
        raise ManagerError("Target username is already occupied")
    group_ids = sorted(set(map(int, entry.get("target_group_ids") or [])))
    if not group_ids:
        raise ManagerError("Journal has no target groups for this user")
    for group_id in group_ids:
        group = api.group(group_id)
        if group.get("is_disabled") or not group.get("inbound_tags"):
            raise ManagerError(f"Target group {group_id} is disabled or grants no inbound access")
    policy = str(journal.get("ip_limit_policy") or "block")
    if policy == "block" and user.limit_ip > 0:
        raise ManagerError("Recovery is blocked because the original migration did not resolve limit_ip")
    if policy == "device":
        validate_live_hwid_settings(api, [user])
    payload = create_payload(user, group_ids, policy)
    payload["username"] = target_name
    material = {
        "schema": 1,
        "action": "recover-deleted-target",
        "panel": api.base_url,
        "username": username,
        "target_username": target_name,
        "uuid_fingerprint": user.uuid_fingerprint,
        "source_sub_fingerprint": fingerprint(user.sub_id),
        "group_ids": group_ids,
        "status": expected_final_status(user),
        "data_limit": payload["data_limit"],
        "expire": payload["expire"],
        "hwid_limit": expected_hwid_limit(user, policy),
    }
    plan_id = hashlib.sha256(canonical_json(material).encode()).hexdigest()[:20]
    return plan_id, user, entry, payload


def backup_private(path: Path) -> Path:
    stamp = now_utc().strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.bak.{stamp}")
    if backup.exists():
        raise ManagerError(f"Backup already exists: {backup}")
    shutil.copy2(path, backup)
    os.chmod(backup, 0o600)
    return backup


def nginx_check_and_reload() -> None:
    nginx = shutil.which("nginx")
    if not nginx:
        raise ManagerError("nginx command was not found")
    checked = subprocess.run([nginx, "-t"], text=True, capture_output=True, check=False, timeout=30)
    if checked.returncode:
        raise ManagerError("nginx -t failed: " + (checked.stderr.strip() or checked.stdout.strip())[-500:])
    if shutil.which("systemctl"):
        reloaded = subprocess.run(
            ["systemctl", "reload", "nginx"], text=True, capture_output=True, check=False, timeout=30
        )
    else:
        reloaded = subprocess.run([nginx, "-s", "reload"], text=True, capture_output=True, check=False, timeout=30)
    if reloaded.returncode:
        raise ManagerError("Nginx reload failed: " + (reloaded.stderr.strip() or reloaded.stdout.strip())[-500:])


def rebuild_gateway_maps(
    journal: dict[str, Any],
    map_path: str,
    activity_map_path: str | None,
    reload_nginx: bool,
) -> tuple[Path, Path | None]:
    _host, _port, mappings = extract_mappings(journal)
    target_map = Path(map_path).expanduser()
    if not target_map.exists():
        raise ManagerError(f"Installed Gateway map does not exist: {target_map}")
    map_backup = backup_private(target_map)
    activity_backup = None
    activity_target = Path(activity_map_path).expanduser() if activity_map_path else None
    if activity_target and activity_target.exists():
        activity_backup = backup_private(activity_target)
    try:
        write_private(target_map, render_map(mappings))
        if activity_target:
            write_private(activity_target, render_activity_map(mappings))
        if reload_nginx:
            nginx_check_and_reload()
    except Exception:
        shutil.copy2(map_backup, target_map)
        os.chmod(target_map, 0o600)
        if activity_target and activity_backup:
            shutil.copy2(activity_backup, activity_target)
            os.chmod(activity_target, 0o600)
        if reload_nginx:
            try:
                nginx_check_and_reload()
            except Exception:
                pass
        raise
    return map_backup, activity_backup


def parse_generated_server(path: str) -> dict[str, Any]:
    target = Path(path).expanduser().resolve(strict=True)
    text = read_utf8_text(target, "Installed Gateway server config")
    if not text.startswith("# Generated by pasarguard_gateway_build.py"):
        raise ManagerError("Refusing to modify an Nginx config not generated by this toolkit")

    def exact(pattern: str, label: str) -> str:
        matches = re.findall(pattern, text, flags=re.MULTILINE)
        if len(matches) != 1:
            raise ManagerError(f"Cannot resolve {label} uniquely from the installed Gateway config")
        return str(matches[0])

    return {
        "old_host": exact(r"^\s*server_name\s+([^;\s]+);", "server_name"),
        "listen_port": int(exact(r"^\s*listen\s+(\d+)\s+ssl;", "listen port")),
        "cert_file": exact(r'^\s*ssl_certificate\s+"([^"]+)";', "certificate"),
        "key_file": exact(r'^\s*ssl_certificate_key\s+"([^"]+)";', "private key"),
        "map_file": exact(r'^\s*include\s+"([^"]*subscription-map\.conf)";', "subscription map"),
        "target": exact(r"^\s*server\s+([^;\s]+);", "upstream target"),
        "trusted_ca": exact(r'^\s*proxy_ssl_trusted_certificate\s+"([^"]+)";', "trusted CA"),
    }


def enable_activity_logging(args: argparse.Namespace, journal: dict[str, Any]) -> None:
    current = parse_generated_server(args.installed_server_config)
    target_host, target_port, mappings = extract_mappings(journal)
    if current["target"] != f"{target_host}:{target_port}":
        raise ManagerError("Installed Gateway upstream differs from the migration journal")
    rendered = render_server(
        current["old_host"],
        current["listen_port"],
        current["cert_file"],
        current["key_file"],
        current["map_file"],
        target_host,
        target_port,
        current["trusted_ca"],
        args.activity_log,
        args.installed_activity_map,
    )
    print(f"Activity log: {args.activity_log}")
    print(f"Tracked Gateway users: {len(mappings)}")
    print("Stored fields: timestamp, opaque user fingerprint, HTTP status, response bytes")
    print("Not stored: IP, subscription token, request URI, User-Agent")
    if not args.apply:
        print("NO WRITES SENT; add --apply to install the activity map and reload Nginx")
        return

    server_path = Path(args.installed_server_config).expanduser()
    activity_path = Path(args.installed_activity_map).expanduser()
    server_backup = backup_private(server_path)
    activity_existed = activity_path.exists()
    activity_backup = backup_private(activity_path) if activity_existed else None
    try:
        write_private(activity_path, render_activity_map(mappings))
        write_private(server_path, rendered)
        nginx_check_and_reload()
    except Exception:
        shutil.copy2(server_backup, server_path)
        os.chmod(server_path, 0o600)
        if activity_backup:
            shutil.copy2(activity_backup, activity_path)
            os.chmod(activity_path, 0o600)
        elif not activity_existed:
            try:
                activity_path.unlink()
            except FileNotFoundError:
                pass
        try:
            nginx_check_and_reload()
        except Exception as rollback_error:
            print(f"ROLLBACK FAILED for Nginx activity config: {rollback_error}", file=sys.stderr)
        raise
    print(f"ACTIVITY MONITORING ENABLED; config-backup={server_backup}")


def verify_recovered_gateway(
    args: argparse.Namespace,
    entry: dict[str, Any],
    hwid_required: bool,
) -> bool:
    if not args.old_host:
        print("WARNING: --old-host was not supplied; full post-recovery Gateway verification was skipped.")
        return False
    import ssl

    context = ssl.create_default_context(cafile=args.ca_file)
    old_path = "/sub/" + str(entry["source_sub_id"])
    target_url = str(entry["target_subscription_url"])
    test_hwid = os.environ.get("PASARGUARD_TEST_HWID")
    target_status, target_body = fetch_target(target_url, args.timeout, context, args.user_agent, test_hwid)
    gateway_status, gateway_body = fetch_gateway(
        args.connect_host,
        args.port,
        args.old_host,
        old_path,
        args.timeout,
        context,
        args.user_agent,
        test_hwid,
    )
    if hwid_required and not test_hwid and target_status == 403 and gateway_status == 403:
        print(
            "WARNING: HWID policy returned HTTP 403 without a device ID; mapping is installed, "
            "but test once from the real client or set PASARGUARD_TEST_HWID temporarily."
        )
        return False
    if not responses_match(target_status, target_body, gateway_status, gateway_body):
        raise ManagerError("Recovered Gateway response does not match the direct PasarGuard subscription")
    return True


def recover_user(args: argparse.Namespace, api: BulkApi, journal: dict[str, Any], source: dict[str, SourceUser]) -> None:
    plan_id, user, entry, payload = recovery_plan(api, journal, source, args.username)
    print("=== DELETED TARGET RECOVERY PLAN ===")
    print(f"source-user: {user.username}")
    print(f"target-user: {payload['username']}")
    print(f"uuid-fingerprint: {user.uuid_fingerprint}")
    print(f"groups: {','.join(map(str, payload['group_ids']))}")
    print(f"status: {expected_final_status(user)}")
    print(f"remaining-quota: {payload['data_limit']}")
    print(f"PLAN_ID={plan_id}")
    if not args.apply and getattr(args, "interactive_apply", False):
        entered = input("Paste PLAN_ID to recover, or press Enter to cancel: ").strip()
        if not entered:
            print("NO WRITES SENT")
            return
        args.apply = True
        args.plan_id = entered
        args.old_host = input("Old subscription hostname for verification: ").strip() or None
        port = input(f"Gateway port [{args.port}]: ").strip()
        if port:
            args.port = int(port)
    if not args.apply:
        print("NO WRITES SENT")
        return
    if args.plan_id != plan_id:
        raise ManagerError("--plan-id does not match this recovery plan")

    map_target = Path(args.installed_map).expanduser()
    if not map_target.exists():
        raise ManagerError("Installed Gateway map is required before recovery writes are allowed")
    journal_path = Path(args.journal).expanduser()
    journal_backup = backup_private(journal_path)
    created: dict[str, Any] | None = None
    map_backups: tuple[Path, Path | None] | None = None
    gateway_verified = False
    try:
        created = api.create_user(payload)
        if user.source_status in {"disabled", "expired", "limited"}:
            created = finalize_inactive_user(api, user, integer(created["id"]))
        validate_fresh_target(user, list(map(int, payload["group_ids"])), created, str(journal.get("ip_limit_policy")))
        subscription_url = absolute_subscription(api, created.get("subscription_url"))
        hwid = expected_hwid_limit(user, str(journal.get("ip_limit_policy")))
        probe = api.probe_subscription(subscription_url, user.vless_uuid, bool(hwid and hwid > 0))
        if probe.get("http_status") not in {200, 403}:
            raise ManagerError("Recovered target subscription probe failed")

        entry.update(
            {
                "target_user_id": integer(created["id"]),
                "target_username": str(created.get("username") or payload["username"]),
                "target_subscription_url": subscription_url,
                "target_status_at_create": created.get("status"),
                "recovered_at": now_utc().isoformat(timespec="seconds"),
                "recovery_count": integer(entry.get("recovery_count")) + 1,
            }
        )
        journal["maintenance_updated_at"] = now_utc().isoformat(timespec="seconds")
        journal["maintenance_revision"] = integer(journal.get("maintenance_revision")) + 1
        write_journal(args.journal, journal)
        map_backups = rebuild_gateway_maps(
            journal,
            args.installed_map,
            args.installed_activity_map if Path(args.installed_activity_map).exists() else None,
            True,
        )
        gateway_verified = verify_recovered_gateway(args, entry, bool(hwid and hwid > 0))
    except Exception:
        shutil.copy2(journal_backup, journal_path)
        os.chmod(journal_path, 0o600)
        if map_backups:
            shutil.copy2(map_backups[0], Path(args.installed_map).expanduser())
            os.chmod(Path(args.installed_map).expanduser(), 0o600)
            if map_backups[1]:
                shutil.copy2(map_backups[1], Path(args.installed_activity_map).expanduser())
                os.chmod(Path(args.installed_activity_map).expanduser(), 0o600)
            try:
                nginx_check_and_reload()
            except Exception as rollback_error:
                print(f"ROLLBACK FAILED for Gateway map: {rollback_error}", file=sys.stderr)
        if created is not None:
            try:
                api.delete_user(integer(created["id"]))
            except Exception as rollback_error:
                print(f"ROLLBACK FAILED for created target: {rollback_error}", file=sys.stderr)
        raise
    result = (
        "RECOVERED+MAPPED+SUBSCRIPTION VERIFIED"
        if gateway_verified
        else "RECOVERED+MAPPED; CLIENT CHECK REQUIRED"
    )
    print(f"{result}: {user.username} target_id={created['id']}")
    print(f"journal-backup: {journal_backup}")


def common_parser(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--journal", default=DEFAULT_JOURNAL)
    parser.add_argument("--db", default=DEFAULT_DB, help="Live 3x-ui DB or a verified backup for recovery")
    parser.add_argument("--panel", help="Defaults to the panel URL stored in the migration journal")
    parser.add_argument("--installed-map", default=DEFAULT_MAP)
    parser.add_argument("--installed-activity-map", default=DEFAULT_ACTIVITY_MAP)
    parser.add_argument("--activity-log", default=DEFAULT_ACTIVITY_LOG)
    parser.add_argument("--installed-server-config", default=DEFAULT_SERVER_CONFIG)
    parser.add_argument("--state", default=DEFAULT_STATE)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--ca-file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage a completed 3x-ui to PasarGuard migration")
    common_parser(parser)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("list", help="List Gateway users without exposing subscription tokens")
    audit = commands.add_parser("audit", help="Compare source, PasarGuard and installed Gateway map")
    audit.add_argument("--problems", action="store_true")
    audit.add_argument("--workers", type=int, default=8)
    commands.add_parser("snapshot", help="Record old 3x-ui traffic counters")
    ready = commands.add_parser("readiness", help="Evaluate whether old 3x-ui can be stopped or uninstalled")
    ready.add_argument("--quiet-hours", type=float, default=72.0)
    ready.add_argument("--stop-test-hours", type=float, default=72.0)
    ready.add_argument("--legacy-service", default="x-ui")
    ready.add_argument("--workers", type=int, default=8)
    recover = commands.add_parser("recover", help="Recreate a deleted PasarGuard user and repair Gateway mapping")
    recover.add_argument("username")
    recover.add_argument("--apply", action="store_true")
    recover.add_argument("--plan-id")
    recover.add_argument("--old-host", help="Required for byte-for-byte post-recovery Gateway verification")
    recover.add_argument("--connect-host", default="127.0.0.1")
    recover.add_argument("--port", type=int, default=2096)
    recover.add_argument("--user-agent", default="Happ/1.0 migration-manager")
    rebuild = commands.add_parser("gateway-rebuild", help="Atomically rebuild installed Gateway maps from Journal")
    rebuild.add_argument("--apply", action="store_true")
    activity = commands.add_parser("activity-enable", help="Enable privacy-safe per-user Gateway refresh monitoring")
    activity.add_argument("--apply", action="store_true")
    reconcile = commands.add_parser(
        "entitlement-reconcile",
        help="Reconcile renewed 3x-ui periods into existing PasarGuard users",
    )
    reconcile.add_argument("--workers", type=int, default=8)
    reconcile.add_argument("--apply", action="store_true")
    reconcile.add_argument("--plan-id")
    return parser


def interactive(args: argparse.Namespace) -> int:
    while True:
        print("\n=== PasarGuard Migration Manager ===")
        print("1) Gateway user table")
        print("2) Full source/target/Gateway audit")
        print("3) Record old 3x-ui traffic snapshot")
        print("4) Check shutdown/uninstall readiness")
        print("5) Recover deleted PasarGuard user")
        print("6) Rebuild installed Gateway maps")
        print("7) Enable privacy-safe Gateway activity monitoring")
        print("8) Reconcile 3x-ui renewals into PasarGuard")
        print("0) Exit")
        choice = input("Select: ").strip()
        try:
            if choice == "0":
                return 0
            if choice == "1":
                args.command = "list"
            elif choice == "2":
                args.command = "audit"
                args.problems = False
                args.workers = 8
            elif choice == "3":
                args.command = "snapshot"
            elif choice == "4":
                args.command = "readiness"
                args.quiet_hours = float(input("Quiet window hours [72]: ").strip() or "72")
                args.stop_test_hours = 72.0
                args.legacy_service = input("Legacy systemd service [x-ui]: ").strip() or "x-ui"
                args.workers = 8
            elif choice == "5":
                args.command = "recover"
                args.username = input("Exact source username: ").strip()
                args.apply = False
                args.plan_id = None
                args.old_host = None
                args.connect_host = "127.0.0.1"
                args.port = 2096
                args.user_agent = "Happ/1.0 migration-manager"
                args.interactive_apply = True
            elif choice == "6":
                args.command = "gateway-rebuild"
                args.apply = input("Type APPLY to rebuild and reload Nginx: ").strip() == "APPLY"
            elif choice == "7":
                args.command = "activity-enable"
                args.apply = input("Type APPLY to enable monitoring and reload Nginx: ").strip() == "APPLY"
            elif choice == "8":
                args.command = "entitlement-reconcile"
                args.workers = 8
                args.apply = False
                args.plan_id = None
                args.interactive_apply = True
            else:
                print("Invalid selection")
                continue
            execute(args)
        except (ManagerError, BulkError, ApiError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)


def execute(args: argparse.Namespace) -> int:
    journal = load_journal(args.journal)
    activity = load_activity(args.activity_log)
    if args.command == "list":
        print_gateway_list(journal, activity)
        return 0
    if args.command == "snapshot":
        source = load_source_index(args.db)
        state = load_state(args.state)
        snapshot = append_snapshot(state, source)
        save_state(args.state, state)
        print(f"SNAPSHOT SAVED: users={len(source)} total-used={format_bytes(snapshot['total_used'])} at={snapshot['at']}")
        return 0
    if args.command == "gateway-rebuild":
        _host, _port, mappings = extract_mappings(journal)
        print(f"Gateway mappings ready: {len(mappings)}")
        if not args.apply:
            print("NO WRITES SENT; add --apply to atomically replace installed maps and reload Nginx")
            return 0
        backups = rebuild_gateway_maps(
            journal,
            args.installed_map,
            args.installed_activity_map if Path(args.installed_activity_map).exists() else None,
            True,
        )
        print(f"GATEWAY MAPS REBUILT; backup={backups[0]}")
        return 0
    if args.command == "activity-enable":
        enable_activity_logging(args, journal)
        return 0

    source = load_source_index(args.db)
    api = api_for(args, journal)
    if args.command == "recover":
        recover_user(args, api, journal, source)
        return 0
    if args.command == "entitlement-reconcile":
        reconcile_entitlements(args, api, journal, source)
        return 0
    installed = load_installed_map(args.installed_map)
    rows = audit_gateway_users(api, journal, source, installed, activity, args.workers)
    if args.command == "audit":
        print_rows(rows, args.problems)
        return 1 if any(row.issues for row in rows) else 0
    if args.command == "readiness":
        if args.quiet_hours <= 0 or args.stop_test_hours <= 0:
            raise ManagerError("Observation windows must be positive")
        state = load_state(args.state)
        ready = readiness(args, journal, source, rows, state)
        save_state(args.state, state)
        return 0 if ready else 2
    raise ManagerError("Unknown command")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command is None:
        return interactive(args)
    return execute(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ManagerError, BulkError, ApiError, OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
