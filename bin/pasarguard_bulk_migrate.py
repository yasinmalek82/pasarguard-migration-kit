#!/usr/bin/env python3
"""Resumable 3x-ui to PasarGuard bulk migration.

Requires pasarguard_pilot_migrate.py in the same directory. Source SQLite is
always read-only. Writes require --apply plus an explicit plan confirmation.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sqlite3
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urljoin, urlparse

from pasarguard_pilot_migrate import (
    ApiError,
    PasarApi,
    PilotError,
    canonical_json,
    fingerprint,
    integer,
    normalize_uuid,
    open_source_db,
    parse_expire,
    write_journal,
)


DEFAULT_PANEL = os.environ.get("PASARGUARD_PANEL_URL", "")
DEFAULT_DB = "/etc/x-ui/x-ui.db"
DEFAULT_JOURNAL = "/root/pasarguard-bulk-journal.json"
SOURCE_NONE_GROUP = "__none__"
INACTIVE_STATUSES = {"disabled", "expired", "limited"}


class BulkError(PilotError):
    pass


class BulkApi(PasarApi):
    def modify_user(self, user_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        data = self.request("PUT", f"/api/user/by-id/{user_id}", payload)
        if not isinstance(data, dict):
            raise BulkError(f"Unexpected modify response for target user ID {user_id}")
        return data

    def set_disabled(self, user_id: int, disabled: bool = True) -> dict[str, Any]:
        data = self.request("PUT", f"/api/user/by-id/{user_id}/disabled", {"disabled": disabled})
        if not isinstance(data, dict):
            raise BulkError(f"Unexpected status response for target user ID {user_id}")
        return data


@dataclass(frozen=True)
class SourceUser:
    client_id: int
    username: str
    sub_id: str
    vless_uuid: str
    source_group: str
    source_status: str
    enabled: bool
    total: int
    used: int
    remaining: int
    expiry_ms: int
    limit_ip: int
    active_inbounds: tuple[int, ...]
    inactive_inbounds: tuple[int, ...]
    flows: tuple[str, ...]
    external_subscription_url: str | None

    @property
    def uuid_fingerprint(self) -> str:
        return fingerprint(self.vless_uuid)


def clean_source_group(value: Any) -> str:
    text = str(value or "").strip()
    return text or SOURCE_NONE_GROUP


def target_username_from_source(username: str) -> str:
    return username if len(username) >= 3 else f"{username}_3x"


def validate_target_usernames(source_users: list[SourceUser]) -> None:
    target_names = [
        target_username_from_source(user.username)
        for user in source_users
        if user.source_status != "external_only"
    ]
    if len(target_names) != len(set(target_names)):
        raise BulkError("Source usernames collide after applying PasarGuard username aliases")


def source_identity_fingerprint(source_users: list[SourceUser]) -> str:
    material = [
        {
            "username": user.username,
            "sub_id_fp": fingerprint(user.sub_id),
            "uuid_fp": user.uuid_fingerprint,
            "source_group": user.source_group,
            "external_subscription_fp": fingerprint(user.external_subscription_url)
            if user.external_subscription_url
            else None,
        }
        for user in source_users
    ]
    return hashlib.sha256(canonical_json(material).encode()).hexdigest()


def verify_preflight_report(
    path: str,
    db_path: str,
    panel: str,
    source_users: list[SourceUser],
    preferred_target_usernames: set[str],
    ip_limit_policy: str,
    max_age_hours: float,
) -> dict[str, Any]:
    report_path = Path(path).expanduser().resolve(strict=True)
    if report_path.stat().st_mode & 0o077:
        raise BulkError("Preflight report permissions are unsafe; require mode 0600")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("schema") != 1 or not report.get("ready") or report.get("blockers"):
        raise BulkError("Preflight report is not READY")
    try:
        created_at = datetime.fromisoformat(str(report.get("created_at", "")).replace("Z", "+00:00"))
    except ValueError as exc:
        raise BulkError("Preflight report has an invalid creation timestamp") from exc
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    report_age = datetime.now(tz=UTC) - created_at
    if report_age < timedelta(minutes=-5) or report_age > timedelta(hours=max_age_hours):
        raise BulkError("Preflight report expired; generate a fresh report")
    if str(report.get("panel", "")).rstrip("/") != panel.rstrip("/"):
        raise BulkError("Preflight report belongs to a different PasarGuard panel")
    if Path(str(report.get("source_db", ""))).resolve(strict=True) != Path(db_path).expanduser().resolve(strict=True):
        raise BulkError("Preflight report belongs to a different source database")
    if report.get("source_identity_fingerprint") != source_identity_fingerprint(source_users):
        raise BulkError("Source identities changed after preflight; generate a fresh report")
    allowed_target = set(map(str, report.get("allowed_target_authoritative") or []))
    if allowed_target != preferred_target_usernames:
        raise BulkError("--prefer-target choices do not match the preflight report")
    if report.get("ip_limit_policy") != ip_limit_policy:
        raise BulkError("--ip-limit-policy does not match the preflight report")
    expected_device_limits = {
        user.username: user.limit_ip
        for user in source_users
        if ip_limit_policy == "device" and user.limit_ip > 0
    }
    reported_device_limits = {
        str(name): integer(limit)
        for name, limit in (report.get("device_limit_users") or {}).items()
    }
    if reported_device_limits != expected_device_limits:
        raise BulkError("Source device limits changed after preflight; generate a fresh report")
    backup = report.get("backup") or {}
    backup_path = Path(str(backup.get("path", ""))).expanduser().resolve(strict=True)
    if backup_path == Path(db_path).expanduser().resolve(strict=True):
        raise BulkError("Preflight backup cannot be the live source database")
    if backup_path.stat().st_mode & 0o077:
        raise BulkError("Preflight backup permissions are unsafe; require mode 0600")
    with sqlite3.connect(f"file:{quote(str(backup_path), safe='/')}?mode=ro", uri=True) as backup_db:
        if backup_db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BulkError("Preflight backup integrity check failed")
    return report


def classify_source_status(enabled: bool, expiry_ms: int, total: int, used: int, now_ms: int) -> str:
    if not enabled:
        return "disabled"
    if expiry_ms < 0:
        return "on_hold"
    if expiry_ms > 0 and expiry_ms <= now_ms:
        return "expired"
    if total > 0 and used >= total:
        return "limited"
    return "active"


def source_text(value: Any, location: str, allow_empty: bool = True) -> str:
    if value is None:
        text = ""
    elif isinstance(value, bytes):
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BulkError(
                f"3x-ui contains non-UTF-8 text at {location}; content was not displayed. "
                "Repair that field or use a verified backup with valid text encoding."
            ) from exc
    else:
        text = str(value)
    if not allow_empty and not text:
        raise BulkError(f"3x-ui contains an empty required text value at {location}")
    return text


def read_source_users(db: sqlite3.Connection, now_ms: int | None = None) -> list[SourceUser]:
    now_ms = now_ms or int(datetime.now(tz=UTC).timestamp() * 1000)
    clients = db.execute(
        """
        SELECT id,
               CAST(email AS BLOB) AS email_raw,
               CAST(sub_id AS BLOB) AS sub_id_raw,
               CAST(uuid AS BLOB) AS uuid_raw,
               CAST(flow AS BLOB) AS flow_raw,
               limit_ip, total_gb, expiry_time, enable,
               CAST(group_name AS BLOB) AS group_name_raw
        FROM clients
        ORDER BY id
        """
    ).fetchall()
    traffic_rows = db.execute(
        """
        SELECT id, CAST(email AS BLOB) AS email_raw,
               enable, up, down, expiry_time, total
        FROM client_traffics
        """
    ).fetchall()
    traffic_by_email: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in traffic_rows:
        email = source_text(row["email_raw"], f"client_traffics.email row id={integer(row['id'])}", False)
        traffic_by_email[email].append(row)

    usernames = [
        source_text(row["email_raw"], f"clients.email row id={integer(row['id'])}", False)
        for row in clients
    ]
    if len(usernames) != len(set(usernames)):
        raise BulkError("Duplicate source usernames found")
    sub_ids = [
        source_text(row["sub_id_raw"], f"clients.sub_id row id={integer(row['id'])}", False)
        for row in clients
    ]
    if any(not item for item in sub_ids) or len(sub_ids) != len(set(sub_ids)):
        raise BulkError("Missing or duplicate source subscription IDs found")

    tables = {
        row[0].decode("ascii") if isinstance(row[0], bytes) else row[0]
        for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    external_by_client: dict[int, list[str]] = defaultdict(list)
    if "client_external_links" in tables:
        for row in db.execute(
            """
            SELECT id, client_id, CAST(value AS BLOB) AS value_raw
            FROM client_external_links
            WHERE kind = 'subscription'
            ORDER BY sort_index, id
            """
        ):
            value = source_text(
                row["value_raw"],
                f"client_external_links.value row id={integer(row['id'])}",
            ).strip()
            if value:
                external_by_client[integer(row["client_id"])].append(value)

    result: list[SourceUser] = []
    for client in clients:
        client_id = integer(client["id"])
        username = source_text(client["email_raw"], f"clients.email row id={client_id}", False)
        matched = traffic_by_email.get(username, [])
        if len(matched) != 1:
            raise BulkError(f"Expected one traffic row for {username}, found {len(matched)}")
        traffic = matched[0]
        client_enabled = integer(client["enable"]) == 1
        traffic_enabled = integer(traffic["enable"]) == 1
        if client_enabled != traffic_enabled:
            raise BulkError(f"Enable mismatch for {username}")

        total = integer(traffic["total"], integer(client["total_gb"]))
        if total < 0:
            raise BulkError(f"Negative traffic limit for {username}")
        used = max(integer(traffic["up"]), 0) + max(integer(traffic["down"]), 0)
        remaining = 0 if total == 0 else max(total - used, 0)
        expiry_ms = integer(traffic["expiry_time"], integer(client["expiry_time"]))

        memberships = db.execute(
            """
            SELECT ci.inbound_id, CAST(ci.flow_override AS BLOB) AS flow_override_raw,
                   i.enable AS inbound_enable
            FROM client_inbounds AS ci
            LEFT JOIN inbounds AS i ON i.id = ci.inbound_id
            WHERE ci.client_id = ?
            ORDER BY ci.inbound_id
            """,
            (client["id"],),
        ).fetchall()
        active_inbounds: list[int] = []
        inactive_inbounds: list[int] = []
        flows: set[str] = set()
        base_flow = source_text(client["flow_raw"], f"clients.flow row id={client_id}").strip() or "none"
        for membership in memberships:
            inbound_id = integer(membership["inbound_id"])
            if membership["inbound_enable"] is None:
                raise BulkError(f"Orphan inbound relation {inbound_id} for {username}")
            if integer(membership["inbound_enable"]) == 1:
                active_inbounds.append(inbound_id)
                override = source_text(
                    membership["flow_override_raw"],
                    f"client_inbounds.flow_override client_id={client_id} inbound_id={inbound_id}",
                ).strip()
                flows.add(override or base_flow)
            else:
                inactive_inbounds.append(inbound_id)

        source_status = classify_source_status(client_enabled, expiry_ms, total, used, now_ms)
        external_links = external_by_client.get(integer(client["id"]), [])
        external_subscription_url: str | None = None
        if source_status in {"active", "on_hold"} and not active_inbounds:
            if len(external_links) == 1:
                source_status = "external_only"
                external_subscription_url = external_links[0]
            elif len(external_links) > 1:
                source_status = "external_multi"
            else:
                source_status = "no_access"
        result.append(
            SourceUser(
                client_id=client_id,
                username=username,
                sub_id=source_text(client["sub_id_raw"], f"clients.sub_id row id={client_id}", False),
                vless_uuid=normalize_uuid(
                    source_text(client["uuid_raw"], f"clients.uuid row id={client_id}", False), username
                ),
                source_group=clean_source_group(
                    source_text(client["group_name_raw"], f"clients.group_name row id={client_id}")
                ),
                source_status=source_status,
                enabled=client_enabled,
                total=total,
                used=used,
                remaining=remaining,
                expiry_ms=expiry_ms,
                limit_ip=integer(client["limit_ip"]),
                active_inbounds=tuple(active_inbounds),
                inactive_inbounds=tuple(inactive_inbounds),
                flows=tuple(sorted(flows)),
                external_subscription_url=external_subscription_url,
            )
        )
    uuids = [user.vless_uuid.lower() for user in result]
    if len(uuids) != len(set(uuids)):
        raise BulkError("Duplicate source VLESS UUIDs found")
    return result


def parse_map_args(values: list[str]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for value in values:
        if "=" not in value:
            raise BulkError(f"Invalid --map value: {value!r}; expected SOURCE=TARGET[,TARGET]")
        source, target = value.split("=", 1)
        source = clean_source_group(source)
        targets = [item.strip() for item in target.split(",") if item.strip()]
        if not targets:
            raise BulkError(f"No target group in --map value: {value!r}")
        if source in result:
            raise BulkError(f"Duplicate source group mapping: {source}")
        result[source] = targets
    return result


def load_mapping(path: str | None, inline: list[str]) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    if path:
        value = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        raw_mapping = value.get("source_groups") if isinstance(value, dict) else None
        if not isinstance(raw_mapping, dict):
            raise BulkError("Mapping file must contain a source_groups object")
        for source, target in raw_mapping.items():
            if target is None:
                continue
            targets = target if isinstance(target, list) else [target]
            mapping[clean_source_group(source)] = [str(item).strip() for item in targets if str(item).strip()]
    inline_mapping = parse_map_args(inline)
    overlap = set(mapping) & set(inline_mapping)
    if overlap:
        raise BulkError(f"Mappings supplied twice: {', '.join(sorted(overlap))}")
    mapping.update(inline_mapping)
    return mapping


def resolve_target_groups(api: BulkApi) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    simple = api.groups()
    details: list[dict[str, Any]] = []
    by_name: dict[str, dict[str, Any]] = {}
    for item in simple:
        detail = api.group(integer(item["id"]))
        name = str(detail.get("name", ""))
        if not name or name in by_name:
            raise BulkError("Target groups have missing or duplicate names")
        by_name[name] = detail
        details.append(detail)
    return by_name, details


def resolve_group_ids(
    source_users: list[SourceUser],
    mapping: dict[str, list[str]],
    target_by_name: dict[str, dict[str, Any]],
) -> dict[str, list[int]]:
    source_groups = {user.source_group for user in source_users if user.source_status != "external_only"}
    missing = sorted(source_groups - set(mapping))
    extra = sorted(set(mapping) - source_groups)
    if missing:
        raise BulkError(f"Missing source group mappings: {', '.join(missing)}")
    if extra:
        raise BulkError(f"Unknown source groups in mapping: {', '.join(extra)}")
    resolved: dict[str, list[int]] = {}
    for source_group, target_names in mapping.items():
        group_ids: list[int] = []
        for target_name in target_names:
            detail = target_by_name.get(target_name)
            if detail is None:
                raise BulkError(f"Target group not found: {target_name}")
            if detail.get("is_disabled"):
                raise BulkError(f"Target group is disabled: {target_name}")
            if not detail.get("inbound_tags"):
                raise BulkError(f"Target group grants no inbound access: {target_name}")
            group_ids.append(integer(detail["id"]))
        resolved[source_group] = sorted(set(group_ids))
    return resolved


def user_assignments_from_source_groups(
    source_users: list[SourceUser], group_ids: dict[str, list[int]]
) -> dict[str, list[int]]:
    return {
        user.username: [] if user.source_status == "external_only" else group_ids[user.source_group]
        for user in source_users
    }


def resolve_balanced_user_assignments(
    source_users: list[SourceUser],
    target_names: list[str],
    target_by_name: dict[str, dict[str, Any]],
    pinned_first_group_usernames: set[str] | None = None,
) -> dict[str, list[int]]:
    names = [name.strip() for name in target_names if name.strip()]
    if len(names) < 2:
        raise BulkError("--balance-groups requires at least two target groups")
    if len(names) != len(set(names)):
        raise BulkError("--balance-groups contains duplicate target groups")

    target_ids: list[int] = []
    for name in names:
        detail = target_by_name.get(name)
        if detail is None:
            raise BulkError(f"Target group not found: {name}")
        if detail.get("is_disabled"):
            raise BulkError(f"Target group is disabled: {name}")
        if not detail.get("inbound_tags"):
            raise BulkError(f"Target group grants no inbound access: {name}")
        target_ids.append(integer(detail["id"]))

    internal = [user for user in source_users if user.source_status != "external_only"]
    base, remainder = divmod(len(internal), len(target_ids))
    capacity = {
        group_id: base + (1 if index < remainder else 0)
        for index, group_id in enumerate(target_ids)
    }
    counts = {group_id: 0 for group_id in target_ids}
    assignments = {
        user.username: [] for user in source_users if user.source_status == "external_only"
    }

    def stable_key(user: SourceUser) -> str:
        return hashlib.sha256(f"{user.username}\0{user.sub_id}".encode()).hexdigest()

    pinned_names = pinned_first_group_usernames or set()
    unknown_pins = sorted(pinned_names - {user.username for user in internal})
    if unknown_pins:
        raise BulkError("Unknown or external-only pinned users: " + ", ".join(unknown_pins))
    pinned = sorted((user for user in internal if user.username in pinned_names), key=stable_key)
    remaining = sorted((user for user in internal if user.username not in pinned_names), key=stable_key)
    first_group = target_ids[0]
    for user in pinned:
        if counts[first_group] >= capacity[first_group]:
            remaining.append(user)
            continue
        assignments[user.username] = [first_group]
        counts[first_group] += 1

    for user in remaining:
        available = [group_id for group_id in target_ids if counts[group_id] < capacity[group_id]]
        if not available:
            raise BulkError("Internal error while balancing target groups")
        group_id = min(available, key=lambda item: (counts[item], target_ids.index(item)))
        assignments[user.username] = [group_id]
        counts[group_id] += 1

    return assignments


def stable_plan_id(
    source_users: list[SourceUser],
    user_group_ids: dict[str, list[int]],
    panel: str,
    preferred_target_usernames: set[str] | None = None,
    ip_limit_policy: str = "block",
    target_group_state: list[dict[str, Any]] | None = None,
    skipped_external_usernames: set[str] | None = None,
    reassign_existing_groups: bool = False,
) -> str:
    material = {
        "schema": 1,
        "panel": panel.rstrip("/"),
        "identities": [
            {
                "username": user.username,
                "sub_id_fp": fingerprint(user.sub_id),
                "uuid_fp": user.uuid_fingerprint,
                "source_group": user.source_group,
                "external_subscription_fp": fingerprint(user.external_subscription_url)
                if user.external_subscription_url
                else None,
            }
            for user in source_users
        ],
        "user_group_ids": user_group_ids,
        "preferred_target_usernames": sorted(preferred_target_usernames or set()),
        "ip_limit_policy": ip_limit_policy,
        "device_limits": {
            user.username: user.limit_ip
            for user in source_users
            if ip_limit_policy == "device" and user.limit_ip > 0
        },
        "target_group_state": target_group_state or [],
        "skipped_external_usernames": sorted(skipped_external_usernames or set()),
        "reassign_existing_groups": reassign_existing_groups,
    }
    return hashlib.sha256(canonical_json(material).encode()).hexdigest()[:20]


def target_limit(user: SourceUser) -> int:
    if user.total == 0:
        return 0
    return user.remaining if user.remaining > 0 else 1


def target_expire(user: SourceUser) -> str | int:
    if user.expiry_ms <= 0:
        return 0
    return datetime.fromtimestamp(user.expiry_ms / 1000, tz=UTC).isoformat(timespec="milliseconds")


def expected_hwid_limit(user: SourceUser, ip_limit_policy: str) -> int | None:
    if ip_limit_policy == "device":
        return user.limit_ip if user.limit_ip > 0 else 0
    return None


def create_payload(user: SourceUser, group_ids: list[int], ip_limit_policy: str = "block") -> dict[str, Any]:
    if user.source_status == "active":
        status = "active"
        expire: str | int = target_expire(user)
        on_hold_duration = None
    elif user.source_status == "on_hold":
        status = "on_hold"
        expire = 0
        on_hold_duration = max(abs(user.expiry_ms) // 1000, 1)
    else:
        # Inactive source users are staged as on_hold, then immediately disabled.
        status = "on_hold"
        expire = 0
        on_hold_duration = 3600

    note = (
        f"3x-ui migration; source_id={user.client_id}; source_status={user.source_status}; "
        f"original_limit={user.total}; used_at_sync={user.used}; uuid_fp={user.uuid_fingerprint}"
    )[:500]
    payload: dict[str, Any] = {
        "username": target_username_from_source(user.username),
        "status": status,
        "expire": expire,
        "data_limit": target_limit(user),
        "data_limit_reset_strategy": "no_reset",
        "group_ids": group_ids,
        "proxy_settings": {"vless": {"id": user.vless_uuid}},
        "note": note,
    }
    if on_hold_duration is not None:
        payload["on_hold_expire_duration"] = on_hold_duration
    hwid_limit = expected_hwid_limit(user, ip_limit_policy)
    if hwid_limit is not None:
        payload["hwid_limit"] = hwid_limit
    return payload


def expected_final_status(user: SourceUser) -> str:
    return "disabled" if user.source_status in INACTIVE_STATUSES else user.source_status


def validate_uuid_and_groups(user: SourceUser, group_ids: list[int], actual: dict[str, Any]) -> None:
    actual_uuid = (((actual.get("proxy_settings") or {}).get("vless") or {}).get("id"))
    if str(actual_uuid).lower() != user.vless_uuid.lower():
        raise BulkError(f"Target UUID conflict for {user.username}")
    if set(map(int, actual.get("group_ids") or [])) != set(group_ids):
        raise BulkError(f"Target group conflict for {user.username}")


def validate_source_uuid(user: SourceUser, actual: dict[str, Any]) -> None:
    actual_uuid = (((actual.get("proxy_settings") or {}).get("vless") or {}).get("id"))
    if str(actual_uuid).lower() != user.vless_uuid.lower():
        raise BulkError(f"Target UUID conflict for {user.username}")


def validate_hwid_limit(user: SourceUser, actual: dict[str, Any], ip_limit_policy: str) -> None:
    expected = expected_hwid_limit(user, ip_limit_policy)
    if expected is not None and integer(actual.get("hwid_limit"), -1) != expected:
        raise BulkError(f"Target HWID limit mismatch for {user.username}")


def validate_fresh_target(
    user: SourceUser,
    group_ids: list[int],
    actual: dict[str, Any],
    ip_limit_policy: str = "block",
) -> None:
    validate_uuid_and_groups(user, group_ids, actual)
    if actual.get("username") != target_username_from_source(user.username):
        raise BulkError(f"Target username mismatch for {user.username}")
    if actual.get("status") != expected_final_status(user):
        raise BulkError(f"Target status mismatch for {user.username}: {actual.get('status')}")
    if integer(actual.get("data_limit")) != target_limit(user):
        raise BulkError(f"Target data limit mismatch for {user.username}")
    validate_hwid_limit(user, actual, ip_limit_policy)
    if user.source_status in {"active", "expired", "disabled", "limited"} and user.expiry_ms > 0:
        if abs(parse_expire(actual.get("expire")) - user.expiry_ms) > 1000:
            raise BulkError(f"Target expiry mismatch for {user.username}")


def finalize_inactive_user(api: BulkApi, user: SourceUser, user_id: int) -> dict[str, Any]:
    api.set_disabled(user_id, True)
    update: dict[str, Any] = {"data_limit": target_limit(user), "expire": target_expire(user)}
    return api.modify_user(user_id, update)


def absolute_subscription(api: BulkApi, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise BulkError("Target user has no subscription URL")
    absolute = urljoin(api.base_url, value)
    parsed = urlparse(absolute)
    panel = urlparse(api.base_url)
    if (
        parsed.scheme != "https"
        or parsed.netloc != panel.netloc
        or not parsed.path.startswith("/sub/")
        or parsed.query
        or parsed.fragment
    ):
        raise BulkError("Unexpected target subscription URL")
    return absolute


def adopt_external_subscription(api: BulkApi, user: SourceUser) -> str:
    if user.source_status != "external_only" or not user.external_subscription_url:
        raise BulkError(f"Invalid external-only source user: {user.username}")
    absolute = absolute_subscription(api, user.external_subscription_url)
    probe = api.probe_subscription(absolute, user.vless_uuid)
    if probe["http_status"] != 200 or probe["bytes"] <= 0:
        raise BulkError(f"External subscription is empty for {user.username}")
    return absolute


def confirm_stale_external_subscription(api: BulkApi, user: SourceUser) -> None:
    try:
        adopt_external_subscription(api, user)
    except ApiError as exc:
        if exc.status in {404, 410}:
            return
        raise
    except PilotError as exc:
        cause = exc.__cause__
        if isinstance(cause, HTTPError) and cause.code in {404, 410}:
            return
        raise
    raise BulkError(f"External subscription is still live and cannot be skipped: {user.username}")


def load_or_initialize_journal(
    path: str,
    migration_id: str,
    api: BulkApi,
    source_users: list[SourceUser],
    user_group_ids: dict[str, list[int]],
    preferred_target_usernames: set[str],
    ip_limit_policy: str,
    skipped_external_usernames: set[str],
    reassign_existing_groups: bool,
) -> dict[str, Any]:
    journal_path = Path(path).expanduser()
    if journal_path.exists():
        if journal_path.stat().st_mode & 0o077:
            raise BulkError("Existing migration journal permissions are unsafe; require mode 0600")
        value = json.loads(journal_path.read_text(encoding="utf-8"))
        if value.get("migration_id") != migration_id:
            raise BulkError("Existing journal belongs to a different migration plan")
        return value
    return {
        "schema": 1,
        "migration_id": migration_id,
        "panel": api.base_url,
        "source_total": len(source_users),
        "user_group_ids": user_group_ids,
        "preferred_target_usernames": sorted(preferred_target_usernames),
        "ip_limit_policy": ip_limit_policy,
        "skipped_external_usernames": sorted(skipped_external_usernames),
        "reassign_existing_groups": reassign_existing_groups,
        "created_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
        "users": {},
        "source_3x_ui_unchanged": True,
        "complete": False,
    }


def save_user_to_journal(
    journal_path: str,
    journal: dict[str, Any],
    user: SourceUser,
    target: dict[str, Any],
    subscription_url: str,
    target_authoritative: bool = False,
) -> None:
    journal["users"][user.username] = {
        "source_client_id": user.client_id,
        "source_sub_id": user.sub_id,
        "source_sub_id_fingerprint": fingerprint(user.sub_id),
        "source_uuid_fingerprint": user.uuid_fingerprint,
        "source_group": user.source_group,
        "target_username": target.get("username"),
        "target_group_ids": list(map(int, target.get("group_ids") or [])),
        "target_authoritative": target_authoritative,
        "source_status_at_create": user.source_status,
        "target_user_id": integer(target["id"]),
        "target_subscription_url": subscription_url,
        "target_status_at_create": target.get("status"),
        "synced_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
    }
    journal["migrated"] = len(journal["users"])
    journal["complete"] = journal["migrated"] == journal["source_total"]
    journal["final_sync_complete"] = False
    write_journal(journal_path, journal)


def save_external_to_journal(
    journal_path: str,
    journal: dict[str, Any],
    user: SourceUser,
    subscription_url: str,
) -> None:
    journal["users"][user.username] = {
        "source_client_id": user.client_id,
        "source_sub_id": user.sub_id,
        "source_sub_id_fingerprint": fingerprint(user.sub_id),
        "source_uuid_fingerprint": user.uuid_fingerprint,
        "source_group": user.source_group,
        "source_status_at_create": user.source_status,
        "target_user_id": None,
        "target_subscription_url": subscription_url,
        "target_status_at_create": "external_only",
        "synced_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
    }
    journal["migrated"] = len(journal["users"])
    journal["complete"] = journal["migrated"] == journal["source_total"]
    journal["final_sync_complete"] = False
    write_journal(journal_path, journal)


def save_skipped_external_to_journal(
    journal_path: str,
    journal: dict[str, Any],
    user: SourceUser,
) -> None:
    journal["users"][user.username] = {
        "source_client_id": user.client_id,
        "source_sub_id": user.sub_id,
        "source_sub_id_fingerprint": fingerprint(user.sub_id),
        "source_uuid_fingerprint": user.uuid_fingerprint,
        "source_group": user.source_group,
        "source_status_at_create": user.source_status,
        "target_user_id": None,
        "target_subscription_url": None,
        "target_status_at_create": "skipped_stale_external",
        "skip_gateway": True,
        "synced_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
    }
    journal["migrated"] = len(journal["users"])
    journal["complete"] = journal["migrated"] == journal["source_total"]
    journal["final_sync_complete"] = False
    write_journal(journal_path, journal)


def adopt_existing_target(
    api: BulkApi,
    user: SourceUser,
    group_ids: list[int],
    existing: dict[str, Any],
    reassign_existing_groups: bool = False,
    ip_limit_policy: str = "block",
) -> tuple[dict[str, Any], str]:
    validate_source_uuid(user, existing)
    expected_status = expected_final_status(user)
    actual_status = str(existing.get("status"))
    if actual_status != expected_status:
        raise BulkError(f"Pre-existing target status conflict for {user.username}: {actual_status} != {expected_status}")
    updates: dict[str, Any] = {}
    if set(map(int, existing.get("group_ids") or [])) != set(group_ids):
        if not reassign_existing_groups:
            raise BulkError(f"Target group conflict for {user.username}")
        updates["group_ids"] = group_ids
    expected_hwid = expected_hwid_limit(user, ip_limit_policy)
    if expected_hwid is not None and integer(existing.get("hwid_limit"), -1) != expected_hwid:
        updates["hwid_limit"] = expected_hwid
    rollback_payload: dict[str, Any] = {}
    if "group_ids" in updates:
        rollback_payload["group_ids"] = list(map(int, existing.get("group_ids") or []))
    if "hwid_limit" in updates:
        rollback_payload["hwid_limit"] = existing.get("hwid_limit")
    try:
        if updates:
            existing = api.modify_user(integer(existing["id"]), updates)
        validate_uuid_and_groups(user, group_ids, existing)
        validate_hwid_limit(user, existing, ip_limit_policy)
        sub_url = absolute_subscription(api, existing.get("subscription_url"))
        if user.source_status == "active":
            hwid_limit = expected_hwid_limit(user, ip_limit_policy)
            probe = api.probe_subscription(sub_url, user.vless_uuid, bool(hwid_limit and hwid_limit > 0))
            if probe["http_status"] not in {200, 403} or (probe["http_status"] == 200 and probe["bytes"] <= 0):
                raise BulkError(f"Adopted target subscription is empty for {user.username}")
        return existing, sub_url
    except Exception:
        if rollback_payload:
            try:
                api.modify_user(integer(existing["id"]), rollback_payload)
            except Exception as rollback_error:
                print(f"ROLLBACK FAILED for adopted target {user.username}: {rollback_error}", file=sys.stderr)
        raise


def adopt_target_authoritative(
    api: BulkApi,
    user: SourceUser,
    group_ids: list[int],
    existing: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    if existing.get("username") != target_username_from_source(user.username):
        raise BulkError(f"Target username mismatch for {user.username}")
    target_uuid = str((((existing.get("proxy_settings") or {}).get("vless") or {}).get("id")) or "")
    if not target_uuid:
        raise BulkError(f"Target-authoritative user has no VLESS UUID: {user.username}")
    original_group_ids = list(map(int, existing.get("group_ids") or []))
    groups_changed = set(original_group_ids) != set(group_ids)
    try:
        if groups_changed:
            existing = api.modify_user(integer(existing["id"]), {"group_ids": group_ids})
        if set(map(int, existing.get("group_ids") or [])) != set(group_ids):
            raise BulkError(f"Target group update failed for {user.username}")
        sub_url = absolute_subscription(api, existing.get("subscription_url"))
        hwid_limit = integer(existing.get("hwid_limit"), 0)
        probe = api.probe_subscription(sub_url, target_uuid, hwid_limit > 0)
        if probe["http_status"] not in {200, 403} or (probe["http_status"] == 200 and probe["bytes"] <= 0):
            raise BulkError(f"Target-authoritative subscription is empty for {user.username}")
        return existing, sub_url
    except Exception:
        if groups_changed:
            try:
                api.modify_user(integer(existing["id"]), {"group_ids": original_group_ids})
            except Exception as rollback_error:
                print(f"ROLLBACK FAILED for target-authoritative {user.username}: {rollback_error}", file=sys.stderr)
        raise


def migrate_one(
    api: BulkApi,
    user: SourceUser,
    group_ids: list[int],
    prefer_target: bool = False,
    reassign_existing_groups: bool = False,
    ip_limit_policy: str = "block",
) -> tuple[dict[str, Any], str, bool]:
    existing = api.user_by_username(target_username_from_source(user.username))
    if prefer_target:
        if existing is None:
            raise BulkError(f"Preferred target user does not exist: {user.username}")
        target, sub_url = adopt_target_authoritative(api, user, group_ids, existing)
        return target, sub_url, False
    if existing is not None:
        target, sub_url = adopt_existing_target(
            api,
            user,
            group_ids,
            existing,
            reassign_existing_groups,
            ip_limit_policy,
        )
        return target, sub_url, False

    created: dict[str, Any] | None = None
    try:
        created = api.create_user(create_payload(user, group_ids, ip_limit_policy))
        user_id = integer(created.get("id"), -1)
        if user_id <= 0:
            raise BulkError(f"Invalid target ID for {user.username}")
        if user.source_status in INACTIVE_STATUSES:
            finalize_inactive_user(api, user, user_id)
        actual = api.user_by_id(user_id)
        validate_fresh_target(user, group_ids, actual, ip_limit_policy)
        sub_url = absolute_subscription(api, actual.get("subscription_url"))
        if user.source_status == "active":
            hwid_required = expected_hwid_limit(user, ip_limit_policy)
            probe = api.probe_subscription(sub_url, user.vless_uuid, bool(hwid_required and hwid_required > 0))
            if probe["http_status"] not in {200, 403} or (probe["http_status"] == 200 and probe["bytes"] <= 0):
                raise BulkError(f"Empty subscription for {user.username}")
        return actual, sub_url, True
    except Exception:
        if created is not None and integer(created.get("id"), -1) > 0:
            try:
                api.delete_user(integer(created["id"]))
                print(f"ROLLED BACK newly-created target user for {user.username}", file=sys.stderr)
            except Exception as rollback_error:
                print(f"ROLLBACK FAILED for {user.username}: {rollback_error}", file=sys.stderr)
        raise


def final_sync_one(
    api: BulkApi,
    user: SourceUser,
    entry: dict[str, Any],
    group_ids: list[int],
    prefer_target: bool = False,
    ip_limit_policy: str = "block",
) -> None:
    if entry.get("skip_gateway"):
        return
    if user.source_status == "external_only":
        adopt_external_subscription(api, user)
        return
    user_id = integer(entry["target_user_id"])
    if prefer_target:
        actual = api.user_by_id(user_id)
        adopt_target_authoritative(api, user, group_ids, actual)
        return
    actual = api.user_by_id(user_id)
    validate_uuid_and_groups(user, group_ids, actual)
    payload: dict[str, Any] = {
        "data_limit": target_limit(user),
        "expire": target_expire(user),
        "note": (
            f"3x-ui final sync; source_id={user.client_id}; source_status={user.source_status}; "
            f"original_limit={user.total}; used_at_sync={user.used}; uuid_fp={user.uuid_fingerprint}"
        )[:500],
    }
    hwid_limit = expected_hwid_limit(user, ip_limit_policy)
    if hwid_limit is not None:
        payload["hwid_limit"] = hwid_limit
    if user.source_status == "active":
        payload["status"] = "active"
    elif user.source_status == "on_hold":
        payload.update(
            {
                "status": "on_hold",
                "expire": 0,
                "on_hold_expire_duration": max(abs(user.expiry_ms) // 1000, 1),
            }
        )
    else:
        payload["status"] = "disabled"
    updated = api.modify_user(user_id, payload)
    validate_uuid_and_groups(user, group_ids, updated)
    validate_hwid_limit(user, updated, ip_limit_policy)
    if updated.get("status") != expected_final_status(user):
        raise BulkError(f"Final-sync status mismatch for {user.username}")


def print_inventory(source_users: list[SourceUser], target_groups: list[dict[str, Any]]) -> None:
    print("=== SOURCE INVENTORY (READ ONLY) ===")
    print(f"total-users: {len(source_users)}")
    for status, count in sorted(Counter(user.source_status for user in source_users).items()):
        print(f"status {status}: {count}")
    print("\nsource-groups:")
    grouped: dict[str, Counter[str]] = defaultdict(Counter)
    for user in source_users:
        grouped[user.source_group][user.source_status] += 1
    for group_name in sorted(grouped):
        statuses = " ".join(f"{key}={value}" for key, value in sorted(grouped[group_name].items()))
        print(f"  {group_name}: total={sum(grouped[group_name].values())} {statuses}")
    print("\n=== TARGET GROUPS (READ ONLY) ===")
    for group in sorted(target_groups, key=lambda item: integer(item["id"])):
        print(
            f"id={integer(group['id'])} name={group.get('name')} "
            f"disabled={bool(group.get('is_disabled'))} inbound-tags={len(group.get('inbound_tags') or [])}"
        )
    print("\nNO WRITES SENT")


def write_mapping_template(path: str, source_users: list[SourceUser], target_groups: list[dict[str, Any]]) -> None:
    value = {
        "source_groups": {
            name: None
            for name in sorted({user.source_group for user in source_users if user.source_status != "external_only"})
        },
        "target_group_options": [str(group.get("name")) for group in target_groups],
    }
    write_journal(path, value)
    print(f"mapping-template: {path} (mode 0600)")


def print_plan(
    source_users: list[SourceUser],
    user_group_ids: dict[str, list[int]],
    plan_id: str,
    pinned_first_group_usernames: set[str] | None = None,
) -> None:
    status_counts = Counter(user.source_status for user in source_users)
    print("=== BULK MIGRATION DRY RUN ===")
    print(f"users: {len(source_users)}")
    print("statuses: " + " ".join(f"{key}={value}" for key, value in sorted(status_counts.items())))
    distribution = Counter(
        ids[0] for ids in user_group_ids.values() if ids
    )
    for group_id, count in sorted(distribution.items()):
        print(f"target-group-id={group_id} users={count}")
    for username in sorted(pinned_first_group_usernames or set()):
        if username in user_group_ids:
            print(f"pinned {username} -> target-group-id={user_group_ids[username][0]}")
    print(f"PLAN_ID={plan_id}")
    print("NO WRITES SENT")


def selected_group_state(
    user_group_ids: dict[str, list[int]],
    target_groups: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    selected_ids = {group_id for group_ids in user_group_ids.values() for group_id in group_ids}
    return sorted(
        (
            {
                "id": integer(group.get("id")),
                "name": str(group.get("name", "")),
                "disabled": bool(group.get("is_disabled")),
                "inbound_tags": sorted(map(str, group.get("inbound_tags") or [])),
            }
            for group in target_groups
            if integer(group.get("id")) in selected_ids
        ),
        key=lambda item: item["id"],
    )


def validate_live_hwid_settings(api: BulkApi, source_users: list[SourceUser]) -> None:
    settings = api.request("GET", "/api/settings")
    hwid = settings.get("hwid") if isinstance(settings, dict) else None
    if not isinstance(hwid, dict) or not hwid.get("enabled"):
        raise BulkError("PasarGuard HWID is no longer enabled; run preflight again")
    minimum = integer(hwid.get("min_limit"), 0)
    maximum = integer(hwid.get("max_limit"), 0)
    invalid = [
        user.username
        for user in source_users
        if user.limit_ip > 0 and (user.limit_ip < minimum or (maximum > 0 and user.limit_ip > maximum))
    ]
    if invalid:
        raise BulkError("Current PasarGuard HWID bounds reject users: " + ", ".join(sorted(invalid)))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Resumable bulk migration from 3x-ui to PasarGuard")
    parser.add_argument("--db", default=DEFAULT_DB)
    parser.add_argument("--panel", default=DEFAULT_PANEL)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--write-mapping-template")
    parser.add_argument("--mapping", help="JSON mapping file")
    parser.add_argument("--map", action="append", default=[], metavar="SOURCE=TARGET[,TARGET]")
    parser.add_argument(
        "--balance-groups",
        metavar="TARGET[,TARGET]",
        help="Deterministically distribute each user into exactly one target group",
    )
    parser.add_argument(
        "--pin-first-group",
        action="append",
        default=[],
        metavar="USERNAME",
        help="Keep an exact source username in the first --balance-groups target",
    )
    parser.add_argument(
        "--prefer-target",
        action="append",
        default=[],
        metavar="USERNAME",
        help="Keep an existing PasarGuard user's UUID, quota, expiry and status authoritative",
    )
    parser.add_argument(
        "--reassign-existing-groups",
        action="store_true",
        help="Update only group_ids when an existing UUID-matching target user belongs to a different planned group",
    )
    parser.add_argument(
        "--skip-stale-external",
        action="append",
        default=[],
        metavar="USERNAME",
        help="Exclude an explicitly named external-only source user only when its subscription returns 404/410",
    )
    parser.add_argument(
        "--ip-limit-policy",
        choices=("block", "device", "ignore"),
        default="block",
        help="Must match preflight: map limit_ip to hwid_limit, explicitly ignore, or block",
    )
    parser.add_argument("--journal", default=DEFAULT_JOURNAL)
    parser.add_argument(
        "--preflight-report",
        help="READY mode-0600 report from pasarguard-preflight; mandatory for writes",
    )
    parser.add_argument("--preflight-max-age-hours", type=float, default=24.0)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--plan-id")
    parser.add_argument("--wave-size", type=int, default=25, help="Maximum new/adopted users per run; 0 means all")
    parser.add_argument("--final-sync", action="store_true", help="Refresh limits/status immediately before cutover")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--ca-file")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.wave_size < 0:
        raise BulkError("--wave-size cannot be negative")
    if args.preflight_max_age_hours <= 0:
        raise BulkError("--preflight-max-age-hours must be positive")
    if not args.panel:
        raise BulkError("Set --panel or PASARGUARD_PANEL_URL")
    api_key = os.environ.get("PASARGUARD_API_KEY") or getpass.getpass("Temporary PasarGuard API key: ")
    if not api_key.startswith("pg_key_"):
        raise BulkError("API key format is invalid")
    api = BulkApi(args.panel, api_key, args.timeout, args.ca_file)
    target_by_name, target_groups = resolve_target_groups(api)

    with open_source_db(args.db) as db:
        source_users = read_source_users(db)
    validate_target_usernames(source_users)

    if args.inventory:
        print_inventory(source_users, target_groups)
        if args.write_mapping_template:
            write_mapping_template(args.write_mapping_template, source_users, target_groups)
        return 0

    blockers = [user.username for user in source_users if user.source_status in {"no_access", "external_multi"}]
    if blockers:
        raise BulkError(
            "Source users require manual resolution before migration: "
            + ", ".join(blockers)
        )

    if args.balance_groups and (args.mapping or args.map):
        raise BulkError("--balance-groups cannot be combined with --mapping or --map")
    pinned_first_group_usernames = {name.strip() for name in args.pin_first_group if name.strip()}
    if pinned_first_group_usernames and not args.balance_groups:
        raise BulkError("--pin-first-group requires --balance-groups")
    if args.balance_groups:
        user_group_ids = resolve_balanced_user_assignments(
            source_users,
            args.balance_groups.split(","),
            target_by_name,
            pinned_first_group_usernames,
        )
    else:
        mapping = load_mapping(args.mapping, args.map)
        source_group_ids = resolve_group_ids(source_users, mapping, target_by_name)
        user_group_ids = user_assignments_from_source_groups(source_users, source_group_ids)
    preferred_target_usernames = {name.strip() for name in args.prefer_target if name.strip()}
    source_by_username = {user.username: user for user in source_users}
    unknown_preferred = sorted(preferred_target_usernames - set(source_by_username))
    if unknown_preferred:
        raise BulkError("Unknown --prefer-target users: " + ", ".join(unknown_preferred))
    invalid_preferred = sorted(
        name for name in preferred_target_usernames if source_by_username[name].source_status == "external_only"
    )
    if invalid_preferred:
        raise BulkError("External-only users cannot use --prefer-target: " + ", ".join(invalid_preferred))
    skipped_external_usernames = {name.strip() for name in args.skip_stale_external if name.strip()}
    invalid_skips = sorted(
        name
        for name in skipped_external_usernames
        if name not in source_by_username or source_by_username[name].source_status != "external_only"
    )
    if invalid_skips:
        raise BulkError("--skip-stale-external requires external-only users: " + ", ".join(invalid_skips))
    if args.ip_limit_policy == "block" and any(user.limit_ip > 0 for user in source_users):
        raise BulkError("Source has limit_ip users; choose device or ignore in preflight and bulk commands")
    plan_id = stable_plan_id(
        source_users,
        user_group_ids,
        api.base_url,
        preferred_target_usernames,
        args.ip_limit_policy,
        selected_group_state(user_group_ids, target_groups),
        skipped_external_usernames,
        args.reassign_existing_groups,
    )
    print_plan(source_users, user_group_ids, plan_id, pinned_first_group_usernames)
    for user in source_users:
        target_username = target_username_from_source(user.username)
        if user.source_status != "external_only" and target_username != user.username:
            print(f"username-alias {user.username} -> {target_username}")
    for username in sorted(preferred_target_usernames):
        print(f"target-authoritative {username} -> target-group-id={user_group_ids[username][0]}")
    if not args.apply and not args.final_sync:
        return 0
    if not args.preflight_report:
        raise BulkError("Writes require --preflight-report from pasarguard-preflight")
    verify_preflight_report(
        args.preflight_report,
        args.db,
        api.base_url,
        source_users,
        preferred_target_usernames,
        args.ip_limit_policy,
        args.preflight_max_age_hours,
    )
    if args.ip_limit_policy == "device":
        validate_live_hwid_settings(api, source_users)
    confirmed = args.plan_id or input("Type the PLAN_ID above to authorize this operation: ").strip()
    if confirmed != plan_id:
        raise BulkError("PLAN_ID mismatch")

    journal = load_or_initialize_journal(
        args.journal,
        plan_id,
        api,
        source_users,
        user_group_ids,
        preferred_target_usernames,
        args.ip_limit_policy,
        skipped_external_usernames,
        args.reassign_existing_groups,
    )
    if args.final_sync:
        if not journal.get("complete") or len(journal.get("users", {})) != len(source_users):
            raise BulkError("Final sync requires a complete bulk migration journal")
        journal["final_sync_complete"] = False
        journal.pop("final_sync_at", None)
        journal.pop("final_sync_source_fingerprint", None)
        write_journal(args.journal, journal)
        for index, user in enumerate(source_users, start=1):
            entry = journal["users"].get(user.username)
            if not entry:
                raise BulkError(f"Journal is missing {user.username}")
            final_sync_one(
                api,
                user,
                entry,
                user_group_ids[user.username],
                user.username in preferred_target_usernames,
                args.ip_limit_policy,
            )
            print(f"FINAL-SYNC {index}/{len(source_users)}: {user.username}")
        journal["final_sync_at"] = datetime.now(tz=UTC).isoformat(timespec="seconds")
        journal["final_sync_source_fingerprint"] = source_identity_fingerprint(source_users)
        journal["final_sync_complete"] = True
        write_journal(args.journal, journal)
        print("FINAL SYNC COMPLETE; perform Gateway cutover immediately")
        return 0

    pending = [user for user in source_users if user.username not in journal.get("users", {})]
    selected = pending if args.wave_size == 0 else pending[: args.wave_size]
    if not selected:
        print("NO PENDING USERS; migration journal is already complete")
        return 0
    for index, user in enumerate(selected, start=1):
        if user.source_status == "external_only":
            if user.username in skipped_external_usernames:
                confirm_stale_external_subscription(api, user)
                save_skipped_external_to_journal(args.journal, journal, user)
                print(f"SKIPPED-STALE-EXTERNAL {index}/{len(selected)}: {user.username}")
                continue
            sub_url = adopt_external_subscription(api, user)
            save_external_to_journal(args.journal, journal, user, sub_url)
            print(f"EXTERNAL-ADOPTED {index}/{len(selected)}: {user.username}")
            continue
        prefer_target = user.username in preferred_target_usernames
        target, sub_url, created = migrate_one(
            api,
            user,
            user_group_ids[user.username],
            prefer_target,
            args.reassign_existing_groups,
            args.ip_limit_policy,
        )
        save_user_to_journal(
            args.journal,
            journal,
            user,
            target,
            sub_url,
            target_authoritative=prefer_target,
        )
        action = "CREATED" if created else "ADOPTED"
        print(
            f"{action} {index}/{len(selected)}: {user.username} "
            f"source-status={user.source_status} target-id={integer(target['id'])}"
        )
    remaining = len(source_users) - len(journal["users"])
    print(f"WAVE COMPLETE: migrated={len(journal['users'])}/{len(source_users)} remaining={remaining}")
    if remaining == 0:
        print("BULK MIGRATION COMPLETE; run --final-sync immediately before Gateway cutover")
    else:
        print("Re-run the same command to continue the next wave")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (BulkError, PilotError, ApiError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
