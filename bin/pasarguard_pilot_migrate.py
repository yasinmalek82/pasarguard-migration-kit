#!/usr/bin/env python3
"""Safely pilot-migrate selected 3x-ui users to PasarGuard.

The source SQLite database is always opened read-only. The default mode is a
dry run. PasarGuard writes require both --apply and the exact dry-run plan ID.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import sqlite3
import ssl
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlparse
from urllib.request import Request, urlopen
from uuid import UUID


DEFAULT_PANEL = os.environ.get("PASARGUARD_PANEL_URL", "")
DEFAULT_DB = "/etc/x-ui/x-ui.db"
DEFAULT_JOURNAL = "/root/pasarguard-pilot-journal.json"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class PilotError(RuntimeError):
    pass


class ApiError(PilotError):
    def __init__(self, method: str, path: str, status: int, detail: str):
        super().__init__(f"{method} {path} failed with HTTP {status}: {detail}")
        self.status = status


def fingerprint(value: str, length: int = 12) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def safe_api_detail(raw: bytes) -> str:
    text = raw[:4096].decode("utf-8", errors="replace")
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            detail = value.get("detail", value.get("message", "API error"))
            return str(detail)[:500]
    except json.JSONDecodeError:
        pass
    return "API error" if not text else text[:500]


class PasarApi:
    def __init__(self, base_url: str, api_key: str, timeout: float, ca_file: str | None):
        parsed = urlparse(base_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise PilotError("Panel URL must be an absolute HTTPS URL")
        self.base_url = base_url.rstrip("/") + "/"
        self.api_key = api_key
        self.timeout = timeout
        self.ssl_context = ssl.create_default_context(cafile=ca_file)

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = urljoin(self.base_url, path.lstrip("/"))
        body = None if payload is None else canonical_json(payload).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "X-Api-Key": self.api_key,
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.timeout, context=self.ssl_context) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise PilotError(f"{method} {path} returned an oversized response")
                if response.status == 204 or not raw:
                    return None
                return json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            raw = exc.read(4096)
            raise ApiError(method, path, exc.code, safe_api_detail(raw)) from exc
        except (URLError, TimeoutError, ssl.SSLError) as exc:
            raise PilotError(f"{method} {path} network/TLS failure: {exc}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PilotError(f"{method} {path} returned invalid JSON") from exc

    def groups(self) -> list[dict[str, Any]]:
        data = self.request("GET", "/api/groups/simple?all=true")
        groups = data.get("groups") if isinstance(data, dict) else None
        if not isinstance(groups, list):
            raise PilotError("Unexpected /api/groups/simple response")
        return groups

    def group(self, group_id: int) -> dict[str, Any]:
        data = self.request("GET", f"/api/group/{group_id}")
        if not isinstance(data, dict):
            raise PilotError("Unexpected group detail response")
        return data

    def user_by_username(self, username: str) -> dict[str, Any] | None:
        path = f"/api/user/by-username/{quote(username, safe='')}"
        try:
            data = self.request("GET", path)
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(data, dict):
            raise PilotError(f"Unexpected user response for {username}")
        return data

    def user_by_id(self, user_id: int) -> dict[str, Any]:
        data = self.request("GET", f"/api/user/by-id/{user_id}")
        if not isinstance(data, dict):
            raise PilotError(f"Unexpected user response for ID {user_id}")
        return data

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = self.request("POST", "/api/user", payload)
        if not isinstance(data, dict):
            raise PilotError("Unexpected create-user response")
        return data

    def delete_user(self, user_id: int) -> None:
        self.request("DELETE", f"/api/user/by-id/{user_id}")

    def probe_subscription(
        self,
        subscription_url: str,
        expected_uuid: str,
        allow_hwid_required: bool = False,
    ) -> dict[str, Any]:
        absolute_url = urljoin(self.base_url, subscription_url)
        parsed = urlparse(absolute_url)
        panel = urlparse(self.base_url)
        if parsed.scheme != "https" or parsed.netloc != panel.netloc or not parsed.path.startswith("/sub/"):
            raise PilotError("PasarGuard returned an unexpected subscription URL")

        request = Request(
            absolute_url,
            headers={"Accept": "*/*", "User-Agent": "v2rayNG/1.8 (migration-pilot)"},
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.timeout, context=self.ssl_context) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if response.status != 200 or not raw:
                    raise PilotError(f"Subscription probe returned HTTP {response.status} or an empty body")
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise PilotError("Subscription probe returned an oversized body")
        except HTTPError as exc:
            if exc.code == 403 and allow_hwid_required:
                return {
                    "http_status": 403,
                    "bytes": 0,
                    "body_sha256": None,
                    "expected_uuid_visible": False,
                    "hwid_client_verification_required": True,
                }
            raise PilotError(f"Subscription probe failed with HTTP {exc.code}") from exc
        except (URLError, TimeoutError, ssl.SSLError) as exc:
            raise PilotError(f"Subscription probe network/TLS failure: {exc}") from exc

        candidates = [raw]
        try:
            compact = b"".join(raw.split())
            candidates.append(base64.b64decode(compact + b"=" * (-len(compact) % 4), validate=False))
        except Exception:
            pass
        uuid_visible = any(expected_uuid.lower().encode() in item.lower() for item in candidates)
        return {
            "http_status": 200,
            "bytes": len(raw),
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "expected_uuid_visible": uuid_visible,
        }


def open_source_db(path: str, *, raw_text: bool = False) -> sqlite3.Connection:
    resolved = Path(path).expanduser().resolve(strict=True)
    uri = f"file:{quote(str(resolved), safe='/')}?mode=ro"
    db = sqlite3.connect(uri, uri=True)
    if raw_text:
        # Long-lived 3x-ui databases can contain legacy TEXT values that are
        # not valid UTF-8. Return SQLite text as bytes so the inventory can
        # validate only the required fields and name an offending field.
        db.text_factory = bytes
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity not in ("ok", b"ok"):
        db.close()
        raise PilotError(f"Source database integrity check failed: {integrity}")
    required = {"clients", "client_traffics", "client_inbounds", "inbounds"}
    tables = {
        row[0].decode("ascii") if isinstance(row[0], bytes) else row[0]
        for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    missing = sorted(required - tables)
    if missing:
        db.close()
        raise PilotError(f"Source database is missing tables: {', '.join(missing)}")
    return db


def one_row(db: sqlite3.Connection, query: str, params: tuple[Any, ...], label: str) -> sqlite3.Row:
    rows = db.execute(query, params).fetchall()
    if len(rows) != 1:
        raise PilotError(f"Expected exactly one {label} row, found {len(rows)}")
    return rows[0]


def integer(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    return int(value)


def normalize_uuid(value: Any, username: str) -> str:
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise PilotError(f"Source VLESS UUID is invalid for {username}") from exc


@dataclass
class UserPlan:
    username: str
    payload: dict[str, Any]
    source_summary: dict[str, Any]
    warnings: list[str]


def build_user_plan(
    db: sqlite3.Connection,
    username: str,
    group_id: int,
    now_ms: int,
    ip_limit_policy: str = "block",
) -> UserPlan:
    client = one_row(db, "SELECT * FROM clients WHERE email = ?", (username,), f"clients/{username}")
    traffic = one_row(
        db,
        "SELECT * FROM client_traffics WHERE email = ?",
        (username,),
        f"client_traffics/{username}",
    )
    if integer(client["enable"]) != integer(traffic["enable"]):
        raise PilotError(f"Enable mismatch for {username}; resolve it before migration")
    if integer(traffic["enable"]) != 1:
        raise PilotError(f"{username} is disabled in 3x-ui; pilot will not create a temporarily active target")

    total = integer(traffic["total"], integer(client["total_gb"]))
    up = integer(traffic["up"])
    down = integer(traffic["down"])
    used = max(up, 0) + max(down, 0)
    if total < 0:
        raise PilotError(f"Negative traffic limit for {username}")
    if total == 0:
        remaining = 0
    else:
        remaining = max(total - used, 0)
        if remaining == 0:
            raise PilotError(
                f"{username} has no remaining quota; PasarGuard uses data_limit=0 for unlimited, so migration is blocked"
            )

    expiry_ms = integer(traffic["expiry_time"], integer(client["expiry_time"]))
    payload: dict[str, Any] = {
        "username": username,
        "status": "active",
        "expire": 0,
        "data_limit": remaining,
        "data_limit_reset_strategy": "no_reset",
        "group_ids": [group_id],
        "proxy_settings": {"vless": {"id": normalize_uuid(client["uuid"], username)}},
    }
    if expiry_ms < 0:
        duration_seconds = abs(expiry_ms) // 1000
        if duration_seconds <= 0:
            raise PilotError(f"Invalid on-hold duration for {username}")
        payload["status"] = "on_hold"
        payload["on_hold_expire_duration"] = duration_seconds
    elif expiry_ms > 0:
        if expiry_ms <= now_ms:
            raise PilotError(f"{username} is expired in 3x-ui; expired users are not activated by this pilot")
        payload["expire"] = datetime.fromtimestamp(expiry_ms / 1000, tz=UTC).isoformat(timespec="milliseconds")

    memberships = db.execute(
        """
        SELECT ci.inbound_id, ci.flow_override, i.enable AS inbound_enable,
               i.protocol, i.port, i.node_id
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
    base_flow = (client["flow"] or "none").strip() or "none"
    for row in memberships:
        inbound_id = integer(row["inbound_id"])
        if row["inbound_enable"] is None:
            raise PilotError(f"Orphan inbound relation {inbound_id} for {username}")
        if integer(row["inbound_enable"]) == 1:
            active_inbounds.append(inbound_id)
            override = (row["flow_override"] or "").strip()
            flows.add(override or base_flow)
        else:
            inactive_inbounds.append(inbound_id)
    if not active_inbounds:
        raise PilotError(f"{username} has no active source inbound")

    uuid_value = payload["proxy_settings"]["vless"]["id"]
    limit_ip = integer(client["limit_ip"])
    warnings: list[str] = []
    if limit_ip > 0 and ip_limit_policy == "block":
        raise PilotError(
            f"{username} has limit_ip={limit_ip}; choose --ip-limit-policy device or ignore"
        )
    if ip_limit_policy == "device":
        payload["hwid_limit"] = limit_ip if limit_ip > 0 else 0
        if limit_ip > 0:
            warnings.append(
                f"3x-ui limit_ip={limit_ip} maps to hwid_limit={limit_ip}; test with an HWID-capable client"
            )
    elif limit_ip > 0:
        warnings.append(f"3x-ui limit_ip={limit_ip} is explicitly ignored")
    if "xtls-rprx-vision-udp443" in flows:
        warnings.append("source uses xtls-rprx-vision-udp443; target core/group flow must be tested manually")
    if len(flows) > 1:
        warnings.append("source uses different per-inbound flows; PasarGuard flow is configured at core inbound level")
    if inactive_inbounds:
        warnings.append(f"disabled source inbounds are intentionally ignored: {','.join(map(str, inactive_inbounds))}")

    payload["note"] = (
        f"3x-ui pilot; source_client_id={integer(client['id'])}; original_limit={total}; "
        f"used_at_migration={used}; uuid_fp={fingerprint(uuid_value)}"
    )[:500]
    summary = {
        "source_client_id": integer(client["id"]),
        "uuid_fingerprint": fingerprint(uuid_value),
        "source_total": total,
        "source_used": used,
        "target_limit": remaining,
        "source_expiry_ms": expiry_ms,
        "target_status": payload["status"],
        "active_inbound_ids": active_inbounds,
        "effective_flows": sorted(flows),
        "limit_ip": limit_ip,
    }
    return UserPlan(username=username, payload=payload, source_summary=summary, warnings=warnings)


def select_group(api: PasarApi, group_id: int | None, group_name: str | None) -> dict[str, Any]:
    groups = api.groups()
    matches = []
    if group_id is not None:
        matches = [group for group in groups if integer(group.get("id"), -1) == group_id]
    elif group_name is not None:
        matches = [group for group in groups if group.get("name") == group_name]
    if len(matches) != 1:
        raise PilotError("Target group was not found uniquely; run --list-groups and choose an exact ID or name")
    detail = api.group(integer(matches[0]["id"]))
    if detail.get("is_disabled"):
        raise PilotError("Target PasarGuard group is disabled")
    inbound_tags = detail.get("inbound_tags")
    if not isinstance(inbound_tags, list) or not inbound_tags:
        raise PilotError("Target PasarGuard group grants no inbound access")
    return detail


def build_plan(
    db: sqlite3.Connection,
    api: PasarApi,
    usernames: list[str],
    group_id: int | None,
    group_name: str | None,
    ip_limit_policy: str = "block",
) -> tuple[str, dict[str, Any], list[UserPlan]]:
    group = select_group(api, group_id, group_name)
    now_ms = int(datetime.now(tz=UTC).timestamp() * 1000)
    users = [
        build_user_plan(db, username, integer(group["id"]), now_ms, ip_limit_policy)
        for username in usernames
    ]
    existing = [plan.username for plan in users if api.user_by_username(plan.username) is not None]
    if existing:
        raise PilotError(f"Target usernames already exist in PasarGuard: {', '.join(existing)}")
    public_group = {
        "id": integer(group["id"]),
        "name": str(group.get("name", "")),
        "inbound_tags": sorted(str(tag) for tag in group["inbound_tags"]),
        "is_disabled": bool(group.get("is_disabled")),
    }
    material = {
        "schema": 1,
        "panel": api.base_url,
        "group": public_group,
        "users": [{"username": item.username, "payload": item.payload} for item in users],
        "ip_limit_policy": ip_limit_policy,
    }
    plan_id = hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()[:20]
    return plan_id, public_group, users


def validate_hwid_settings_for_plans(api: PasarApi, users: list[UserPlan]) -> None:
    limits = {
        item.username: integer(item.payload.get("hwid_limit"), 0)
        for item in users
        if integer(item.payload.get("hwid_limit"), 0) > 0
    }
    if not limits:
        return
    settings = api.request("GET", "/api/settings")
    hwid = settings.get("hwid") if isinstance(settings, dict) else None
    if not isinstance(hwid, dict) or not hwid.get("enabled"):
        raise PilotError("PasarGuard HWID must be enabled before a device-limit pilot")
    minimum = integer(hwid.get("min_limit"), 0)
    maximum = integer(hwid.get("max_limit"), 0)
    invalid = sorted(
        username
        for username, limit in limits.items()
        if limit < minimum or (maximum > 0 and limit > maximum)
    )
    if invalid:
        raise PilotError("PasarGuard HWID bounds reject pilot users: " + ", ".join(invalid))


def parse_expire(value: Any) -> int:
    if value in (None, 0, "0", ""):
        return 0
    if isinstance(value, (int, float)):
        return int(value * 1000) if abs(value) < 10_000_000_000 else int(value)
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return int(parsed.timestamp() * 1000)


def verify_target(expected: UserPlan, actual: dict[str, Any]) -> None:
    failures: list[str] = []
    payload = expected.payload
    if actual.get("username") != expected.username:
        failures.append("username")
    if actual.get("status") != payload["status"]:
        failures.append("status")
    if integer(actual.get("data_limit"), -1) != integer(payload["data_limit"]):
        failures.append("data_limit")
    if set(map(int, actual.get("group_ids") or [])) != set(map(int, payload["group_ids"])):
        failures.append("group_ids")
    actual_uuid = (((actual.get("proxy_settings") or {}).get("vless") or {}).get("id"))
    if str(actual_uuid).lower() != payload["proxy_settings"]["vless"]["id"].lower():
        failures.append("vless_uuid")
    expected_expire = payload.get("expire", 0)
    if expected_expire not in (None, 0, "0"):
        if abs(parse_expire(actual.get("expire")) - parse_expire(expected_expire)) > 1000:
            failures.append("expire")
    if integer(actual.get("used_traffic")) != 0:
        failures.append("used_traffic_not_zero")
    if "hwid_limit" in payload and integer(actual.get("hwid_limit"), -1) != integer(payload["hwid_limit"]):
        failures.append("hwid_limit")
    if failures:
        raise PilotError(f"Post-create verification failed for {expected.username}: {', '.join(failures)}")


def write_journal(path: str, value: dict[str, Any]) -> None:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def print_plan(plan_id: str, group: dict[str, Any], users: list[UserPlan]) -> None:
    print("\n=== SAFE PILOT DRY RUN ===")
    print(f"target-group: id={group['id']} name={group['name']} inbound-tags={len(group['inbound_tags'])}")
    for item in users:
        source = item.source_summary
        print(f"\n[{item.username}]")
        print(f"uuid-fingerprint: {source['uuid_fingerprint']}")
        print(f"source-used: {source['source_used']}")
        print(f"source-limit: {source['source_total']} (0=unlimited)")
        print(f"target-limit: {source['target_limit']} (remaining quota; 0=unlimited)")
        print(f"target-status: {source['target_status']}")
        print(f"source-active-inbounds: {','.join(map(str, source['active_inbound_ids']))}")
        print(f"source-effective-flows: {','.join(source['effective_flows'])}")
        for warning in item.warnings:
            print(f"WARNING: {warning}")
    print(f"\nPLAN_ID={plan_id}")
    print("NO WRITES SENT")


def show_links(journal_path: str) -> int:
    path = Path(journal_path).expanduser()
    if path.stat().st_mode & 0o077:
        raise PilotError("Pilot journal permissions are unsafe; require mode 0600")
    data = json.loads(path.read_text(encoding="utf-8"))
    print("Subscription links are credentials. Do not paste this output into chat or logs.\n")
    for item in data.get("users", []):
        print(f"{item['username']}: {item['subscription_url']}")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Safe selected-user 3x-ui to PasarGuard pilot migration")
    parser.add_argument("--db", default=DEFAULT_DB, help="3x-ui SQLite database path")
    parser.add_argument("--panel", default=DEFAULT_PANEL, help="PasarGuard HTTPS base URL")
    parser.add_argument("--users", nargs="+", default=[], help="Exact source usernames")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--group-id", type=int, help="Exact PasarGuard destination group ID")
    group.add_argument("--group-name", help="Exact PasarGuard destination group name")
    parser.add_argument("--list-groups", action="store_true", help="Read and list target groups, then exit")
    parser.add_argument("--apply", action="store_true", help="Create users after plan confirmation")
    parser.add_argument("--plan-id", help="Exact PLAN_ID; if omitted with --apply it is requested interactively")
    parser.add_argument("--journal", default=DEFAULT_JOURNAL, help="Mode-0600 migration journal path")
    parser.add_argument("--show-links", action="store_true", help="Show subscription links from local journal")
    parser.add_argument(
        "--ip-limit-policy",
        choices=("block", "device", "ignore"),
        default="block",
        help="Map limit_ip to hwid_limit, explicitly ignore, or block",
    )
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds")
    parser.add_argument("--ca-file", help="Optional CA bundle; TLS verification is never disabled")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.show_links:
        return show_links(args.journal)
    if not args.panel:
        raise PilotError("Set --panel or PASARGUARD_PANEL_URL")
    if not args.list_groups and not args.users:
        raise PilotError("Choose at least one exact source username with --users")
    if len(set(args.users)) != len(args.users):
        raise PilotError("Duplicate usernames are not allowed")
    if not args.list_groups and args.group_id is None and args.group_name is None:
        raise PilotError("Choose --group-id or --group-name; use --list-groups first")

    api_key = os.environ.get("PASARGUARD_API_KEY") or getpass.getpass("Temporary PasarGuard API key: ")
    if not api_key.startswith("pg_key_"):
        raise PilotError("API key format is invalid")
    api = PasarApi(args.panel, api_key, args.timeout, args.ca_file)

    if args.list_groups:
        groups = api.groups()
        print("PasarGuard groups (read-only):")
        for item in groups:
            print(f"id={integer(item.get('id'))} name={item.get('name', '')}")
        return 0

    with open_source_db(args.db) as db:
        plan_id, group, user_plans = build_plan(
            db,
            api,
            args.users,
            args.group_id,
            args.group_name,
            args.ip_limit_policy,
        )
    if args.ip_limit_policy == "device":
        validate_hwid_settings_for_plans(api, user_plans)
    print_plan(plan_id, group, user_plans)
    if not args.apply:
        return 0
    confirmed_plan_id = args.plan_id or input("Type the PLAN_ID above to authorize these creates: ").strip()
    if confirmed_plan_id != plan_id:
        raise PilotError("PLAN_ID mismatch: source/target state or arguments changed; run dry-run again")

    created_ids: list[int] = []
    journal_users: list[dict[str, Any]] = []
    try:
        for item in user_plans:
            created = api.create_user(item.payload)
            user_id = integer(created.get("id"), -1)
            if user_id <= 0:
                raise PilotError(f"PasarGuard did not return a valid ID for {item.username}")
            created_ids.append(user_id)
            actual = api.user_by_id(user_id)
            verify_target(item, actual)
            subscription_url = actual.get("subscription_url")
            if not isinstance(subscription_url, str) or not subscription_url:
                raise PilotError(f"PasarGuard did not return a subscription URL for {item.username}")
            probe = api.probe_subscription(
                subscription_url,
                item.payload["proxy_settings"]["vless"]["id"],
                integer(item.payload.get("hwid_limit"), 0) > 0,
            )
            journal_users.append(
                {
                    "username": item.username,
                    "target_user_id": user_id,
                    "subscription_url": urljoin(api.base_url, subscription_url),
                    "uuid_fingerprint": item.source_summary["uuid_fingerprint"],
                    "subscription_probe": probe,
                }
            )
            if probe.get("hwid_client_verification_required"):
                print(f"CREATED+API-VERIFIED: {item.username} target_id={user_id} HWID client test required")
            else:
                print(f"CREATED+VERIFIED: {item.username} target_id={user_id} subscription-bytes={probe['bytes']}")
    except Exception:
        rollback_failures: list[str] = []
        for user_id in reversed(created_ids):
            try:
                api.delete_user(user_id)
                print(f"ROLLED BACK newly-created target user ID {user_id}", file=sys.stderr)
            except Exception as rollback_error:
                rollback_failures.append(f"{user_id}: {rollback_error}")
        if rollback_failures:
            print("ROLLBACK FAILURE: " + " | ".join(rollback_failures), file=sys.stderr)
        raise

    journal = {
        "schema": 1,
        "created_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
        "plan_id": plan_id,
        "panel": api.base_url,
        "group": group,
        "ip_limit_policy": args.ip_limit_policy,
        "users": journal_users,
        "source_3x_ui_unchanged": True,
    }
    write_journal(args.journal, journal)
    print(f"\nPILOT COMPLETE: {len(journal_users)} users created and API fields verified")
    print(f"3x-ui source is unchanged. Secure journal: {args.journal} (mode 0600)")
    print(f"To display links locally: sudo python3 {Path(__file__).name} --journal {args.journal} --show-links")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PilotError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
