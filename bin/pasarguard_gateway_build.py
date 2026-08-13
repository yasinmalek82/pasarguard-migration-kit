#!/usr/bin/env python3
"""Generate a private Nginx subscription gateway from a completed migration journal."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{6,256}$")
TARGET_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{6,512}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
DEFAULT_JOURNAL = "/root/pasarguard-bulk-journal.json"
DEFAULT_OUTPUT_DIR = "/root/pasarguard-gateway"


class GatewayError(RuntimeError):
    pass


def write_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def load_complete_journal(path: str) -> dict[str, Any]:
    journal_path = Path(path).expanduser()
    if journal_path.stat().st_mode & 0o077:
        raise GatewayError("Migration journal permissions are unsafe; require mode 0600")
    value = json.loads(journal_path.read_text(encoding="utf-8"))
    users = value.get("users")
    if not isinstance(users, dict) or not users:
        raise GatewayError("Migration journal has no users")
    if not value.get("complete") or len(users) != int(value.get("source_total", -1)):
        raise GatewayError("Gateway generation requires a complete migration journal")
    if not value.get("final_sync_complete"):
        raise GatewayError("Run bulk migration --final-sync before generating the cutover Gateway")
    return value


def validate_final_sync_freshness(journal: dict[str, Any], max_age_minutes: float) -> None:
    raw = str(journal.get("final_sync_at", ""))
    if not raw or not journal.get("final_sync_source_fingerprint"):
        raise GatewayError("Journal lacks a verified final-sync fingerprint; run bulk migration --final-sync again")
    try:
        synced_at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GatewayError("Journal has an invalid final-sync timestamp") from exc
    if synced_at.tzinfo is None:
        synced_at = synced_at.replace(tzinfo=UTC)
    age = datetime.now(tz=UTC) - synced_at
    if age < timedelta(0) or age > timedelta(minutes=max_age_minutes):
        raise GatewayError("Final sync is stale; run --final-sync again immediately before Gateway generation")


def validate_local_gateway_files(cert_file: str, key_file: str, trusted_ca: str, installed_map_file: str) -> None:
    for label, value in (("certificate", cert_file), ("private key", key_file), ("trusted CA", trusted_ca)):
        path = Path(value).expanduser()
        if not path.is_file():
            raise GatewayError(f"{label} file does not exist or is not a regular file: {path}")
    key_path = Path(key_file).expanduser()
    if key_path.stat().st_mode & 0o077:
        raise GatewayError("TLS private key permissions are unsafe; require mode 0600")
    if not Path(installed_map_file).is_absolute():
        raise GatewayError("--installed-map-file must be an absolute path")


def extract_mappings(journal: dict[str, Any]) -> tuple[str, int, list[tuple[str, str, str]]]:
    panel = urlparse(str(journal.get("panel", "")))
    if panel.scheme != "https" or not panel.hostname:
        raise GatewayError("Journal panel URL must be HTTPS")
    target_port = panel.port or 443
    mappings: list[tuple[str, str, str]] = []
    old_tokens: set[str] = set()
    new_paths: set[str] = set()
    for username, entry in sorted(journal["users"].items()):
        if entry.get("skip_gateway"):
            continue
        old_token = str(entry.get("source_sub_id", ""))
        if not TOKEN_RE.fullmatch(old_token):
            raise GatewayError(f"Invalid old subscription token for {username}")
        target = urlparse(str(entry.get("target_subscription_url", "")))
        if target.scheme != "https" or target.hostname != panel.hostname or (target.port or 443) != target_port:
            raise GatewayError(f"Unexpected target subscription host for {username}")
        if target.query or target.fragment:
            raise GatewayError(f"Target subscription URL contains unsupported query or fragment for {username}")
        parts = target.path.rstrip("/").split("/")
        if len(parts) != 3 or parts[-2] != "sub" or not TARGET_TOKEN_RE.fullmatch(parts[-1]):
            raise GatewayError(f"Invalid target subscription path for {username}")
        if old_token in old_tokens:
            raise GatewayError("Duplicate old subscription token")
        if target.path in new_paths:
            raise GatewayError("Duplicate target subscription path")
        old_tokens.add(old_token)
        new_paths.add(target.path)
        mappings.append((username, f"/sub/{old_token}", target.path))
    return panel.hostname, target_port, mappings


def nginx_quote(value: str) -> str:
    if "\n" in value or "\r" in value or '"' in value or "\\" in value:
        raise GatewayError("Unsafe character in Nginx value")
    return f'"{value}"'


def render_map(mappings: list[tuple[str, str, str]]) -> str:
    lines = ["# Confidential: old and new subscription credentials."]
    for _username, old_path, new_path in mappings:
        lines.append(f"{nginx_quote(old_path)} {nginx_quote(new_path)};")
    return "\n".join(lines) + "\n"


def activity_fingerprint(old_path: str) -> str:
    return hashlib.sha256(old_path.encode("utf-8")).hexdigest()[:16]


def render_activity_map(mappings: list[tuple[str, str, str]]) -> str:
    lines = ["# Privacy-safe identifier map. Contains old subscription credentials."]
    seen: set[str] = set()
    for _username, old_path, _new_path in mappings:
        opaque = activity_fingerprint(old_path)
        if opaque in seen:
            raise GatewayError("Opaque activity fingerprint collision")
        seen.add(opaque)
        lines.append(f"{nginx_quote(old_path)} {nginx_quote(opaque)};")
    return "\n".join(lines) + "\n"


def render_server(
    old_host: str,
    listen_port: int,
    cert_file: str,
    key_file: str,
    map_file: str,
    target_host: str,
    target_port: int,
    trusted_ca: str,
    activity_log: str | None = None,
    activity_map_file: str | None = None,
) -> str:
    target_host_header = target_host if target_port == 443 else f"{target_host}:{target_port}"
    activity_config = ""
    subscription_access_log = "access_log off;"
    if activity_log:
        if not activity_map_file:
            raise GatewayError("Activity logging requires an installed activity map path")
        activity_config = f'''\nmap $uri $pg_subscription_user {{
    default "unknown";
    include {nginx_quote(activity_map_file)};
}}

log_format pasarguard_gateway_activity '$time_iso8601 $pg_subscription_user $status $body_bytes_sent';
'''
        subscription_access_log = (
            f"access_log {nginx_quote(activity_log)} pasarguard_gateway_activity;"
        )
    return f"""# Generated by pasarguard_gateway_build.py
map $uri $pg_subscription_path {{
    default "";
    include {nginx_quote(map_file)};
}}
{activity_config}

upstream pasarguard_subscription_backend {{
    server {target_host}:{target_port};
    keepalive 16;
}}

server {{
    listen {listen_port} ssl;
    server_name {old_host};
    server_tokens off;

    ssl_certificate {nginx_quote(cert_file)};
    ssl_certificate_key {nginx_quote(key_file)};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:PG_SUB_GATEWAY:10m;
    ssl_session_timeout 1d;

    location = /healthz {{
        access_log off;
        default_type text/plain;
        return 200 "ok\\n";
    }}

    location ^~ /sub/ {{
        if ($pg_subscription_path = "") {{ return 404; }}
        limit_except GET HEAD {{ deny all; }}

        {subscription_access_log}
        proxy_http_version 1.1;
        proxy_pass_request_headers on;
        proxy_set_header Connection "";
        proxy_set_header Host {nginx_quote(target_host_header)};
        proxy_ssl_server_name on;
        proxy_ssl_name {target_host};
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 3;
        proxy_ssl_trusted_certificate {nginx_quote(trusted_ca)};
        proxy_connect_timeout 10s;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
        proxy_buffering off;
        proxy_pass https://pasarguard_subscription_backend$pg_subscription_path$is_args$args;
    }}

    location / {{
        access_log off;
        return 404;
    }}
}}
"""


def render_readme(
    old_host: str,
    listen_port: int,
    map_path: Path,
    server_path: Path,
    user_count: int,
    activity_map_path: Path | None = None,
    activity_log: str | None = None,
) -> str:
    activity = "Activity logging: disabled (default)."
    if activity_map_path and activity_log:
        activity = (
            "Privacy-safe activity logging: enabled\n"
            f"  {activity_map_path} -> /etc/nginx/pasarguard-gateway/subscription-activity-map.conf\n"
            f"  log -> {activity_log}\n"
            "The activity log contains timestamp, opaque user fingerprint, HTTP status and byte count only."
        )
    return f"""PasarGuard subscription Gateway

Users: {user_count}
Old host: {old_host}
Listen port: {listen_port}

The map file contains subscription credentials and must remain mode 0600.
Recommended install locations:
  {map_path} -> /etc/nginx/pasarguard-gateway/subscription-map.conf
  {server_path} -> /etc/nginx/conf.d/pasarguard-subscription-gateway.conf

{activity}

Before cutover:
  1. Install Nginx on the Gateway server.
  2. Copy both files to the locations above and keep them root-owned.
  3. Run: sudo nginx -t
  4. Test on a temporary port with pasarguard_gateway_verify.py.
  5. Only then switch DNS/listener to the production port.

Do not paste either config into chat. The map contains old and new tokens.
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a private Nginx subscription Gateway")
    parser.add_argument("--journal", default=DEFAULT_JOURNAL)
    parser.add_argument("--old-host", required=True)
    parser.add_argument("--listen-port", type=int, default=2096)
    parser.add_argument("--cert-file", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--trusted-ca", default="/etc/ssl/certs/ca-certificates.crt")
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--max-final-sync-age-minutes",
        type=float,
        default=60.0,
        help="Reject stale final-sync journals",
    )
    parser.add_argument(
        "--installed-map-file",
        default="/etc/nginx/pasarguard-gateway/subscription-map.conf",
        help="Path Nginx will use after installation",
    )
    parser.add_argument(
        "--activity-log",
        help="Opt-in privacy-safe activity log; no IP, token, URI or User-Agent is logged",
    )
    parser.add_argument(
        "--installed-activity-map-file",
        default="/etc/nginx/pasarguard-gateway/subscription-activity-map.conf",
        help="Path Nginx will use for opaque activity identifiers",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not HOST_RE.fullmatch(args.old_host):
        raise GatewayError("--old-host is invalid")
    if args.listen_port < 1 or args.listen_port > 65535:
        raise GatewayError("--listen-port is invalid")
    if args.max_final_sync_age_minutes <= 0:
        raise GatewayError("--max-final-sync-age-minutes must be positive")
    journal = load_complete_journal(args.journal)
    validate_final_sync_freshness(journal, args.max_final_sync_age_minutes)
    validate_local_gateway_files(args.cert_file, args.key_file, args.trusted_ca, args.installed_map_file)
    target_host, target_port, mappings = extract_mappings(journal)
    output_dir = Path(args.output_dir).expanduser()
    map_path = output_dir / "subscription-map.conf"
    activity_map_path = output_dir / "subscription-activity-map.conf" if args.activity_log else None
    server_path = output_dir / "pasarguard-subscription-gateway.conf"
    readme_path = output_dir / "README.txt"
    write_private(map_path, render_map(mappings))
    if activity_map_path:
        write_private(activity_map_path, render_activity_map(mappings))
    write_private(
        server_path,
        render_server(
            args.old_host,
            args.listen_port,
            args.cert_file,
            args.key_file,
            args.installed_map_file,
            target_host,
            target_port,
            args.trusted_ca,
            args.activity_log,
            args.installed_activity_map_file if args.activity_log else None,
        ),
    )
    write_private(
        readme_path,
        render_readme(
            args.old_host,
            args.listen_port,
            map_path,
            server_path,
            len(mappings),
            activity_map_path,
            args.activity_log,
        ),
    )
    print(f"Gateway bundle created: {output_dir}")
    print(f"users: {len(mappings)}")
    print("All files are mode 0600. Do not paste their contents into chat.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (GatewayError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
