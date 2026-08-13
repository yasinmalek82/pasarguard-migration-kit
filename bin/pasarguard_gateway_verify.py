#!/usr/bin/env python3
"""Verify that every old subscription path proxies the exact PasarGuard body."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


MAX_BODY = 2 * 1024 * 1024


class VerifyError(RuntimeError):
    pass


def read_response_body(response: Any) -> bytes:
    body = response.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise VerifyError("Subscription response is oversized")
    return body


def safe_hwid(value: str | None) -> str | None:
    if value is None:
        return None
    if not value or len(value) > 512 or "\r" in value or "\n" in value:
        raise VerifyError("PASARGUARD_TEST_HWID is invalid")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VerifyError("PASARGUARD_TEST_HWID must be ASCII") from exc
    return value


def fetch_target(
    url: str,
    timeout: float,
    context: ssl.SSLContext,
    user_agent: str,
    hwid: str | None = None,
) -> tuple[int, bytes]:
    headers = {"Accept": "*/*", "User-Agent": user_agent}
    if hwid:
        headers["X-HWID"] = safe_hwid(hwid)
    request = Request(url, headers=headers, method="GET")
    try:
        with urlopen(request, timeout=timeout, context=context) as response:
            return response.status, read_response_body(response)
    except HTTPError as exc:
        return exc.code, read_response_body(exc)
    except (URLError, TimeoutError, ssl.SSLError) as exc:
        raise VerifyError(f"Target request failed: {exc}") from exc


def fetch_gateway(
    connect_host: str,
    port: int,
    old_host: str,
    path: str,
    timeout: float,
    context: ssl.SSLContext,
    user_agent: str,
    hwid: str | None = None,
) -> tuple[int, bytes]:
    try:
        raw_socket = socket.create_connection((connect_host, port), timeout=timeout)
        with context.wrap_socket(raw_socket, server_hostname=old_host) as tls_socket:
            request_text = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {old_host}:{port}\r\n"
                f"User-Agent: {user_agent}\r\n"
            )
            if hwid:
                request_text += f"X-HWID: {safe_hwid(hwid)}\r\n"
            request_text += "Accept: */*\r\nConnection: close\r\n\r\n"
            request = request_text.encode("ascii")
            tls_socket.sendall(request)
            response = http.client.HTTPResponse(tls_socket)
            response.begin()
            return response.status, read_response_body(response)
    except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException) as exc:
        raise VerifyError(f"Gateway request failed: {exc}") from exc


def load_entries(path: str) -> list[tuple[str, str, str]]:
    journal_path = Path(path).expanduser()
    if journal_path.stat().st_mode & 0o077:
        raise VerifyError("Migration journal permissions are unsafe; require mode 0600")
    journal = json.loads(journal_path.read_text(encoding="utf-8"))
    users = journal.get("users")
    if not journal.get("complete") or not journal.get("final_sync_complete") or not isinstance(users, dict):
        raise VerifyError("Journal is incomplete or missing final sync")
    entries: list[tuple[str, str, str]] = []
    for username, entry in sorted(users.items()):
        if entry.get("skip_gateway"):
            continue
        old_path = "/sub/" + str(entry["source_sub_id"])
        target_url = str(entry["target_subscription_url"])
        if urlparse(target_url).scheme != "https":
            raise VerifyError(f"Invalid target URL for {username}")
        entries.append((username, old_path, target_url))
    return entries


def responses_match(target_status: int, target_body: bytes, gateway_status: int, gateway_body: bytes) -> bool:
    return (
        target_status == 200
        and gateway_status == 200
        and bool(target_body)
        and hashlib.sha256(target_body).digest() == hashlib.sha256(gateway_body).digest()
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Compare Gateway output to direct PasarGuard subscriptions")
    parser.add_argument("--journal", default="/root/pasarguard-bulk-journal.json")
    parser.add_argument("--old-host", required=True, help="TLS SNI and Host header")
    parser.add_argument("--connect-host", default="127.0.0.1", help="Gateway IP used before DNS cutover")
    parser.add_argument("--port", type=int, default=2096)
    parser.add_argument("--ca-file")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--limit", type=int, default=0, help="0 verifies every user")
    parser.add_argument("--user-agent", default="Happ/1.0 migration-gateway-verify")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.port < 1 or args.port > 65535 or args.limit < 0:
        raise VerifyError("Invalid port or limit")
    entries = load_entries(args.journal)
    if args.limit:
        entries = entries[: args.limit]
    context = ssl.create_default_context(cafile=args.ca_file)
    test_hwid = os.environ.get("PASARGUARD_TEST_HWID")
    failures = 0
    for index, (username, old_path, target_url) in enumerate(entries, start=1):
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
        matches = responses_match(target_status, target_body, gateway_status, gateway_body)
        result = "OK" if matches else "MISMATCH"
        print(
            f"{result} {index}/{len(entries)}: {username} "
            f"status={gateway_status} bytes={len(gateway_body)}"
        )
        failures += 0 if matches else 1
    if failures:
        raise VerifyError(f"Gateway verification failed for {failures} users")
    print(f"GATEWAY VERIFIED: {len(entries)} subscription paths match PasarGuard exactly")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (VerifyError, OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
