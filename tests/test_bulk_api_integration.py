import base64
import hashlib
import importlib.util
import json
import os
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse
from uuid import uuid4


OUTPUTS = Path(__file__).parents[1] / "bin"
sys.path.insert(0, str(OUTPUTS))
BULK_SCRIPT = OUTPUTS / "pasarguard_bulk_migrate.py"
PREFLIGHT_SCRIPT = OUTPUTS / "pasarguard_preflight.py"
SPEC = importlib.util.spec_from_file_location("bulk_integration", BULK_SCRIPT)
bulk = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = bulk
SPEC.loader.exec_module(bulk)


class State:
    def __init__(self):
        self.users = {}
        self.next_id = 100
        self.fail_put_username = None


class Handler(BaseHTTPRequestHandler):
    state = State()

    def log_message(self, *_args):
        pass

    def send_json(self, status, value):
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/groups/simple":
            return self.send_json(
                200,
                {"groups": [{"id": 1, "name": "vip1"}, {"id": 2, "name": "vip2"}], "total": 2},
            )
        if parsed.path in {"/api/group/1", "/api/group/2"}:
            group_id = int(parsed.path.rsplit("/", 1)[-1])
            return self.send_json(
                200,
                {
                    "id": group_id,
                    "name": f"vip{group_id}",
                    "inbound_tags": [f"vless-{group_id}"],
                    "is_disabled": False,
                },
            )
        if parsed.path == "/api/settings":
            return self.send_json(
                200,
                {"hwid": {"enabled": True, "forced": False, "fallback_limit": 2, "min_limit": 1, "max_limit": 5}},
            )
        if parsed.path.startswith("/api/user/by-username/"):
            username = unquote(parsed.path.rsplit("/", 1)[-1])
            user = next((item for item in self.state.users.values() if item["username"] == username), None)
            return self.send_json(200, user) if user else self.send_json(404, {"detail": "not found"})
        if parsed.path.startswith("/api/user/by-id/"):
            user_id = int(parsed.path.rsplit("/", 1)[-1])
            user = self.state.users.get(user_id)
            return self.send_json(200, user) if user else self.send_json(404, {"detail": "not found"})
        if parsed.path.startswith("/sub/"):
            user_id = int(parsed.path.rsplit("-", 1)[-1])
            user = self.state.users.get(user_id)
            if not user:
                return self.send_json(404, {"detail": "not found"})
            if user["status"] == "disabled":
                return self.send_json(403, {"detail": "disabled"})
            user_uuid = user["proxy_settings"]["vless"]["id"]
            raw = base64.b64encode(f"vless://{user_uuid}@example.com:443".encode())
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            return self.wfile.write(raw)
        return self.send_json(404, {"detail": "not found"})

    def do_POST(self):
        if self.path != "/api/user":
            return self.send_json(404, {"detail": "not found"})
        payload = self.read_json()
        user_id = self.state.next_id
        self.state.next_id += 1
        user = dict(payload)
        user.update({"id": user_id, "used_traffic": 0, "subscription_url": f"/sub/test-{user_id}"})
        self.state.users[user_id] = user
        return self.send_json(201, user)

    def do_PUT(self):
        parts = self.path.strip("/").split("/")
        if len(parts) not in {4, 5} or parts[:3] != ["api", "user", "by-id"]:
            return self.send_json(404, {"detail": "not found"})
        user_id = int(parts[3])
        user = self.state.users.get(user_id)
        if not user:
            return self.send_json(404, {"detail": "not found"})
        if user["username"] == self.state.fail_put_username:
            return self.send_json(500, {"detail": "injected modify failure"})
        payload = self.read_json()
        if len(parts) == 5 and parts[4] == "disabled":
            user["status"] = "disabled" if payload["disabled"] else "active"
        else:
            user.update(payload)
        return self.send_json(200, user)

    def do_DELETE(self):
        if self.path.startswith("/api/user/by-id/"):
            user_id = int(self.path.rsplit("/", 1)[-1])
            if self.state.users.pop(user_id, None) is not None:
                self.send_response(204)
                return self.end_headers()
        return self.send_json(404, {"detail": "not found"})


class BulkApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_dir = tempfile.TemporaryDirectory()
        cls.cert = Path(cls.cert_dir.name) / "cert.pem"
        cls.key = Path(cls.cert_dir.name) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(cls.key),
                "-out",
                str(cls.cert),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        Handler.state = State()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, cls.key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.panel = f"https://localhost:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=3)
        cls.server.server_close()
        cls.cert_dir.cleanup()

    def setUp(self):
        Handler.state.users.clear()
        Handler.state.next_id = 100
        Handler.state.fail_put_username = None
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "x-ui.db"
        self.journal = Path(self.tempdir.name) / "journal.json"
        self.preflight = Path(self.tempdir.name) / "preflight.json"
        self.backup = Path(self.tempdir.name) / "backup.db"
        db = sqlite3.connect(self.db_path)
        db.executescript(
            """
            CREATE TABLE clients (
                id INTEGER PRIMARY KEY, email TEXT NOT NULL, sub_id TEXT,
                uuid TEXT, flow TEXT, limit_ip INTEGER, total_gb INTEGER,
                expiry_time INTEGER, enable NUMERIC, group_name TEXT, reset INTEGER
            );
            CREATE TABLE client_traffics (
                id INTEGER PRIMARY KEY, email TEXT, enable NUMERIC,
                up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER
            );
            CREATE TABLE client_inbounds (
                client_id INTEGER, inbound_id INTEGER, flow_override TEXT
            );
            CREATE TABLE inbounds (id INTEGER PRIMARY KEY, enable NUMERIC, protocol TEXT);
            CREATE TABLE client_external_links (
                id INTEGER PRIMARY KEY, client_id INTEGER, kind TEXT,
                value TEXT, sort_index INTEGER
            );
            INSERT INTO inbounds VALUES (70, 1, 'vless');
            """
        )
        self.source_uuids = {}
        now_future = 4_102_444_800_000
        specs = [
            ("pilot_a", "vip 1", 1, 0, 0, 1000, 0),
            ("pilot_b", "vip 1", 1, 0, 0, 2000, 0),
            ("active_limited", None, 1, now_future, 10000, 300, 2),
            ("hold", None, 1, -2_592_000_000, 5000, 0, 0),
            ("disabled", None, 0, now_future, 10000, 100, 0),
            ("limited", None, 1, now_future, 1000, 1000, 0),
            ("existing_target", None, 1, now_future, 10000, 100, 0),
            ("Ed", None, 1, now_future, 10000, 100, 0),
            ("stale_external", "external legacy", 1, 0, 0, 0, 0),
        ]
        for index, (username, group_name, enabled, expiry, total, used, limit_ip) in enumerate(specs, start=1):
            user_uuid = str(uuid4())
            self.source_uuids[username] = user_uuid
            db.execute(
                "INSERT INTO clients VALUES (?, ?, ?, ?, 'none', ?, ?, ?, ?, ?, 0)",
                (index, username, f"old-sub-{index}", user_uuid, limit_ip, total, expiry, enabled, group_name),
            )
            db.execute(
                "INSERT INTO client_traffics VALUES (?, ?, ?, ?, ?, ?, ?)",
                (index, username, enabled, used // 2, used - used // 2, expiry, total),
            )
            if username != "stale_external":
                db.execute("INSERT INTO client_inbounds VALUES (?, 70, '')", (index,))
            else:
                db.execute(
                    "INSERT INTO client_external_links VALUES (1, ?, 'subscription', ?, 0)",
                    (index, f"{self.panel}/sub/test-8"),
                )
        db.commit()
        db.close()
        for user_id, username in ((6, "pilot_a"), (7, "pilot_b")):
            Handler.state.users[user_id] = {
                "id": user_id,
                "username": username,
                "status": "active",
                "expire": 0,
                "data_limit": 0,
                "used_traffic": 123,
                "group_ids": [2] if username == "pilot_b" else [1],
                "proxy_settings": {"vless": {"id": self.source_uuids[username]}},
                "subscription_url": f"/sub/test-{user_id}",
            }
        Handler.state.users[8] = {
            "id": 8,
            "username": "pasar_test",
            "status": "active",
            "expire": 0,
            "data_limit": 0,
            "used_traffic": 0,
            "group_ids": [1],
            "proxy_settings": {"vless": {"id": str(uuid4())}},
            "subscription_url": "/sub/test-8",
        }
        self.target_authoritative_uuid = str(uuid4())
        Handler.state.users[9] = {
            "id": 9,
            "username": "existing_target",
            "status": "active",
            "expire": "2031-01-01T00:00:00+00:00",
            "data_limit": 333,
            "used_traffic": 44,
            "group_ids": [1, 2],
            "proxy_settings": {"vless": {"id": self.target_authoritative_uuid}},
            "subscription_url": "/sub/test-9",
        }
        env = os.environ.copy()
        env["PASARGUARD_API_KEY"] = "pg_key_test"
        preflight = subprocess.run(
            [
                sys.executable,
                str(PREFLIGHT_SCRIPT),
                "--db",
                str(self.db_path),
                "--panel",
                self.panel,
                "--ca-file",
                str(self.cert),
                "--backup",
                str(self.backup),
                "--report",
                str(self.preflight),
                "--ip-limit-policy",
                "device",
                "--ack-external-links",
                "--allow-target-authoritative",
                "existing_target",
            ],
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(preflight.returncode, 0, preflight.stderr + preflight.stdout)
        self.assertIn("PREFLIGHT READY", preflight.stdout)

    def tearDown(self):
        self.tempdir.cleanup()

    def api(self):
        return bulk.BulkApi(self.panel, "pg_key_test", 3, str(self.cert))

    def plan_id(self):
        api = self.api()
        targets, target_groups = bulk.resolve_target_groups(api)
        with bulk.open_source_db(str(self.db_path)) as db:
            users = bulk.read_source_users(db)
        pins = {"pilot_a", "pilot_b"}
        assignments = bulk.resolve_balanced_user_assignments(users, ["vip1", "vip2"], targets, pins)
        return bulk.stable_plan_id(
            users,
            assignments,
            api.base_url,
            {"existing_target"},
            "device",
            bulk.selected_group_state(assignments, target_groups),
            set(),
            True,
        )

    def run_bulk(self, *extra):
        env = os.environ.copy()
        env["PASARGUARD_API_KEY"] = "pg_key_test"
        return subprocess.run(
            [
                sys.executable,
                str(BULK_SCRIPT),
                "--db",
                str(self.db_path),
                "--panel",
                self.panel,
                "--ca-file",
                str(self.cert),
                "--journal",
                str(self.journal),
                "--preflight-report",
                str(self.preflight),
                "--balance-groups",
                "vip1,vip2",
                "--pin-first-group",
                "pilot_a",
                "--pin-first-group",
                "pilot_b",
                "--prefer-target",
                "existing_target",
                "--reassign-existing-groups",
                "--ip-limit-policy",
                "device",
                "--plan-id",
                self.plan_id(),
                *extra,
            ],
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
        )

    def test_adopts_pilots_resumes_waves_and_final_syncs(self):
        source_hash = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        first = self.run_bulk("--apply", "--wave-size", "3")
        self.assertEqual(first.returncode, 0, first.stderr)
        first_journal = json.loads(self.journal.read_text())
        self.assertEqual(first_journal["migrated"], 3)
        self.assertIn("ADOPTED", first.stdout)
        self.assertEqual(hashlib.sha256(self.db_path.read_bytes()).hexdigest(), source_hash)

        second = self.run_bulk("--apply", "--wave-size", "0")
        self.assertEqual(second.returncode, 0, second.stderr)
        journal = json.loads(self.journal.read_text())
        self.assertTrue(journal["complete"])
        self.assertEqual(journal["migrated"], 9)
        self.assertIsNone(journal["users"]["stale_external"]["target_user_id"])
        self.assertEqual(journal["users"]["stale_external"]["target_status_at_create"], "external_only")
        by_name = {user["username"]: user for user in Handler.state.users.values()}
        migrated_names = {name for name in self.source_uuids if name != "stale_external"}
        distribution = {1: 0, 2: 0}
        for name in migrated_names:
            target_name = bulk.target_username_from_source(name)
            distribution[by_name[target_name]["group_ids"][0]] += 1
        self.assertEqual(distribution, {1: 4, 2: 4})
        self.assertEqual(by_name["pilot_b"]["group_ids"], [1])
        self.assertIn("Ed_3x", by_name)
        self.assertEqual(journal["users"]["Ed"]["target_username"], "Ed_3x")
        self.assertEqual(by_name["existing_target"]["proxy_settings"]["vless"]["id"], self.target_authoritative_uuid)
        self.assertEqual(by_name["existing_target"]["data_limit"], 333)
        self.assertTrue(journal["users"]["existing_target"]["target_authoritative"])
        self.assertEqual(by_name["active_limited"]["status"], "active")
        self.assertEqual(by_name["active_limited"]["data_limit"], 9700)
        self.assertEqual(by_name["active_limited"]["hwid_limit"], 2)
        self.assertEqual(by_name["pilot_a"]["hwid_limit"], 0)
        self.assertEqual(by_name["hold"]["status"], "on_hold")
        self.assertEqual(by_name["disabled"]["status"], "disabled")
        self.assertEqual(by_name["limited"]["status"], "disabled")
        self.assertEqual(by_name["limited"]["data_limit"], 1)

        db = sqlite3.connect(self.db_path)
        db.execute("UPDATE client_traffics SET down = down + 50 WHERE email = 'active_limited'")
        db.commit()
        db.close()
        changed_hash = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        synced = self.run_bulk("--final-sync")
        self.assertEqual(synced.returncode, 0, synced.stderr)
        self.assertEqual(by_name["active_limited"]["data_limit"], 9650)
        self.assertEqual(hashlib.sha256(self.db_path.read_bytes()).hexdigest(), changed_hash)
        final_journal = json.loads(self.journal.read_text())
        self.assertTrue(final_journal["final_sync_complete"])

    def test_interrupted_final_sync_invalidates_previous_success(self):
        migrated = self.run_bulk("--apply", "--wave-size", "0")
        self.assertEqual(migrated.returncode, 0, migrated.stderr)
        first_sync = self.run_bulk("--final-sync")
        self.assertEqual(first_sync.returncode, 0, first_sync.stderr)
        Handler.state.fail_put_username = "active_limited"
        failed_sync = self.run_bulk("--final-sync")
        self.assertNotEqual(failed_sync.returncode, 0)
        journal = json.loads(self.journal.read_text())
        self.assertFalse(journal["final_sync_complete"])
        self.assertNotIn("final_sync_at", journal)
        self.assertNotIn("final_sync_source_fingerprint", journal)


if __name__ == "__main__":
    unittest.main()
