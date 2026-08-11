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


SCRIPT = Path(__file__).parents[1] / "bin" / "pasarguard_pilot_migrate.py"
SPEC = importlib.util.spec_from_file_location("pilot_integration", SCRIPT)
pilot = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = pilot
SPEC.loader.exec_module(pilot)


class ApiState:
    def __init__(self):
        self.users = {}
        self.next_id = 10
        self.fail_username = None


class Handler(BaseHTTPRequestHandler):
    state = ApiState()

    def log_message(self, *_args):
        pass

    def send_json(self, status, value):
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/groups/simple":
            return self.send_json(200, {"groups": [{"id": 7, "name": "pilot"}], "total": 1})
        if parsed.path == "/api/group/7":
            return self.send_json(
                200,
                {"id": 7, "name": "pilot", "inbound_tags": ["vless-pilot"], "is_disabled": False},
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
            user_uuid = user["proxy_settings"]["vless"]["id"]
            raw = base64.b64encode(f"vless://{user_uuid}@example.com:443?security=reality".encode())
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            return self.wfile.write(raw)
        return self.send_json(404, {"detail": "not found"})

    def do_POST(self):
        if self.path != "/api/user":
            return self.send_json(404, {"detail": "not found"})
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        if payload["username"] == self.state.fail_username:
            return self.send_json(500, {"detail": "injected failure"})
        user_id = self.state.next_id
        self.state.next_id += 1
        user = dict(payload)
        user.update(
            {
                "id": user_id,
                "used_traffic": 0,
                "subscription_url": f"/sub/test-{user_id}",
            }
        )
        self.state.users[user_id] = user
        return self.send_json(201, user)

    def do_DELETE(self):
        if self.path.startswith("/api/user/by-id/"):
            user_id = int(self.path.rsplit("/", 1)[-1])
            if self.state.users.pop(user_id, None) is not None:
                self.send_response(204)
                return self.end_headers()
        return self.send_json(404, {"detail": "not found"})


class ApiIntegrationTests(unittest.TestCase):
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
        Handler.state = ApiState()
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
        Handler.state.next_id = 10
        Handler.state.fail_username = None
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "x-ui.db"
        self.journal = Path(self.tempdir.name) / "journal.json"
        db = sqlite3.connect(self.db_path)
        db.executescript(
            """
            CREATE TABLE clients (
                id INTEGER PRIMARY KEY, email TEXT NOT NULL, uuid TEXT,
                flow TEXT, limit_ip INTEGER, total_gb INTEGER,
                expiry_time INTEGER, enable NUMERIC
            );
            CREATE TABLE client_traffics (
                id INTEGER PRIMARY KEY, email TEXT, enable NUMERIC,
                up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER
            );
            CREATE TABLE client_inbounds (
                client_id INTEGER, inbound_id INTEGER, flow_override TEXT
            );
            CREATE TABLE inbounds (
                id INTEGER PRIMARY KEY, enable NUMERIC, protocol TEXT,
                port INTEGER, node_id INTEGER
            );
            INSERT INTO inbounds VALUES (70, 1, 'vless', 443, NULL);
            """
        )
        for index, username in enumerate(("pilot_a", "pilot_b"), start=1):
            expiry = 4_102_444_800_000
            db.execute(
                "INSERT INTO clients VALUES (?, ?, ?, 'xtls-rprx-vision', 0, 10000, ?, 1)",
                (index, username, str(uuid4()), expiry),
            )
            db.execute(
                "INSERT INTO client_traffics VALUES (?, ?, 1, 100, 200, ?, 10000)",
                (index, username, expiry),
            )
            db.execute("INSERT INTO client_inbounds VALUES (?, 70, '')", (index,))
        db.commit()
        db.close()
        self.source_hash = hashlib.sha256(self.db_path.read_bytes()).hexdigest()

    def tearDown(self):
        self.tempdir.cleanup()

    def plan_id(self):
        api = pilot.PasarApi(self.panel, "pg_key_test", 3, str(self.cert))
        with pilot.open_source_db(str(self.db_path)) as db:
            plan_id, _, _ = pilot.build_plan(db, api, ["pilot_a", "pilot_b"], None, "pilot")
        return plan_id

    def run_apply(self):
        env = os.environ.copy()
        env["PASARGUARD_API_KEY"] = "pg_key_test"
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--db",
                str(self.db_path),
                "--panel",
                self.panel,
                "--ca-file",
                str(self.cert),
                "--group-name",
                "pilot",
                "--users",
                "pilot_a",
                "pilot_b",
                "--apply",
                "--plan-id",
                self.plan_id(),
                "--journal",
                str(self.journal),
            ],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )

    def test_apply_creates_verifies_and_journals_two_users(self):
        result = self.run_apply()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(Handler.state.users), 2)
        self.assertEqual(hashlib.sha256(self.db_path.read_bytes()).hexdigest(), self.source_hash)
        journal = json.loads(self.journal.read_text())
        self.assertEqual([item["username"] for item in journal["users"]], ["pilot_a", "pilot_b"])
        self.assertTrue(all(item["subscription_probe"]["expected_uuid_visible"] for item in journal["users"]))
        self.assertEqual(os.stat(self.journal).st_mode & 0o777, 0o600)

    def test_second_create_failure_rolls_back_first(self):
        Handler.state.fail_username = "pilot_b"
        result = self.run_apply()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(Handler.state.users, {})
        self.assertIn("ROLLED BACK", result.stderr)
        self.assertEqual(hashlib.sha256(self.db_path.read_bytes()).hexdigest(), self.source_hash)


if __name__ == "__main__":
    unittest.main()
