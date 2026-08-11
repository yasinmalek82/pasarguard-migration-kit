import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4


SCRIPT = Path(__file__).parents[1] / "bin" / "pasarguard_pilot_migrate.py"
SPEC = importlib.util.spec_from_file_location("pilot", SCRIPT)
pilot = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = pilot
SPEC.loader.exec_module(pilot)


class FakeApi:
    base_url = "https://panel.example/"

    def __init__(self):
        self.existing = set()

    def groups(self):
        return [{"id": 7, "name": "pilot"}]

    def group(self, group_id):
        return {
            "id": group_id,
            "name": "pilot",
            "inbound_tags": ["vless-pilot"],
            "is_disabled": False,
        }

    def user_by_username(self, username):
        return {"username": username} if username in self.existing else None


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "x-ui.db"
        db = sqlite3.connect(self.db_path)
        db.row_factory = sqlite3.Row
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
            """
        )
        db.execute("INSERT INTO inbounds VALUES (70, 1, 'vless', 443, NULL)")
        db.execute("INSERT INTO inbounds VALUES (128, 0, 'vless', 8080, 9)")
        self.db = db

    def tearDown(self):
        self.db.close()
        self.tempdir.cleanup()

    def add_user(self, username, *, total, used, expiry, enabled=1, flow="xtls-rprx-vision", limit_ip=0):
        user_id = self.db.execute("SELECT COUNT(*) FROM clients").fetchone()[0] + 1
        user_uuid = str(uuid4())
        self.db.execute(
            "INSERT INTO clients VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (user_id, username, user_uuid, flow, limit_ip, total, expiry, enabled),
        )
        self.db.execute(
            "INSERT INTO client_traffics VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, username, enabled, used // 2, used - used // 2, expiry, total),
        )
        self.db.execute("INSERT INTO client_inbounds VALUES (?, 70, '')", (user_id,))
        self.db.execute("INSERT INTO client_inbounds VALUES (?, 128, '')", (user_id,))
        self.db.commit()
        return user_uuid

    def test_active_limited_user_gets_remaining_quota_and_same_uuid(self):
        expected_uuid = self.add_user("madar", total=1000, used=350, expiry=4_102_444_800_000, limit_ip=2)
        plan = pilot.build_user_plan(self.db, "madar", 7, now_ms=1_700_000_000_000, ip_limit_policy="device")
        self.assertEqual(plan.payload["data_limit"], 650)
        self.assertEqual(plan.payload["proxy_settings"]["vless"]["id"], expected_uuid)
        self.assertEqual(plan.payload["status"], "active")
        self.assertEqual(plan.payload["hwid_limit"], 2)
        self.assertTrue(any("HWID-capable" in warning for warning in plan.warnings))
        self.assertTrue(any("disabled source inbounds" in warning for warning in plan.warnings))

    def test_ip_limit_requires_explicit_policy(self):
        self.add_user("limited_ip", total=1000, used=1, expiry=4_102_444_800_000, limit_ip=2)
        with self.assertRaisesRegex(pilot.PilotError, "ip-limit-policy"):
            pilot.build_user_plan(self.db, "limited_ip", 7, now_ms=1_700_000_000_000)

    def test_device_policy_requires_enabled_target_hwid(self):
        self.add_user("limited_ip", total=1000, used=1, expiry=4_102_444_800_000, limit_ip=2)
        plan = pilot.build_user_plan(
            self.db,
            "limited_ip",
            7,
            now_ms=1_700_000_000_000,
            ip_limit_policy="device",
        )

        class DisabledHwidApi:
            def request(self, *_args):
                return {"hwid": {"enabled": False}}

        with self.assertRaisesRegex(pilot.PilotError, "must be enabled"):
            pilot.validate_hwid_settings_for_plans(DisabledHwidApi(), [plan])

    def test_negative_expiry_maps_to_on_hold_duration(self):
        self.add_user("pilot_b", total=0, used=1234, expiry=-2_592_000_000)
        plan = pilot.build_user_plan(self.db, "pilot_b", 7, now_ms=1_700_000_000_000)
        self.assertEqual(plan.payload["status"], "on_hold")
        self.assertEqual(plan.payload["on_hold_expire_duration"], 2_592_000)
        self.assertEqual(plan.payload["data_limit"], 0)

    def test_exhausted_limited_user_is_blocked(self):
        self.add_user("madar", total=1000, used=1000, expiry=4_102_444_800_000)
        with self.assertRaisesRegex(pilot.PilotError, "data_limit=0 for unlimited"):
            pilot.build_user_plan(self.db, "madar", 7, now_ms=1_700_000_000_000)

    def test_build_plan_rejects_existing_target_username(self):
        self.add_user("madar", total=1000, used=1, expiry=4_102_444_800_000)
        api = FakeApi()
        api.existing.add("madar")
        with self.assertRaisesRegex(pilot.PilotError, "already exist"):
            pilot.build_plan(self.db, api, ["madar"], None, "pilot")

    def test_plan_id_changes_when_source_usage_changes(self):
        self.add_user("madar", total=1000, used=100, expiry=4_102_444_800_000)
        api = FakeApi()
        first, _, _ = pilot.build_plan(self.db, api, ["madar"], None, "pilot")
        self.db.execute("UPDATE client_traffics SET down = down + 1 WHERE email = 'madar'")
        self.db.commit()
        second, _, _ = pilot.build_plan(self.db, api, ["madar"], None, "pilot")
        self.assertNotEqual(first, second)

    def test_journal_is_mode_0600(self):
        path = Path(self.tempdir.name) / "journal.json"
        pilot.write_journal(str(path), {"users": []})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_text()), {"users": []})


if __name__ == "__main__":
    unittest.main()
