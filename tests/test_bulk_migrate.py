import importlib.util
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4


OUTPUTS = Path(__file__).parents[1] / "bin"
sys.path.insert(0, str(OUTPUTS))
SCRIPT = OUTPUTS / "pasarguard_bulk_migrate.py"
SPEC = importlib.util.spec_from_file_location("bulk", SCRIPT)
bulk = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = bulk
SPEC.loader.exec_module(bulk)


class BulkTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tempdir.name) / "x-ui.db"
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.executescript(
            """
            CREATE TABLE clients (
                id INTEGER PRIMARY KEY, email TEXT NOT NULL, sub_id TEXT,
                uuid TEXT, flow TEXT, limit_ip INTEGER, total_gb INTEGER,
                expiry_time INTEGER, enable NUMERIC, group_name TEXT
            );
            CREATE TABLE client_traffics (
                id INTEGER PRIMARY KEY, email TEXT, enable NUMERIC,
                up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER
            );
            CREATE TABLE client_inbounds (
                client_id INTEGER, inbound_id INTEGER, flow_override TEXT
            );
            CREATE TABLE inbounds (id INTEGER PRIMARY KEY, enable NUMERIC);
            CREATE TABLE client_external_links (
                id INTEGER PRIMARY KEY, client_id INTEGER, kind TEXT,
                value TEXT, sort_index INTEGER
            );
            INSERT INTO inbounds VALUES (70, 1);
            INSERT INTO inbounds VALUES (128, 0);
            """
        )
        self.db = db

    def tearDown(self):
        self.db.close()
        self.tempdir.cleanup()

    def add_user(self, username, *, enabled=1, expiry=0, total=0, used=0, group_name=None, limit_ip=0):
        user_id = self.db.execute("SELECT COUNT(*) FROM clients").fetchone()[0] + 1
        self.db.execute(
            "INSERT INTO clients VALUES (?, ?, ?, ?, 'none', ?, ?, ?, ?, ?)",
            (user_id, username, f"sub-{user_id}", str(uuid4()), limit_ip, total, expiry, enabled, group_name),
        )
        self.db.execute(
            "INSERT INTO client_traffics VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, username, enabled, used // 2, used - used // 2, expiry, total),
        )
        self.db.execute("INSERT INTO client_inbounds VALUES (?, 70, '')", (user_id,))
        self.db.execute("INSERT INTO client_inbounds VALUES (?, 128, '')", (user_id,))
        self.db.commit()

    def test_classifies_all_source_states(self):
        future = 4_102_444_800_000
        past = 1_600_000_000_000
        self.add_user("active", expiry=future, total=1000, used=100, group_name="vip 1")
        self.add_user("hold", expiry=-2_592_000_000, group_name="vip 1")
        self.add_user("disabled", enabled=0, expiry=future)
        self.add_user("expired", expiry=past)
        self.add_user("limited", expiry=future, total=1000, used=1000)
        users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        statuses = {user.username: user.source_status for user in users}
        self.assertEqual(
            statuses,
            {
                "active": "active",
                "hold": "on_hold",
                "disabled": "disabled",
                "expired": "expired",
                "limited": "limited",
            },
        )
        self.assertEqual(users[0].remaining, 900)
        self.assertEqual(users[2].source_group, bulk.SOURCE_NONE_GROUP)

    def test_inactive_limited_payload_is_never_unlimited_or_active(self):
        future = 4_102_444_800_000
        self.add_user("limited", expiry=future, total=1000, used=1000)
        user = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)[0]
        payload = bulk.create_payload(user, [1])
        self.assertEqual(payload["status"], "on_hold")
        self.assertEqual(payload["data_limit"], 1)
        self.assertEqual(bulk.expected_final_status(user), "disabled")

    def test_short_source_username_gets_stable_pasarguard_alias(self):
        self.add_user("Ed", expiry=4_102_444_800_000)
        user = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)[0]
        self.assertEqual(bulk.target_username_from_source(user.username), "Ed_3x")
        self.assertEqual(bulk.create_payload(user, [1])["username"], "Ed_3x")

    def test_device_policy_maps_ip_limit_and_opts_out_unlimited_users(self):
        self.add_user("limited_devices", expiry=4_102_444_800_000, limit_ip=3)
        self.add_user("unlimited_devices", expiry=4_102_444_800_000, limit_ip=0)
        users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        by_name = {user.username: user for user in users}
        self.assertEqual(bulk.create_payload(by_name["limited_devices"], [1], "device")["hwid_limit"], 3)
        self.assertEqual(bulk.create_payload(by_name["unlimited_devices"], [1], "device")["hwid_limit"], 0)
        self.assertNotIn("hwid_limit", bulk.create_payload(by_name["limited_devices"], [1], "ignore"))

    def test_plan_id_ignores_volatile_usage_but_changes_identity(self):
        future = 4_102_444_800_000
        self.add_user("active", expiry=future, total=1000, used=100, group_name="vip 1")
        first_users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        assignments = {first_users[0].username: [1]}
        first = bulk.stable_plan_id(first_users, assignments, "https://panel.example/")
        self.db.execute("UPDATE client_traffics SET down = down + 1")
        self.db.commit()
        second_users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        second = bulk.stable_plan_id(second_users, assignments, "https://panel.example/")
        self.assertEqual(first, second)
        self.db.execute("UPDATE clients SET sub_id = 'different'")
        self.db.commit()
        third_users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        third = bulk.stable_plan_id(third_users, assignments, "https://panel.example/")
        self.assertNotEqual(first, third)
        preferred = bulk.stable_plan_id(
            third_users,
            assignments,
            "https://panel.example/",
            {"active"},
        )
        self.assertNotEqual(third, preferred)
        changed_group = bulk.stable_plan_id(
            third_users,
            assignments,
            "https://panel.example/",
            target_group_state=[{"id": 1, "inbound_tags": ["new-tag"]}],
        )
        self.assertNotEqual(third, changed_group)

    def test_balanced_assignments_are_stable_exact_and_keep_pilots_in_first_group(self):
        future = 4_102_444_800_000
        self.add_user("pilot_a", expiry=future)
        self.add_user("pilot_b", expiry=future)
        for index in range(113):
            self.add_user(f"user-{index:03d}", expiry=future)
        users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        targets = {
            "vip1": {"id": 1, "name": "vip1", "is_disabled": False, "inbound_tags": ["vless-a"]},
            "vip 2": {"id": 2, "name": "vip 2", "is_disabled": False, "inbound_tags": ["vless-b"]},
        }
        pins = {"pilot_a", "pilot_b"}
        first = bulk.resolve_balanced_user_assignments(users, ["vip1", "vip 2"], targets, pins)
        second = bulk.resolve_balanced_user_assignments(list(reversed(users)), ["vip1", "vip 2"], targets, pins)
        self.assertEqual(first, second)
        self.assertEqual(sum(ids == [1] for ids in first.values()), 58)
        self.assertEqual(sum(ids == [2] for ids in first.values()), 57)
        self.assertEqual(first["pilot_a"], [1])
        self.assertEqual(first["pilot_b"], [1])

    def test_mapping_requires_every_real_source_group(self):
        future = 4_102_444_800_000
        self.add_user("a", expiry=future, group_name="vip 1")
        self.add_user("b", expiry=future, group_name=None)
        users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        targets = {
            "vip1": {"id": 1, "name": "vip1", "is_disabled": False, "inbound_tags": ["vless"]}
        }
        with self.assertRaisesRegex(bulk.BulkError, "Missing source group mappings"):
            bulk.resolve_group_ids(users, {"vip 1": ["vip1"]}, targets)

    def test_duplicate_vless_uuid_is_blocked(self):
        self.add_user("first", expiry=4_102_444_800_000)
        self.add_user("second", expiry=4_102_444_800_000)
        duplicate = self.db.execute("SELECT uuid FROM clients WHERE email = 'first'").fetchone()[0]
        self.db.execute("UPDATE clients SET uuid = ? WHERE email = 'second'", (duplicate,))
        self.db.commit()
        with self.assertRaisesRegex(bulk.BulkError, "Duplicate source VLESS UUIDs"):
            bulk.read_source_users(self.db, now_ms=1_700_000_000_000)

    def test_invalid_utf8_in_unused_client_column_does_not_break_inventory(self):
        self.add_user("safe_identity", expiry=4_102_444_800_000)
        self.db.execute("ALTER TABLE clients ADD COLUMN legacy_comment TEXT")
        self.db.execute("UPDATE clients SET legacy_comment = CAST(X'DB' AS TEXT)")
        self.db.commit()
        users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        self.assertEqual([user.username for user in users], ["safe_identity"])

    def test_invalid_utf8_in_required_identity_reports_exact_field_safely(self):
        self.add_user("broken_identity", expiry=4_102_444_800_000)
        self.db.execute("UPDATE clients SET email = CAST(X'DB' AS TEXT)")
        self.db.commit()
        with self.assertRaises(bulk.BulkError) as raised:
            bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        message = str(raised.exception)
        self.assertIn("clients.email row id=1", message)
        self.assertIn("content was not displayed", message)

    def test_target_authoritative_group_change_rolls_back_when_probe_fails(self):
        self.add_user("target_owner", expiry=4_102_444_800_000)
        user = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)[0]
        existing = {
            "id": 9,
            "username": "target_owner",
            "status": "active",
            "group_ids": [2],
            "proxy_settings": {"vless": {"id": str(uuid4())}},
            "subscription_url": "/sub/target-owner-token",
        }

        class FailingProbeApi:
            base_url = "https://panel.example/"

            def modify_user(self, _user_id, payload):
                existing.update(payload)
                return existing

            def probe_subscription(self, *_args):
                raise bulk.PilotError("injected probe failure")

        with self.assertRaisesRegex(bulk.PilotError, "injected"):
            bulk.adopt_target_authoritative(FailingProbeApi(), user, [1], existing)
        self.assertEqual(existing["group_ids"], [2])

    def test_detached_external_user_is_adopted_without_target_group_mapping(self):
        self.add_user("stale_external", expiry=4_102_444_800_000, group_name="legacy-only")
        self.db.execute("DELETE FROM client_inbounds")
        self.db.execute(
            "INSERT INTO client_external_links VALUES (1, 1, 'subscription', ?, 0)",
            ("https://panel.example/sub/external_token_123",),
        )
        self.db.commit()
        users = bulk.read_source_users(self.db, now_ms=1_700_000_000_000)
        self.assertEqual(users[0].source_status, "external_only")
        self.assertEqual(users[0].external_subscription_url, "https://panel.example/sub/external_token_123")
        self.assertEqual(bulk.resolve_group_ids(users, {}, {}), {})

        class MissingApi:
            base_url = "https://panel.example/"

            def probe_subscription(self, *_args):
                raise bulk.ApiError("GET", "/sub/token", 404, "not found")

        bulk.confirm_stale_external_subscription(MissingApi(), users[0])

        class WrappedMissingApi:
            base_url = "https://panel.example/"

            def probe_subscription(self, *_args):
                error = bulk.HTTPError("https://panel.example/sub/token", 404, "not found", {}, None)
                raise bulk.PilotError("Subscription probe failed with HTTP 404") from error

        bulk.confirm_stale_external_subscription(WrappedMissingApi(), users[0])

        class LiveApi:
            base_url = "https://panel.example/"

            def probe_subscription(self, *_args):
                return {"http_status": 200, "bytes": 10}

        with self.assertRaisesRegex(bulk.BulkError, "still live"):
            bulk.confirm_stale_external_subscription(LiveApi(), users[0])


if __name__ == "__main__":
    unittest.main()
