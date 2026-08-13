import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4


BIN = Path(__file__).parents[1] / "bin"
sys.path.insert(0, str(BIN))
SPEC = importlib.util.spec_from_file_location("manager", BIN / "pasarguard_manager.py")
manager = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = manager
SPEC.loader.exec_module(manager)


class FakeApi:
    base_url = "https://panel.example.com:8000/"

    def __init__(self, target=None):
        self.target = target

    def user_by_id(self, _user_id):
        if self.target is None:
            raise manager.ApiError("GET", "/api/user/by-id/7", 404, "missing")
        return self.target

    def user_by_username(self, _username):
        return self.target

    def group(self, group_id):
        return {"id": group_id, "is_disabled": False, "inbound_tags": ["vless"]}

    def request(self, method, path, payload=None):
        if method == "GET" and path == "/api/settings":
            return {"hwid": {"enabled": True, "min_limit": 1, "max_limit": 10}}
        raise AssertionError((method, path, payload))


class FakeRecoveryApi(FakeApi):
    def create_user(self, payload):
        self.target = dict(payload)
        self.target.update(
            {
                "id": 99,
                "used_traffic": 0,
                "subscription_url": "/sub/recovered_token_456",
            }
        )
        return self.target

    def probe_subscription(self, *_args, **_kwargs):
        return {"http_status": 200, "bytes": 123}

    def delete_user(self, _user_id):
        self.target = None


class FakeEntitlementApi(FakeApi):
    def modify_user(self, _user_id, payload):
        self.target.update(payload)
        return dict(self.target)


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.user_uuid = str(uuid4())
        self.user = manager.SourceUser(
            client_id=1,
            username="mother",
            sub_id="old_token_123",
            vless_uuid=self.user_uuid,
            source_group="family",
            source_status="active",
            enabled=True,
            total=1000,
            used=250,
            remaining=750,
            expiry_ms=4_102_444_800_000,
            limit_ip=2,
            active_inbounds=(70,),
            inactive_inbounds=(),
            flows=("none",),
            external_subscription_url=None,
        )
        self.journal = {
            "complete": True,
            "final_sync_complete": True,
            "panel": FakeApi.base_url,
            "source_total": 1,
            "ip_limit_policy": "device",
            "users": {
                "mother": {
                    "source_sub_id": self.user.sub_id,
                    "source_uuid_fingerprint": self.user.uuid_fingerprint,
                    "target_user_id": 7,
                    "target_username": "mother",
                    "target_group_ids": [1],
                    "target_subscription_url": FakeApi.base_url + "sub/new_token_123",
                }
            },
        }
        self.map_path = self.root / "subscription-map.conf"
        self.map_path.write_text('"/sub/old_token_123" "/sub/new_token_123";\n')
        os.chmod(self.map_path, 0o600)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_audit_reports_deleted_target_without_removing_mapping(self):
        rows = manager.audit_gateway_users(
            FakeApi(),
            self.journal,
            {"mother": self.user},
            manager.load_installed_map(str(self.map_path)),
            {},
            workers=1,
        )
        self.assertEqual(rows[0].target_state, "MISSING")
        self.assertEqual(rows[0].gateway_state, "MAPPED")
        self.assertIn("TARGET_MISSING", rows[0].issues)

    def test_audit_reports_new_source_user_outside_migration_journal(self):
        newcomer = manager.SourceUser(
            client_id=2,
            username="new_from_bot",
            sub_id="old_token_999",
            vless_uuid=str(uuid4()),
            source_group="family",
            source_status="active",
            enabled=True,
            total=0,
            used=0,
            remaining=0,
            expiry_ms=0,
            limit_ip=0,
            active_inbounds=(70,),
            inactive_inbounds=(),
            flows=("none",),
            external_subscription_url=None,
        )
        rows = manager.audit_gateway_users(
            FakeApi(),
            self.journal,
            {"mother": self.user, newcomer.username: newcomer},
            manager.load_installed_map(str(self.map_path)),
            {},
            workers=1,
        )
        row = next(item for item in rows if item.username == newcomer.username)
        self.assertEqual(row.source_state, "NEW:ACTIVE")
        self.assertEqual(row.gateway_state, "NOT_MAPPED")
        self.assertIn("NEW_SOURCE_USER", row.issues)

    def test_recovery_plan_preserves_uuid_groups_quota_and_device_limit(self):
        plan_id, user, _entry, payload = manager.recovery_plan(
            FakeApi(), self.journal, {"mother": self.user}, "mother"
        )
        self.assertEqual(len(plan_id), 20)
        self.assertEqual(user.vless_uuid, self.user_uuid)
        self.assertEqual(payload["proxy_settings"]["vless"]["id"], self.user_uuid)
        self.assertEqual(payload["group_ids"], [1])
        self.assertEqual(payload["data_limit"], 750)
        self.assertEqual(payload["hwid_limit"], 2)

    def test_recovery_blocks_target_authoritative_user(self):
        self.journal["users"]["mother"]["target_authoritative"] = True
        with self.assertRaisesRegex(manager.ManagerError, "target-authoritative"):
            manager.recovery_plan(FakeApi(), self.journal, {"mother": self.user}, "mother")

    def test_entitlement_plan_preserves_target_usage_and_matches_source_remaining(self):
        target = {
            "id": 7,
            "username": "mother",
            "status": "on_hold",
            "expire": 0,
            "data_limit": 900,
            "used_traffic": 200,
            "group_ids": [1],
            "hwid_limit": 2,
            "proxy_settings": {"vless": {"id": self.user_uuid}},
        }
        plan_id, changes, skipped = manager.build_entitlement_plan(
            FakeEntitlementApi(target), self.journal, {"mother": self.user}, workers=1
        )
        self.assertEqual(len(plan_id), 20)
        self.assertFalse(skipped)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].desired["data_limit"], 950)
        self.assertIn("status", changes[0].fields)
        self.assertIn("quota", changes[0].fields)
        self.assertIn("expiry", changes[0].fields)

    def test_entitlement_plan_skips_target_authoritative_and_uuid_conflict(self):
        target = {
            "id": 7,
            "username": "mother",
            "status": "active",
            "expire": manager.target_expire(self.user),
            "data_limit": 750,
            "used_traffic": 0,
            "group_ids": [1],
            "hwid_limit": 2,
            "proxy_settings": {"vless": {"id": str(uuid4())}},
        }
        plan_id, changes, skipped = manager.build_entitlement_plan(
            FakeEntitlementApi(target), self.journal, {"mother": self.user}, workers=1
        )
        self.assertEqual(len(plan_id), 20)
        self.assertFalse(changes)
        self.assertEqual(skipped["mother"], "TARGET_UUID_CONFLICT")
        self.journal["users"]["mother"]["target_authoritative"] = True
        _plan_id, changes, skipped = manager.build_entitlement_plan(
            FakeEntitlementApi(target), self.journal, {"mother": self.user}, workers=1
        )
        self.assertFalse(changes)
        self.assertEqual(skipped["mother"], "TARGET_AUTHORITATIVE")

    def test_entitlement_plan_does_not_top_up_quota_without_a_period_change(self):
        target = {
            "id": 7,
            "username": "mother",
            "status": "active",
            "expire": manager.target_expire(self.user),
            "data_limit": 950,
            "used_traffic": 300,
            "group_ids": [1],
            "hwid_limit": 2,
            "proxy_settings": {"vless": {"id": self.user_uuid}},
        }
        _plan_id, changes, skipped = manager.build_entitlement_plan(
            FakeEntitlementApi(target), self.journal, {"mother": self.user}, workers=1
        )
        self.assertFalse(changes)
        self.assertFalse(skipped)

    def test_entitlement_plan_preserves_manual_target_groups(self):
        target = {
            "id": 7,
            "username": "mother",
            "status": "on_hold",
            "expire": 0,
            "data_limit": 900,
            "used_traffic": 200,
            "group_ids": [9],
            "hwid_limit": 2,
            "proxy_settings": {"vless": {"id": self.user_uuid}},
        }
        _plan_id, changes, skipped = manager.build_entitlement_plan(
            FakeEntitlementApi(target), self.journal, {"mother": self.user}, workers=1
        )
        self.assertFalse(skipped)
        self.assertEqual(changes[0].desired["group_ids"], [9])
        self.assertNotIn("groups", changes[0].fields)

    def test_entitlement_plan_never_disables_from_inactive_source(self):
        inactive = manager.SourceUser(
            **{**self.user.__dict__, "source_status": "disabled", "enabled": False}
        )
        target = {
            "id": 7,
            "username": "mother",
            "status": "active",
            "expire": manager.target_expire(self.user),
            "data_limit": 950,
            "used_traffic": 200,
            "group_ids": [1],
            "hwid_limit": 2,
            "proxy_settings": {"vless": {"id": self.user_uuid}},
        }
        _plan_id, changes, skipped = manager.build_entitlement_plan(
            FakeEntitlementApi(target), self.journal, {"mother": inactive}, workers=1
        )
        self.assertFalse(changes)
        self.assertEqual(skipped["mother"], "INACTIVE_SOURCE_REQUIRES_REVIEW")

    def test_entitlement_reconcile_requires_plan_and_records_success(self):
        journal_path = self.root / "journal.json"
        journal_path.write_text(json.dumps(self.journal))
        os.chmod(journal_path, 0o600)
        target = {
            "id": 7,
            "username": "mother",
            "status": "on_hold",
            "expire": 0,
            "data_limit": 900,
            "used_traffic": 200,
            "group_ids": [1],
            "hwid_limit": 2,
            "proxy_settings": {"vless": {"id": self.user_uuid}},
        }
        api = FakeEntitlementApi(target)
        plan_id = manager.build_entitlement_plan(
            api, self.journal, {"mother": self.user}, workers=1
        )[0]
        args = SimpleNamespace(
            workers=1,
            apply=True,
            plan_id=plan_id,
            journal=str(journal_path),
        )
        with patch.object(manager, "validate_live_hwid_settings"):
            manager.reconcile_entitlements(args, api, self.journal, {"mother": self.user})
        self.assertEqual(api.target["data_limit"], 950)
        self.assertEqual(api.target["status"], "active")
        saved = json.loads(journal_path.read_text())
        self.assertEqual(saved["last_entitlement_reconcile"]["updated_users"], ["mother"])

    def test_entitlement_reconcile_rolls_back_current_user_when_verification_fails(self):
        journal_path = self.root / "journal.json"
        journal_path.write_text(json.dumps(self.journal))
        os.chmod(journal_path, 0o600)
        target = {
            "id": 7,
            "username": "mother",
            "status": "on_hold",
            "expire": 0,
            "data_limit": 900,
            "used_traffic": 200,
            "group_ids": [1],
            "hwid_limit": 2,
            "note": "before",
            "proxy_settings": {"vless": {"id": self.user_uuid}},
        }
        original = dict(target)
        api = FakeEntitlementApi(target)
        plan_id = manager.build_entitlement_plan(
            api, self.journal, {"mother": self.user}, workers=1
        )[0]
        args = SimpleNamespace(workers=1, apply=True, plan_id=plan_id, journal=str(journal_path))
        checks = 0

        original_entitlement_fields = manager.entitlement_fields

        def fail_verification(*call_args, **call_kwargs):
            nonlocal checks
            checks += 1
            if checks == 2:
                return ("quota",)
            return original_entitlement_fields(*call_args, **call_kwargs)

        with patch.object(manager, "validate_live_hwid_settings"), patch.object(
            manager, "entitlement_fields", side_effect=fail_verification
        ):
            with self.assertRaisesRegex(manager.ManagerError, "verification failed"):
                manager.reconcile_entitlements(args, api, self.journal, {"mother": self.user})
        self.assertEqual(api.target["status"], original["status"])
        self.assertEqual(api.target["data_limit"], original["data_limit"])
        self.assertEqual(api.target["note"], original["note"])

    def test_recovery_updates_journal_and_gateway_map_transactionally(self):
        journal_path = self.root / "journal.json"
        journal_path.write_text(json.dumps(self.journal))
        os.chmod(journal_path, 0o600)
        api = FakeRecoveryApi()
        plan_id = manager.recovery_plan(api, self.journal, {"mother": self.user}, "mother")[0]
        args = SimpleNamespace(
            username="mother",
            apply=True,
            plan_id=plan_id,
            journal=str(journal_path),
            installed_map=str(self.map_path),
            installed_activity_map=str(self.root / "missing-activity-map.conf"),
            old_host="old.example.com",
            connect_host="127.0.0.1",
            port=2096,
            timeout=3.0,
            ca_file=None,
            user_agent="test",
        )
        with patch.object(manager, "nginx_check_and_reload"), patch.object(
            manager, "verify_recovered_gateway", return_value=True
        ):
            manager.recover_user(args, api, self.journal, {"mother": self.user})
        saved = json.loads(journal_path.read_text())
        self.assertEqual(saved["users"]["mother"]["target_user_id"], 99)
        self.assertIn("recovered_token_456", saved["users"]["mother"]["target_subscription_url"])
        self.assertIn("/sub/recovered_token_456", self.map_path.read_text())
        self.assertEqual(api.target["proxy_settings"]["vless"]["id"], self.user_uuid)

    def test_activity_log_keeps_only_successful_opaque_events(self):
        log = self.root / "activity.log"
        opaque = manager.activity_fingerprint("/sub/old_token_123")
        log.write_text(
            f"2026-08-14T10:00:00+00:00 {opaque} 200 321\n"
            f"2026-08-14T11:00:00+00:00 unknown 404 0\n"
        )
        activity = manager.load_activity(str(log))
        self.assertEqual(set(activity), {opaque})
        self.assertEqual(activity[opaque]["bytes"], 321)

    def test_source_index_reads_legacy_database_in_raw_text_mode(self):
        database = self.root / "legacy.db"
        with sqlite3.connect(database) as db:
            db.executescript(
                """
                CREATE TABLE clients (
                    id INTEGER PRIMARY KEY, email TEXT, sub_id TEXT, uuid TEXT,
                    flow TEXT, limit_ip INTEGER, total_gb INTEGER,
                    expiry_time INTEGER, enable INTEGER, group_name TEXT,
                    legacy_comment TEXT
                );
                CREATE TABLE client_traffics (
                    id INTEGER PRIMARY KEY, email TEXT, enable INTEGER,
                    up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER
                );
                CREATE TABLE client_inbounds (
                    client_id INTEGER, inbound_id INTEGER, flow_override TEXT
                );
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, enable INTEGER);
                INSERT INTO inbounds VALUES (70, 1);
                """
            )
            db.execute(
                "INSERT INTO clients VALUES (1, ?, 'old_token_123', ?, 'none', 0, 0, 0, 1, 'family', CAST(X'DB' AS TEXT))",
                ("mother", self.user_uuid),
            )
            db.execute("INSERT INTO client_traffics VALUES (1, 'mother', 1, 0, 0, 0, 0)")
            db.execute("INSERT INTO client_inbounds VALUES (1, 70, '')")
        source = manager.load_source_index(str(database))
        self.assertEqual(set(source), {"mother"})
        self.assertEqual(source["mother"].vless_uuid, self.user_uuid)

    def test_binary_journal_error_names_file_without_printing_contents(self):
        binary = self.root / "journal.json"
        binary.write_bytes(b"\xdb\x00\xffsecret-material")
        os.chmod(binary, 0o600)
        with self.assertRaises(manager.ManagerError) as raised:
            manager.load_private_json(str(binary), "Migration journal")
        message = str(raised.exception)
        self.assertIn(str(binary), message)
        self.assertIn("first-bytes=db00ff7365637265", message)
        self.assertNotIn("secret-material", message)

    def test_sqlite_mislabeled_as_journal_is_identified(self):
        binary = self.root / "journal.json"
        binary.write_bytes(b"SQLite format 3\x00binary")
        os.chmod(binary, 0o600)
        with self.assertRaisesRegex(manager.ManagerError, "SQLite database"):
            manager.load_private_json(str(binary), "Migration journal")

    def test_rebuild_map_is_atomic_and_keeps_private_mode(self):
        self.journal["users"]["mother"]["target_subscription_url"] = FakeApi.base_url + "sub/recovered_456"
        backup, activity_backup = manager.rebuild_gateway_maps(
            self.journal, str(self.map_path), None, False
        )
        self.assertIsNone(activity_backup)
        self.assertTrue(backup.exists())
        self.assertEqual(self.map_path.stat().st_mode & 0o777, 0o600)
        self.assertIn("/sub/recovered_456", self.map_path.read_text())

    def test_generated_server_can_be_upgraded_without_guessing_paths(self):
        config = self.root / "gateway.conf"
        config.write_text(
            manager.render_server(
                "old.example.com",
                2096,
                "/cert.pem",
                "/key.pem",
                str(self.map_path),
                "panel.example.com",
                8000,
                "/ca.pem",
            )
        )
        parsed = manager.parse_generated_server(str(config))
        self.assertEqual(parsed["old_host"], "old.example.com")
        self.assertEqual(parsed["listen_port"], 2096)
        self.assertEqual(parsed["target"], "panel.example.com:8000")
        self.assertEqual(parsed["map_file"], str(self.map_path))

    def test_readiness_requires_old_baseline_then_zero_traffic_delta(self):
        args = SimpleNamespace(quiet_hours=72.0, stop_test_hours=72.0, legacy_service="x-ui")
        old = datetime.now(tz=UTC) - timedelta(hours=73)
        state = {
            "schema": 1,
            "snapshots": [{"at": old.isoformat(), "users": {"mother": 250}, "total_used": 250}],
        }
        row = manager.AuditRow("mother", "mother", "PRESENT", "PRESENT", "MAPPED", "now", ())
        with patch.object(manager, "service_state", return_value="active"):
            ready = manager.readiness(args, self.journal, {"mother": self.user}, [row], state)
        self.assertTrue(ready)

    def test_readiness_blocks_when_old_traffic_grows(self):
        args = SimpleNamespace(quiet_hours=72.0, stop_test_hours=72.0, legacy_service="x-ui")
        old = datetime.now(tz=UTC) - timedelta(hours=73)
        state = {
            "schema": 1,
            "snapshots": [{"at": old.isoformat(), "users": {"mother": 100}, "total_used": 100}],
        }
        row = manager.AuditRow("mother", "mother", "PRESENT", "PRESENT", "MAPPED", "now", ())
        with patch.object(manager, "service_state", return_value="active"):
            ready = manager.readiness(args, self.journal, {"mother": self.user}, [row], state)
        self.assertFalse(ready)

    def test_readiness_restarts_window_after_source_renewal(self):
        args = SimpleNamespace(quiet_hours=72.0, stop_test_hours=72.0, legacy_service="x-ui")
        old = datetime.now(tz=UTC) - timedelta(hours=73)
        state = {
            "schema": 1,
            "snapshots": [
                {
                    "at": old.isoformat(),
                    "users": {
                        "mother": {"used": 250, "total": 500, "expiry_ms": 1_900_000_000_000, "enabled": True}
                    },
                    "total_used": 250,
                }
            ],
        }
        row = manager.AuditRow("mother", "mother", "PRESENT", "PRESENT", "MAPPED", "now", ())
        with patch.object(manager, "service_state", return_value="active"):
            ready = manager.readiness(args, self.journal, {"mother": self.user}, [row], state)
        self.assertFalse(ready)

    def test_readiness_restarts_window_after_counter_reset(self):
        args = SimpleNamespace(quiet_hours=72.0, stop_test_hours=72.0, legacy_service="x-ui")
        old = datetime.now(tz=UTC) - timedelta(hours=73)
        state = {
            "schema": 1,
            "snapshots": [{"at": old.isoformat(), "users": {"mother": 500}, "total_used": 500}],
        }
        row = manager.AuditRow("mother", "mother", "PRESENT", "PRESENT", "MAPPED", "now", ())
        with patch.object(manager, "service_state", return_value="active"):
            ready = manager.readiness(args, self.journal, {"mother": self.user}, [row], state)
        self.assertFalse(ready)


if __name__ == "__main__":
    unittest.main()
