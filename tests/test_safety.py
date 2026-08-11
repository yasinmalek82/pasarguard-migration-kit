import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4


BIN = Path(__file__).parents[1] / "bin"
sys.path.insert(0, str(BIN))

bulk_spec = importlib.util.spec_from_file_location("bulk_safety", BIN / "pasarguard_bulk_migrate.py")
bulk = importlib.util.module_from_spec(bulk_spec)
assert bulk_spec.loader is not None
sys.modules[bulk_spec.name] = bulk
bulk_spec.loader.exec_module(bulk)

preflight_spec = importlib.util.spec_from_file_location("preflight_safety", BIN / "pasarguard_preflight.py")
preflight = importlib.util.module_from_spec(preflight_spec)
assert preflight_spec.loader is not None
sys.modules[preflight_spec.name] = preflight
preflight_spec.loader.exec_module(preflight)


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        self.source = root / "source.db"
        self.backup = root / "backup.db"
        self.report = root / "preflight.json"
        with sqlite3.connect(self.source) as db:
            db.execute("CREATE TABLE marker (value TEXT)")
            db.execute("INSERT INTO marker VALUES ('safe')")
        self.backup_info = preflight.create_backup(str(self.source), str(self.backup))
        self.user = bulk.SourceUser(
            client_id=1,
            username="safe_user",
            sub_id="old-sub-token",
            vless_uuid=str(uuid4()),
            source_group="standard",
            source_status="active",
            enabled=True,
            total=1000,
            used=100,
            remaining=900,
            expiry_ms=0,
            limit_ip=2,
            active_inbounds=(1,),
            inactive_inbounds=(),
            flows=("none",),
            external_subscription_url=None,
        )

    def tearDown(self):
        self.tempdir.cleanup()

    def write_report(self, **overrides):
        value = {
            "schema": 1,
            "created_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
            "panel": "https://panel.example/",
            "source_db": str(self.source.resolve()),
            "source_identity_fingerprint": bulk.source_identity_fingerprint([self.user]),
            "allowed_target_authoritative": [],
            "ip_limit_policy": "device",
            "device_limit_users": {"safe_user": 2},
            "backup": self.backup_info,
            "blockers": [],
            "ready": True,
        }
        value.update(overrides)
        self.report.write_text(json.dumps(value))
        os.chmod(self.report, 0o600)

    def verify(self):
        return bulk.verify_preflight_report(
            str(self.report),
            str(self.source),
            "https://panel.example/",
            [self.user],
            set(),
            "device",
            24,
        )

    def test_verified_backup_and_ready_report_are_accepted(self):
        self.write_report()
        self.assertTrue(self.verify()["ready"])
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)

    def test_expired_report_is_rejected(self):
        stale = (datetime.now(tz=UTC) - timedelta(days=2)).isoformat(timespec="seconds")
        self.write_report(created_at=stale)
        with self.assertRaisesRegex(bulk.BulkError, "expired"):
            self.verify()

    def test_policy_mismatch_is_rejected(self):
        self.write_report(ip_limit_policy="ignore")
        with self.assertRaisesRegex(bulk.BulkError, "ip-limit-policy"):
            self.verify()

    def test_world_readable_report_is_rejected(self):
        self.write_report()
        os.chmod(self.report, 0o644)
        with self.assertRaisesRegex(bulk.BulkError, "permissions"):
            self.verify()

    def test_changed_source_identity_is_rejected(self):
        self.write_report(source_identity_fingerprint="different")
        with self.assertRaisesRegex(bulk.BulkError, "identities changed"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
