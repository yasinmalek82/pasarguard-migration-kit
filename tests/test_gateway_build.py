import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "bin" / "pasarguard_gateway_build.py"
SPEC = importlib.util.spec_from_file_location("gateway_build", SCRIPT)
gateway = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = gateway
SPEC.loader.exec_module(gateway)

VERIFY_SCRIPT = Path(__file__).parents[1] / "bin" / "pasarguard_gateway_verify.py"
VERIFY_SPEC = importlib.util.spec_from_file_location("gateway_verify", VERIFY_SCRIPT)
verifier = importlib.util.module_from_spec(VERIFY_SPEC)
assert VERIFY_SPEC.loader is not None
sys.modules[VERIFY_SPEC.name] = verifier
VERIFY_SPEC.loader.exec_module(verifier)


class GatewayBuildTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.journal = self.root / "journal.json"
        self.value = {
            "complete": True,
            "final_sync_complete": True,
            "final_sync_at": datetime.now(tz=UTC).isoformat(timespec="seconds"),
            "final_sync_source_fingerprint": "source-fingerprint",
            "source_total": 2,
            "panel": "https://panel.example.com:8000/",
            "users": {
                "user_a": {
                    "source_sub_id": "old_token_123",
                    "target_subscription_url": "https://panel.example.com:8000/sub/new_token_123",
                },
                "user_b": {
                    "source_sub_id": "old_token_456",
                    "target_subscription_url": "https://panel.example.com:8000/sub/new_token_456",
                },
            },
        }
        self.journal.write_text(json.dumps(self.value))
        os.chmod(self.journal, 0o600)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_extracts_exact_private_mappings(self):
        journal = gateway.load_complete_journal(str(self.journal))
        host, port, mappings = gateway.extract_mappings(journal)
        self.assertEqual((host, port), ("panel.example.com", 8000))
        self.assertEqual(len(mappings), 2)
        rendered = gateway.render_map(mappings)
        self.assertIn('"/sub/old_token_123" "/sub/new_token_123";', rendered)

    def test_accepts_dotted_pasarguard_target_tokens(self):
        self.value["users"]["user_a"]["target_subscription_url"] = (
            "https://panel.example.com:8000/sub/part_one.part_two"
        )
        self.journal.write_text(json.dumps(self.value))
        _host, _port, mappings = gateway.extract_mappings(gateway.load_complete_journal(str(self.journal)))
        self.assertEqual(mappings[0][2], "/sub/part_one.part_two")

    def test_target_subscription_query_is_rejected(self):
        self.value["users"]["user_a"]["target_subscription_url"] += "?secret=unexpected"
        self.journal.write_text(json.dumps(self.value))
        with self.assertRaisesRegex(gateway.GatewayError, "query or fragment"):
            gateway.extract_mappings(gateway.load_complete_journal(str(self.journal)))

    def test_rendered_server_has_tls_verification_and_no_access_log(self):
        rendered = gateway.render_server(
            "old.example.com",
            2096,
            "/cert.pem",
            "/key.pem",
            "/map.conf",
            "panel.example.com",
            8000,
            "/ca.pem",
        )
        self.assertIn("proxy_ssl_verify on;", rendered)
        self.assertIn("proxy_ssl_verify_depth 3;", rendered)
        self.assertIn("access_log off;", rendered)
        self.assertIn("limit_except GET HEAD", rendered)
        self.assertIn("proxy_pass https://pasarguard_subscription_backend$pg_subscription_path$is_args$args;", rendered)
        self.assertNotIn("proxy_set_header User-Agent", rendered)

    def test_opt_in_activity_log_excludes_ip_uri_and_user_agent(self):
        rendered = gateway.render_server(
            "old.example.com",
            2096,
            "/cert.pem",
            "/key.pem",
            "/map.conf",
            "panel.example.com",
            8000,
            "/ca.pem",
            "/var/log/nginx/pg-activity.log",
            "/activity-map.conf",
        )
        self.assertIn("pasarguard_gateway_activity", rendered)
        self.assertIn("$time_iso8601 $pg_subscription_user $status $body_bytes_sent", rendered)
        self.assertNotIn("$remote_addr", rendered)
        self.assertNotIn("$request_uri", rendered)
        self.assertNotIn("$http_user_agent", rendered)
        activity_map = gateway.render_activity_map(gateway.extract_mappings(self.value)[2])
        self.assertIn(gateway.activity_fingerprint("/sub/old_token_123"), activity_map)
        self.assertNotIn("user_a", activity_map)

    def test_private_writer_uses_mode_0600(self):
        output = self.root / "private.conf"
        gateway.write_private(output, "secret\n")
        self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)

    def test_incomplete_journal_is_rejected(self):
        self.value["final_sync_complete"] = False
        self.journal.write_text(json.dumps(self.value))
        with self.assertRaisesRegex(gateway.GatewayError, "final-sync"):
            gateway.load_complete_journal(str(self.journal))

    def test_world_readable_journal_is_rejected(self):
        os.chmod(self.journal, 0o644)
        with self.assertRaisesRegex(gateway.GatewayError, "permissions"):
            gateway.load_complete_journal(str(self.journal))

    def test_stale_final_sync_is_rejected(self):
        self.value["final_sync_at"] = (datetime.now(tz=UTC) - timedelta(hours=2)).isoformat(timespec="seconds")
        with self.assertRaisesRegex(gateway.GatewayError, "stale"):
            gateway.validate_final_sync_freshness(self.value, 60)

    def test_fresh_final_sync_is_accepted(self):
        gateway.validate_final_sync_freshness(self.value, 60)

    def test_matching_error_pages_are_not_verified(self):
        self.assertFalse(verifier.responses_match(403, b"forbidden", 403, b"forbidden"))
        self.assertFalse(verifier.responses_match(200, b"", 200, b""))
        self.assertTrue(verifier.responses_match(200, b"subscription", 200, b"subscription"))

    def test_hwid_header_rejects_injection(self):
        with self.assertRaises(verifier.VerifyError):
            verifier.safe_hwid("device\r\nX-Evil: yes")

    def test_duplicate_old_token_is_rejected(self):
        self.value["users"]["user_b"]["source_sub_id"] = "old_token_123"
        self.journal.write_text(json.dumps(self.value))
        with self.assertRaisesRegex(gateway.GatewayError, "Duplicate old"):
            gateway.extract_mappings(gateway.load_complete_journal(str(self.journal)))

    def test_stale_external_entry_is_excluded_from_gateway(self):
        self.value["users"]["stale_external"] = {
            "source_sub_id": "stale_old_token",
            "target_subscription_url": None,
            "skip_gateway": True,
        }
        self.value["source_total"] = 3
        self.journal.write_text(json.dumps(self.value))
        journal = gateway.load_complete_journal(str(self.journal))
        _host, _port, mappings = gateway.extract_mappings(journal)
        self.assertEqual(len(mappings), 2)
        self.assertEqual(len(verifier.load_entries(str(self.journal))), 2)


if __name__ == "__main__":
    unittest.main()
