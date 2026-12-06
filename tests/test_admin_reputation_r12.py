from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from edgewatch import admin_helper


class AdminReputationR12Tests(unittest.TestCase):
    def fixture(self, root: Path, *, include_keys: bool = True) -> tuple[Path, Path, Path, Path, Path]:
        config = root / "config.toml"
        site = root / "site.toml"
        secrets = root / "secrets.toml"
        backup = root / "backups"
        transactions = root / "transactions"
        site.write_text(
            """
[web]
allowed_hosts = ["localhost"]

[reputation]
enabled = false
cache_seconds = 86400
error_cache_seconds = 900
lookup_timeout_seconds = 5
worker_interval_seconds = 1
queue_limit = 1000

[reputation.abuseipdb]
enabled = true
daily_query_limit = 900
max_age_days = 90

[reputation.greynoise]
enabled = true
daily_query_limit = 250

[reputation.spamhaus]
enabled = false
daily_query_limit = 1000
dataset = "ZEN"

[reputation.virustotal]
enabled = false
daily_query_limit = 250
""",
            encoding="utf-8",
        )
        reputation_secrets = """
[reputation]
abuseipdb_api_key = "abuse-secret"
greynoise_api_key = "grey-secret"
spamhaus_dqs_key = "spamhaus-secret"
virustotal_api_key = "virus-secret"
""" if include_keys else "[reputation]\n"
        secrets.write_text(
            "[plex]\ntoken = \"plex-secret\"\n\n" + reputation_secrets,
            encoding="utf-8",
        )
        os.chmod(site, 0o640)
        os.chmod(secrets, 0o600)
        config.write_text(
            f"""
[app]
data_dir = "{root / 'data'}"
runtime_dir = "{root / 'run'}"
site_config_path = "{site}"
secrets_path = "{secrets}"

[web]
allowed_hosts = ["localhost"]
""",
            encoding="utf-8",
        )
        return config, site, secrets, backup, transactions

    def request(self, config: Path, backup: Path, transactions: Path, payload: dict[str, object]):
        return admin_helper.handle_request(
            payload,
            config_path=config,
            backup_dir=backup,
            transaction_dir=transactions,
        )

    def test_admin_status_reports_reputation_without_exposing_keys(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, _, _, backup, transactions = self.fixture(Path(folder))
            response, follow_up = self.request(
                config,
                backup,
                transactions,
                {"action": "status"},
            )

            self.assertIsNone(follow_up)
            self.assertFalse(response["reputation_config"]["enabled"])
            self.assertEqual(response["reputation_config"]["mode"], "observe_only")
            self.assertFalse(response["reputation_config"]["enforcement_enabled"])
            self.assertFalse(response["reputation_config"]["main_dashboard_enabled"])
            self.assertTrue(response["reputation_config"]["providers"]["abuseipdb"]["configured"])
            self.assertIn("storage", response["reputation_status"])
            runtime = response["reputation_status"]
            self.assertNotIn("storage_error", runtime)
            database = Path(runtime["storage"]["database_path"])
            self.assertFalse(database.exists())
            self.assertEqual(runtime["provider_status"]["abuseipdb"]["queries_today"], 0)
            encoded = json.dumps(response)
            for secret in (
                "abuse-secret",
                "grey-secret",
                "spamhaus-secret",
                "virus-secret",
            ):
                self.assertNotIn(secret, encoded)
            self.assertTrue(response["secret_status"]["abuseipdb_api_key"])
            self.assertEqual(
                response["secret_status"]["details"]["abuseipdb_api_key"]["suffix"],
                "cret",
            )

    def test_validate_requires_credentials_for_enabled_keyed_provider(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, site, _, backup, transactions = self.fixture(
                Path(folder),
                include_keys=False,
            )
            with self.assertRaisesRegex(ValueError, "abuseipdb"):
                self.request(
                    config,
                    backup,
                    transactions,
                    {
                        "action": "validate",
                        "site_toml": site.read_text(encoding="utf-8"),
                    },
                )

    def test_validate_accepts_provider_configuration_and_write_only_key_update(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, site, _, backup, transactions = self.fixture(
                Path(folder),
                include_keys=False,
            )
            response, follow_up = self.request(
                config,
                backup,
                transactions,
                {
                    "action": "validate",
                    "site_toml": site.read_text(encoding="utf-8"),
                    "secret_updates": {
                        "abuseipdb_api_key": "replacement-abuse-key",
                    },
                },
            )

            self.assertIsNone(follow_up)
            self.assertTrue(response["ok"])
            self.assertEqual(response["reputation"]["ready_providers"], ["abuseipdb", "greynoise"])
            self.assertNotIn("replacement-abuse-key", json.dumps(response))

    def test_reputation_query_is_admin_helper_backed_and_observe_only(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, _, _, backup, transactions = self.fixture(Path(folder))
            engine = Mock()
            engine.query_ip.return_value = {
                "ip": "8.8.8.8",
                "score": 91,
                "verdict": "good",
                "requested_providers": ["abuseipdb"],
                "observe_only": True,
                "enforcement_enabled": False,
            }
            with patch("edgewatch.admin_helper.ReputationEngine", return_value=engine):
                response, follow_up = self.request(
                    config,
                    backup,
                    transactions,
                    {
                        "action": "reputation-query",
                        "ip": "8.8.8.8",
                        "force": True,
                        "providers": ["abuseipdb"],
                        "actor": "admin@example.com",
                    },
                )

            self.assertIsNone(follow_up)
            self.assertEqual(response["result"]["score"], 91)
            self.assertTrue(response["result"]["observe_only"])
            self.assertFalse(response["result"]["enforcement_enabled"])
            engine.query_ip.assert_called_once_with(
                "8.8.8.8",
                force=True,
                providers=["abuseipdb"],
            )

    def test_unknown_reputation_provider_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, _, _, backup, transactions = self.fixture(Path(folder))
            with self.assertRaisesRegex(ValueError, "Unsupported reputation provider"):
                self.request(
                    config,
                    backup,
                    transactions,
                    {
                        "action": "reputation-query",
                        "ip": "8.8.8.8",
                        "providers": ["made-up-provider"],
                    },
                )


if __name__ == "__main__":
    unittest.main()
