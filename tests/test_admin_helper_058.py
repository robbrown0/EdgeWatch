from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from edgewatch import admin_helper


class _HealthResponse:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self) -> bytes:
        return b'{"status":"ok","version":"0.6.1"}'


class AdminHelper058Tests(unittest.TestCase):
    def fixture(self, root: Path) -> tuple[Path, Path, Path, Path, Path]:
        config = root / "config.toml"
        site = root / "site.toml"
        secrets = root / "secrets.toml"
        backup = root / "backups"
        transactions = root / "transactions"
        site.write_text(
            '[web]\nallowed_hosts = ["localhost", "monitor.example.test"]\n\n'
            '[[plex_servers]]\nname = "Primary"\nurl = "http://127.0.0.1:32400"\n\n'
            '[linode]\nenabled = true\nlinode_id = 123456\nfirewall_id = 654321\n',
            encoding="utf-8",
        )
        secrets.write_text(
            '[plex]\ntoken = "super-private-token"\n\n'
            '[[plex_tokens]]\nname = "Primary"\ntoken = "per-server-private-token"\n\n'
            '[ntfy]\nurl = "https://notify.example.test/topic"\ntoken = "notify-secret"\n\n'
            '[linode]\napi_token = "linode-secret"\n',
            encoding="utf-8",
        )
        os.chmod(site, 0o640)
        os.chmod(secrets, 0o600)
        config.write_text(
            f'''[app]
data_dir = "{root / "data"}"
runtime_dir = "{root / "run"}"
site_config_path = "{site}"
secrets_path = "{secrets}"

[web]
allowed_hosts = ["localhost"]
''',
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

    def test_protected_discovery_candidate_is_skipped_without_crashing(self) -> None:
        protected = Path("/protected/oauth2-proxy.cfg")
        accessible = Path("/tmp/oauth2-proxy.cfg")

        def fake_is_file(path: Path) -> bool:
            if path == protected:
                raise PermissionError(13, "Permission denied", str(path))
            return path == accessible

        with patch.object(Path, "is_file", autospec=True, side_effect=fake_is_file):
            selected = admin_helper._first_existing(None, (protected, accessible))

        self.assertEqual(selected, accessible)

    def test_protected_explicit_path_is_reported_unavailable(self) -> None:
        protected = Path("/protected/oauth2-proxy.cfg")
        with patch.object(
            Path,
            "is_file",
            autospec=True,
            side_effect=PermissionError(13, "Permission denied", str(protected)),
        ):
            selected = admin_helper._first_existing(protected, ())

        self.assertIsNone(selected)

    def test_status_reports_secret_presence_without_returning_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, site, secrets, backup, transactions = self.fixture(Path(folder))
            response, action = self.request(config, backup, transactions, {"action": "status"})
            self.assertTrue(response["ok"])
            self.assertIsNone(action)
            encoded = json.dumps(response)
            for secret in (
                "super-private-token",
                "per-server-private-token",
                "notify-secret",
                "linode-secret",
            ):
                self.assertNotIn(secret, encoded)
            self.assertEqual(response["secret_status"]["plex_token_overrides"], 1)
            details = response["secret_status"]["details"]
            self.assertEqual(details["plex_token"]["length"], len("super-private-token"))
            self.assertEqual(details["plex_token"]["suffix"], "oken")
            self.assertEqual(details["linode_api_token"]["suffix"], "cret")
            self.assertNotIn("super-private-token", json.dumps(details))
            self.assertEqual(response["site_mode"], "0o640")
            self.assertEqual(response["secrets_mode"], "0o600")
            self.assertEqual(response["site_toml"], site.read_text(encoding="utf-8"))
            self.assertEqual(
                response["linode_config"],
                {
                    "enabled": True,
                    "linode_id": 123456,
                    "firewall_id": 654321,
                    "check_interval_seconds": 300,
                    "require_inbound_drop": True,
                },
            )

    def test_validate_rejects_path_and_secret_sections(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, _, _, backup, transactions = self.fixture(Path(folder))
            for text in (
                '[app]\ndata_dir = "/tmp/escape"\n',
                '[notifications]\napi_token = "secret"\n',
                '[web]\nallowed_hosts = ["localhost"\n',
                '[[caddy_activity_sources]]\nname = "Unsafe"\nlog_path = "/etc/shadow"\n',
            ):
                with self.subTest(text=text), self.assertRaises(ValueError):
                    self.request(
                        config,
                        backup,
                        transactions,
                        {"action": "validate", "site_toml": text},
                    )

    def test_validate_accepts_supported_private_overlay_and_write_only_secret_update(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, site, _, backup, transactions = self.fixture(Path(folder))
            response, action = self.request(
                config,
                backup,
                transactions,
                {
                    "action": "validate",
                    "site_toml": site.read_text(encoding="utf-8"),
                    "secret_updates": {"plex_token": "replacement-value"},
                },
            )
            self.assertTrue(response["ok"])
            self.assertIsNone(action)
            self.assertEqual(response["validation"]["plex_servers"], 1)
            self.assertNotIn("replacement-value", json.dumps(response))

    def test_numeric_ssh_risk_exception_does_not_bypass_secret_validation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config, site, _, backup, transactions = self.fixture(Path(folder))
            response, action = self.request(config, backup, transactions, {
                "action": "validate",
                "site_toml": site.read_text() + '\n[security]\nssh_password_auth_score = 0\n',
            })
            self.assertTrue(response["ok"])
            self.assertIsNone(action)
            for overlay in ({"security": {"ssh_password_auth_score": "secret"}},
                            {"security": {"ssh_password_auth_score": True}},
                            {"security": {"ssh_password_auth_score": -1}},
                            {"security": {"ssh_password_auth_score": 101}},
                            {"security": {"ssh_password_auth_score": 0, "password": "secret"}},
                            {"notifications": {"ssh_password_auth_score": 0}}):
                with self.subTest(overlay=overlay), self.assertRaises(ValueError):
                    admin_helper._validate_overlay_keys(overlay)

    def test_unknown_secret_fields_and_duplicate_clear_requests_are_rejected(self) -> None:
        raw: dict[str, object] = {}
        with self.assertRaises(ValueError):
            admin_helper._apply_secret_updates(raw, {"root_password": "bad"}, [])
        with self.assertRaises(ValueError):
            admin_helper._apply_secret_updates(raw, {}, ["plex_token", "plex_token"])

    def test_apply_preserves_overrides_modes_and_records_only_changed_secret_names(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config, site, secrets, backup, transactions = self.fixture(root)
            original_chown = os.chown
            with patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None):
                response, action = self.request(
                    config,
                    backup,
                    transactions,
                    {
                        "action": "apply",
                        "site_toml": site.read_text(encoding="utf-8").replace(
                            "monitor.example.test", "new.monitor.example.test"
                        ),
                        "secret_updates": {"plex_token": "new-private-value"},
                        "clear_secrets": ["ntfy_token"],
                        "origin_host": "localhost",
                        "actor": "admin@example.com",
                    },
                )
            self.assertTrue(response["ok"])
            self.assertIsNotNone(action)
            secret_text = secrets.read_text(encoding="utf-8")
            self.assertIn('token = "new-private-value"', secret_text)
            self.assertIn('token = "per-server-private-token"', secret_text)
            self.assertNotIn("notify-secret", secret_text)
            self.assertEqual(stat.S_IMODE(site.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(secrets.stat().st_mode), 0o600)
            transaction = json.loads(
                (transactions / f"{response['transaction_id']}.json").read_text(encoding="utf-8")
            )
            self.assertEqual(transaction["actor"], "admin@example.com")
            self.assertEqual(transaction["secret_fields_changed"], ["ntfy_token", "plex_token"])
            self.assertNotIn("new-private-value", json.dumps(transaction))
            self.assertNotIn("notify-secret", json.dumps(transaction))
            self.assertIs(os.chown, original_chown)

    def test_failed_second_write_restores_first_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config, site, secrets, backup, transactions = self.fixture(root)
            original_site = site.read_text(encoding="utf-8")
            original_secrets = secrets.read_text(encoding="utf-8")
            real_write = admin_helper._atomic_write
            calls = 0

            def failing_write(path: Path, text: str, mode: int, uid: int, gid: int) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("simulated second write failure")
                with patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None):
                    real_write(path, text, mode, uid, gid)

            with (
                patch("edgewatch.admin_helper._atomic_write", side_effect=failing_write),
                patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None),
                self.assertRaisesRegex(OSError, "second write failure"),
            ):
                self.request(
                    config,
                    backup,
                    transactions,
                    {
                        "action": "apply",
                        "site_toml": original_site + '\n[identity]\napplication_name = "Changed"\n',
                        "secret_updates": {"plex_token": "changed"},
                        "origin_host": "localhost",
                    },
                )
            self.assertEqual(site.read_text(encoding="utf-8"), original_site)
            self.assertEqual(secrets.read_text(encoding="utf-8"), original_secrets)

    def test_admin_backups_and_transactions_are_strictly_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config, site, _, backup, transactions = self.fixture(root)
            backup.mkdir()
            transactions.mkdir()
            for index in range(6):
                old_backup = backup / f"old-{index}.bak"
                old_backup.write_text("old", encoding="utf-8")
                old_transaction = transactions / f"old-{index}.json"
                old_transaction.write_text("{}", encoding="utf-8")
                os.utime(old_backup, (index + 1, index + 1))
                os.utime(old_transaction, (index + 1, index + 1))
            with (
                patch.object(admin_helper, "MAX_BACKUP_FILES", 3),
                patch.object(admin_helper, "MAX_TRANSACTION_RECORDS", 3),
                patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None),
            ):
                response, _ = self.request(
                    config,
                    backup,
                    transactions,
                    {
                        "action": "apply",
                        "site_toml": site.read_text(encoding="utf-8"),
                        "origin_host": "localhost",
                    },
                )
            self.assertLessEqual(len(list(backup.glob("*.bak"))), 3)
            self.assertLessEqual(len(list(transactions.glob("*.json"))), 3)
            self.assertTrue((transactions / f"{response['transaction_id']}.json").is_file())

    def test_post_apply_validation_success_and_failure_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            _, site, secrets, backup, transactions = self.fixture(root)
            transaction = transactions / ("a" * 32 + ".json")
            records = [
                admin_helper._file_snapshot(site, backup, "a" * 32),
                admin_helper._file_snapshot(secrets, backup, "a" * 32),
            ]
            transaction.parent.mkdir(parents=True, exist_ok=True)
            transaction.write_text(
                json.dumps({"transaction_id": "a" * 32, "state": "pending"}),
                encoding="utf-8",
            )
            site.write_text("changed", encoding="utf-8")
            secrets.write_text("changed", encoding="utf-8")
            successful = Mock(returncode=0, stderr="", stdout="")
            with (
                patch("edgewatch.admin_helper.subprocess.run", return_value=successful),
                patch("edgewatch.admin_helper.urlopen", return_value=_HealthResponse()),
                patch("edgewatch.admin_helper.time.sleep", return_value=None),
                patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None),
            ):
                admin_helper._restart_and_validate(transaction, records)
            self.assertEqual(json.loads(transaction.read_text())["state"], "applied")

            # Create a fresh rollback record from known-good files and force restart failure.
            site.write_text("known-site", encoding="utf-8")
            secrets.write_text("known-secrets", encoding="utf-8")
            rollback_records = [
                admin_helper._file_snapshot(site, backup, "b" * 32),
                admin_helper._file_snapshot(secrets, backup, "b" * 32),
            ]
            site.write_text("broken-site", encoding="utf-8")
            secrets.write_text("broken-secrets", encoding="utf-8")
            transaction.write_text(
                json.dumps({"transaction_id": "a" * 32, "state": "pending"}),
                encoding="utf-8",
            )
            failed = Mock(returncode=1, stderr="simulated restart failure", stdout="")
            with (
                patch("edgewatch.admin_helper.subprocess.run", return_value=failed),
                patch("edgewatch.admin_helper.time.sleep", return_value=None),
                patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None),
            ):
                admin_helper._restart_and_validate(transaction, rollback_records)
            self.assertEqual(site.read_text(encoding="utf-8"), "known-site")
            self.assertEqual(secrets.read_text(encoding="utf-8"), "known-secrets")
            self.assertEqual(json.loads(transaction.read_text())["state"], "rolled_back")


if __name__ == "__main__":
    unittest.main()
