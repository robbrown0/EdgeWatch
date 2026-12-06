from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from edgewatch import admin_helper


class AdminPortalR12Tests(unittest.TestCase):
    def fixture(self, root: Path) -> dict[str, Path]:
        config = root / "config.toml"
        site = root / "site.toml"
        secrets = root / "secrets.toml"
        caddy = root / "Caddyfile"
        oauth = root / "oauth2-proxy.cfg"
        caddy_bin = root / "caddy"
        oauth_bin = root / "oauth2-proxy"
        backup = root / "backups"
        transactions = root / "transactions"
        data = root / "data"
        runtime = root / "run"

        site.write_text(
            '''[web]
allowed_hosts = [
  "localhost",
  "monitor.example.com",
]

[monitoring]
expected_public_hostnames = [
  "monitor.example.com",
  "plex.example.com",
]

[notifications]
enabled = true
provider = "ntfy"
minimum_severity = "high"
cooldown_seconds = 900
recovery_notifications = true
dashboard_url = "https://monitor.example.com"

[[url_checks]]
name = "EdgeWatch public"
url = "https://monitor.example.com"
timeout_seconds = 4
tls_verify = true
expected_status_min = 200
expected_status_max = 499
certificate_warn_days = 21

[[url_checks]]
name = "Plex public"
url = "https://plex.example.com/identity"
timeout_seconds = 4
tls_verify = true
expected_status_min = 200
expected_status_max = 499
certificate_warn_days = 21
''',
            encoding="utf-8",
        )
        secrets.write_text(
            '[plex]\ntoken = "plex-secret-value"\n\n'
            '[ntfy]\nurl = "https://ntfy.example.com/edgewatch"\ntoken = "ntfy-secret-value"\n\n'
            '[linode]\napi_token = "linode-secret-value"\n',
            encoding="utf-8",
        )
        config.write_text(
            f'''[app]
data_dir = "{data}"
runtime_dir = "{runtime}"
site_config_path = "{site}"
secrets_path = "{secrets}"

[web]
allowed_hosts = ["localhost"]
''',
            encoding="utf-8",
        )
        caddy.write_text(
            "monitor.example.com {\n    reverse_proxy 127.0.0.1:8765\n}\n",
            encoding="utf-8",
        )
        oauth.write_text(
            'provider = "entra-id"\n'
            'provider_display_name = "Microsoft Entra ID"\n'
            'oidc_issuer_url = "https://login.microsoftonline.com/tenant-id/v2.0"\n'
            'client_id = "client-id"\n'
            'client_secret_file = "/etc/oauth2-proxy/client-secret"\n'
            'redirect_url = "https://monitor.example.com/oauth2/callback"\n'
            'whitelist_domains = ["monitor.example.com", "login.microsoftonline.com"]\n'
            'scope = "openid profile email offline_access"\n'
            'cookie_refresh = "45m"\n'
            'cookie_expire = "8h"\n',
            encoding="utf-8",
        )
        for binary in (caddy_bin, oauth_bin):
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(binary, 0o755)
        os.chmod(site, 0o640)
        os.chmod(secrets, 0o600)
        os.chmod(caddy, 0o640)
        os.chmod(oauth, 0o640)
        return {
            "config": config,
            "site": site,
            "secrets": secrets,
            "caddy": caddy,
            "oauth": oauth,
            "caddy_bin": caddy_bin,
            "oauth_bin": oauth_bin,
            "backup": backup,
            "transactions": transactions,
        }

    def request(self, paths: dict[str, Path], payload: dict[str, object]):
        return admin_helper.handle_request(
            payload,
            config_path=paths["config"],
            backup_dir=paths["backup"],
            transaction_dir=paths["transactions"],
            caddy_config_path=paths["caddy"],
            oauth_config_path=paths["oauth"],
            caddy_binary=paths["caddy_bin"],
            oauth_binary=paths["oauth_bin"],
        )

    @staticmethod
    def addresses(hostname: str) -> list[str]:
        if hostname in {"monitor.example.com", "edgewatch.example.com"}:
            return ["203.0.113.10"]
        return []

    def test_status_masks_secrets_and_reports_full_administration_state(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch(
            "edgewatch.admin_helper._resolve_addresses", side_effect=self.addresses
        ):
            paths = self.fixture(Path(folder))
            response, action = self.request(paths, {"action": "status"})
            self.assertIsNone(action)
            encoded = json.dumps(response)
            for secret in ("plex-secret-value", "ntfy-secret-value", "linode-secret-value"):
                self.assertNotIn(secret, encoded)
            self.assertTrue(response["notification_config"]["enabled"])
            self.assertEqual(response["notification_config"]["provider"], "ntfy")
            landing = response["landing_page"]
            self.assertEqual(landing["hostname"], "monitor.example.com")
            self.assertEqual(landing["entra_tenant_id"], "tenant-id")
            self.assertEqual(landing["oauth_client_id"], "client-id")
            self.assertTrue(landing["oauth_client_credential_configured"])
            self.assertTrue(landing["refresh_ready"])

    def test_reveal_returns_only_the_explicitly_requested_secret_for_30_seconds(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = self.fixture(Path(folder))
            response, action = self.request(
                paths,
                {
                    "action": "secret-reveal",
                    "name": "ntfy_token",
                    "actor": "admin@example.com",
                },
            )
            self.assertIsNone(action)
            self.assertEqual(response["value"], "ntfy-secret-value")
            self.assertEqual(response["expires_in_seconds"], 30)
            self.assertNotIn("plex-secret-value", json.dumps(response))
            with self.assertRaisesRegex(ValueError, "Unsupported secret field"):
                self.request(paths, {"action": "secret-reveal", "name": "client_secret"})

    def test_notifications_require_a_destination_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch(
            "edgewatch.admin_helper._resolve_addresses", side_effect=self.addresses
        ):
            paths = self.fixture(Path(folder))
            site_text = paths["site"].read_text(encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "ntfy destination is required"):
                self.request(
                    paths,
                    {
                        "action": "validate",
                        "site_toml": site_text,
                        "clear_secrets": ["ntfy_url"],
                    },
                )
            disabled = site_text.replace("enabled = true", "enabled = false", 1)
            response, _ = self.request(
                paths,
                {
                    "action": "validate",
                    "site_toml": disabled,
                    "clear_secrets": ["ntfy_url"],
                },
            )
            self.assertFalse(response["notification"]["enabled"])
            self.assertTrue(response["notification"]["ready"])

    def test_notification_test_uses_saved_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = self.fixture(Path(folder))
            with patch(
                "edgewatch.admin_helper.NotificationManager.test",
                return_value=(True, "HTTP 200"),
            ) as test:
                response, action = self.request(
                    paths,
                    {"action": "notification-test", "actor": "admin@example.com"},
                )
            self.assertIsNone(action)
            self.assertTrue(response["ok"])
            self.assertEqual(response["detail"], "HTTP 200")
            test.assert_called_once_with()

    def test_landing_change_requires_entra_confirmation_and_matching_dns(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = self.fixture(Path(folder))
            site_text = paths["site"].read_text(encoding="utf-8")
            with (
                patch("edgewatch.admin_helper._resolve_addresses", side_effect=self.addresses),
                self.assertRaisesRegex(ValueError, "Microsoft Entra app registration"),
            ):
                self.request(
                    paths,
                    {
                        "action": "validate",
                        "site_toml": site_text,
                        "landing_page": {
                            "hostname": "edgewatch.example.com",
                            "entra_redirect_confirmed": False,
                        },
                    },
                )
            with (
                patch(
                    "edgewatch.admin_helper._resolve_addresses",
                    side_effect=lambda hostname: (
                        ["203.0.113.10"]
                        if hostname == "monitor.example.com"
                        else ["203.0.113.99"]
                    ),
                ),
                self.assertRaisesRegex(ValueError, "current EdgeWatch VPS"),
            ):
                self.request(
                    paths,
                    {
                        "action": "validate",
                        "site_toml": site_text,
                        "landing_page": {
                            "hostname": "edgewatch.example.com",
                            "entra_redirect_confirmed": True,
                        },
                    },
                )
            with (
                patch(
                    "edgewatch.admin_helper._resolve_addresses",
                    side_effect=lambda hostname: (
                        []
                        if hostname == "monitor.example.com"
                        else ["203.0.113.10"]
                    ),
                ),
                self.assertRaisesRegex(ValueError, "current EdgeWatch hostname"),
            ):
                self.request(
                    paths,
                    {
                        "action": "validate",
                        "site_toml": site_text,
                        "landing_page": {
                            "hostname": "edgewatch.example.com",
                            "entra_redirect_confirmed": True,
                        },
                    },
                )

    def test_landing_validate_builds_and_checks_temporary_backend_configs(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch(
            "edgewatch.admin_helper._resolve_addresses", side_effect=self.addresses
        ):
            paths = self.fixture(Path(folder))
            with patch("edgewatch.admin_helper._validate_external_candidate") as validate:
                response, action = self.request(
                    paths,
                    {
                        "action": "validate",
                        "site_toml": paths["site"].read_text(encoding="utf-8"),
                        "landing_page": {
                            "hostname": "edgewatch.example.com",
                            "entra_redirect_confirmed": True,
                        },
                    },
                )
            self.assertIsNone(action)
            self.assertEqual(validate.call_count, 2)
            self.assertEqual(
                validate.call_args_list[0].kwargs["working_directory"],
                paths["caddy"].parent,
            )
            self.assertEqual(
                validate.call_args_list[1].kwargs["working_directory"],
                paths["oauth"].parent,
            )
            self.assertTrue(response["landing_page"]["caddy_valid"])
            self.assertTrue(response["landing_page"]["oauth_valid"])
            normalized = response["normalized_site_toml"]
            parsed = tomllib.loads(normalized)
            self.assertIn("edgewatch.example.com", parsed["web"]["allowed_hosts"])
            self.assertIn("monitor.example.com", parsed["web"]["allowed_hosts"])
            self.assertEqual(
                parsed["monitoring"]["expected_public_hostnames"][0],
                "edgewatch.example.com",
            )
            urls = {item["name"]: item["url"] for item in parsed["url_checks"]}
            self.assertEqual(urls["EdgeWatch public"], "https://edgewatch.example.com")
            self.assertEqual(urls["Plex public"], "https://plex.example.com/identity")

    def test_landing_apply_updates_caddy_oauth_and_site_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch(
            "edgewatch.admin_helper._resolve_addresses", side_effect=self.addresses
        ):
            paths = self.fixture(Path(folder))
            with (
                patch("edgewatch.admin_helper._validate_external_candidate"),
                patch("edgewatch.admin_helper.os.chown", side_effect=lambda *args, **kwargs: None),
            ):
                response, action = self.request(
                    paths,
                    {
                        "action": "apply",
                        "site_toml": paths["site"].read_text(encoding="utf-8"),
                        "landing_page": {
                            "hostname": "edgewatch.example.com",
                            "entra_redirect_confirmed": True,
                        },
                        "origin_host": "monitor.example.com",
                        "actor": "admin@example.com",
                    },
                )
            self.assertIsNotNone(action)
            caddy_text = paths["caddy"].read_text(encoding="utf-8")
            self.assertIn("monitor.example.com, edgewatch.example.com", caddy_text)
            oauth_text = paths["oauth"].read_text(encoding="utf-8")
            self.assertIn(
                'redirect_url = "https://edgewatch.example.com/oauth2/callback"',
                oauth_text,
            )
            self.assertIn("offline_access", oauth_text)
            self.assertIn('cookie_refresh = "45m"', oauth_text)
            self.assertIn("monitor.example.com", oauth_text)
            self.assertIn("edgewatch.example.com", oauth_text)
            parsed_site = tomllib.loads(paths["site"].read_text(encoding="utf-8"))
            self.assertEqual(
                parsed_site["notifications"]["dashboard_url"],
                "https://edgewatch.example.com",
            )
            urls = {
                item["name"]: item["url"]
                for item in parsed_site["url_checks"]
            }
            self.assertEqual(urls["EdgeWatch public"], "https://edgewatch.example.com")
            self.assertEqual(urls["Plex public"], "https://plex.example.com/identity")
            transaction = json.loads(
                (paths["transactions"] / f"{response['transaction_id']}.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(transaction["landing_page_changed"])
            self.assertEqual(transaction["public_url"], "https://edgewatch.example.com")

    def test_landing_normalizer_handles_multiline_arrays_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = self.fixture(Path(folder))
            config = admin_helper.load_config(paths["config"])
            original = paths["site"].read_text(encoding="utf-8")
            first = admin_helper._normalize_site_for_landing(
                config,
                original,
                "monitor.example.com",
                "edgewatch.example.com",
            )
            second = admin_helper._normalize_site_for_landing(
                config,
                first,
                "monitor.example.com",
                "edgewatch.example.com",
            )
            self.assertEqual(second, first)
            parsed = tomllib.loads(first)
            self.assertEqual(
                parsed["monitoring"]["expected_public_hostnames"],
                ["edgewatch.example.com", "monitor.example.com", "plex.example.com"],
            )
            self.assertEqual(
                parsed["web"]["allowed_hosts"],
                ["localhost", "monitor.example.com", "edgewatch.example.com"],
            )
            urls = {item["name"]: item["url"] for item in parsed["url_checks"]}
            self.assertEqual(urls["EdgeWatch public"], "https://edgewatch.example.com")
            self.assertEqual(urls["Plex public"], "https://plex.example.com/identity")

    def test_caddy_alias_parser_ignores_comments_and_is_idempotent(self) -> None:
        text = "# monitor.example.com { comment only }\nmonitor.example.com {\n}\n"
        updated, added = admin_helper._caddy_add_hostname_alias(
            text, "monitor.example.com", "edgewatch.example.com"
        )
        self.assertEqual(added, 1)
        self.assertIn("monitor.example.com, edgewatch.example.com {", updated)
        again, added_again = admin_helper._caddy_add_hostname_alias(
            updated, "monitor.example.com", "edgewatch.example.com"
        )
        self.assertEqual(added_again, 0)
        self.assertEqual(again, updated)

    def test_service_plan_exposes_new_caddy_host_before_switching_oauth_redirect(self) -> None:
        calls: list[tuple[list[str], str]] = []
        with patch(
            "edgewatch.admin_helper._systemctl_action",
            side_effect=lambda arguments, label, timeout=45: calls.append(
                (arguments, label)
            ),
        ):
            admin_helper._apply_service_plan(
                {"caddy_changed": True, "oauth_changed": True}
            )
        self.assertEqual(calls[0][0], ["reload", "caddy.service"])
        self.assertEqual(calls[1][0], ["restart", "oauth2-proxy.service"])


if __name__ == "__main__":
    unittest.main()
