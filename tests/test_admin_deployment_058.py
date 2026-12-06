from __future__ import annotations

import importlib.util
import json
import os
import socket
import stat
import tempfile
import threading
import unittest
from pathlib import Path


class AdminDeployment058Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]

    def load_script(self, name: str, filename: str):
        path = self.root / f"scripts/{filename}"
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def load_role_script(self):
        return self.load_script("configure_oauth_roles_058", "configure-oauth-roles.py")

    def test_oauth_example_maps_entra_roles_to_forwarded_groups(self) -> None:
        config = (self.root / "deploy/oauth2-proxy.cfg.example").read_text(encoding="utf-8")
        self.assertIn('provider = "entra-id"', config)
        self.assertIn('oidc_groups_claim = "roles"', config)
        self.assertIn("set_xauthrequest = true", config)
        self.assertIn("offline_access", config)
        self.assertIn('cookie_refresh = "45m"', config)

    def test_caddy_removes_client_role_headers_before_copying_proxy_results(self) -> None:
        caddy = (self.root / "deploy/Caddyfile.example").read_text(encoding="utf-8")
        self.assertIn("request_header -X-Auth-Request-Groups", caddy)
        self.assertRegex(caddy, r"copy_headers[^\n]*X-Auth-Request-Groups")

    def test_admin_socket_is_narrow_and_privileged_helper_is_hardened(self) -> None:
        socket_unit = (self.root / "deploy/edgewatch-admin.socket").read_text(encoding="utf-8")
        service_unit = (self.root / "deploy/edgewatch-admin@.service").read_text(encoding="utf-8")
        self.assertIn("ListenStream=/run/edgewatch-admin.sock", socket_unit)
        self.assertIn("SocketGroup=edgewatch", socket_unit)
        self.assertIn("SocketMode=0660", socket_unit)
        self.assertIn("Accept=yes", socket_unit)
        self.assertIn("User=root", service_unit)
        self.assertIn("StandardInput=socket", service_unit)
        self.assertIn("StandardOutput=socket", service_unit)
        self.assertIn("ProtectSystem=strict", service_unit)
        self.assertIn("NoNewPrivileges=true", service_unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", service_unit)
        self.assertIn("ReadWritePaths=/etc/edgewatch", service_unit)
        self.assertIn("/etc/caddy", service_unit)
        self.assertIn("/etc/oauth2-proxy", service_unit)
        self.assertIn("/var/log/caddy", service_unit)
        self.assertNotIn("/bin/sh", service_unit)
        self.assertNotIn("bash -c", service_unit)

    def test_admin_socket_check_validates_status_and_nftables_preflight(self) -> None:
        module = self.load_script("check_admin_socket_058", "check-admin-socket.py")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "admin.sock"
            requests: list[dict[str, object]] = []
            ready = threading.Event()

            def serve() -> None:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                    server.bind(str(path))
                    server.listen(2)
                    ready.set()
                    for index in range(2):
                        client, _ = server.accept()
                        with client:
                            raw = client.recv(4096).split(b"\n", 1)[0]
                            requests.append(json.loads(raw or b"{}"))
                            response = (
                                {"ok": True, "secret_status": {"plex_token": True}}
                                if index == 0
                                else {"ok": True, "backend": "nftables", "netlink_available": True}
                            )
                            client.sendall(json.dumps(response).encode("utf-8") + b"\n")

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            self.assertTrue(ready.wait(2))
            module.check(path)
            thread.join(2)
            self.assertEqual(
                requests,
                [{"action": "status"}, {"action": "protection-preflight"}],
            )

    def test_oauth_role_patcher_is_idempotent_and_preserves_mode(self) -> None:
        module = self.load_role_script()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "oauth2-proxy.cfg"
            backup = Path(folder) / "backup.cfg"
            path.write_text(
                'provider = "entra-id"\n'
                'oidc_issuer_url = "https://login.microsoftonline.com/example/v2.0"\n'
                'scope = "openid profile email"\n'
                'cookie_refresh = "1h"\n'
                'set_xauthrequest = false\n',
                encoding="utf-8",
            )
            os.chmod(path, 0o640)
            self.assertTrue(module.patch(path, backup))
            self.assertFalse(module.patch(path, None))
            text = path.read_text(encoding="utf-8")
            self.assertEqual(text.count("set_xauthrequest"), 1)
            self.assertEqual(text.count("oidc_groups_claim"), 1)
            self.assertIn('oidc_groups_claim = "roles"', text)
            self.assertIn("offline_access", text)
            self.assertIn('cookie_refresh = "45m"', text)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o640)

    def test_role_patcher_rejects_non_microsoft_provider(self) -> None:
        module = self.load_role_script()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "oauth2-proxy.cfg"
            path.write_text('provider = "github"\n', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Microsoft Entra"):
                module.patch(path)


if __name__ == "__main__":
    unittest.main()
