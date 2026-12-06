from __future__ import annotations

import unittest
from pathlib import Path


class AdminUiR12Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[1]
        cls.static = cls.root / "edgewatch/static"
        cls.html = (cls.static / "index.html").read_text(encoding="utf-8")
        cls.app = (cls.static / "app.js").read_text(encoding="utf-8")
        cls.script = (cls.static / "enhancements-0.5.9-r14.js").read_text(encoding="utf-8")
        cls.css = (cls.static / "enhancements-0.5.9-r14.css").read_text(encoding="utf-8")
        cls.helper = (cls.root / "edgewatch/admin_helper.py").read_text(encoding="utf-8")
        cls.web = (cls.root / "edgewatch/web.py").read_text(encoding="utf-8")

    def test_r12_assets_and_visible_build_are_revision_specific(self) -> None:
        self.assertIn("enhancements-0.5.9-r14.css?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("enhancements-0.5.9-r14.js?v=__EDGEWATCH_ASSET_CACHE_KEY__", self.html)
        self.assertIn("EdgeWatch __EDGEWATCH_BUILD__", self.html)
        self.assertLess(
            self.html.index("enhancements-0.5.8.js"),
            self.html.index("enhancements-0.5.9-r14.js"),
        )

    def test_gear_opens_administration_and_protection_uses_workspace(self) -> None:
        self.assertIn("edgewatchOpenProtectionWorkspaceR11", self.app)
        self.assertIn("edgewatchOpenSettingsDrawerR11", self.app)
        for marker in (
            'openManagementWorkspace("administration")',
            "edgewatchManagementWorkspace",
            "Back to dashboard",
            "Protection Center",
            "edgewatchOpenProtectionWorkspaceR13",
        ):
            self.assertIn(marker, self.script)

    def test_closed_workspace_cannot_intercept_dashboard_pointer_events(self) -> None:
        for marker in (
            ".edgewatch-management-workspace[hidden]",
            "display: none !important",
            "pointer-events: none !important",
            ".edgewatch-management-workspace:not(.open)",
            "workspace.inert = true",
            "workspace.inert = false",
            "closeTimer",
        ):
            source = self.css if marker.startswith(".") or marker.startswith("display") or marker.startswith("pointer") else self.script
            self.assertIn(marker, source)

    def test_linode_identifiers_are_structured_admin_fields(self) -> None:
        for marker in (
            "Linode account and firewall",
            "Linode instance ID",
            "Cloud Firewall ID",
            "edgewatchAdminLinodeId",
            "edgewatchAdminFirewallId",
            "upsertTomlSectionValues",
            '"linode_config"',
            '"linode_id"',
            '"firewall_id"',
        ):
            source = self.helper if marker.startswith('"') else self.script
            self.assertIn(marker, source)

    def test_notification_provider_is_complete_and_polished(self) -> None:
        for marker in (
            "Notification provider",
            "Enable notifications",
            "Send recovery notifications",
            "Minimum alert severity",
            "Repeat cooldown in seconds",
            "Notification dashboard link",
            "ntfy destination",
            "ntfy token",
            "Send saved-config test",
            "admin-notification-test",
            "edgewatch-notification-provider-bar",
        ):
            self.assertIn(marker, self.script)
        self.assertIn("notification_config", self.helper)
        self.assertIn("/api/v1/admin/notifications/test", self.web)

    def test_landing_page_workflow_surfaces_backend_and_identity_details(self) -> None:
        for marker in (
            "EdgeWatch landing page",
            "Public hostname",
            "Microsoft Entra redirect URI",
            "Caddy configuration",
            "oauth2-proxy configuration",
            "Microsoft Entra tenant",
            "Application client ID",
            "Client credential",
            "Renewable Entra session",
            "Browser session lifetime",
            "Preflight",
            "Validate",
            "Apply",
            "Prove",
        ):
            self.assertIn(marker, self.script)
        for marker in ("_caddy_add_hostname_alias", "_oauth_candidate", "[\"validate\", \"--config\"", "oauth2-proxy"):
            self.assertIn(marker, self.helper)

    def test_landing_normalization_covers_multiline_toml_and_url_checks(self) -> None:
        for marker in (
            "_toml_assignment_end",
            "_normalize_url_checks_for_landing",
            "return _normalize_url_checks_for_landing",
        ):
            self.assertIn(marker, self.helper)

    def test_credentials_are_masked_revealable_and_easy_to_select(self) -> None:
        for marker in (
            "Integration credentials",
            "Stored value",
            "Reveal stored credential",
            "edgewatch-secret-input-eye",
            "edgewatch-stored-secret-value",
            "storedValue.readOnly = true",
            "storedValue.select()",
            'storedValue.addEventListener("click"',
            'storedValue.addEventListener("dblclick"',
            "admin-secret-reveal",
            "expires_in_seconds",
            "30 seconds",
        ):
            source = self.helper if marker == "expires_in_seconds" else self.script
            self.assertIn(marker, source)
        self.assertNotIn("Reveal the stored ${definition.label} for 30 seconds", self.script)
        self.assertIn("user-select: text", self.css)
        self.assertIn("-webkit-user-select: text", self.css)
        self.assertIn("/api/v1/admin/secrets/reveal", self.web)
        self.assertIn("SECRET_REVEAL_SECONDS = 30", self.helper)

    def test_expired_session_gets_a_login_experience_not_a_network_error(self) -> None:
        for marker in (
            "edgewatchResponseNeedsSignIn",
            "edgewatchSignalSessionExpired",
            'redirect: "manual"',
            "window.edgewatchSessionExpired",
            "Your EdgeWatch session has expired",
        ):
            self.assertIn(marker, self.app)
        self.assertIn("edgewatchHandleSessionExpired", self.script)
        self.assertIn("Sign in again", self.script)
        self.assertIn(".edgewatch-session-expired", self.css)

    def test_dashboard_preferences_and_sessions_live_in_full_page_admin(self) -> None:
        for marker in (
            "Dashboard preferences and active sessions",
            "Active monitor users",
            "Show account name",
            "Compact dashboard",
            "Reduce motion",
            "Restore default interface settings",
        ):
            self.assertIn(marker, self.script)

    def test_workspace_is_responsive_and_full_viewport(self) -> None:
        for marker in (
            "position: fixed",
            "inset: 0",
            "body.edgewatch-management-open",
            ".edgewatch-management-layout",
            ".edgewatch-management-rail",
            ".edgewatch-management-main",
            ".edgewatch-notification-form",
            ".edgewatch-landing-checks",
            "@media (max-width: 760px)",
            "overflow-y: auto",
        ):
            self.assertIn(marker, self.css)


if __name__ == "__main__":
    unittest.main()
