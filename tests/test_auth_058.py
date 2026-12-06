from __future__ import annotations

import unittest

from edgewatch.auth import ADMIN_ROLE, VIEWER_ROLE, auth_context, parse_role_header


class Auth058Tests(unittest.TestCase):
    def headers(self, roles: str | None, identity: str = "admin@example.com") -> dict[str, str]:
        values = {"x-auth-request-email": identity}
        if roles is not None:
            values["x-auth-request-groups"] = roles
        return values

    def test_admin_role_is_accepted(self) -> None:
        context = auth_context(self.headers(ADMIN_ROLE))
        self.assertEqual(context.actor, "admin@example.com")
        self.assertEqual(context.role, ADMIN_ROLE)
        self.assertTrue(context.is_admin)

    def test_viewer_role_is_accepted(self) -> None:
        context = auth_context(self.headers(VIEWER_ROLE))
        self.assertEqual(context.role, VIEWER_ROLE)
        self.assertFalse(context.is_admin)

    def test_admin_wins_when_both_roles_are_present(self) -> None:
        context = auth_context(self.headers(f"{VIEWER_ROLE}, {ADMIN_ROLE}"))
        self.assertEqual(context.role, ADMIN_ROLE)
        self.assertEqual(context.roles, (VIEWER_ROLE, ADMIN_ROLE))

    def test_default_access_and_unknown_roles_are_rejected(self) -> None:
        for roles in ("Default Access", "User", "EdgeWatch.ReadOnly", ""):
            with self.subTest(roles=roles), self.assertRaises(PermissionError):
                auth_context(self.headers(roles))

    def test_missing_identity_is_rejected_before_role_evaluation(self) -> None:
        with self.assertRaises(ValueError):
            auth_context({"x-auth-request-groups": ADMIN_ROLE})

    def test_role_header_is_deduplicated_without_rewriting_values(self) -> None:
        self.assertEqual(
            parse_role_header(f"{VIEWER_ROLE}, {VIEWER_ROLE}, Default Access"),
            (VIEWER_ROLE, "Default Access"),
        )


if __name__ == "__main__":
    unittest.main()
