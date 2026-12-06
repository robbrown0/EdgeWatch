from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

ADMIN_ROLE = "EdgeWatch.Admin"
VIEWER_ROLE = "EdgeWatch.Viewer"
ACCEPTED_ROLES = (ADMIN_ROLE, VIEWER_ROLE)


@dataclass(frozen=True)
class AuthContext:
    actor: str
    role: str
    roles: tuple[str, ...]

    @property
    def is_admin(self) -> bool:
        return self.role == ADMIN_ROLE


def _clean_identity(value: object) -> str:
    identity = str(value or "").strip()
    if not identity:
        raise ValueError("Authenticated identity header is missing")
    if len(identity) > 254 or any(ord(character) < 32 for character in identity):
        raise ValueError("Authenticated identity header is invalid")
    return identity.lower() if "@" in identity else identity


def parse_role_header(value: object) -> tuple[str, ...]:
    text = str(value or "").strip()
    if not text:
        return tuple()
    roles: list[str] = []
    for item in text.split(","):
        role = item.strip()
        if role and role not in roles:
            roles.append(role)
    return tuple(roles)


def auth_context(headers: Mapping[str, str]) -> AuthContext:
    values = (
        headers.get("x-auth-request-email"),
        headers.get("x-auth-request-preferred-username"),
        headers.get("x-auth-request-user"),
    )
    actor = _clean_identity(next((value for value in values if str(value or "").strip()), ""))
    roles = parse_role_header(headers.get("x-auth-request-groups"))
    role = ADMIN_ROLE if ADMIN_ROLE in roles else VIEWER_ROLE if VIEWER_ROLE in roles else ""
    if not role:
        raise PermissionError(
            "EdgeWatch requires an assigned EdgeWatch.Admin or EdgeWatch.Viewer application role"
        )
    return AuthContext(actor=actor, role=role, roles=roles)
