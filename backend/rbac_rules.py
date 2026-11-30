"""Shared rules of role and user administration (routers/rbac.py, routers/auth.py, main.py).

- Nobody hands out more than they have: a role's permissions - when it is created, changed,
  assigned (also as a group-scoped role) or deleted - must all be the caller's own.
- A permission taken away takes effect at once: the access token carries the permissions for up to
  24 hours, so the users who lose one get their sessions revoked (session_version + 1) and log in again.
- Every change of a role, a role assignment or a user account is written to the audit log with who
  did it and the values before and after.
- Bad IDs are 400, not 500.
"""
import json
from typing import Iterable, Optional
from uuid import UUID

from fastapi import HTTPException

from auth import ROLE_PERMISSIONS, CurrentUser, get_permissions_for_roles

ROLE_NAME_MAX = 50  # roles.name is varchar(50)


def parse_uuid(value, field: str) -> UUID:
    try:
        return UUID(str(value))
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail=f"{field}: not a valid ID") from None


def check_role_name(name: Optional[str]) -> str:
    name = (name or "").strip()
    if not name or len(name) > ROLE_NAME_MAX:
        raise HTTPException(status_code=400, detail=f"name: 1-{ROLE_NAME_MAX} characters")
    if name in ROLE_PERMISSIONS:
        # the built-in names resolve to their built-in permissions
        raise HTTPException(status_code=403, detail="The name of a built-in role cannot be used")
    return name


def effective_permissions(name: str, permissions) -> list:
    """What a role grants, as the login resolves it (an empty list falls back to a built-in name)."""
    perms = list(permissions or [])
    return get_permissions_for_roles([name], {name: perms} if perms else None)


def require_within(actor: CurrentUser, permissions: Iterable[str], message: str) -> None:
    """403 unless the caller has every one of the permissions ("*" only for a superuser)."""
    if not all(actor.has_permission(p) for p in permissions):
        raise HTTPException(status_code=403, detail=message)


def actor_id(actor: CurrentUser) -> Optional[UUID]:
    try:
        return UUID(actor.id)
    except (ValueError, TypeError):
        return None  # the shared agent key ("system")


async def revoke_sessions(conn, user_ids) -> int:
    """End the sessions of these users (their next request answers 401, they log in again)."""
    ids = list({UUID(str(u)) for u in user_ids})
    if not ids:
        return 0
    await conn.execute(
        "UPDATE users SET session_version = session_version + 1, updated_at = NOW() WHERE id = ANY($1::uuid[])", ids)
    return len(ids)


SCOPES_MISSING = ("Group-scoped roles are not available: no route enforces them yet and their table does "
                  "not exist. Assign roles without a scope.")


async def scopes_exist(conn) -> bool:
    """role_scopes was never created by any schema or migration; the scope routes answer that
    instead of failing (see docs/PERMISSIONS.md)."""
    return bool(await conn.fetchval("SELECT to_regclass('role_scopes') IS NOT NULL"))


async def role_holders(conn, role_id: UUID) -> list:
    return [r["user_id"] for r in await conn.fetch("SELECT user_id FROM user_roles WHERE role_id = $1", role_id)]


async def user_roles(conn, user_id: UUID) -> list:
    return sorted(r["name"] for r in await conn.fetch(
        "SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = $1", user_id))


async def audit(conn, actor: CurrentUser, action: str, resource_type: str, resource_id, details: dict,
                request=None) -> None:
    """One audit_log row: who (user_id, and the username in details), what, before/after in details."""
    ip = request.client.host if request is not None and getattr(request, "client", None) else None
    await conn.execute(
        """INSERT INTO audit_log (user_id, action, resource_type, resource_id, details, ip_address)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6)""",
        actor_id(actor), action, resource_type, str(resource_id) if resource_id is not None else None,
        json.dumps({"by": actor.username, **details}, default=str), ip)
