"""
E36 Phase 1 - RBAC management endpoints:
  - Role CRUD (enhanced), scoped role assignments, audit log
"""
from typing import List, Optional

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

import rbac_rules
from audit_query import fetch_audit_log
from auth import CurrentUser, require_permission, require_user_permission
from dependencies import get_db, verify_api_key
from routers.auth import assert_manageable_user

router = APIRouter(
    prefix="/api/v1",
    tags=["rbac"],
    dependencies=[Depends(verify_api_key)],
)

# ─── Models ───────────────────────────────────────────────────────────

class RoleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None

class ScopeCreate(BaseModel):
    user_id: str
    group_id: Optional[str] = None

# ─── All available permissions ────────────────────────────────────────

ALL_PERMISSIONS = sorted({
    "nodes:read", "nodes:write", "nodes:assign", "nodes:delete", "nodes:reboot",
    "groups:read", "groups:write",
    "jobs:read", "jobs:create", "jobs:execute", "jobs:cancel",
    "packages:read", "packages:write", "packages:deploy",
    "deployments:read", "deployments:write",
    "alerts:read", "alerts:write",
    "eventlog:read",
    "compliance:read",
    "settings:read", "settings:write",
    "users:read", "users:write",
    "roles:read", "roles:write",
    "reports:read", "reports:write",
    "query:execute",
    "audit:read",
    "security:read", "security:write",
    "terminal:access",
})


@router.get("/permissions/all", dependencies=[Depends(require_user_permission("users:read"))])
async def list_all_permissions(auth=Depends(verify_api_key)):
    """Return all available permission strings, grouped by category."""
    categories = {}
    for p in ALL_PERMISSIONS:
        cat = p.split(":")[0]
        categories.setdefault(cat, []).append(p)
    return {"permissions": ALL_PERMISSIONS, "categories": categories}


# ─── Single role ──────────────────────────────────────────────────────

@router.get("/roles/{role_id}", dependencies=[Depends(require_user_permission("users:read"))])
async def get_role(role_id: str, db: asyncpg.Pool = Depends(get_db)):
    """Get a single role with user count."""
    async with db.acquire() as conn:
        role = await conn.fetchrow(
            "SELECT id, name, description, permissions, is_system, created_at FROM roles WHERE id = $1",
            rbac_rules.parse_uuid(role_id, "role_id"),
        )
        if not role:
            raise HTTPException(404, "Role not found")
        user_count = await conn.fetchval(
            "SELECT count(*) FROM user_roles WHERE role_id = $1", rbac_rules.parse_uuid(role_id, "role_id")
        )
        return {
            "id": str(role["id"]),
            "name": role["name"],
            "description": role["description"],
            "permissions": list(role["permissions"]) if role["permissions"] else [],
            "is_system": role["is_system"],
            "created_at": role["created_at"].isoformat() if role["created_at"] else None,
            "user_count": user_count,
        }


@router.put("/roles/{role_id}")
async def update_role(
    role_id: str,
    data: RoleUpdate,
    request: Request,
    user: CurrentUser = Depends(require_user_permission("roles:write")),
    db: asyncpg.Pool = Depends(get_db),
):
    """Update a custom role (not system roles). The role's permissions before and after must be the
    caller's own (no one grants more than they have, or edits a role that has more); a permission
    taken away ends the sessions of the role's users, so it takes effect at once."""
    rid = rbac_rules.parse_uuid(role_id, "role_id")
    async with db.acquire() as conn, conn.transaction():
        role = await conn.fetchrow(
            "SELECT name, description, permissions, is_system FROM roles WHERE id = $1 FOR UPDATE", rid)
        if not role:
            raise HTTPException(404, "Role not found")
        if role["is_system"]:
            raise HTTPException(400, "Cannot modify system roles")
        before = {"name": role["name"], "description": role["description"],
                  "permissions": list(role["permissions"] or [])}
        after = dict(before)
        if data.name is not None:
            after["name"] = rbac_rules.check_role_name(data.name)
        if data.description is not None:
            after["description"] = data.description
        if data.permissions is not None:
            after["permissions"] = list(dict.fromkeys(data.permissions))
        if after == before:
            raise HTTPException(400, "No updates")
        rbac_rules.require_within(user, rbac_rules.effective_permissions(before["name"], before["permissions"]),
                                  "Cannot modify a role with greater permissions")
        rbac_rules.require_within(user, rbac_rules.effective_permissions(after["name"], after["permissions"]),
                                  "Cannot give a role greater permissions than your own")
        if after["name"] != before["name"] and await conn.fetchval(
                "SELECT 1 FROM roles WHERE name = $1 AND id <> $2", after["name"], rid):
            raise HTTPException(409, "A role with this name exists")
        await conn.execute("UPDATE roles SET name = $2, description = $3, permissions = $4 WHERE id = $1",
                           rid, after["name"], after["description"], after["permissions"])
        lost = set(rbac_rules.effective_permissions(before["name"], before["permissions"])) - \
            set(rbac_rules.effective_permissions(after["name"], after["permissions"]))
        revoked = await rbac_rules.revoke_sessions(conn, await rbac_rules.role_holders(conn, rid)) if lost else 0
        await rbac_rules.audit(conn, user, "role.updated", "role", rid,
                               {"before": before, "after": after, "sessions_revoked": revoked}, request)
        return {"status": "updated", "sessions_revoked": revoked}


@router.get("/roles/{role_id}/users", dependencies=[Depends(require_user_permission("users:read"))])
async def list_role_users(role_id: str, db: asyncpg.Pool = Depends(get_db)):
    """List users that have this role."""
    async with db.acquire() as conn:
        rows = await conn.fetch(
            """SELECT u.id, u.username, u.display_name, u.email, ur.assigned_at
               FROM users u JOIN user_roles ur ON u.id = ur.user_id
               WHERE ur.role_id = $1 ORDER BY ur.assigned_at DESC""",
            rbac_rules.parse_uuid(role_id, "role_id"),
        )
        return {"users": [{
            "id": str(r["id"]), "username": r["username"],
            "display_name": r["display_name"], "email": r["email"],
            "assigned_at": r["assigned_at"].isoformat() if r["assigned_at"] else None,
        } for r in rows]}


# ─── Scoped roles ────────────────────────────────────────────────────

@router.post("/roles/{role_id}/scopes")
async def create_scope(
    role_id: str,
    data: ScopeCreate,
    request: Request,
    user: CurrentUser = Depends(require_user_permission("roles:write")),
    db: asyncpg.Pool = Depends(get_db),
):
    """Assign a group-scoped role to a user - with the same limits as a role assignment: the role's
    permissions must be the caller's own, and only a superuser may change an administrator account."""
    rid = rbac_rules.parse_uuid(role_id, "role_id")
    target = rbac_rules.parse_uuid(data.user_id, "user_id")
    group = rbac_rules.parse_uuid(data.group_id, "group_id") if data.group_id else None
    async with db.acquire() as conn:
        if not await rbac_rules.scopes_exist(conn):
            raise HTTPException(501, rbac_rules.SCOPES_MISSING)
        role = await conn.fetchrow("SELECT name, permissions FROM roles WHERE id = $1", rid)
        if not role:
            raise HTTPException(404, "Role not found")
        rbac_rules.require_within(user, rbac_rules.effective_permissions(role["name"], role["permissions"]),
                                  "Cannot assign a role with greater permissions")
        await assert_manageable_user(conn, target, user)
        if group and not await conn.fetchval("SELECT 1 FROM groups WHERE id = $1", group):
            raise HTTPException(400, "group_id: unknown group")
        try:
            row = await conn.fetchrow(
                """INSERT INTO role_scopes (user_id, role_id, group_id, created_by)
                   VALUES ($1, $2, $3, $4) RETURNING id""",
                target, rid, group, rbac_rules.actor_id(user),
            )
        except asyncpg.UniqueViolationError:
            raise HTTPException(409, "Scope already exists")
        await rbac_rules.audit(conn, user, "scope.created", "role_scope", row["id"], {
            "before": None, "after": {"role_id": str(rid), "role": role["name"], "user_id": str(target),
                                      "group_id": str(group) if group else None}}, request)
        return {"id": str(row["id"]), "status": "created"}


@router.delete("/roles/{role_id}/scopes/{scope_id}")
async def delete_scope(
    role_id: str,
    scope_id: str,
    request: Request,
    user: CurrentUser = Depends(require_user_permission("roles:write")),
    db: asyncpg.Pool = Depends(get_db),
):
    """Remove a scoped role assignment."""
    rid = rbac_rules.parse_uuid(role_id, "role_id")
    sid = rbac_rules.parse_uuid(scope_id, "scope_id")
    async with db.acquire() as conn:
        if not await rbac_rules.scopes_exist(conn):
            raise HTTPException(501, rbac_rules.SCOPES_MISSING)
        removed = await conn.fetchrow(
            "DELETE FROM role_scopes WHERE id = $1 AND role_id = $2 RETURNING user_id, group_id", sid, rid)
        if not removed:
            raise HTTPException(404, "Scope not found")
        await rbac_rules.audit(conn, user, "scope.deleted", "role_scope", sid, {
            "before": {"role_id": str(rid), "user_id": str(removed["user_id"]),
                       "group_id": str(removed["group_id"]) if removed["group_id"] else None},
            "after": None}, request)
        return {"status": "deleted"}


@router.get("/users/{user_id}/scopes", dependencies=[Depends(require_user_permission("users:read"))])
async def list_user_scopes(user_id: str, db: asyncpg.Pool = Depends(get_db)):
    """List all scoped role assignments for a user."""
    uid = rbac_rules.parse_uuid(user_id, "user_id")
    async with db.acquire() as conn:
        if not await rbac_rules.scopes_exist(conn):
            return {"scopes": []}
        rows = await conn.fetch(
            """SELECT rs.id, rs.role_id, r.name as role_name, rs.group_id,
                      g.name as group_name, rs.created_at
               FROM role_scopes rs
               JOIN roles r ON r.id = rs.role_id
               LEFT JOIN groups g ON g.id = rs.group_id
               WHERE rs.user_id = $1
               ORDER BY rs.created_at DESC""",
            uid,
        )
        return {"scopes": [{
            "id": str(r["id"]),
            "role_id": str(r["role_id"]),
            "role_name": r["role_name"],
            "group_id": str(r["group_id"]) if r["group_id"] else None,
            "group_name": r["group_name"],
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        } for r in rows]}


# ─── Audit Log ────────────────────────────────────────────────────────

@router.get("/audit-log")
async def get_audit_log(
    action: Optional[str] = None,
    user: Optional[str] = None,
    user_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: asyncpg.Pool = Depends(get_db),
    _user: CurrentUser = Depends(require_permission("audit:read")),
):
    """The same audit log as GET /api/v1/audit (kept for existing callers)."""
    async with db.acquire() as conn:
        return await fetch_audit_log(
            conn, action=action, user=user or user_id, resource_type=resource_type,
            resource_id=resource_id, date_from=date_from, date_to=date_to, limit=limit, offset=offset)


@router.get("/audit-log/stats")
async def get_audit_stats(db: asyncpg.Pool = Depends(get_db),
                          _user: CurrentUser = Depends(require_permission("audit:read"))):
    """Audit summary stats."""
    async with db.acquire() as conn:
        per_day = await conn.fetch(
            """SELECT date_trunc('day', timestamp) as day, count(*) as cnt
               FROM audit_log WHERE timestamp > now() - interval '30 days'
               GROUP BY 1 ORDER BY 1"""
        )
        top_users = await conn.fetch(
            """SELECT u.username, count(*) as cnt FROM audit_log a
               JOIN users u ON u.id = a.user_id
               GROUP BY u.username ORDER BY cnt DESC LIMIT 10"""
        )
        top_types = await conn.fetch(
            "SELECT resource_type, count(*) as cnt FROM audit_log GROUP BY 1 ORDER BY cnt DESC LIMIT 10"
        )
        top_actions = await conn.fetch(
            "SELECT action, count(*) as cnt FROM audit_log GROUP BY 1 ORDER BY cnt DESC LIMIT 10"
        )
        return {
            "per_day": [{"day": r["day"].isoformat(), "count": r["cnt"]} for r in per_day],
            "top_users": [{"username": r["username"], "count": r["cnt"]} for r in top_users],
            "top_resource_types": [{"type": r["resource_type"], "count": r["cnt"]} for r in top_types],
            "top_actions": [{"action": r["action"], "count": r["cnt"]} for r in top_actions],
        }
