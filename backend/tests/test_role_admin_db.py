"""Role administration on a real database (TEST_DATABASE_URL must permit CREATE DATABASE): no
escalation through a role change, sessions end when a permission is taken away, every change is
audited with before and after; plus route checks that need no database."""
import json
import os
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import asyncpg
from fastapi import HTTPException

import main
from auth import CurrentUser
from routers import rbac
from routers import remediation as remediation_router

REQUEST = SimpleNamespace(client=None)


class RouteChecks(unittest.TestCase):
    def _deps(self, path, method="GET"):
        from route_table import api_routes
        route = next(r for r in api_routes(main.app) if r.path == path and method in r.methods)
        names = []

        def walk(d):
            for x in d.dependencies:
                names.append(getattr(x.call, "__qualname__", ""))
                walk(x)
        walk(route.dependant)
        return names

    def test_remediation_job_lists_need_a_user(self):
        for path in ("/api/v1/remediation/jobs", "/api/v1/remediation/jobs/{job_id}"):
            self.assertTrue(any(n.startswith("require_user_permission") for n in self._deps(path)), path)
        # the agent's own routes keep the agent key
        self.assertTrue(any(n.startswith("require_permission.") for n in
                            self._deps("/api/v1/remediation/jobs/pending/{node_id}")))
        self.assertIsNotNone(remediation_router)

    def test_role_routes_need_a_user(self):
        for path, method in (("/api/v1/roles/{role_id}", "PUT"), ("/api/v1/roles/{role_id}/scopes", "POST"),
                             ("/api/v1/roles/{role_id}/scopes/{scope_id}", "DELETE")):
            self.assertTrue(any(n.startswith("require_user_permission") for n in self._deps(path, method)), path)


@unittest.skipUnless(os.getenv("TEST_DATABASE_URL"), "requires isolated TimescaleDB")
class RoleAdminDb(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.admin = await asyncpg.connect(os.environ["TEST_DATABASE_URL"])
        self.name = "roleadmin_" + uuid.uuid4().hex
        await self.admin.execute(f'CREATE DATABASE "{self.name}"')
        self.pool = await asyncpg.create_pool(os.environ["TEST_DATABASE_URL"], database=self.name, min_size=1, max_size=2)
        async with self.pool.acquire() as conn:
            await conn.execute((Path(__file__).parents[1] / "schema-full.sql").read_text())
            self.role = await conn.fetchval("""INSERT INTO roles (name, permissions) VALUES ('mgr', ARRAY['roles:write','users:write','users:read','nodes:read'])
                                               RETURNING id""")
            self.other = await conn.fetchval("""INSERT INTO roles (name, permissions) VALUES ('ops', ARRAY['nodes:read','groups:read'])
                                                RETURNING id""")
            self.user = await conn.fetchval("INSERT INTO users (username, password_hash) VALUES ('bob', 'x') RETURNING id")
            await conn.execute("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)", self.user, self.other)
        async with self.pool.acquire() as conn:
            mgr_id = await conn.fetchval("INSERT INTO users (username, password_hash) VALUES ('mgr', 'x') RETURNING id")
            root_id = await conn.fetchval("INSERT INTO users (username, password_hash, is_superuser) VALUES ('root', 'x', true) RETURNING id")
        self.mgr = CurrentUser(str(mgr_id), "mgr", ["roles:write", "users:write", "users:read", "nodes:read", "groups:read"])
        self.root = CurrentUser(str(root_id), "root", ["*"], True)
        self.patch = mock.patch.object(main, "db_pool", self.pool)
        self.patch.start()

    async def asyncTearDown(self):
        self.patch.stop()
        await self.pool.close()
        await self.admin.execute(f'DROP DATABASE "{self.name}" WITH (FORCE)')
        await self.admin.close()

    async def status(self, coro):
        with self.assertRaises(HTTPException) as e:
            await coro
        return e.exception.status_code

    async def session(self):
        async with self.pool.acquire() as conn:
            return await conn.fetchval("SELECT session_version FROM users WHERE id = $1", self.user)

    async def audit(self, action):
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT details FROM audit_log WHERE action = $1", action)
        return [json.loads(r["details"]) for r in rows]

    def update(self, role_id, actor, **fields):
        return rbac.update_role(str(role_id), rbac.RoleUpdate(**fields), REQUEST, user=actor, db=self.pool)

    async def test_no_escalation_through_a_role_change(self):
        self.assertEqual(await self.status(self.update(self.role, self.mgr, permissions=["*"])), 403)
        self.assertEqual(await self.status(self.update(self.role, self.mgr, permissions=["settings:write"])), 403)
        self.assertEqual(await self.status(self.update(self.role, self.mgr, name="admin")), 403)
        async with self.pool.acquire() as conn:
            big = await conn.fetchval("INSERT INTO roles (name, permissions) VALUES ('big', ARRAY['settings:write']) RETURNING id")
        # a role with more than the caller has cannot be edited, not even its description
        self.assertEqual(await self.status(self.update(big, self.mgr, description="x")), 403)
        self.assertEqual(await self.status(self.update(self.other, self.root, name="mgr")), 409)
        self.assertEqual(await self.status(self.update(self.other, self.root, name="x" * 51)), 400)
        self.assertEqual(await self.status(self.update("nope", self.root, name="y")), 400)
        async with self.pool.acquire() as conn:
            perms = await conn.fetchval("SELECT permissions FROM roles WHERE id = $1", self.role)
        self.assertEqual(sorted(perms), ["nodes:read", "roles:write", "users:read", "users:write"])

    async def test_taking_a_permission_away_ends_sessions_and_is_audited(self):
        before = await self.session()
        out = await self.update(self.other, self.mgr, permissions=["nodes:read"])
        self.assertEqual(out["sessions_revoked"], 1)
        self.assertEqual(await self.session(), before + 1)
        entry = (await self.audit("role.updated"))[0]
        self.assertEqual(entry["before"]["permissions"], ["nodes:read", "groups:read"])
        self.assertEqual(entry["after"]["permissions"], ["nodes:read"])
        self.assertEqual(entry["by"], "mgr")
        # adding a permission keeps the sessions
        out = await self.update(self.other, self.mgr, permissions=["nodes:read", "groups:read"])
        self.assertEqual((out["sessions_revoked"], await self.session()), (0, before + 1))

    async def test_role_assignment_and_removal(self):
        async with self.pool.acquire() as conn:
            await conn.execute("UPDATE roles SET permissions = ARRAY['nodes:read'] WHERE id = $1", self.role)
        before = await self.session()
        await main.assign_role(str(self.user), "mgr", self.root, REQUEST)
        assigned = (await self.audit("user.role_assigned"))[0]
        self.assertEqual((assigned["before"]["roles"], assigned["after"]["roles"]), (["ops"], ["mgr", "ops"]))
        self.assertEqual(await self.session(), before)
        await main.remove_role(str(self.user), "ops", self.root, REQUEST)
        self.assertEqual(await self.session(), before + 1)
        self.assertEqual((await self.audit("user.role_removed"))[0]["after"]["roles"], ["mgr"])
        self.assertEqual(await self.status(main.assign_role("nope", "mgr", self.root, REQUEST)), 400)

    async def test_create_and_delete_role(self):
        self.assertEqual(await self.status(main.create_role(main.RoleCreate(name="ops", permissions=[]), self.root, REQUEST)), 409)
        self.assertEqual(await self.status(main.create_role(main.RoleCreate(name="operator", permissions=[]), self.root, REQUEST)), 403)
        created = await main.create_role(main.RoleCreate(name="new", permissions=["nodes:read"]), self.mgr, REQUEST)
        self.assertEqual((await self.audit("role.created"))[0]["after"]["permissions"], ["nodes:read"])
        before = await self.session()
        out = await main.delete_role(str(self.other), self.root, REQUEST)
        self.assertEqual((out["sessions_revoked"], await self.session()), (1, before + 1))
        self.assertEqual((await self.audit("role.deleted"))[0]["before"]["name"], "ops")
        self.assertTrue(created["id"])

    async def test_scoped_roles_are_refused_not_500(self):
        req = rbac.ScopeCreate(user_id=str(self.user))
        self.assertEqual(await self.status(rbac.create_scope(str(self.other), req, REQUEST, user=self.root, db=self.pool)), 501)
        self.assertEqual(await self.status(rbac.delete_scope(str(self.other), str(uuid.uuid4()), REQUEST, user=self.root, db=self.pool)), 501)
        self.assertEqual(await rbac.list_user_scopes(str(self.user), db=self.pool), {"scopes": []})


if __name__ == "__main__":
    unittest.main()
