"""Permission review: role administration cannot hand out more than the caller has, permissions taken
away end the sessions at once, every role and user change is in the audit log with before and after,
read-only roles get 403 on the write routes fixed here, and the shared agent key gets 403 on user
routes."""
import os
import uuid

import pytest
import requests

API = os.getenv("API_URL", "http://localhost:8080") + "/api/v1"
AGENT = {"X-API-Key": os.getenv("INVENTORY_API_KEY", "")}
ADMIN = {"Authorization": f"Bearer {os.getenv('TEST_ADMIN_TOKEN', '')}"}
ZERO = "00000000-0000-0000-0000-000000000000"


def call(method, path, headers, expect=None, **kw):
    r = requests.request(method, f"{API}{path}", headers=headers, timeout=15, **kw)
    if expect is not None:
        assert r.status_code == expect, f"{method} {path}: {r.status_code} {r.text}"
    return r


def role(permissions, headers=ADMIN):
    name = f"ci-perm-{uuid.uuid4().hex[:8]}"
    rid = call("POST", "/roles", headers, 200, json={"name": name, "permissions": permissions}).json()["id"]
    return name, rid


def login(name, password):
    r = call("POST", "/auth/login", {}, 200, json={"username": name, "password": password})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def user(role_name=None):
    name, password = f"perm-{uuid.uuid4().hex[:8]}", f"Perm-{uuid.uuid4().hex[:10]}9!"
    uid = call("POST", "/users", ADMIN, 200, json={"username": name, "password": password}).json()["id"]
    if role_name:
        call("POST", f"/users/{uid}/roles/{role_name}", ADMIN, 200)
    return uid, name, password


@pytest.fixture(scope="module")
def manager():
    """A role manager: may edit roles and users, but is no administrator."""
    rname, rid = role(["roles:write", "users:read", "users:write", "nodes:read"])
    uid, name, password = user(rname)
    return {"role": rname, "role_id": rid, "id": uid, "headers": login(name, password)}


def test_role_manager_cannot_make_their_own_role_superuser(manager):
    r = call("PUT", f"/roles/{manager['role_id']}", manager["headers"], json={"permissions": ["*"]})
    assert r.status_code == 403, r.text
    r = call("PUT", f"/roles/{manager['role_id']}", manager["headers"],
             json={"permissions": ["roles:write", "users:read", "users:write", "nodes:read", "settings:write"]})
    assert r.status_code == 403, r.text  # a permission the manager does not have


def test_role_manager_cannot_rename_a_role_to_a_built_in_name(manager):
    _, rid = role(["nodes:read"])
    assert call("PUT", f"/roles/{rid}", manager["headers"], json={"name": "admin"}).status_code == 403
    taken, _ = role(["nodes:read"])
    assert call("PUT", f"/roles/{rid}", ADMIN, json={"name": taken}).status_code == 409
    assert call("PUT", f"/roles/{rid}", ADMIN, json={"name": "x" * 51}).status_code == 400


def test_role_manager_cannot_edit_a_role_with_more_permissions(manager):
    _, rid = role(["nodes:read", "settings:write"])
    r = call("PUT", f"/roles/{rid}", manager["headers"], json={"description": "harmless"})
    assert r.status_code == 403, r.text


def test_taking_a_permission_away_ends_the_sessions_at_once():
    rname, rid = role(["nodes:read", "groups:read"])
    _, name, password = user(rname)
    headers = login(name, password)
    assert call("GET", "/groups", headers).status_code == 200
    out = call("PUT", f"/roles/{rid}", ADMIN, 200, json={"permissions": ["nodes:read"]}).json()
    assert out["sessions_revoked"] == 1
    assert call("GET", "/groups", headers).status_code == 401  # the old token carried groups:read
    assert call("GET", "/groups", login(name, password)).status_code == 403


def test_adding_a_permission_keeps_the_sessions():
    rname, rid = role(["nodes:read"])
    _, name, password = user(rname)
    headers = login(name, password)
    assert call("PUT", f"/roles/{rid}", ADMIN, 200, json={"permissions": ["nodes:read", "groups:read"]}).json()["sessions_revoked"] == 0
    assert call("GET", "/nodes", headers).status_code == 200


def test_removing_a_role_from_a_user_ends_their_sessions():
    rname, _ = role(["nodes:read", "groups:read"])
    uid, name, password = user(rname)
    headers = login(name, password)
    call("DELETE", f"/users/{uid}/roles/{rname}", ADMIN, 200)
    assert call("GET", "/groups", headers).status_code == 401


def test_deleting_a_role_ends_its_users_sessions():
    rname, rid = role(["nodes:read", "groups:read"])
    _, name, password = user(rname)
    headers = login(name, password)
    assert call("DELETE", f"/roles/{rid}", ADMIN, 200).json()["sessions_revoked"] == 1
    assert call("GET", "/groups", headers).status_code == 401


def audit(action, resource_id):
    rows = call("GET", "/audit-log", ADMIN, 200, params={"action": action, "limit": 200}).json()
    items = rows.get("entries") or rows.get("items") or rows.get("logs") or []
    return [e for e in items if str(e.get("resource_id")) == str(resource_id)]


def test_role_and_user_changes_are_audited_with_before_and_after():
    rname, rid = role(["nodes:read"])
    created = audit("role.created", rid)
    assert created and created[0]["details"]["after"]["permissions"] == ["nodes:read"]
    call("PUT", f"/roles/{rid}", ADMIN, 200, json={"permissions": ["nodes:read", "groups:read"]})
    updated = audit("role.updated", rid)[0]["details"]
    assert updated["before"]["permissions"] == ["nodes:read"]
    assert updated["after"]["permissions"] == ["nodes:read", "groups:read"]
    assert updated["by"] == "admin"
    uid, _, _ = user()
    assert audit("user.created", uid)
    call("POST", f"/users/{uid}/roles/{rname}", ADMIN, 200)
    assigned = audit("user.role_assigned", uid)[0]["details"]
    assert (assigned["before"]["roles"], assigned["after"]["roles"]) == ([], [rname])
    call("DELETE", f"/users/{uid}/roles/{rname}", ADMIN, 200)
    assert audit("user.role_removed", uid)[0]["details"]["after"]["roles"] == []
    call("PUT", f"/users/{uid}", ADMIN, 200, json={"is_active": False})
    changed = audit("user.updated", uid)[0]["details"]
    assert (changed["before"], changed["after"]) == ({"is_active": True}, {"is_active": False})
    call("DELETE", f"/roles/{rid}", ADMIN, 200)
    assert audit("role.deleted", rid)[0]["details"]["before"]["name"] == rname
    call("DELETE", f"/users/{uid}", ADMIN, 200)
    assert audit("user.deleted", uid)


def test_read_only_role_gets_403_on_the_role_and_user_routes():
    rname, rid = role(["nodes:read", "users:read", "roles:read"])
    uid, name, password = user(rname)
    viewer = login(name, password)
    for method, path, body in (
        ("PUT", f"/roles/{rid}", {"description": "x"}),
        ("POST", "/roles", {"name": "ci-nope", "permissions": []}),
        ("DELETE", f"/roles/{rid}", None),
        ("POST", f"/users/{uid}/roles/viewer", None),
        ("DELETE", f"/users/{uid}/roles/{rname}", None),
        ("POST", f"/roles/{rid}/scopes", {"user_id": uid}),
        ("DELETE", f"/roles/{rid}/scopes/{ZERO}", None),
        ("PUT", f"/users/{uid}", {"display_name": "x"}),
    ):
        assert call(method, path, viewer, json=body).status_code == 403, (method, path)


def test_agent_key_gets_403_on_user_routes():
    for method, path in (("GET", "/remediation/jobs"), ("GET", f"/remediation/jobs/{ZERO}"),
                         ("PUT", f"/roles/{ZERO}"), ("POST", f"/roles/{ZERO}/scopes"),
                         ("DELETE", f"/roles/{ZERO}/scopes/{ZERO}")):
        assert call(method, path, AGENT, json={}).status_code == 403, (method, path)
    # the agent key's own view of its permissions is the agent's, not an administrator's
    perms = call("GET", "/auth/permissions", AGENT, 200).json()["permissions"]
    assert "*" not in perms and "jobs:poll" in perms


def test_bad_ids_are_400_not_500():
    for method, path in (("GET", "/roles/nope"), ("PUT", "/roles/nope"), ("DELETE", "/roles/nope"),
                         ("GET", "/users/nope/scopes"), ("POST", "/users/nope/roles/viewer"),
                         ("PUT", "/users/nope"), ("DELETE", "/users/nope")):
        assert call(method, path, ADMIN, json={"description": "x", "display_name": "x"}).status_code == 400, (method, path)


def test_group_scoped_roles_are_refused_not_a_server_error():
    # no table and no enforcement exist for them yet: assigning one is refused (501), listing is empty
    rname, rid = role(["nodes:read"])
    uid, _, _ = user()
    r = call("POST", f"/roles/{rid}/scopes", ADMIN, json={"user_id": uid, "group_id": None})
    assert r.status_code == 501, r.text
    assert call("GET", f"/users/{uid}/scopes", ADMIN, 200).json() == {"scopes": []}
