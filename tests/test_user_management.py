"""Admin account management: list, create, change password; and self-service password change.

`set_password` and the routes follow the same ASCII case fold as the MFA reset:
`Admin` sets `admin` when that is the only match, two accounts that share the fold
are 409 and nobody is changed, `Érin` stays apart from `érin`, and a name outside
3–32 stays unmatched. Changing your own account through the admin path stays 400;
the account page is the self-service door. A password change revokes every session
of the account (a self-service change keeps the browser's own session).
"""

import sqlite3
import unittest
from pathlib import Path
from urllib.parse import quote

from tests.helpers import ServerTestCase
from watchpost import auth
from watchpost.auth import AuthError
from watchpost.db import connect, init_schema

PASSWORD = "account-password-1"
NOW = "2026-10-08T12:00:00.000Z"
REFERENCE = Path(__file__).resolve().parent.parent / "docs" / "REFERENCE.md"
AMBIGUOUS = "username matches more than one account"
OWN = "use your own password change step for your account"
MISSING = "user not found"
WRONG_CURRENT = "current password is not correct"

WEAK = "short"


_SIGN_IN_COUNT = {"n": 0}
def _sign_in(conn, username):
    """A real, distinct session row for an account; returns the plaintext token."""
    _SIGN_IN_COUNT["n"] += 1
    n = _SIGN_IN_COUNT["n"]
    token = f"token-{username}-{n}"
    conn.execute(
        "INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at, sid, last_seen_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (auth.sha256(token), conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()[0],
         "csrf", NOW, "2999-01-01T00:00:00.000Z", f"sid-{username}-{n}", NOW))
    return token


class ListUsersTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        init_schema(self.conn)
        self.addCleanup(self.conn.close)
        auth.create_user(self.conn, "alice", PASSWORD, "analyst")
        auth.create_user(self.conn, "bob", PASSWORD, "viewer")

    def test_list_users_never_exposes_a_hash(self):
        self.assertNotIn("pw_hash", auth.list_users(self.conn)[0])
        by_name = {u["username"]: u for u in auth.list_users(self.conn)}
        self.assertEqual(set(by_name), {"alice", "bob"})
        self.assertEqual(by_name["alice"]["role"], "analyst")
        self.assertEqual(by_name["bob"]["role"], "viewer")
        self.assertFalse(by_name["alice"]["disabled"])


class SetPasswordTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        init_schema(self.conn)
        self.addCleanup(self.conn.close)
        auth.create_user(self.conn, "admin", PASSWORD, "admin")
        auth.create_user(self.conn, "analyst", PASSWORD, "analyst")

    def resets(self):
        return self.conn.execute(
            "SELECT actor, target FROM audit_log WHERE action = 'password_reset'").fetchall()

    def logs_in(self, username, password):
        return auth.login(self.conn, username, password, 3600)

    def test_admin_changes_an_account_and_revokes_its_sessions(self):
        _sign_in(self.conn, "analyst")
        result = auth.set_password(self.conn, "Analyst", "brand-new-password-1", "admin")
        self.assertEqual(result, {"ok": True})
        # The stored account changed, so the old password is rejected.
        with self.assertRaises(AuthError):
            self.logs_in("analyst", PASSWORD)
        # The new password works and the old sessions are gone.
        self.logs_in("analyst", "brand-new-password-1")
        self.assertNotIn(auth.sha256("token-analyst"), [r[0] for r in self.conn.execute("SELECT token_hash FROM sessions")])
        self.assertEqual([(row["actor"], row["target"]) for row in self.resets()], [("admin", "analyst")])

    def test_a_name_outside_3_to_32_stays_unmatched(self):
        for name in ("ab", "a" * 33, "analyst" + "x" * 57):
            with self.subTest(name=name):
                with self.assertRaises(AuthError) as caught:
                    auth.set_password(self.conn, name, "brand-new-password-1", "admin")
                self.assertEqual(caught.exception.status, 404)
                self.assertEqual(str(caught.exception), MISSING)
                self.assertEqual(self.resets(), [])

    def test_changing_your_own_account_stays_400(self):
        for name in ("admin", "Admin", "ADMIN"):
            with self.subTest(name=name):
                with self.assertRaises(AuthError) as caught:
                    auth.set_password(self.conn, name, "brand-new-password-1", "admin")
                self.assertEqual(caught.exception.status, 400)
                self.assertEqual(str(caught.exception), OWN)
        self.assertEqual(self.resets(), [])

    def test_two_accounts_are_409_and_change_nobody(self):
        self.conn.execute(
            "INSERT INTO users(username, pw_hash, role, created_at) VALUES ('Analyst','unused-hash','analyst',?)",
            (NOW,))
        with self.assertRaises(AuthError) as caught:
            auth.set_password(self.conn, "ANALYST", "brand-new-password-1", "admin")
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(str(caught.exception), AMBIGUOUS)
        self.assertEqual(self.resets(), [])
        # Neither stored account took a password.
        with self.assertRaises(AuthError):
            self.logs_in("analyst", "brand-new-password-1")
        with self.assertRaises(AuthError):
            self.logs_in("Analyst", "brand-new-password-1")

    def test_a_weak_password_is_refused_and_nobody_is_changed(self):
        with self.assertRaises(AuthError) as caught:
            auth.set_password(self.conn, "analyst", WEAK, "admin")
        self.assertEqual(caught.exception.status, 400)
        self.assertTrue(str(caught.exception).startswith("password must be at least"))
        self.assertEqual(self.resets(), [])


class ChangePasswordTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        init_schema(self.conn)
        self.addCleanup(self.conn.close)
        auth.create_user(self.conn, "alice", PASSWORD, "analyst")

    def changed(self):
        return [tuple(row) for row in self.conn.execute(
            "SELECT actor, target FROM audit_log WHERE action = 'password_changed'")]

    def test_self_change_keeps_the_changing_session_and_revokes_the_rest(self):
        keep = _sign_in(self.conn, "alice")
        dropped = _sign_in(self.conn, "alice")
        result = auth.change_password(self.conn, "alice", PASSWORD, "brand-new-password-1", keep_token=keep)
        self.assertEqual(result, {"ok": True})
        with self.assertRaises(AuthError):
            auth.login(self.conn, "alice", PASSWORD, 3600)  # old password is gone
        auth.login(self.conn, "alice", "brand-new-password-1", 3600)  # new password works
        hashes = {row[0] for row in self.conn.execute(
            "SELECT token_hash FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username='alice')")}
        self.assertIn(auth.sha256(keep), hashes)      # the changing session survived
        self.assertNotIn(auth.sha256(dropped), hashes)  # the other session was revoked
        self.assertEqual(self.changed(), [("alice", "alice")])

    def test_a_wrong_current_password_stays_400_and_is_not_a_login_attempt(self):
        with self.assertRaises(AuthError) as caught:
            auth.change_password(self.conn, "alice", "wrong-current-password", "brand-new-password-1")
        self.assertEqual(caught.exception.status, 400)
        self.assertEqual(str(caught.exception), WRONG_CURRENT)
        # The failed_logins counter is untouched: this is not a login attempt.
        self.assertEqual(self.changed(), [])
        row = self.conn.execute("SELECT pw_hash, failed_logins FROM users WHERE username = 'alice'").fetchone()
        self.assertEqual(row["failed_logins"], 0)
        auth.login(self.conn, "alice", PASSWORD, 3600)  # old password still works


class UserManagementApiTests(ServerTestCase):
    def _create(self, client, username="carol", password=PASSWORD, role="analyst"):
        return client.post("/api/users", {"username": username, "password": password, "role": role})

    def _users(self, client):
        return client.get("/api/users")

    def test_roles_gate_the_user_routes(self):
        status, body, _ = self.client("analyst").get("/api/users")
        self.assertEqual(status, 403, body)
        status, body, _ = self.client("viewer").get("/api/users")
        self.assertEqual(status, 403, body)

    def test_admin_lists_users(self):
        status, body, headers = self.client("admin").get("/api/users")
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        names = {u["username"] for u in body}
        self.assertIn("admin", names)
        self.assertIn("analyst", names)
        self.assertNotIn("pw_hash", body[0])

    def test_admin_creates_a_user_with_an_existing_role(self):
        admin = self.client("admin")
        status, body, headers = self._create(admin, role="viewer")
        self.assertEqual(status, 201, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        # The new account signs in with the chosen role.
        client = self.client()
        status, data = client.login("carol", PASSWORD)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"]["role"], "viewer")

    def test_an_unknown_role_is_refused(self):
        status, body, _ = self._create(self.client("admin"), role="superuser")
        self.assertEqual(status, 400, body)
        self.assertIn("role", body["error"])

    def test_admin_sets_a_user_password(self):
        admin = self.client("admin")
        status, body, headers = self._create(admin)
        self.assertEqual(status, 201, body)
        status, body, headers = admin.post("/api/users/Carol/password", {"new_password": "rotated-password-1"})
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        status, data = self.client().login("carol", PASSWORD)
        self.assertEqual(status, 401, data)  # old password is gone
        status, data = self.client().login("carol", "rotated-password-1")
        self.assertEqual(status, 200, data)

    def test_admin_cannot_set_their_own_password(self):
        status, body, _ = self.client("admin").post("/api/users/Admin/password", {"new_password": "rotated-password-1"})
        self.assertEqual(status, 400, body)
        self.assertEqual(body["error"], OWN)

    def test_self_service_change_keeps_this_session_and_revokes_the_rest(self):
        admin = self.client("admin")
        status, _, _ = self._create(admin)
        carol = self.client()
        status, data = carol.login("carol", PASSWORD)
        self.assertEqual(status, 200, data)
        other = self.client()
        status, _ = other.login("carol", PASSWORD)  # a second browser's session
        self.assertEqual(status, 200)
        status, body, headers = carol.post("/api/auth/password",
                                           {"current_password": PASSWORD, "new_password": "rotated-password-1"})
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        # This browser kept its session; the other browser was signed out; the old password is gone.
        status, data, _ = carol.get("/api/auth/me")
        self.assertEqual(status, 200, data)
        status, data, _ = other.get("/api/auth/me")
        self.assertEqual(status, 401, data)
        status, data = self.client().login("carol", PASSWORD)
        self.assertEqual(status, 401, data)  # old password is gone
        status, data = self.client().login("carol", "rotated-password-1")
        self.assertEqual(status, 200, data)

    def test_a_wrong_current_password_stays_400(self):
        admin = self.client("admin")
        self._create(admin)
        carol = self.client()
        carol.login("carol", PASSWORD)
        status, body, _ = carol.post("/api/auth/password",
                                     {"current_password": "not-the-password", "new_password": "rotated-password-1"})
        self.assertEqual(status, 400, body)
        self.assertEqual(body["error"], WRONG_CURRENT)

    def test_the_api_folds_ascii_case_and_respects_ambiguity(self):
        admin = self.client("admin")
        self._create(admin)
        # Insert a second ASCII spelling directly (create_user would refuse it).
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO users(username, pw_hash, role, created_at) VALUES ('Carol','unused-hash','analyst',?)", (NOW,))
        status, body, _ = admin.post("/api/users/CAROL/password", {"new_password": "rotated-password-1"})
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"], AMBIGUOUS)
        status, body, _ = admin.get("/api/users")
        self.assertEqual(status, 200, body)

    def test_erin_stays_apart_from_erin(self):
        admin = self.client("admin")
        self._create(admin, username="Érin")
        status, _, _ = self._create(admin, username="érin", role="viewer")
        self.assertEqual(status, 201)
        status, body, _ = admin.post("/api/users/" + quote("Érin") + "/password", {"new_password": "rotated-password-1"})
        self.assertEqual(status, 200, body)
        # The lower-case account kept its password; it still signs in as before.
        status, data = self.client().login("érin", PASSWORD)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"]["role"], "viewer")

    def test_docs_name_the_account_management(self):
        text = REFERENCE.read_text(encoding="utf-8")
        self.assertIn("Access & audit", text)
        self.assertIn("`POST /api/users`", text)
        self.assertIn("`POST /api/users/<username>/password`", text)
        self.assertIn("`POST /api/auth/password`", text)
        self.assertIn("`password_reset`", text)


if __name__ == "__main__":
    unittest.main()
