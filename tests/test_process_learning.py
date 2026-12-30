"""Process behaviour learning and pre-ingestion suppression (watchpost/process_learning.py)."""

import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from tests.helpers import ServerTestCase
from watchpost import endpoint_removal, endpoints, engine, process_learning, recommendations, sigma
from watchpost.db import connect, init_schema
from watchpost.normalize import parse_payload

PG = "/usr/lib/postgresql/18/bin/pg_isready"
_serial = [1000]


def audit_event(args=(PG, "-U", "postgres"), exe=PG, success="yes", exit_code=0, uid=0, auid=4294967295,
                key="wp_exec", tty="(none)", owner=0, mode="0100755", cwd="/", subj="docker-default", node=None):
    """The records of one execution, as auditd writes them."""
    _serial[0] += 1
    head = f"msg=audit({time.time():.3f}:{_serial[0]}):"
    node_part = f"node={node} " if node else ""
    argv = " ".join(f'a{i}="{a}"' for i, a in enumerate(args))
    bodies = [
        ("SYSCALL", f'arch=c000003e syscall=59 success={success} exit={exit_code} items=2 ppid=15041 pid={_serial[0]}'
                    f' auid={auid} uid={uid} gid=0 euid={uid} tty={tty} ses=4294967295 comm="{exe.rsplit("/", 1)[-1][:15]}"'
                    f' exe="{exe}" subj={subj} key="{key}"'),
        ("EXECVE", f"argc={len(args)} {argv}"),
        ("CWD", f'cwd="{cwd}"'),
        ("PATH", f'item=0 name="{exe}" inode=1 dev=fd:00 mode={mode} ouid={owner} ogid=0 rdev=00:00 nametype=NORMAL'),
        ("PATH", 'item=1 name="/lib64/ld-linux-x86-64.so.2" inode=2 dev=fd:00 mode=0100755 ouid=0 ogid=0'
                 ' rdev=00:00 nametype=NORMAL'),
        ("PROCTITLE", "proctitle=" + "\0".join(args).encode().hex()),
    ]
    return [f"{node_part}type={kind} {head} {body}" for kind, body in bodies]


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.conn = connect(Path(self.dir) / "t.db")
        init_schema(self.conn)
        engine.seed_rules(self.conn)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def send(self, *events, host="web01", sender="token:web01", fmt="auditd", synthetic=False, source=None):
        text = "\n".join(line for e in events for line in e)
        source = source or f"{host}-audit"
        parsed, rejected = parse_payload(text, fmt, source)
        return engine.ingest(self.conn, parsed, rejected, source, fmt, sender, synthetic)

    def stored(self, host="web01"):
        return self.conn.execute("SELECT COUNT(*) FROM events WHERE host = ?", (host,)).fetchone()[0]

    def learn(self, *events, host="web01"):
        """Send one execution so the server is known, learn the rest, and finish."""
        self.send(audit_event(("/usr/bin/true",), "/usr/bin/true"), host=host)
        period = endpoints.start_learning(self.conn, host, 1, "admin", "process")
        self.send(*events, host=host)
        endpoints.finish_learning(self.conn, period["id"], "admin")

    def patterns(self, host="web01"):
        return process_learning.detail(self.conn, host)["patterns"]

    def approve(self, exe=PG, host="web01"):
        ids = [p["id"] for p in self.patterns(host) if p["exe"] == exe and not p["blocked"]]
        return process_learning.approve(self.conn, host, ids, "database health check", 30, "admin")["created"]


class LearningTests(Base):
    def test_learning_counts_patterns_stores_everything_and_drops_nothing(self):
        self.learn(audit_event(), audit_event(), audit_event())
        self.assertEqual(self.stored(), 4)
        pattern = next(p for p in self.patterns() if p["exe"] == PG)
        self.assertEqual((pattern["count"], pattern["status"], pattern["uid"], pattern["args"]),
                         (3, "pending", 0, [PG, "-U", "postgres"]))
        self.assertIsNone(pattern["blocked"])
        self.send(audit_event())
        self.assertEqual(self.stored(), 5, "nothing is dropped before approval")

    def test_findings_learning_is_a_separate_category(self):
        self.send(audit_event())
        endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.assertEqual(endpoints.detail(self.conn, "web01")["stage"], "monitoring")
        endpoints.start_learning(self.conn, "web01", 1, "admin")
        self.assertEqual(endpoints.detail(self.conn, "web01")["stage"], "learning")
        self.assertEqual(process_learning.detail(self.conn, "web01")["stage"], "learning")

    def test_commands_can_be_approved_together_while_learning(self):
        self.send(audit_event())
        endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.send(audit_event(), audit_event(exe="/usr/bin/id", args=["id"]))
        chosen = [p["id"] for p in self.patterns()]
        self.assertEqual(len(chosen), 2)
        made = process_learning.approve(self.conn, "web01", chosen, "routine on this server", 0, "admin")
        self.assertEqual(len(made["created"]), 2)
        info = process_learning.detail(self.conn, "web01")
        self.assertEqual(info["stage"], "learning")
        self.assertEqual({x["reason"] for x in info["exceptions"]}, {"routine on this server"})
        self.assertEqual(self.send(audit_event())["suppressed"], 1)

    def test_approval_with_no_expiry_days_never_expires(self):
        self.learn(audit_event(), audit_event())
        pattern = next(p for p in self.patterns() if p["exe"] == PG)
        made = process_learning.approve(self.conn, "web01", [pattern["id"]], "permanent health check", 0, "admin")
        self.assertIsNone(made["expires_at"])
        info = process_learning.detail(self.conn, "web01")
        exception = info["exceptions"][0]
        self.assertIsNone(exception["expires_at"])
        self.assertEqual(exception["state"], "active")
        self.assertEqual(info["statistics"]["active_exceptions"], 1)
        # It still drops matching events now and would past any dated expiry.
        self.assertEqual(self.send(audit_event(), audit_event())["suppressed"], 2)
        self.assertEqual(self.stored(), 3)
        self.assertEqual(process_learning.detail(self.conn, "web01")["exceptions"][0]["state"], "active")

    def test_approval_without_an_expiry_arg_also_never_expires(self):
        self.learn(audit_event(), audit_event())
        pattern = next(p for p in self.patterns() if p["exe"] == PG)
        made = process_learning.approve(self.conn, "web01", [pattern["id"]], "permanent health check", None, "admin")
        self.assertIsNone(made["expires_at"])
        self.assertIsNone(process_learning.detail(self.conn, "web01")["exceptions"][0]["expires_at"])

    def test_approval_rejects_an_out_of_range_expiry(self):
        self.learn(audit_event(), audit_event())
        pattern = next(p for p in self.patterns() if p["exe"] == PG)
        for bad in (91, -1, True, "30", 1.5):
            with self.subTest(days=bad):
                with self.assertRaises(endpoints.EndpointError):
                    process_learning.approve(self.conn, "web01", [pattern["id"]], "bad expiry", bad, "admin")

    def test_a_rule_on_ordinary_executions_does_not_alert_while_learning(self):
        self.send(audit_event())
        gate_events = [dict(r) for r in self.conn.execute(f"SELECT {engine.RULE_EVENT_FIELDS} FROM events")]
        self.assertIsNone(endpoints.Gate(self.conn).period("sigma_x", gate_events))
        endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.send(audit_event())
        row = dict(self.conn.execute(f"SELECT {engine.RULE_EVENT_FIELDS} FROM events ORDER BY id DESC").fetchone())
        self.assertEqual(endpoints.Gate(self.conn).period("sigma_x", [row])["category"], "process")
        self.assertIsNone(endpoints.Gate(self.conn).period("sigma_x", [{**row, "threat": "feed: x"}]))
        self.assertIsNone(endpoints.Gate(self.conn).period("sigma_x", [{**row, "event_type": "auth_failure"}]))


class SuppressionTests(Base):
    def setUp(self):
        super().setUp()
        self.learn(audit_event(), audit_event())
        self.approve()
        self.base = self.stored()

    def assert_stored(self, event, **send):
        result = self.send(event, **send)
        self.assertNotIn("suppressed", result)
        self.assertEqual(self.stored(send.get("host", "web01")) , self.base + 1 if "host" not in send else 1)

    def test_a_matching_execution_is_not_stored_and_is_counted(self):
        result = self.send(audit_event(), audit_event(), audit_event())
        self.assertEqual((result["accepted"], result["suppressed"], result["detection"]["status"]), (3, 3, "skipped"))
        self.assertEqual(self.stored(), self.base)
        info = process_learning.detail(self.conn, "web01")
        self.assertEqual(info["statistics"]["suppressed"], 3)
        self.assertEqual(info["statistics"]["active_exceptions"], 1)
        self.assertEqual(info["exceptions"][0]["suppressed"], 3)
        self.assertTrue(info["exceptions"][0]["last_matched"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM suppression_stats").fetchone()[0], 1)
        batch = self.conn.execute("SELECT suppressed, accepted FROM ingest_batches WHERE id = ?",
                                  (result["batch_id"],)).fetchone()
        self.assertEqual(tuple(batch), (3, 3))

    def test_a_command_shows_its_drops_apart_from_what_was_stored(self):
        def command():
            return next(p for p in self.patterns() if p["exe"] == PG)
        before = command()
        self.assertEqual((before["dropped"], before["last_dropped"]), (0, None))
        self.send(audit_event(), audit_event())
        self.send(audit_event())
        after = command()
        self.assertEqual(after["dropped"], 3)
        self.assertTrue(after["last_dropped"])
        self.assertEqual((after["count"], after["last_seen"]), (before["count"], before["last_seen"]))
        # Removing the exception keeps what it had dropped.
        exception_id = process_learning.detail(self.conn, "web01")["exceptions"][0]["id"]
        process_learning.change_exception(self.conn, exception_id, "revoke", "admin")
        self.assertEqual(command()["dropped"], 3)

    def test_drops_by_a_manual_exception_show_on_the_command(self):
        exception_id = process_learning.detail(self.conn, "web01")["exceptions"][0]["id"]
        process_learning.change_exception(self.conn, exception_id, "revoke", "admin")
        process_learning.add_exception(self.conn, "web01", {"exe": PG, "args": [PG, "-U", "postgres"]},
                                       "database health check", 30, "admin")
        self.send(audit_event())
        self.assertEqual({p["exe"]: p["dropped"] for p in self.patterns()}[PG], 1)

    def test_only_the_matching_event_of_a_mixed_batch_is_dropped(self):
        other = audit_event(("/usr/bin/id",), "/usr/bin/id")
        result = self.send(audit_event(), other)
        self.assertEqual((result["accepted"], result["suppressed"]), (2, 1))
        self.assertEqual(self.stored(), self.base + 1)
        raw = " ".join(r[0] for r in self.conn.execute("SELECT raw FROM events ORDER BY id DESC LIMIT 1"))
        self.assertNotIn("pg_isready", raw)

    def test_different_arguments(self):
        self.assert_stored(audit_event((PG, "-U", "admin")))

    def test_failed_execution(self):
        self.assert_stored(audit_event(success="no", exit_code=-13))

    def test_other_user(self):
        self.assert_stored(audit_event(uid=1000))

    def test_login_user(self):
        self.assert_stored(audit_event(auid=1000))

    def test_from_a_terminal(self):
        self.assert_stored(audit_event(tty="pts0"))

    def test_other_security_label(self):
        self.assert_stored(audit_event(subj="unconfined"))

    def test_watched_key(self):
        self.assert_stored(audit_event(key="wp_identity"))

    def test_program_file_writable_by_others(self):
        self.assert_stored(audit_event(mode="0100757"))

    def test_program_file_not_owned_by_root(self):
        self.assert_stored(audit_event(owner=999))

    def test_another_server(self):
        self.assert_stored(audit_event(), host="db01", sender="token:web01")

    def test_another_sender_claiming_the_host(self):
        self.assert_stored(audit_event(), sender="token:other")

    def test_console_upload(self):
        self.assert_stored(audit_event(), sender="admin")

    def test_synthetic_upload(self):
        self.assert_stored(audit_event(), synthetic=True)

    def test_node_naming_another_host(self):
        self.send(audit_event(node="db01"))
        self.assertEqual(self.stored("db01"), 1)

    def test_incomplete_event(self):
        self.send([line for line in audit_event() if "type=CWD" not in line])
        self.assertEqual(self.stored(), self.base + 1)

    def test_extra_record_under_the_same_serial(self):
        event = audit_event()
        forged = event[1].replace('a2="postgres"', 'a2="other"')
        self.send(event + [event[0].replace("uid=0 ", "uid=5 "), forged])
        self.assertEqual(self.stored(), self.base + 1)

    def test_disabling_and_enabling_takes_effect_with_the_next_batch(self):
        exception_id = process_learning.detail(self.conn, "web01")["exceptions"][0]["id"]
        process_learning.change_exception(self.conn, exception_id, "disable", "admin")
        self.send(audit_event())
        self.assertEqual(self.stored(), self.base + 1)
        process_learning.change_exception(self.conn, exception_id, "enable", "admin")
        self.send(audit_event())
        self.assertEqual(self.stored(), self.base + 1)
        process_learning.change_exception(self.conn, exception_id, "revoke", "admin")
        self.send(audit_event())
        self.assertEqual(self.stored(), self.base + 2)
        self.assertEqual(next(p for p in self.patterns() if p["exe"] == PG)["status"], "pending")

    def test_expired_exception(self):
        self.conn.execute("UPDATE process_exceptions SET expires_at = '2000-01-01T00:00:00Z'")
        self.assert_stored(audit_event())

    def test_the_rest_of_a_dropped_event_in_a_later_batch_is_dropped_too(self):
        event = audit_event()
        self.send(event)
        self.send(event[2:])   # CWD, PATH, PROCTITLE again, as after a resend
        self.assertEqual(self.stored(), self.base)

    def test_an_event_split_across_batches_is_removed_once_whole(self):
        event = audit_event()
        self.send(event[:2])
        self.assertEqual(self.stored(), self.base + 1, "half an event cannot be judged, so it is kept")
        self.assertEqual(self.send(event[2:]).get("suppressed"), 1)
        self.assertEqual(self.stored(), self.base)

    def test_an_enabled_sigma_rule_keeps_what_it_matches(self):
        source = ["title: pg", "logsource:", "  product: linux", "detection:", "  s:", "    message|contains: pg_isready",
                  "  condition: s"]
        params = sigma.compile_rule(chr(10).join(source))["params"]
        self.conn.execute("INSERT INTO rules(id, name, description, severity, enabled, params, version, updated_at,"
                          " updated_by, techniques) VALUES ('sigma_pg','pg','d','low',1,?,1,'x','x','[]')",
                          (json.dumps(params),))
        self.send(audit_event())
        self.assertEqual(self.stored(), self.base + 1)

    def test_removing_the_endpoint_removes_its_patterns_and_exceptions(self):
        self.send(audit_event())
        endpoint_removal.remove_endpoint(self.conn, "web01", "admin")
        for table in ("process_patterns", "process_exceptions", "suppression_stats"):
            self.assertEqual(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)


class ReviewTests(Base):
    def test_a_program_reached_through_a_symbolic_link_can_be_approved(self):
        event = audit_event(("/usr/sbin/check",), "/usr/lib/check/run")
        link = event[3].replace("item=0", "item=2").replace("mode=0100755", "mode=0120777")
        self.learn(event[:4] + [link] + event[4:])
        self.assertIsNone(next(p for p in self.patterns() if p["exe"] == "/usr/lib/check/run")["blocked"])

    def test_what_is_advised_against_needs_confirmation(self):
        self.learn(audit_event(("/tmp/x",), "/tmp/x"), audit_event(success="no", exit_code=-1),
                   audit_event(("/usr/bin/tool", "--password", "hunter2"), "/usr/bin/tool"))
        blocked = [p for p in self.patterns() if p["blocked"]]
        self.assertEqual(len(blocked), 3)
        for p in blocked:
            with self.assertRaisesRegex(endpoints.EndpointError, "confirm it"):
                process_learning.approve(self.conn, "web01", [p["id"]], "because reasons", 30, "admin")
        self.assertNotIn("hunter2", json.dumps(self.patterns()))
        process_learning.approve(self.conn, "web01", [p["id"] for p in blocked], "because reasons", 30, "admin", True)
        out = self.send(audit_event(("/tmp/x",), "/tmp/x"), audit_event(success="no", exit_code=-1),
                        audit_event(("/usr/bin/tool", "--password", "hunter2"), "/usr/bin/tool"))
        self.assertEqual(out["suppressed"], 3)
        # Only the outcome that was learned: the program that started is a different pattern from one that failed.
        self.assertNotIn("suppressed", self.send(audit_event(("/tmp/x",), "/tmp/x", success="no", exit_code=-2)))

    def test_an_interpreter_needs_confirmation(self):
        self.learn(audit_event(("/usr/bin/awk", "-f", "/etc/check.awk"), "/usr/bin/awk"))
        pid = next(p["id"] for p in self.patterns() if p["exe"] == "/usr/bin/awk")
        with self.assertRaisesRegex(endpoints.EndpointError, "runs other code"):
            process_learning.approve(self.conn, "web01", [pid], "health check", 30, "admin")
        process_learning.approve(self.conn, "web01", [pid], "health check", 30, "admin", acknowledge=True)

    def test_rejected_patterns_are_deleted_and_stay_stored(self):
        self.learn(audit_event())
        pid = next(p["id"] for p in self.patterns() if p["exe"] == PG)
        self.assertEqual(process_learning.reject(self.conn, "web01", [pid], "admin")["rejected"], 1)
        self.assertEqual(self.patterns(), [])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM process_patterns").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM process_groups").fetchone()[0], 0)
        with self.assertRaises(endpoints.EndpointError):
            process_learning.reject(self.conn, "web01", [pid], "admin")
        self.send(audit_event())
        self.assertEqual(self.stored(), 3)

    def test_manual_global_exception(self):
        process_learning.add_exception(self.conn, None, {"exe": PG, "args": [PG, "-U", "postgres"]},
                                       "health checks everywhere", 30, "admin")
        self.assertEqual(self.send(audit_event(), host="db01", sender="token:db01")["suppressed"], 1)
        self.assertEqual(self.send(audit_event())["suppressed"], 1)
        for bad in ({"exe": PG}, {"args": [PG]}, {"exe": "relative", "args": ["relative"]}):
            with self.assertRaises(endpoints.EndpointError):
                process_learning.add_exception(self.conn, None, bad, "too broad to allow", 30, "admin")

    def test_pattern_limit(self):
        limit, process_learning.PATTERN_LIMIT = process_learning.PATTERN_LIMIT, 2
        try:
            self.learn(*[audit_event((PG, str(i))) for i in range(5)])
            self.assertEqual(len(self.patterns()), 2)
        finally:
            process_learning.PATTERN_LIMIT = limit


class RecommendationTests(Base):
    def advice(self, exe, *args, count=5, parent=None, blocked=None):
        return recommendations.recommend(exe, [exe, *args], count, parent, blocked)["decision"]

    def test_the_table(self):
        for exe in ("/usr/bin/sudo", "/usr/bin/dash", "/usr/bin/python3.12", "/usr/bin/perl", "/usr/sbin/runc",
                    "/usr/bin/curl", "/usr/sbin/xtables-nft-multi"):
            self.assertEqual(self.advice(exe), "Keep", exe)
        for exe in ("/usr/bin/dpkg", "/usr/sbin/nginx", "/usr/sbin/apache2", "/usr/bin/something-new"):
            self.assertEqual(self.advice(exe), "Review", exe)
        for exe in (PG, "/usr/bin/uname", "/usr/bin/sleep"):
            self.assertEqual(self.advice(exe), "Candidate", exe)
        self.assertEqual(self.advice("/usr/bin/redis-cli", "ping"), "Candidate")
        self.assertEqual(self.advice("/usr/bin/redis-cli", "flushall"), "Review")
        self.assertEqual(recommendations.recommend("/usr/bin/dash", ["/bin/sh", "-c", "x"], 9)["decision"], "Keep")

    def test_context_lowers_a_candidate_and_keep_always_wins(self):
        self.assertEqual(self.advice("/usr/bin/uname", count=1), "Review")
        self.assertEqual(self.advice("/usr/local/../bin/uname"), "Candidate")
        self.assertEqual(self.advice("/srv/app/uname"), "Review")
        self.assertEqual(self.advice("/usr/bin/uname", parent="/usr/sbin/nginx"), "Review")
        self.assertEqual(self.advice("/usr/bin/uname", blocked="it was run from a terminal"), "Keep")
        self.assertEqual(self.advice("/usr/bin/sudo", count=100000), "Keep")

    def test_keep_is_advice_an_admin_can_override(self):
        args = ["/bin/sh", "-c", "pg_isready"]
        self.learn(audit_event(args, "/usr/bin/dash"), audit_event(args, "/usr/bin/dash"))
        pattern = next(p for p in self.patterns() if p["exe"] == "/usr/bin/dash")
        self.assertEqual(pattern["recommendation"]["decision"], "Keep")
        self.assertEqual(process_learning.detail(self.conn, "web01")["advice"]["Keep"], 1)
        self.assertTrue(pattern["override"] and pattern["confirm"])
        with self.assertRaisesRegex(endpoints.EndpointError, "advice is to keep.*confirm it"):
            process_learning.approve(self.conn, "web01", [pattern["id"]], "health check", 30, "admin")
        with self.assertRaisesRegex(endpoints.EndpointError, "advice is to keep.*confirm it"):
            process_learning.add_exception(self.conn, "web01", {"exe": "/usr/bin/dash", "args": args},
                                           "health check", 30, "admin")
        # One made without that confirmation, before the table said Keep, stops applying.
        self.conn.execute("INSERT INTO process_exceptions(host, conditions, reason, origin, created_at, created_by,"
                          " expires_at) VALUES ('web01',?,'old one','manual','x','x','2999-01-01T00:00:00Z')",
                          (json.dumps({"exe": "/usr/bin/dash", "args": args}),))
        self.assertNotIn("suppressed", self.send(audit_event(args, "/usr/bin/dash")))
        self.assertEqual(process_learning.detail(self.conn, "web01")["exceptions"][0]["state"], "not applied")

        made = process_learning.approve(self.conn, "web01", [pattern["id"]], "noisy check", 30, "admin", True)
        self.assertEqual(self.send(audit_event(args, "/usr/bin/dash"))["suppressed"], 1)
        states = {e["id"]: e["state"] for e in process_learning.detail(self.conn, "web01")["exceptions"]}
        self.assertEqual(states[made["created"][0]], "active")
        process_learning.change_exception(self.conn, made["created"][0], "revoke", "admin")
        self.assertNotIn("suppressed", self.send(audit_event(args, "/usr/bin/dash")))

    def test_a_manual_exception_for_a_kept_program_applies_once_confirmed(self):
        args = ["/bin/sh", "-c", "pg_isready"]
        self.learn(audit_event())
        process_learning.add_exception(self.conn, "web01", {"exe": "/usr/bin/dash", "args": args},
                                       "noisy check", 30, "admin", True)
        self.assertEqual(self.send(audit_event(args, "/usr/bin/dash"))["suppressed"], 1)
        with self.assertRaises(endpoints.EndpointError):   # the override mark is the server's to set
            process_learning.add_exception(self.conn, "web01", {"exe": PG, "args": [PG], "override": True},
                                           "sneaked in", 30, "admin", True)


class ApiTests(ServerTestCase):
    def test_routes(self):
        admin = self.client("admin")
        status, token, _ = admin.request("POST", "/api/tokens", {"name": "web01"})
        self.assertEqual(status, 201, token)
        sender = self.client()

        def upload():
            return sender.post("/api/ingest/upload?format=auditd&source=web01-audit",
                               raw=chr(10).join(audit_event()).encode(),
                               headers={"Authorization": "Bearer " + token["token"], "Content-Type": "text/plain"})

        self.assertEqual(upload()[0], 201)
        status, period, _ = admin.request("POST", "/api/endpoints/learning",
                                          {"host": "web01", "days": 1, "category": "process"})
        self.assertEqual(status, 201, period)
        upload()
        self.assertEqual(admin.request("POST", f"/api/endpoints/learning/{period['id']}/finish", {})[0], 200)
        status, info, _ = admin.request("GET", "/api/endpoints/process?host=web01")
        self.assertEqual((status, info["stage"], len(info["patterns"])), (200, "review", 1))
        status, made, _ = admin.request("POST", "/api/endpoints/process/approve", {
            "host": "web01", "pattern_ids": [info["patterns"][0]["id"]], "reason": "health check"})
        self.assertEqual(status, 201, made)
        status, result, _ = upload()
        self.assertEqual((status, result["accepted"], result["suppressed"]), (201, 1, 1))
        status, _, _ = admin.request("POST", f"/api/endpoints/process/exceptions/{made['created'][0]}/disable", {})
        self.assertEqual(status, 200)
        status, _, _ = admin.request("POST", "/api/endpoints/process/exceptions",
                                     {"conditions": {"exe": PG, "args": [PG]}, "reason": "no host given"})
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
