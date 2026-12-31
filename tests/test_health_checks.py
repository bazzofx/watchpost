"""Health checks, tags and the tightened Keep and Candidate rules."""

import json
import time
import unittest
from unittest import mock

from tests.test_process_learning import Base, audit_event
from watchpost import endpoints, health_checks, process_learning, recommendations

PG_BIN = "/usr/lib/postgresql/18/bin/pg_isready"
SHELL = ("/bin/sh", "-c", "pg_isready -U postgres")
WRAPPER = ("/usr/bin/perl", "/usr/bin/pg_isready", "-U", "postgres")
PROGRAM = (PG_BIN, "-U", "postgres")


def execution(args, exe, pid, ppid, **kwargs):
    """audit_event with a chosen process number and parent number."""
    lines = audit_event(args, exe, **kwargs)
    head = lines[0].split(" items=2 ")[0]
    number = lines[0].split(" pid=")[1].split(" ")[0]
    lines[0] = lines[0].replace("ppid=15041", f"ppid={ppid}").replace(f" pid={number} ", f" pid={pid} ", 1)
    assert head
    return lines


def healthcheck(start=9000, command=SHELL[2], root="/usr/sbin/runc", **kwargs):
    """runc, then sh -c, the Perl wrapper and pg_isready, as Docker's healthcheck runs them."""
    runc = execution((root, "exec", "x"), root, start, 1)
    shell = execution(("/bin/sh", "-c", command), "/usr/bin/dash", start + 1, start, **kwargs)
    wrapper = execution(WRAPPER, "/usr/bin/perl", start + 2, start + 1, **kwargs)
    program = execution(PROGRAM, PG_BIN, start + 3, start + 1, **kwargs)
    return [runc, shell, wrapper, program]


def docker_healthcheck(start, shim=1458, shell_parent=None, root="/var/run/docker/runtime-runc/moby"):
    """As on a real host: runc has ended, so the shell's parent is the shim that ran `runc exec`."""
    args = ("runc", "--root", root, "exec", "--process", "/tmp/runc-process1", "--detach", "x")
    runc = execution(args, "/usr/sbin/runc", start, shim)
    shell, wrapper, program = healthcheck(start)[1:]
    shell = execution(SHELL, "/usr/bin/dash", start + 1, shell_parent or shim)
    return [runc, shell, wrapper, program]


class GrammarTests(unittest.TestCase):
    def shell(self, command):
        return health_checks.step("/usr/bin/dash", ["/bin/sh", "-c", command])

    def test_accepted_forms(self):
        for command in ("pg_isready", "pg_isready -U postgres", "pg_isready -U app -d shop -h localhost -p 5432 -q"):
            self.assertTrue(self.shell(command), command)

    def test_anything_more_is_not_a_health_check(self):
        for command in ("pg_isready -U postgres; id", "pg_isready && curl x", "pg_isready | nc h 1", "pg_isready\nid",
                        "pg_isready -U $(id)", "pg_isready -U `id`", "pg_isready > /tmp/x", "PGHOST=x pg_isready",
                        "/tmp/pg_isready", "pg_isready  -U postgres", "pg_isready -h evil.example", "pg_isready -p 99999",
                        "pg_isready -d host=10.0.0.9", "pg_isready -U a -U b", "pg_isready -U", "pg_isreadyx"):
            self.assertIsNone(self.shell(command), command)
        self.assertIsNone(health_checks.step("/usr/bin/bash", list(SHELL)))
        self.assertIsNone(health_checks.step("/usr/bin/dash", [*SHELL, "extra"]))
        self.assertIsNone(health_checks.step("/tmp/pg_isready", ["/tmp/pg_isready"]))


class RuleTests(unittest.TestCase):
    def advice(self, *args, exe=None, parent=None):
        return recommendations.recommend(exe or args[0], list(args), 5, parent)

    def test_the_holes_are_closed(self):
        for name in ("gpasswd", "groupmod", "groupdel", "visudo", "chage", "crontab", "at", "adduser", "ash"):
            self.assertEqual(self.advice(f"/usr/bin/{name}")["decision"], "Keep", name)
        for command in ("find / -exec /bin/sh ;", "find /var/log -delete", "date -s 2020-01-01", "hostname evil",
                        "mysqladmin ping shutdown", "redis-cli -h 10.0.0.9 ping", "logger root logged in",
                        "pg_isready -h 10.0.0.9"):
            name, *rest = command.split()
            self.assertEqual(self.advice(f"/usr/bin/{name}", *rest)["decision"], "Review", command)
        for command in ("uname -s", "hostname -f", "date +%s", "id -u", "whoami", "sleep 5", "seq 1 5",
                        "redis-cli ping", "mysqladmin -u root ping"):
            name, *rest = command.split()
            self.assertEqual(self.advice(f"/usr/bin/{name}", *rest)["decision"], "Candidate", command)

    def test_arguments_that_change_things_or_show_secrets(self):
        for args in (["/usr/bin/systemd-notify", "--pid=1", "--ready"], ["/usr/bin/ps", "auxeww"],
                     ["/usr/bin/hostname", ""]):
            self.assertEqual(recommendations.recommend(args[0], args, 5)["decision"], "Review", args)
        for args in (["/usr/bin/systemd-notify", "--ready"], ["/usr/bin/ps", "-ef"], ["/usr/bin/ps", "aux"]):
            self.assertEqual(recommendations.recommend(args[0], args, 5)["decision"], "Candidate", args)

    def test_another_program_cannot_borrow_a_candidate_name(self):
        self.assertEqual(self.advice("uname", exe="/usr/bin/rm")["decision"], "Review")
        self.assertEqual(self.advice("pidof", "nginx", exe="/usr/sbin/killall5")["decision"], "Candidate")
        self.assertEqual(self.advice("killall5", exe="/usr/sbin/killall5")["decision"], "Review")

    def test_tags_describe_and_never_decide(self):
        self.assertEqual(self.advice("/usr/bin/sudo")["tags"], ["Privilege escalation event", "Security event"])
        self.assertEqual(self.advice("/usr/bin/unheard-of")["tags"], ["Unknown behaviour"])
        blocked = recommendations.recommend(PG_BIN, list(PROGRAM), 5, None, "it failed")
        self.assertEqual((blocked["decision"], blocked["tags"]), ("Keep", ["Health check event"]))

    def test_the_shell_health_check_with_its_parent(self):
        found = self.advice(*SHELL, exe="/usr/bin/dash", parent="/usr/sbin/runc")
        self.assertEqual((found["decision"], found["tags"], found["global_rule"]),
                         ("Candidate", ["Health check event"], "shell execution is advised Keep"))
        for parent in (None, "/usr/bin/bash", "/tmp/runc"):
            self.assertEqual(self.advice(*SHELL, exe="/usr/bin/dash", parent=parent)["decision"], "Keep", parent)


class SuppressionTests(Base):
    def setUp(self):
        super().setUp()
        self.learn(*healthcheck(), *healthcheck(9100))

    def by_exe(self, exe):
        return next(p for p in self.patterns() if p["exe"] == exe)

    def approve_all(self):
        ids = [self.by_exe(exe)["id"] for exe in ("/usr/bin/dash", "/usr/bin/perl", PG_BIN)]
        process_learning.approve(self.conn, "web01", ids, "postgres healthcheck", 30, "admin", True)

    def dropped(self, *events, **send):
        return self.send(*events, **send).get("suppressed", 0)

    def test_all_three_steps_are_candidates_and_runc_stays_kept(self):
        for exe in ("/usr/bin/dash", "/usr/bin/perl", PG_BIN):
            pattern = self.by_exe(exe)
            self.assertEqual((pattern["recommendation"]["decision"], pattern["recommendation"]["tags"],
                              pattern["blocked"]), ("Candidate", ["Health check event"], None), exe)
        self.assertEqual(self.by_exe("/usr/sbin/runc")["recommendation"]["decision"], "Keep")

    def test_approval_drops_the_three_steps_and_keeps_runc(self):
        with self.assertRaisesRegex(endpoints.EndpointError, "runs other code"):
            process_learning.approve(self.conn, "web01", [self.by_exe("/usr/bin/dash")["id"]], "health", 30, "admin")
        self.assertEqual(self.dropped(*healthcheck(9200)), 0, "nothing before approval")
        self.approve_all()
        before = self.stored()
        self.assertEqual(self.dropped(*healthcheck(9300)), 3)
        self.assertEqual(self.stored(), before + 1)
        states = {e["state"] for e in process_learning.detail(self.conn, "web01")["exceptions"]}
        self.assertEqual(states, {"active"})

    def test_anything_unexpected_is_stored(self):
        self.approve_all()
        cases = {
            "another parent": healthcheck(9400, root="/usr/bin/bash"),
            "another command": healthcheck(9500, command="pg_isready -U postgres; id")[:2],
            "terminal": healthcheck(9600, tty="pts0"),
            "another label": healthcheck(9700, subj="unconfined"),
            "a login user": healthcheck(9800, auid=1000),
            "failed to start": healthcheck(9900, success="no", exit_code=-2),
            "another folder": healthcheck(10000, cwd="/tmp"),
        }
        for name, events in cases.items():
            self.assertEqual(self.dropped(*events), 0, name)

    def test_a_shell_left_to_the_shim_is_tied_to_runc_exec(self):
        self.approve_all()
        self.assertEqual(self.dropped(*docker_healthcheck(15000)), 3)
        self.assertEqual(self.dropped(*docker_healthcheck(15100, shell_parent=777)), 0, "another parent process")
        self.assertEqual(self.dropped(*docker_healthcheck(15200, root="/tmp/mine")), 0, "not Docker's runc")
        first = docker_healthcheck(15300)
        second = docker_healthcheck(15400)[1:]
        self.assertEqual(self.dropped(*first, *second), 3, "one runc exec vouches for one shell")

    def test_a_health_check_split_across_uploads_is_still_dropped(self):
        self.approve_all()
        for number, cut in enumerate((1, 2, 3)):
            chain = docker_healthcheck(16000 + 100 * number)
            before = self.stored()
            self.assertEqual(self.dropped(*chain[:cut]) + self.dropped(*chain[cut:]), 3, f"cut after {cut}")
            self.assertEqual(self.stored(), before + 1, "only runc is stored")

    def test_a_parent_from_an_earlier_upload_is_forgotten_after_a_while(self):
        self.approve_all()
        with mock.patch.object(process_learning, "CARRY_SECONDS", -1):
            chain = docker_healthcheck(17000)
            self.send(*chain[:1])
            self.assertEqual(self.dropped(*chain[1:]), 0)

    def test_an_upload_from_another_sender_lends_no_parent(self):
        self.approve_all()
        chain = docker_healthcheck(18000)
        self.send(*chain[:2], sender="token:other")
        self.assertEqual(self.dropped(*chain[2:]), 0)

    def test_one_runc_exec_vouches_for_one_shell_across_uploads(self):
        self.approve_all()
        first = docker_healthcheck(19000)
        self.assertEqual(self.dropped(*first), 3)
        self.assertEqual(self.dropped(*docker_healthcheck(19100)[1:]), 0)

    def test_an_unseen_parent_is_stored(self):
        self.approve_all()
        self.assertEqual(self.dropped(healthcheck(11000)[1]), 0, "runc never seen")

    def test_a_server_that_starts_pg_isready_is_still_seen(self):
        period = endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        args = (PG_BIN, "-U", "app")
        self.send(execution(("/usr/sbin/nginx",), "/usr/sbin/nginx", 20000, 1),
                  execution(args, PG_BIN, 20001, 20000), execution(args, PG_BIN, 20002, 20000))
        endpoints.finish_learning(self.conn, period["id"], "admin")
        pattern = next(p for p in self.patterns() if p["args"] == list(args))
        self.assertEqual((pattern["parent_exe"], pattern["recommendation"]["decision"]),
                         ("/usr/sbin/nginx", "Review"))

    def test_an_unconfirmed_manual_exception_does_not_reach_a_kept_program(self):
        args = list(SHELL)
        with self.assertRaisesRegex(endpoints.EndpointError, "confirm it"):
            process_learning.add_exception(self.conn, "web01", {"exe": "/usr/bin/dash", "args": args,
                                                                "parent": "/usr/sbin/runc"}, "health", 30, "admin")
        conditions = json.dumps({"exe": "/usr/bin/dash", "args": args, "parent": "/usr/sbin/runc"})
        self.conn.execute("INSERT INTO process_exceptions(host, conditions, reason, origin, created_at, created_by,"
                          " expires_at) VALUES ('web01',?,'by hand','manual','x','x','2999-01-01T00:00:00Z')",
                          (conditions,))
        self.assertEqual(self.dropped(*healthcheck(11100)), 0)

    def test_an_unseen_parent_does_not_undo_what_was_learned(self):
        period = endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.send(healthcheck(12000)[1])
        endpoints.finish_learning(self.conn, period["id"], "admin")
        self.assertIsNone(self.by_exe("/usr/bin/dash")["blocked"])

    def test_another_parent_is_remembered(self):
        period = endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.send(*healthcheck(13000, root="/usr/bin/bash")[:2])
        self.send(*healthcheck(13100)[:2])
        endpoints.finish_learning(self.conn, period["id"], "admin")
        pattern = self.by_exe("/usr/bin/dash")
        self.assertEqual(pattern["recommendation"]["decision"], "Keep")
        with self.assertRaisesRegex(endpoints.EndpointError, "confirm it"):
            process_learning.approve(self.conn, "web01", [pattern["id"]], "health", 30, "admin")

    def test_relearning_unblocks_a_pattern_learned_under_the_old_rule(self):
        for table in ("process_patterns", "process_groups"):
            self.conn.execute(f"UPDATE {table} SET blocked = 'shell execution is always kept'"
                              " WHERE exe = '/usr/bin/dash'")
        self.assertEqual(self.by_exe("/usr/bin/dash")["recommendation"]["decision"], "Keep")
        period = endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.send(*healthcheck(14000))
        endpoints.finish_learning(self.conn, period["id"], "admin")
        self.assertEqual(self.by_exe("/usr/bin/dash")["recommendation"]["decision"], "Candidate")
        group = next(g for g in process_learning.detail(self.conn, "web01")["groups"]["items"]
                     if g["exe"] == "/usr/bin/dash")
        self.assertEqual(group["recommendation"]["decision"], "Candidate")


class RemovalTests(Base):
    def setUp(self):
        super().setUp()
        self.learn(audit_event(), audit_event(), audit_event(("/usr/bin/uname", "-s"), "/usr/bin/uname"))

    def groups(self):
        return {g["name"]: g for g in process_learning.detail(self.conn, "web01")["groups"]["items"]}

    def test_removing_commands_and_groups_keeps_events(self):
        stored = self.stored()
        uname = next(p for p in self.patterns() if p["exe"] == "/usr/bin/uname")
        done = process_learning.remove(self.conn, "web01", "admin", pattern_ids=[uname["id"]])
        self.assertEqual((done["removed"], done["groups"]), (1, 1))
        self.assertNotIn("uname", self.groups())
        process_learning.remove(self.conn, "web01", "admin", group_ids=[self.groups()["pg_isready"]["id"]])
        self.assertNotIn("pg_isready", self.groups())
        self.assertNotIn("/usr/lib/postgresql/18/bin/pg_isready", [p["exe"] for p in self.patterns()])
        self.assertEqual(self.stored(), stored)

    def test_everything_leaves_what_was_approved(self):
        pid = next(p["id"] for p in self.patterns() if p["exe"].endswith("pg_isready"))
        process_learning.approve(self.conn, "web01", [pid], "health check", 30, "admin")
        process_learning.remove(self.conn, "web01", "admin", everything=True)
        self.assertEqual([p["id"] for p in self.patterns()], [pid])
        self.assertEqual(list(self.groups()), ["pg_isready"])
        with self.assertRaisesRegex(endpoints.EndpointError, "nothing to remove"):
            process_learning.remove(self.conn, "web01", "admin", everything=True)

    def test_bad_requests_and_another_server(self):
        for kwargs in ({}, {"pattern_ids": "1"}, {"group_ids": [True]}):
            with self.assertRaises(endpoints.EndpointError):
                process_learning.remove(self.conn, "web01", "admin", **kwargs)
        self.send(audit_event(), host="web02")
        with self.assertRaisesRegex(endpoints.EndpointError, "nothing to remove"):
            process_learning.remove(self.conn, "web02", "admin", pattern_ids=[p["id"] for p in self.patterns()])


if __name__ == "__main__":
    unittest.main()
