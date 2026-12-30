"""Behaviour groups over learned process executions (watchpost/process_groups.py)."""

import unittest

from tests.test_process_learning import Base, audit_event
from watchpost import endpoint_removal, endpoints, process_groups, process_learning
from watchpost.db import init_schema

RUNC = "/usr/sbin/runc"
CID = "bc4623eeb0053c5fb607c6bc4f335c208963c862aceb3513cbbcbeaf5c0a4d51"
OTHER_CID = "0f" * 32
TASK = "/run/containerd/io.containerd.runtime.v2.task/moby"
# The two commands that prompted this: only the temporary file and the PID file differ.
FIRST = ("412610417", "9a6cf0b9987d34178bb82c80a2b2aad64b7e64998b07b97a083ef73c7fba9009")
SECOND = ("4008881753", "9f811d4136c85ca9379e418c5c6194aafdfc175ab9664f72b943b4aac0dbf87c")


def runc(temp=FIRST[0], pid=FIRST[1], container=CID, operation="exec", extra=("--detach",), positional=None,
         root="/var/run/docker/runtime-runc/moby"):
    task = f"{TASK}/{container}"
    return ("runc", "--root", root, "--log", f"{task}/log.json", "--log-format", "json", "--systemd-cgroup",
            operation, "--process", f"/tmp/runc-process{temp}", *extra, "--pid-file", f"{task}/{pid}.pid",
            positional or container)


def event(args=None, **kwargs):
    return audit_event(args or runc(), kwargs.pop("exe", RUNC), **kwargs)


def item(args, exe=RUNC, parent=None, **facts):
    known = {"uid": 0, "euid": 0, "auid": 4294967295, "cwd": "/", "subject": "docker-default", "tty": "(none)"}
    known.update(facts)
    known["tty"] = None if known["tty"] == "(none)" else known["tty"]
    return process_groups.describe(exe, list(args), known, "success", parent)


class NormaliseTests(unittest.TestCase):
    def test_the_two_runc_commands_are_one_command(self):
        first, second = (process_groups.normalise(RUNC, runc(*pair)) for pair in (FIRST, SECOND))
        self.assertEqual(first["args"], second["args"])
        self.assertEqual(" ".join(first["args"]), (
            "runc --root /var/run/docker/runtime-runc/moby --log <containerd-log-path> --log-format json"
            " --systemd-cgroup exec --process /tmp/runc-process* --detach --pid-file <containerd-pid-file>"
            " <container-id>"))
        self.assertEqual(first["variables"]["Temporary process file"], "/tmp/runc-process412610417")
        self.assertEqual(second["variables"]["PID file"], f"{TASK}/{CID}/{SECOND[1]}.pid")
        self.assertEqual(first["variables"]["Container ID"], CID)
        self.assertEqual(first["task_dir"], TASK)

    def test_only_recognised_values_are_replaced(self):
        same = ["tool", "--id", CID, "--process", "/tmp/runc-process123", "4008881753"]
        self.assertEqual(process_groups.normalise("/usr/bin/tool", same)["args"], same)
        for exe in ("/tmp/runc", "/srv/runc", "/usr/../tmp/runc"):
            self.assertEqual(process_groups.normalise(exe, runc())["args"], list(runc()), exe)
        odd = process_groups.normalise(RUNC, runc(temp="../../etc/x"))["args"]
        self.assertIn("/tmp/runc-process../../etc/x", odd)

    def test_a_second_container_in_one_command_stays_visible(self):
        args = process_groups.normalise(RUNC, runc(positional=OTHER_CID))["args"]
        self.assertEqual(args[-1], OTHER_CID)

    def test_missing_values(self):
        for exe, args in ((None, None), ("", []), (RUNC, []), (RUNC, ["runc", "--process"])):
            process_groups.normalise(exe, args)
        self.assertIsNone(item(("runc",))["operation"])


class SimilarityTests(unittest.TestCase):
    def differs(self, a, b):
        return process_groups.similarity(a, b)

    def test_generated_values_score_100(self):
        self.assertEqual(self.differs(item(runc(*FIRST)), item(runc(*SECOND)))[0], 100)
        self.assertEqual(self.differs(item(runc()), item(runc(container=OTHER_CID)))[0], 100)

    def test_every_material_difference_changes_the_signature(self):
        base = item(runc())
        for name, other in {
            "meaningful argument": item(runc(root="/run/other-runtime")),
            "operation": item(runc(operation="delete")),
            "flags": item(runc(extra=("--detach", "--privileged-x"))),
            "user": item(runc(), uid=1000, euid=1000),
            "terminal": item(runc(), tty="pts0"),
            "security context": item(runc(), subject="unconfined"),
            "namespace": item(tuple(a.replace("/moby/", "/k8s.io/") for a in runc())),
        }.items():
            self.assertNotEqual(process_groups.signature(base), process_groups.signature(other), name)
            self.assertLess(self.differs(base, other)[0], 100, name)
        self.assertNotEqual(process_groups.signature(base),
                            process_groups.signature({**base, "outcome": "failure"}))

    def test_parent(self):
        unknown, shim, shell = (item(runc(), parent=p) for p in (None, "/usr/bin/containerd-shim", "/usr/bin/dash"))
        self.assertEqual(self.differs(unknown, shim), (95, ["parent"]))
        self.assertEqual(self.differs(shim, shell), (95, ["parent"]))


class LearningTests(Base):
    def groups(self, host="web01"):
        return process_learning.detail(self.conn, host)["groups"]["items"]

    def runc_groups(self, host="web01"):
        return [g for g in self.groups(host) if g["exe"] == RUNC]

    def test_similar_executions_make_one_group_that_keeps_every_original(self):
        alerts = self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        self.learn(event(runc(*FIRST)), event(runc(*SECOND)))
        group, = self.runc_groups()
        self.assertEqual((group["count"], group["operation"], group["similarity"]), (2, "exec", 100))
        self.assertEqual(group["recommendation"]["decision"], "Keep")
        self.assertEqual(sorted(group["variables"]["Temporary process file"]["values"]),
                         ["/tmp/runc-process4008881753", "/tmp/runc-process412610417"])
        self.assertEqual(sorted(o["args"][10] for o in group["observations"]),
                         ["/tmp/runc-process4008881753", "/tmp/runc-process412610417"])
        self.assertEqual(group["observations"][0]["changed"], [4, 10, 13, 14])
        # Learning stores everything and raises nothing.
        self.assertEqual(self.stored(), 3)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], alerts)

    def test_a_third_event_counts_in_a_later_batch_and_a_different_one_does_not(self):
        self.send(audit_event(("/usr/bin/true",), "/usr/bin/true"))
        endpoints.start_learning(self.conn, "web01", 1, "admin", "process")
        self.send(event(runc(*FIRST)))
        self.send(event(runc(*SECOND)))
        self.send(event(runc("77", "ab" * 32)), event(runc(operation="delete")))
        counts = sorted((g["operation"], g["count"]) for g in self.runc_groups())
        self.assertEqual(counts, [("delete", 1), ("exec", 3)])
        # Another operation scores 70: separate, and not even a near miss.
        self.assertIsNone(next(g for g in self.runc_groups() if g["operation"] == "exec")["related"])

    def test_a_near_miss_is_shown_and_not_merged(self):
        self.learn(event(), event(runc(extra=("--detach", "--no-new-privs"))))
        related = self.runc_groups()[0]["related"]
        self.assertEqual((related["score"], related["match"], related["differs"]),
                         (80, "possible", ["flags", "arguments"]))

    def test_another_security_label_sends_a_candidate_to_review(self):
        self.learn(audit_event(), audit_event(), audit_event(subj="unconfined"), audit_event(subj="unconfined"))
        self.assertEqual({g["recommendation"]["decision"] for g in self.groups() if g["name"] == "pg_isready"},
                         {"Review"})

    def test_other_programs_group_without_rules_of_their_own(self):
        self.learn(audit_event(), audit_event(), audit_event(uid=1000), audit_event(success="no", exit_code=-1))
        groups = [g for g in self.groups() if g["name"] == "pg_isready"]
        self.assertEqual(sorted(g["count"] for g in groups), [1, 1, 2])
        common = next(g for g in groups if g["count"] == 2)
        self.assertEqual((common["recommendation"]["decision"], common["variables"]), ("Candidate", {}))
        self.assertEqual(next(g for g in groups if g["outcome"] == "failure")["recommendation"]["decision"], "Keep")

    def test_unknown_program_is_review_and_a_shell_is_keep(self):
        self.learn(audit_event(("/usr/bin/newthing",), "/usr/bin/newthing"),
                   audit_event(("/bin/sh", "-c", "id"), "/usr/bin/dash"))
        advice = {g["name"]: g["recommendation"]["decision"] for g in self.groups()}
        self.assertEqual((advice["newthing"], advice["dash"]), ("Review", "Keep"))

    def test_a_group_that_changes_every_run_does_not_fill_the_pattern_table(self):
        self.learn(*[event(runc(str(1000 + n))) for n in range(process_groups.VARIANTS_PER_GROUP + 15)])
        self.learn(*[event(runc(str(5000 + n))) for n in range(5)])
        group, = self.runc_groups()
        self.assertEqual(group["count"], process_groups.VARIANTS_PER_GROUP + 20)
        kept = self.conn.execute("SELECT COUNT(*) FROM process_patterns WHERE exe = ?", (RUNC,)).fetchone()[0]
        self.assertEqual(kept, process_groups.VARIANTS_PER_GROUP)
        self.assertTrue(group["variables"]["Temporary process file"]["more"])

    def test_servers_are_grouped_apart_and_counted_together(self):
        self.learn(event(runc(*FIRST)))
        self.learn(event(runc(*SECOND)), host="web02")
        for host in ("web01", "web02"):
            group, = self.runc_groups(host)
            self.assertEqual((group["count"], group["servers"]), (1, 2))

    def test_patterns_learned_before_groups_are_grouped_at_start(self):
        self.learn(event(runc(*FIRST)), event(runc(*SECOND)))
        self.conn.execute("DELETE FROM process_groups")
        self.conn.execute("UPDATE process_patterns SET group_id = NULL")
        init_schema(self.conn)
        group, = self.runc_groups()
        self.assertEqual((group["count"], len(group["observations"])), (2, 2))
        init_schema(self.conn)
        self.assertEqual(self.runc_groups()[0]["count"], 2, "a second start counts nothing twice")

    def test_excluding_a_command_with_changing_names_covers_every_run(self):
        self.learn(event(runc(*FIRST)), event(runc(*SECOND)))
        row, = [p for p in process_learning.detail(self.conn, "web01")["patterns"] if p["exe"] == RUNC]
        self.assertEqual((row["count"], len(row["ids"]), row["varies"], row["confirm"]), (2, 2, True, True))
        self.assertIn("<container-id>", row["args"])
        with self.assertRaisesRegex(endpoints.EndpointError, "confirm it"):
            process_learning.approve(self.conn, "web01", [row["id"]], "docker health check", 30, "admin")
        made = process_learning.approve(self.conn, "web01", row["ids"], "docker health check", 30, "admin", True)
        self.assertEqual(len(made["created"]), 1)
        later = event(runc("999", "ab" * 32, container=OTHER_CID))
        self.assertEqual(self.send(later)["suppressed"], 1)
        self.assertNotIn("suppressed", self.send(event(runc(operation="delete"))), "another operation")
        self.assertNotIn("suppressed", self.send(event(runc(root="/run/other"))), "another runtime")
        process_learning.change_exception(self.conn, made["created"][0], "revoke", "admin")
        row, = [p for p in process_learning.detail(self.conn, "web01")["patterns"]
                if p["exe"] == RUNC and len(p["ids"]) == 2]
        self.assertEqual(row["status"], "pending")

    def test_removing_an_endpoint_removes_its_groups(self):
        self.learn(event())
        endpoint_removal.remove_endpoint(self.conn, "web01", "admin")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM process_groups").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
