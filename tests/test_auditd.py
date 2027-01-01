"""Auditd host telemetry: parsing and grouping, redaction, storage, and the shipper's batching."""

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests.helpers import ServerTestCase
from watchpost import normalize

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import shipper  # noqa: E402

STAMP = "1798538400.123"
AT = "x86_64"


def record(kind, fields, serial=1, stamp=STAMP, names=None):
    enriched = "\x1d" + names if names else ""
    return f"type={kind} msg=audit({stamp}:{serial}): {fields}{enriched}"


def syscall(number, serial=1, items=0, success="yes", exit_code=0, key="wp_identity", auid=1000, uid=0, euid=0,
            a=("0", "0", "0"), comm="nano", exe="/usr/bin/nano", pid=2841, arch="c000003e", names=None):
    who = "" if auid == 4294967295 else 'AUID="kali" '
    names = names or f'{who}UID="{"root" if uid == 0 else "www-data"}" EUID="{"root" if euid == 0 else "www-data"}"'
    return record("SYSCALL", f'arch={arch} syscall={number} success={success} exit={exit_code} a0={a[0]} a1={a[1]} '
                             f'a2={a[2]} a3=0 items={items} ppid=1 pid={pid} auid={auid} uid={uid} euid={euid} '
                             f'tty=pts0 ses=3 comm="{comm}" exe="{exe}" key="{key}"', serial, names=names)


def path(item, name, nametype, serial=1):
    return record("PATH", f'item={item} name="{name}" nametype={nametype}', serial)


def parse(*lines, source="web01-audit"):
    events, rejections = normalize.parse_payload("\n".join(lines), "auditd", source)
    assert not rejections, rejections
    return events


def one(*lines, **kwargs):
    events = parse(*lines, **kwargs)
    assert len(events) == 1, events
    return events[0]


def file_call(number, *items, a=("0", "0", "0"), **kwargs):
    paths = [path(i, name, kind) for i, (name, kind) in enumerate(items)]
    return one(syscall(number, items=len(items), a=a, **kwargs), *paths)


class OperationTests(unittest.TestCase):
    ETC = ("/etc/", "PARENT")

    def test_names(self):
        write = ("ffffff9c", "55d", "401")      # openat flags O_WRONLY|O_APPEND
        read = ("ffffff9c", "55d", "0")
        create = ("ffffff9c", "55d", "241")     # O_CREAT, but the file was there already
        cases = [
            (257, write, [self.ETC, ("/etc/passwd", "NORMAL")], "File Modified"),
            (257, read, [self.ETC, ("/etc/passwd", "NORMAL")], "File Opened"),
            (257, create, [self.ETC, ("/etc/passwd", "NORMAL")], "File Modified"),
            (257, create, [self.ETC, ("/etc/passwd", "CREATE")], "File Created"),
            (263, read, [self.ETC, ("/etc/x", "DELETE")], "File Deleted"),
            (263, ("0", "0", "200"), [self.ETC, ("/etc/d", "DELETE")], "Directory Deleted"),
            (84, read, [self.ETC, ("/etc/d", "DELETE")], "Directory Deleted"),
            (258, read, [self.ETC, ("/etc/d", "CREATE")], "Directory Created"),
            (83, read, [self.ETC, ("/etc/d", "CREATE")], "Directory Created"),
            (268, read, [("/etc/passwd", "NORMAL")], "File Permissions Changed"),
            (91, ("0", "1a4", "0"), [("/etc/passwd", "NORMAL")], "File Permissions Changed"),
            (91, ("0", "9ed", "0"), [("/usr/bin/x", "NORMAL")], "Setuid Bit Set"),
            (260, read, [("/etc/passwd", "NORMAL")], "File Ownership Changed"),
            (93, read, [("/etc/passwd", "NORMAL")], "File Ownership Changed"),
        ]
        for number, args, items, expected in cases:
            with self.subTest(syscall=number, expected=expected):
                event = file_call(number, *items, a=args)
                self.assertEqual(event["operation"], expected)
                self.assertEqual(event["event_type"], "file_access")

    def test_rename_over_an_existing_file_is_a_replacement(self):
        event = file_call(316, self.ETC, self.ETC, ("/etc/passwd+", "DELETE"), ("/etc/passwd", "DELETE"),
                          ("/etc/passwd", "CREATE"), comm="useradd", exe="/usr/sbin/useradd")
        self.assertEqual((event["operation"], event["file_path"]), ("File Replaced", "/etc/passwd"))
        self.assertEqual(json.loads(event["related_paths"]), ["/etc/passwd+"])
        self.assertEqual((event["category"], event["severity"]), ("identity", "medium"))

    def test_rename_to_a_new_name(self):
        event = file_call(82, self.ETC, ("/etc/a", "DELETE"), ("/etc/b", "CREATE"))
        self.assertEqual((event["operation"], event["file_path"]), ("File Renamed", "/etc/b"))
        self.assertEqual(json.loads(event["related_paths"]), ["/etc/a"])

    def test_who_did_it(self):
        sudo = file_call(257, ("/etc/passwd", "NORMAL"))
        self.assertEqual((sudo["user"], sudo["effective_user"], sudo["auid"]), ("kali", "root", 1000))
        web = file_call(257, ("/etc/passwd", "NORMAL"), auid=4294967295, uid=33, euid=33)
        self.assertEqual((web["user"], web["auid"]), ("www-data", 4294967295))
        self.assertNotIn("4294967295", web["message"])

    def test_failed_attempt_keeps_its_name(self):
        event = file_call(257, ("/etc/shadow", "NORMAL"), a=("0", "0", "1"), success="no", exit_code=-13)
        self.assertEqual((event["operation"], event["outcome"]), ("File Modified", "failure"))
        self.assertIn("[Failed: permission denied]", event["message"])

    def test_modules_and_commands(self):
        load = one(syscall(313, key="wp_kernel_modules"), record("KERN_MODULE", 'name="dummy"'))
        self.assertEqual((load["operation"], load["category"], load["event_type"], load["severity"], load["file_path"]),
                         ("Kernel Module Loaded", "kernel", "process_start", "medium", "dummy"))
        self.assertEqual(one(syscall(129, arch="40000003", key="wp_kernel_modules"))["operation"],
                         "Kernel Module Unloaded")
        run = one(syscall(59, key="wp_exec", exe="/usr/bin/curl"),
                  record("EXECVE", 'argc=2 a0="curl" a1=2D2D76657273696F6E'))
        self.assertEqual((run["operation"], run["category"], run["cmdline"]),
                         ("Process Executed", "process", "curl --version"))
        self.assertEqual(one(syscall(322, key="wp_exec", exe="/usr/bin/sudo"))["category"], "privilege")

    def test_rule_changes_and_program_records(self):
        added = one(record("CONFIG_CHANGE", 'auid=1000 ses=3 op=add_rule key="wp_cron" list=4 res=1'))
        self.assertEqual((added["operation"], added["category"]), ("Audit Rule Added", "scheduled task"))
        self.assertEqual(one(record("CONFIG_CHANGE", 'op=remove_rule key=(null) res=1'))["operation"],
                         "Audit Rule Removed")
        auth = one(record("USER_AUTH", "pid=9 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication "
                                       'acct="root" exe="/usr/sbin/sshd" addr=203.0.113.9 terminal=ssh res=failed\''))
        self.assertEqual((auth["category"], auth["event_type"], auth["outcome"], auth["user"], auth["src_ip"]),
                         ("authentication", "other", "failure", "root", "203.0.113.9"))
        self.assertIsNone(auth["session_id"])

    def test_a_watched_file_replaced_stays_a_file_event(self):
        event = one(syscall(316, items=2), path(0, "/etc/a", "DELETE"), path(1, "/etc/passwd", "CREATE"),
                    record("CONFIG_CHANGE", 'op=updated_rules path="/etc/passwd" key="wp_identity" res=1'))
        self.assertEqual(event["operation"], "File Renamed")


class GroupingTests(unittest.TestCase):
    def test_any_order_and_several_events_at_once(self):
        lines = [record("PROCTITLE", 'proctitle="nano"'), path(0, "/etc/passwd", "NORMAL"),
                 record("EOE", ""), syscall(257, serial=2, items=1), syscall(257, items=1),
                 path(0, "/etc/group", "NORMAL", serial=2), record("CWD", 'cwd="/home/kali"')]
        events = parse(*lines)
        self.assertEqual([e["file_path"] for e in events], ["/etc/passwd", "/etc/group"])
        self.assertEqual(events[0]["cwd"], "/home/kali")
        self.assertEqual(events[0]["host"], "web01")
        self.assertFalse(any(e["partial"] for e in events))

    def test_incomplete_groups_are_kept_and_marked(self):
        self.assertEqual(one(syscall(257, items=2), path(0, "/etc/passwd", "NORMAL"))["partial"], 1)
        self.assertEqual(one(path(0, "/etc/passwd", "NORMAL"))["partial"], 1)

    def test_relative_names_and_enriched_byte(self):
        event = one(syscall(257, items=1, a=("0", "0", "1")), record("CWD", 'cwd="/etc"'),
                    path(0, "passwd", "NORMAL"))
        self.assertEqual(event["file_path"], "/etc/passwd")
        self.assertIn("\x1d", event["raw"])
        self.assertEqual(event["user"], "kali")

    def test_other_lines_are_rejected(self):
        events, rejections = normalize.parse_payload("hello\n" + syscall(257), "auditd", "a-audit")
        self.assertEqual((len(events), len(rejections)), (1, 1))

    def test_auto_detection_does_not_pick_auditd(self):
        with self.assertRaises(normalize.EventError):
            normalize.parse_payload(syscall(257), "auto", "x")


class RedactionTests(unittest.TestCase):
    def assert_gone(self, event, *secrets):
        everything = json.dumps(event)
        for secret in secrets:
            self.assertNotIn(secret, everything)
            self.assertNotIn(secret.encode().hex().upper(), everything)

    def test_arguments_and_raw_records(self):
        cases = [
            ["tool", "--password", "hunter2"], ["tool", "--api-key=hunter2"], ["mysql", "-phunter2"],
            ["sshpass", "-p", "hunter2", "ssh", "host"], ["curl", "-u", "bob:hunter2", "http://x"],
            ["sh", "-c", "tool --password hunter2 now"], ["env", "DB_PASSWORD=hunter2", "run"],
            ["useradd", "-p", "hunter2", "bob"],
        ]
        for args in cases:
            with self.subTest(args=args):
                execve = f"argc={len(args)} " + " ".join(
                    f"a{i}={a.encode().hex().upper()}" for i, a in enumerate(args))
                title = "\0".join(args).encode().hex().upper()
                event = one(syscall(59, key="wp_exec"), record("EXECVE", execve),
                            record("PROCTITLE", f"proctitle={title}"))
                self.assert_gone(event, "hunter2")
                self.assertIn("[REDACTED]", event["raw"])

    def test_split_argument_sudo_command_and_typed_keys(self):
        token = "ghp_" + "a1" * 20
        event = one(syscall(59), record("EXECVE", f'argc=2 a0="echo" a1_len=44 a1[0]="{token[:10]}" a1[1]="{token[10:]}"'))
        self.assert_gone(event, token, token[10:])
        command = "tool --token hunter2".encode().hex().upper()
        event = one(record("USER_CMD", f"pid=1 uid=1000 auid=1000 msg='cwd=\"/\" cmd={command} res=success'"))
        self.assert_gone(event, "hunter2")
        typed = "hunter2\r".encode().hex().upper()
        self.assert_gone(one(record("USER_TTY", f"pid=1 uid=0 auid=1000 msg='data={typed}'")), "hunter2")


class StorageTests(ServerTestCase):
    def upload(self, *lines, source="web01-audit", fmt="auditd"):
        status, data, _ = self.client("admin").post(f"/api/ingest/upload?format={fmt}&source={source}",
                                                    raw="\n".join(lines).encode())
        self.assertEqual(status, 201, data)
        return data

    def rows(self, sql="SELECT * FROM events ORDER BY id"):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql)]
        finally:
            conn.close()

    def test_stored_once_and_completed_by_late_records(self):
        first = [syscall(257, items=1, a=("0", "0", "1"))]
        late = [path(0, "/etc/passwd", "NORMAL"), record("PROCTITLE", 'proctitle="nano"')]
        self.upload(*first)
        self.assertEqual(self.rows()[0]["partial"], 1)
        self.upload(*late)
        self.upload(*late)
        self.upload(*first, *late)
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["file_path"], rows[0]["partial"], rows[0]["operation"]),
                         ("/etc/passwd", 0, "File Modified"))

    def test_the_database_holds_no_secret(self):
        args = "tool\0--password\0hunter2".encode().hex().upper()
        self.upload(syscall(59, key="wp_exec"), record("EXECVE", 'argc=3 a0="tool" a1="--password" a2="hunter2"'),
                    record("PROCTITLE", f"proctitle={args}"))
        stored = json.dumps(self.rows())
        self.assertNotIn("hunter2", stored)
        self.assertNotIn("hunter2".encode().hex().upper(), stored)

    def test_search_by_the_new_fields(self):
        self.upload(syscall(316, items=2), path(0, "/etc/passwd+", "DELETE"), path(1, "/etc/passwd", "CREATE"))
        client = self.client("viewer")
        for query in ("category=identity", "operation=file%20renamed", "audit_key=wp_identity",
                      "file_path=/etc/passwd", "file_path=/etc/passwd%2B"):
            with self.subTest(query=query):
                self.assertEqual(client.get(f"/api/events?{query}")[1]["total"], 1)
        self.assertEqual(client.get("/api/hunt?q=category:identity+pid:2841")[1]["total"], 1)
        event = client.get("/api/events/1")[1]
        self.assertEqual(client.get("/api/events/1/ecs")[1]["process"]["pid"], 2841, event)

    def test_the_endpoint_page_gets_an_audit_summary(self):
        now = f"{time.time():.3f}"
        self.upload(record("SYSCALL", 'arch=c000003e syscall=257 success=no exit=-13 a2=1 items=0 auid=1000 uid=1000 '
                           'euid=1000 key="wp_identity"', stamp=now, names='AUID="kali" UID="kali" EUID="kali"'))
        audit = self.client("viewer").get("/api/endpoints?host=web01")[1]["audit"]
        self.assertEqual([(o["category"], o["events"], o["failed"]) for o in audit["operations"]], [("identity", 1, 1)])
        self.assertEqual(audit["recent_events"][0]["user"], "kali")

    def test_egress_and_auth_lines(self):
        egress = ("2026-12-30T10:00:00.000001+00:00 web01 kernel: ALLOW WATCHPOST_EGRESS: IN= OUT=eth0 "
                  "SRC=192.168.1.5 DST=93.184.216.34 LEN=60 ID=1 PROTO=TCP SPT=40000 DPT=443")
        sudo = ("2026-12-30T10:00:01+00:00 web01 sudo:     kali : TTY=pts/0 ; PWD=/home/kali ; USER=root ; "
                "COMMAND=/usr/bin/id")
        self.upload(egress, egress, source="web01-kernel", fmt="authlog")
        self.upload(egress, sudo, sudo, source="web01-kernel", fmt="authlog")
        rows = self.rows()
        self.assertEqual([r["category"] for r in rows], ["network", "privilege", "privilege"])
        self.assertEqual((rows[0]["operation"], rows[0]["protocol"], rows[0]["event_type"], rows[0]["dest_port"]),
                         ("Outbound Connection", "TCP", "fw_allow", 443))

    def test_a_quiet_audit_source_is_not_silent(self):
        from watchpost import db, sources
        self.upload(syscall(257, items=1), path(0, "/etc/passwd", "NORMAL"))
        conn = db.connect(self.db_path)
        try:
            newest = conn.execute("SELECT MAX(id) FROM events").fetchone()[0]
            self.assertEqual(sources.arrival_events(conn, newest), [])
        finally:
            conn.close()


class ShipperBatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.log = self.dir / "audit.log"

    def events(self, count, start=1):
        return "".join(record(kind, "x=1", serial) + "\n"
                       for serial in range(start, start + count) for kind in ("SYSCALL", "PATH", "PROCTITLE"))

    def tail(self, fmt="auditd", state=None):
        tailed = shipper.TailedFile(str(self.log), fmt, "h-audit", state or {}, True)
        self.addCleanup(tailed.close)
        return tailed

    def drain(self, tailed, max_lines):
        batches = []
        while True:
            lines, end = tailed.read_lines(max_lines, 10 ** 6)
            if not lines:
                return batches
            batches.append(lines)
            tailed.commit(end)

    def test_no_batch_size_splits_an_event(self):
        self.log.write_bytes(self.events(4).encode())
        for size in range(1, 14):
            with self.subTest(size=size):
                batches = self.drain(self.tail(), size)
                self.assertEqual(sum(map(len, batches)), 12)
                for batch in batches:
                    self.assertEqual(len(batch) % 3, 0)

    def test_an_unfinished_event_waits_then_goes(self):
        self.log.write_bytes((self.events(1) + record("SYSCALL", "x=1", 2) + "\n").encode())
        tailed = self.tail()
        self.assertEqual([len(b) for b in self.drain(tailed, 100)], [3])
        tailed.hold = 0
        self.assertEqual([len(b) for b in self.drain(tailed, 100)], [1])

    def test_other_formats_are_not_held(self):
        self.log.write_bytes((record("SYSCALL", "x=1", 2) + "\n").encode())
        self.assertEqual([len(b) for b in self.drain(self.tail("authlog"), 100)], [1])

    def test_several_rotations_are_drained_in_order(self):
        self.log.write_bytes(b"one\ntwo\n")
        tailed = self.tail("authlog")
        lines, end = tailed.read_lines(1, 100)
        tailed.commit(end)
        state = {str(self.log): tailed.state()}
        tailed.close()
        self.log.rename(self.dir / "audit.log.2")
        (self.dir / "audit.log.1").write_bytes(b"three\n")
        self.log.write_bytes(b"four\n")
        again = self.tail("authlog", state)
        got = [line for batch in self.drain(again, 100) for line in batch]
        self.assertEqual(got, [b"two\n", b"three\n", b"four\n"])

    def test_files_take_turns(self):
        other = self.dir / "auth.log"
        self.log.write_bytes(self.events(3).encode())
        other.write_bytes(b"a\n")
        tail = shipper.Shipper("http://127.0.0.1:1", "wp_test",
                               [(str(self.log), "auditd", "h-audit"), (str(other), "authlog", "h-auth")],
                               self.dir / "state.json", batch_lines=3, from_start=True)
        self.addCleanup(tail.close)
        order = []
        tail._send_with_backoff = lambda tailed, lines, retries: order.append(tailed.source)
        tail.ship_once()
        self.assertEqual(order, ["h-audit", "h-auth", "h-audit", "h-audit"])


if __name__ == "__main__":
    unittest.main()
