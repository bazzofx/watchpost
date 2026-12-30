"""Local account creation: the two rules, and the one incident their alerts open.

The lines are auth.log lines as sudo and useradd write them, so parser, rules and correlation are tested together.
"""

import json
import unittest
from datetime import timedelta

from watchpost import engine, rules
from watchpost.db import connect, init_schema, iso, utcnow
from watchpost.normalize import normalize_authlog_line

LOCAL, SUDO = "local_account_created", "privileged_account_creation"
START = utcnow() - timedelta(hours=3)


def line(sec, program, message, host="kali"):
    return f"{iso(START + timedelta(seconds=sec))} {host} {program}: {message}"


def sudo(sec, command, user="kali", host="kali"):
    return [line(sec, "sudo", f"{user} : TTY=pts/3 ; PWD=/home/{user} ; USER=root ; COMMAND={command}", host),
            line(sec, "sudo", f"pam_unix(sudo:session): session opened for user root(uid=0) by {user}(uid=1000)", host)]


def created(sec, name, uid=1004, shell="/bin/sh", terminal="/dev/pts/4", host="kali"):
    return [line(sec, "useradd[9]", f"new group: name={name}, GID={uid}", host),
            line(sec, "useradd[9]", f"new user: name={name}, UID={uid}, GID={uid}, home=/home/{name}, "
                                    f"shell={shell}, from={terminal}", host)]


SAMPLE = [*sudo(0, "/usr/sbin/useradd attacker"), *created(0, "attacker"),
          line(1, "sudo", "pam_unix(sudo:session): session closed for user root")]


def parse(lines):
    return [normalize_authlog_line(text, "kali-auth") for text in lines]


def find(rule_id, lines, **overrides):
    events = [{"id": i, **event} for i, event in enumerate(parse(lines), start=1)]
    return rules.RULE_FUNCTIONS[rule_id](events, rules.validate_params(rule_id, overrides))


class LocalAccountCreatedTests(unittest.TestCase):
    def test_a_login_account_fires_once_and_the_group_line_is_not_evidence(self):
        found = find(LOCAL, SAMPLE)
        self.assertEqual([(f["group_key"], f["event_ids"]) for f in found], [("kali|attacker", [4])])
        self.assertIn("UID 1004, shell /bin/sh, terminal /dev/pts/4", found[0]["explanation"])

    def test_a_script_without_a_terminal_still_fires(self):
        self.assertEqual(len(find(LOCAL, created(0, "attacker", terminal="none"))), 1)

    def test_only_a_system_uid_with_a_no_login_shell_is_a_service_account(self):
        for uid, shell, fires in ((120, "/usr/sbin/nologin", False), (999, "/bin/false", False),
                                  (1, "/sbin/nologin", False), (1000, "/usr/sbin/nologin", True),
                                  (120, "/bin/bash", True), (0, "/usr/sbin/nologin", True)):
            with self.subTest(uid=uid, shell=shell):
                self.assertEqual(len(find(LOCAL, created(0, "svc", uid, shell))), int(fires))

    def test_ignore_users_names_the_new_account(self):
        self.assertEqual(find(LOCAL, SAMPLE, ignore_users=["ATTACKER"]), [])
        self.assertEqual(len(find(LOCAL, SAMPLE, ignore_users=["kali"])), 1)

    def test_user_created_events_from_other_systems_are_left_alone(self):
        event = {"id": 1, "ts": iso(START), "event_type": "user_created", "user": "bob", "host": "dc01",
                 "message": "A user account was created."}
        for message in (event["message"], None):
            self.assertEqual(rules.local_account_created([{**event, "message": message}],
                                                         rules.validate_params(LOCAL, {})), [])


class PrivilegedAccountCreationTests(unittest.TestCase):
    def test_the_command_the_session_and_the_account_are_the_evidence(self):
        found = find(SUDO, SAMPLE)
        self.assertEqual([(f["group_key"], f["event_ids"]) for f in found], [("kali|attacker", [1, 2, 4])])
        self.assertEqual(found[0]["title"], "kali used sudo to create account attacker on kali")

    def test_window_edge(self):
        command = sudo(0, "/usr/sbin/useradd attacker")
        self.assertEqual(len(find(SUDO, command + created(180, "attacker"))), 1)
        self.assertEqual(find(SUDO, command + created(181, "attacker")), [])
        self.assertEqual(find(SUDO, created(0, "attacker") + sudo(1, "/usr/sbin/useradd attacker")), [])

    def test_command_spellings(self):
        for command in ("/usr/sbin/useradd -m -s /bin/bash attacker", "/usr/sbin/adduser attacker", "useradd attacker",
                        "/bin/sh -c useradd attacker", "/usr/bin/env useradd attacker",
                        "/bin/bash -c 'id;useradd attacker'"):
            with self.subTest(command=command):
                self.assertEqual(len(find(SUDO, sudo(0, command) + created(0, "attacker"))), 1)

    def test_other_commands_and_other_names_do_not_match(self):
        for command in ("/bin/bash", "/usr/bin/apt install attacker", "/usr/sbin/useradd bob",
                        "/usr/sbin/useradd attacker2", "/usr/bin/cat /var/log/useradd attacker.log",
                        "/usr/bin/vi /etc/default/useradd"):
            with self.subTest(command=command):
                self.assertEqual(find(SUDO, sudo(0, command) + created(0, "attacker")), [])

    def test_a_command_that_created_nothing_is_quiet(self):
        self.assertEqual(find(SUDO, sudo(0, "/usr/sbin/useradd attacker")), [])

    def test_hosts_are_kept_apart(self):
        web, db = sudo(0, "/usr/sbin/useradd bob", host="web01"), sudo(0, "/usr/sbin/useradd bob", host="db01")
        self.assertEqual(find(SUDO, web + created(0, "bob", host="db01")), [])
        found = find(SUDO, web + db + created(1, "bob", host="WEB01") + created(1, "bob", host="db01"))
        self.assertEqual(sorted((f["group_key"], tuple(f["event_ids"])) for f in found),
                         [("db01|bob", (3, 4, 8)), ("web01|bob", (1, 2, 6))])

    def test_the_session_must_belong_to_the_same_account(self):
        lines = [sudo(0, "/usr/sbin/useradd bob")[0], sudo(0, "/usr/bin/id", user="erin")[1], *created(0, "bob")]
        self.assertEqual([f["event_ids"] for f in find(SUDO, lines)], [[1, 4]])

    def test_ignore_users_covers_who_ran_it_and_the_new_account(self):
        for name in ("kali", "attacker"):
            self.assertEqual(find(SUDO, SAMPLE, ignore_users=[name]), [])


class AccountIncidentTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.addCleanup(self.conn.close)
        init_schema(self.conn)
        engine.seed_rules(self.conn)

    def ingest(self, lines):
        return engine.ingest(self.conn, parse(lines), [], "kali-auth", "authlog", "tester")

    def alerts(self):
        return [tuple(r) for r in self.conn.execute("SELECT rule_id, severity FROM alerts ORDER BY rule_id, id")]

    def incidents(self):
        return [tuple(r) for r in self.conn.execute("SELECT severity, alert_count FROM incidents ORDER BY id")]

    def test_the_sample_opens_one_high_incident_and_a_rescan_adds_nothing(self):
        self.ingest(SAMPLE)
        expected = [(LOCAL, "medium"), (SUDO, "high")]
        self.assertEqual((self.alerts(), self.incidents()), (expected, [("high", 2)]))
        row = self.conn.execute("SELECT entities, stages FROM incidents").fetchone()
        self.assertEqual(json.loads(row["entities"])["host"], ["kali"])
        self.assertEqual(json.loads(row["stages"]), ["Persistence", "Privilege Escalation"])
        engine.run_detection(self.conn)
        self.assertEqual((self.alerts(), self.incidents()), (expected, [("high", 2)]))

    def test_lines_that_arrive_one_at_a_time_give_the_same_incident(self):
        for text in SAMPLE:
            self.ingest([text])
        self.assertEqual((self.alerts(), self.incidents()), ([(LOCAL, "medium"), (SUDO, "high")], [("high", 2)]))

    def test_a_guessed_login_first_makes_one_critical_incident(self):
        failures = [line(-120 + i, "sshd[5]", f"Failed password for kali from 203.0.113.9 port 4000{i} ssh2")
                    for i in range(6)]
        login = line(-100, "sshd[5]", "Accepted password for kali from 203.0.113.9 port 40009 ssh2")
        self.ingest([*failures, login, *SAMPLE])
        self.assertEqual(self.incidents(), [("critical", 4)])
        patterns = json.loads(self.conn.execute("SELECT patterns FROM incidents").fetchone()[0])
        self.assertIn("access_then_escalation", [p["id"] for p in patterns])

    def test_an_account_made_in_a_root_shell_is_a_lone_alert(self):
        self.ingest(sudo(0, "/bin/bash") + created(600, "attacker"))
        self.assertEqual((self.alerts(), self.incidents()), ([(LOCAL, "medium")], []))

    def test_a_package_install_opens_nothing(self):
        self.ingest(sudo(0, "/usr/bin/apt install postgresql") + created(20, "postgres", 120, "/usr/sbin/nologin", "none"))
        self.assertEqual((self.alerts(), self.incidents()), ([], []))

    def test_accounts_close_together_share_an_incident_and_distant_ones_do_not(self):
        self.ingest(SAMPLE + sudo(30, "/usr/sbin/useradd bob") + created(30, "bob", 1005))
        self.assertEqual(self.incidents(), [("high", 4)])
        self.ingest(sudo(3600, "/usr/sbin/useradd carol") + created(3600, "carol", 1006))
        self.assertEqual(self.incidents(), [("high", 4), ("high", 2)])


if __name__ == "__main__":
    unittest.main()
