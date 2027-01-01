"""Runs deploy/agent-install.sh with stand-in system commands: nothing on this machine is installed or changed."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# $W is the sandbox. rsyslog "runs" while $W/rsyslog.on exists. $W/broken makes every start of it fail.
# $W/journal-only means that messages reach rsyslog only once the journal passes them on.
STUBS = {
    "id": '[ "$#" -eq 1 ] && echo 0 || exit 1',
    "hostname": "echo kali",
    "sleep": ":",
    "getent": 'echo "192.0.2.10 siem.example.internal"',
    "useradd": ":",
    "runuser": 'while [ "$1" != -- ]; do shift; done; shift; exec "$@"',
    # The real one needs root for -o.
    "install": 'a=(); while [ $# -gt 0 ]; do [ "$1" = -o ] && shift 2 || { a+=("$1"); shift; }; done; exec /usr/bin/install "${a[@]}"',
    "python3": "exit 0",
    "logger": '''[ -e "$W/rsyslog.on" ] || exit 0
[ ! -e "$W/journal-only" ] || grep -qs ForwardToSyslog=yes "$W/journald/watchpost.conf" || exit 0
echo "Dec 30 10:00:00 kali root: ${!#}" >> "$W/log/auth.log"''',
    "journalctl": '[ -e "$W/nothing-sent" ] || echo "shipper: $W/log/auth.log: sent 1 line(s), accepted 1"',
    "apt-get": '''for p in "$@"; do case "$p" in
rsyslog) printf '#!/bin/sh\\n' > "$W/bin/rsyslogd"; chmod +x "$W/bin/rsyslogd" ;;
iptables|ipset) cp "$W/fake-$p" "$W/bin/$p" ;;
auditd) printf '#!/bin/sh\\n' > "$W/bin/auditctl"; chmod +x "$W/bin/auditctl" ;;
esac; done''',
    "systemctl": '''case "$*" in
"enable --now rsyslog") [ -e "$W/broken" ] || touch "$W/rsyslog.on" "$W/log/kern.log" ;;
"is-active --quiet rsyslog") [ -e "$W/rsyslog.on" ] ;;
"is-active --quiet auditd") [ ! -e "$W/no-auditd" ] ;;
"restart watchpost-egress") "$W/egress" start ;;
"disable --now watchpost-egress") "$W/egress" stop ;;
esac''',
}
# Keeps the OUTPUT chain in a file, one rule per line, and accepts the options the script uses.
IPTABLES = '''#!/bin/bash
[ "$1" = -w ] && shift
op=$1 chain=$2; shift 2
[ "$op" != -I ] || shift
[ "$chain" = OUTPUT ] || exit 9
touch "$W/chain"
case $op in
-I) { echo "$*"; cat "$W/chain"; } > "$W/chain.new"; mv "$W/chain.new" "$W/chain" ;;
-D) n=$(grep -nxF -- "$*" "$W/chain" | head -n 1 | cut -d: -f1); [ -n "$n" ] || exit 1; sed -i "${n}d" "$W/chain" ;;
esac
'''
BY_HAND = ("-m conntrack --ctstate NEW -m addrtype --dst-type UNICAST -m set ! --match-set watchpost_internal dst"
           " -j LOG --log-prefix ALLOW WATCHPOST_EGRESS:  --log-level 6")


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs bash on a POSIX system")
class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.w = Path(self.tmp.name)
        for folder in ("bin", "log", "bundle", "units"):
            (self.w / folder).mkdir()
        for name, body in STUBS.items():
            self.program(self.w / "bin" / name, f'#!/bin/bash\necho "{name} $*" >> "$W/calls"\n{body}\n')
        self.program(self.w / "fake-iptables", IPTABLES)
        self.program(self.w / "fake-ipset", '#!/bin/bash\necho "ipset $*" >> "$W/calls"\n')
        script = (ROOT / "deploy" / "agent-install.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        for marker, value in (("@@SERVER_NAME@@", "siem.example.internal"), ("@@SERVER_PORT@@", "8443"),
                              ("@@SERVER_IP@@", "192.0.2.10")):
            script = script.replace(marker, value)
        for name, path in {"BIN": "shipper", "CONF": "conf", "STATE": "state", "UNIT": "units/shipper.service",
                           "LOGS": "log", "NGINX": "nginx", "APACHE": "apache", "EGRESS_BIN": "egress",
                           "EGRESS_UNIT": "units/egress.service", "JOURNALD": "journald",
                           "AUDIT_DIR": "rules.d", "HOMES": "fs/home", "FSROOT": "fs"}.items():
            script, found = re.subn(rf"^{name}=.*$", f"{name}={self.w / path}", script, flags=re.M)
            self.assertEqual(found, 1, name)
        self.program(self.w / "bundle" / "install.sh", script)
        for name in ("shipper.py", "ca.pem"):
            (self.w / "bundle" / name).write_text("x")

    def program(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def install(self, *flags):
        env = {"W": str(self.w), "PATH": f"{self.w / 'bin'}:/usr/bin:/bin"}   # no sbin: the real tools stay out of reach
        done = subprocess.run(["bash", str(self.w / "bundle" / "install.sh"), *flags], input="wp_test\n", text=True,
                              capture_output=True, env=env, timeout=60)
        return done.returncode, done.stdout + done.stderr

    def calls(self):
        return (self.w / "calls").read_text()

    def files(self):
        return re.findall(r"--file \S*/log/(\S+)", (self.w / "units" / "shipper.service").read_text())

    def rules(self):
        return (self.w / "chain").read_text().splitlines()

    # --- rsyslog ---

    def test_missing_rsyslog_is_installed_and_started(self):
        code, out = self.install("-auth", "-kernel")
        self.assertEqual(code, 0, out)
        self.assertIn("apt-get install -y -q rsyslog", self.calls())
        self.assertIn("systemctl enable --now rsyslog", self.calls())
        self.assertIn("kali is now on the Endpoints page", out)
        self.assertEqual(self.files(), ["auth.log:authlog:kali-auth", "kern.log:authlog:kali-kernel"])
        self.assertFalse((self.w / "journald").exists())

    def test_a_broken_repository_does_not_stop_the_install(self):
        stub = self.w / "bin" / "apt-get"
        stub.write_text(stub.read_text().replace('for p in "$@"', '[ "$1" != update ] || exit 100\nfor p in "$@"'))
        code, out = self.install("-auth")
        self.assertEqual(code, 0, out)
        self.assertIn("trying to install anyway", out)
        self.assertIn("apt-get install -y -q rsyslog", self.calls())

    def test_installed_but_stopped_rsyslog_is_started(self):
        self.program(self.w / "bin" / "rsyslogd", "#!/bin/sh\n")
        code, out = self.install("-auth")
        self.assertEqual(code, 0, out)
        self.assertNotIn("apt-get", self.calls())
        self.assertTrue((self.w / "rsyslog.on").exists())

    def test_a_journal_that_keeps_messages_to_itself_is_told_to_pass_them_on(self):
        (self.w / "journal-only").touch()
        code, out = self.install("-auth")
        self.assertEqual(code, 0, out)
        self.assertEqual((self.w / "journald" / "watchpost.conf").read_text(), "[Journal]\nForwardToSyslog=yes\n")

    def test_it_stops_instead_of_watching_files_that_nobody_writes(self):
        (self.w / "broken").touch()
        code, out = self.install("-auth")
        self.assertEqual(code, 1)
        self.assertIn("rsyslog does not start", out)
        self.assertFalse((self.w / "units" / "shipper.service").exists())

    def test_web_logs_alone_need_no_rsyslog(self):
        (self.w / "log" / "app.log").write_text("x\n")
        code, out = self.install("-file", f"{self.w}/log/app.log:weblog")
        self.assertEqual(code, 0, out)
        self.assertNotIn("rsyslog", self.calls())

    def test_it_says_when_nothing_was_sent(self):
        (self.w / "nothing-sent").touch()
        code, out = self.install("-auth")
        self.assertEqual(code, 0)
        self.assertIn("warning: no log line was sent yet", out)
        self.assertNotIn("Endpoints page", out)

    # --- egress ---

    def test_egress_sets_up_one_rule_without_the_agent_itself(self):
        code, out = self.install("-egress")
        self.assertEqual(code, 0, out)
        self.assertIn("apt-get install -y -q iptables ipset auditd", self.calls())
        self.assertEqual(self.files(), ["kern.log:authlog:kali-egress"])
        self.assertEqual(self.rules(), [BY_HAND.replace(" -j LOG", " -m owner ! --uid-owner watchpost-shipper -j LOG")])
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"):
            self.assertIn(f"ipset add watchpost_internal {net} -exist", self.calls())
        unit = (self.w / "units" / "egress.service").read_text()
        self.assertIn("WantedBy=multi-user.target", unit)     # back after a restart
        self.assertIn("systemctl enable watchpost-egress", self.calls())

    def test_running_again_and_a_rule_set_by_hand_do_not_log_twice(self):
        (self.w / "chain").write_text(f"-j ufw-before-output\n{BY_HAND}\n{BY_HAND}\n")
        for _ in range(2):
            code, out = self.install("-egress")
            self.assertEqual(code, 0, out)
        self.assertEqual(len(self.rules()), 2)
        self.assertIn("--uid-owner watchpost-shipper", self.rules()[0])
        self.assertEqual(self.rules()[1], "-j ufw-before-output")

    def test_leaving_egress_out_later_removes_it(self):
        self.assertEqual(self.install("-auth", "-egress")[0], 0)
        code, out = self.install("-auth")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.rules(), [])
        self.assertFalse((self.w / "units" / "egress.service").exists() or (self.w / "egress").exists())

    def test_kernel_and_firewall_lines_are_sent_once_with_egress(self):
        (self.w / "log" / "ufw.log").touch()
        self.assertEqual(self.install("-firewall", "-kernel", "-egress")[0], 0)
        self.assertEqual(self.files(), ["kern.log:authlog:kali-kernel"])
        self.assertEqual(self.install("-firewall", "-egress")[0], 0)
        self.assertEqual(self.files(), ["kern.log:authlog:kali-egress"])
        self.assertEqual(self.install("-firewall")[0], 0)
        self.assertEqual(self.files(), ["ufw.log:authlog:kali-firewall"])

    def test_egress_works_without_auditd(self):
        (self.w / "no-auditd").touch()
        code, out = self.install("-egress")
        self.assertEqual(code, 0, out)
        self.assertIn("warning: auditd is not running", out)
        self.assertEqual(len(self.rules()), 1)


class EgressLineTests(unittest.TestCase):
    def test_watchpost_reads_the_logged_line_as_an_allowed_connection(self):
        from watchpost.normalize import parse_payload
        events, rejected = parse_payload(
            "2026-12-30T10:00:00.123456+00:00 kali kernel: ALLOW WATCHPOST_EGRESS: IN= OUT=eth0 SRC=192.168.8.50 "
            "DST=198.51.100.7 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=55000 DPT=443 WINDOW=64240 "
            "RES=0x00 SYN URGP=0", "authlog", "kali-egress")
        self.assertEqual(rejected, [])
        self.assertEqual([events[0][k] for k in ("event_type", "host", "src_ip", "dest_ip", "dest_port")],
                         ["fw_allow", "kali", "192.168.8.50", "198.51.100.7", 443])


def watch(path, key, arch="b64"):
    field = "dir" if path.endswith("/") else "path"
    return f"-a always,exit -F arch={arch} -F {field}={path} -F perm=wa -F key={key}"


# What the shipped file watches: the same paths and keys as the -w lines it replaced.
WATCHED = {
    "wp_identity": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"],
    "wp_sudo_policy": ["/etc/sudoers", "/etc/sudoers.d/"],
    "wp_ssh_config": ["/etc/ssh/"],
    "wp_ssh_keys": ["/root/.ssh/", "/home/<user>/.ssh/"],
    "wp_cron": ["/etc/crontab", "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/var/spool/cron/crontabs/",
                "/etc/cron.weekly/", "/etc/cron.monthly/"],
    "wp_systemd": ["/etc/systemd/system/", "/usr/lib/systemd/system/", "/etc/init.d/", "/etc/rc.local"],
    "wp_audit_config": ["/etc/audit/"],
    "wp_security_config": ["/etc/security/", "/etc/pam.d/", "/etc/pam.conf", "/var/log/auth.log", "/var/log/wtmp",
                           "/var/log/btmp", "/var/log/lastlog"],
    "wp_firewall_config": ["/etc/ufw/"],   # /etc/iptables/ ships commented out
    "wp_loader_persistence": ["/etc/ld.so.preload"],
}


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs bash on a POSIX system")
class AuditInstallerTests(InstallerTests):
    """-audit: the rules file is fitted to the server, loaded, and audit.log is sent."""

    def setUp(self):
        super().setUp()
        # augenrules "loads" the watches that auditctl then lists.
        self.program(self.w / "bin" / "augenrules",
                     '#!/bin/bash\necho "augenrules $*" >> "$W/calls"\n'
                     'cat "$W/rules.d/"*.rules > "$W/loaded" 2>/dev/null || : > "$W/loaded"\n'
                     # The real one stops at the first rule the kernel refuses.
                     '[ ! -e "$W/partial" ] || { grep -E "^-" "$W/loaded" | head -n 3 > "$W/cut"; mv "$W/cut" "$W/loaded"; }\n')
        self.program(self.w / "bin" / "auditctl",
                     '#!/bin/bash\ncase "$1" in -l) grep -E "^-" "$W/loaded" ;; -s) echo "enabled 1" ;; esac\n')
        for folder in ("etc/ssh", "etc/cron.d", "root/.ssh", "home/kali/.ssh", "home/ana/.ssh", "home/bob",
                       "log/audit"):
            (self.w / "fs" / folder).mkdir(parents=True)
        (self.w / "log" / "audit").mkdir()
        (self.w / "log" / "audit" / "audit.log").write_text("")
        shutil.copy(ROOT / "deploy" / "99-watchpost.rules", self.w / "bundle")
        rules = self.w / "bundle" / "99-watchpost.rules"
        rules.write_text(rules.read_text(encoding="utf-8").replace("\r\n", "\n"), encoding="utf-8")

    def installed(self):
        return (self.w / "rules.d" / "99-watchpost.rules").read_text().splitlines()

    def test_rules_fit_the_server_and_audit_log_is_sent(self):
        code, out = self.install("-audit")
        self.assertEqual(code, 0, out)
        rules = self.installed()
        for user in ("kali", "ana"):
            self.assertIn(watch(f"/home/{user}/.ssh/", "wp_ssh_keys"), rules)
        self.assertIn(watch("/root/.ssh/", "wp_ssh_keys", "b32"), rules)
        self.assertIn(watch("/etc/ld.so.preload", "wp_loader_persistence"), rules)   # not there yet
        self.assertFalse([r for r in rules if "bob" in r or "<user>" in r and r.startswith("-")
                          or "/etc/ufw/" in r and r.startswith("-")])
        self.assertIn("not watching /etc/ufw/", out)
        self.assertFalse([r for r in rules if r.startswith("-") and "wp_exec" in r])
        self.assertEqual(self.files(), ["audit/audit.log:auditd:kali-audit"])

    def test_every_watch_covers_32_and_64_bit_programs(self):
        shipped = (ROOT / "deploy" / "99-watchpost.rules").read_text(encoding="utf-8").splitlines()
        self.assertFalse([r for r in shipped if r.startswith("-w")])   # the old, slow form
        self.assertEqual([r for r in shipped if r.startswith("-a") and "perm=" in r],
                         [watch(path, key, arch) for key, paths in WATCHED.items()
                          for path in paths for arch in ("b64", "b32")])

    def test_a_folder_that_is_not_there_is_left_out_with_or_without_its_slash(self):
        (self.w / "bundle" / "99-watchpost.rules").write_text(
            "-a always,exit -F arch=b64 -F dir=/etc/ufw -F perm=wa -F key=wp_firewall_config\n"
            "-a always,exit -F arch=b64 -F dir=/etc/ssh -F perm=wa -F key=wp_ssh_config\n")
        code, out = self.install("-audit")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.installed(), ["-a always,exit -F arch=b64 -F dir=/etc/ssh -F perm=wa -F key=wp_ssh_config"])

    def test_a_rules_file_with_the_old_form_still_works(self):
        (self.w / "bundle" / "99-watchpost.rules").write_text(
            "-w /etc/passwd -p wa -k wp_identity\n-w /etc/ufw/ -p wa -k wp_firewall_config\n")
        code, out = self.install("-audit")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.installed(), ["-w /etc/passwd -p wa -k wp_identity"])

    def test_rules_that_load_only_in_part_stop_the_installer(self):
        (self.w / "partial").write_text("")
        code, out = self.install("-audit")
        self.assertNotEqual(code, 0, out)
        self.assertIn("the audit rules did not load", out)

    def test_execve_is_off_until_asked_for(self):
        code, out = self.install("-execve")
        self.assertEqual(code, 0, out)
        self.assertEqual(len([r for r in self.installed() if r.startswith("-a") and r.endswith("-k wp_exec")]), 2)
        code, out = self.install("-audit")
        self.assertEqual(code, 0, out)
        self.assertFalse([r for r in self.installed() if r.startswith("-") and "wp_exec" in r])

    def test_the_hand_made_test_rules_stop_the_installer(self):
        (self.w / "rules.d").mkdir()
        (self.w / "rules.d" / "99-watchpost-test.rules").write_text("-w /etc/passwd -p wa -k wp_identity\n")
        code, out = self.install("-audit")
        self.assertNotEqual(code, 0)
        self.assertIn("99-watchpost-test.rules", out)
        self.assertFalse((self.w / "rules.d" / "99-watchpost.rules").exists())

    def test_leaving_audit_out_later_removes_only_our_rules(self):
        self.assertEqual(self.install("-audit")[0], 0)
        (self.w / "rules.d" / "10-mine.rules").write_text("-w /tmp/x -p wa -k mine\n")
        code, out = self.install("-auth")
        self.assertEqual(code, 0, out)
        self.assertEqual([p.name for p in (self.w / "rules.d").iterdir()], ["10-mine.rules"])


for _name in [n for n in vars(InstallerTests) if n.startswith("test_")]:
    setattr(AuditInstallerTests, _name, None)


if __name__ == "__main__":
    unittest.main()
