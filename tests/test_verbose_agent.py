"""The Verbose Agent: its sensor's records, the Kubernetes audit format and the install wrapper. The bundle is
tested in test_agent_bundle.py.

The eBPF program itself is not run here: it needs a real kernel (verbose_sensor.py --check).
"""

import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from watchpost import docker_events, runtime_rules
from watchpost.db import iso, utcnow
from watchpost.normalize import parse_payload

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location("verbose_sensor", ROOT / "scripts" / "verbose_sensor.py")
sensor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sensor)

CID = "ab" * 32


class SensorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "sensor.log"
        proc = Path(self.tmp.name) / "proc"
        (proc / "50").mkdir(parents=True)
        (proc / "50" / "cgroup").write_text(f"0::/kubepods/besteffort/pod1/cri-containerd-{CID}.scope\n")
        self.assembler = sensor.Assembler(sensor.Writer(self.log, "web01"), proc)

    def record(self, kind, pid=50, uid=1000, inside=True, mode=0, text="", port=0, addr=b"", fd=-1):
        self.assembler.handle(kind, pid, 1, uid, 7 if inside else 1, int(inside), mode, fd,
                              socket.AF_INET if addr else 0, port, addr.ljust(16, b"\0"), "pod-abc", text)

    def events(self):
        parsed, rejected = parse_payload(self.log.read_text(), "docker", "web01-sensor")
        self.assertEqual(rejected, [])
        for event in parsed:
            runtime_rules.add_unit(event, event["raw"])
        return parsed

    def test_the_probes_are_compiled_with_the_extensions_new_kernel_headers_need(self):
        bcc = mock.MagicMock()
        with mock.patch.dict(sys.modules, {"bcc": bcc}), mock.patch.object(sensor.os, "stat"), \
                mock.patch("builtins.print"):
            self.assertEqual(sensor.main(["--check"]), 0)
        self.assertIn("-fms-extensions", bcc.BPF.call_args.kwargs["cflags"])

    def test_the_two_lists_of_variables_are_the_same(self):
        self.assertEqual(sensor.ENV_NAMES, docker_events.ENV_NAMES)

    def test_a_host_start_keeps_only_the_watched_variables(self):
        self.record(sensor.ENV, inside=False, text="http_proxy=http://bob:hunter2@10.0.0.1:3128")
        self.record(sensor.ENV, inside=False, text="AWS_SECRET_ACCESS_KEY=hunter2")
        self.record(sensor.ARG, inside=False, mode=0, text="curl")
        self.record(sensor.ARG, inside=False, mode=1, text="--password=hunter2")
        self.record(sensor.EXEC, inside=False, text="/usr/bin/curl")
        self.assertNotIn("hunter2", self.log.read_text())
        event = self.events()[0]
        self.assertEqual((event["operation"], event["category"], event["host"]),
                         ("Process Environment", "sensor", "web01"))
        self.assertEqual(event["env"], {"http_proxy": "http://[REDACTED]@10.0.0.1:3128"})

    def test_the_server_drops_other_variables_too(self):
        line = json.dumps({"watchpost_docker": 1, "ts": time.time() - 5, "host": "web01", "kind": "sensor_exec",
                           "container": {}, "process": {"exe": "/bin/ls", "env": {"TOKEN": "hunter2"}}})
        events, rejected = parse_payload(line, "docker", "web01-sensor")
        self.assertEqual((rejected, "hunter2" in json.dumps(events)), ([], False))

    def test_a_pod_connection_and_redirect(self):
        self.record(sensor.CONNECT, port=4444, addr=bytes([203, 0, 113, 9]), fd=3)
        self.record(sensor.REDIRECT, port=4444, addr=bytes([203, 0, 113, 9]), fd=0)
        connect, redirect = self.events()
        self.assertEqual((connect["operation"], connect["dest_ip"], connect["dest_port"], connect["k8s"]),
                         ("Container Connect", "203.0.113.9", 4444, True))
        self.assertEqual(redirect["operation"], "Container Stream Redirected")
        self.assertEqual(connect["container"]["id"], CID)
        self.assertNotEqual(connect["dedup_key"], redirect["dedup_key"])

    def test_a_process_that_already_ended_is_named_by_its_host_name(self):
        self.record(sensor.ARG, pid=99, mode=0, text="sh")
        self.record(sensor.EXEC, pid=99, text="/bin/sh")
        self.assertEqual(self.events()[0]["container"]["id"], "pod-abc")

    def test_the_program_text_has_its_values_filled_in(self):
        text = sensor.program_text(4026531836, True, False)
        self.assertIn("#define HOST_PIDNS 4026531836", text)
        self.assertIn("#define HAS_OPEN", text)
        self.assertNotIn("#define HAS_DUP2", text)


class KubeAuditTests(unittest.TestCase):
    def line(self, **changes):
        record = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": "ResponseComplete", "auditID": "1",
                  "verb": "create", "user": {"username": "alice"}, "sourceIPs": ["10.0.0.5"],
                  "stageTimestamp": iso(utcnow()), "responseStatus": {"code": 403},
                  "objectRef": {"resource": "pods"},
                  "requestObject": {"spec": {"containers": [{"env": [{"name": "DB", "value": "hunter2"}]}]}}}
        return json.dumps({**record, **changes})

    def test_a_record_is_an_event_without_environment_values(self):
        events, rejected = parse_payload(self.line(), "kubeaudit", "node1-k8s")
        self.assertEqual(rejected, [])
        event = events[0]
        self.assertEqual((event["event_type"], event["user"], event["src_ip"], event["host"], event["outcome"]),
                         ("cloud_api_call", "alice", "10.0.0.5", "node1", "failure"))
        self.assertNotIn("hunter2", event["raw"])
        self.assertIn('"verb":"create"', event["message"])

    def test_secret_bodies_are_never_stored(self):
        events, _ = parse_payload(self.line(objectRef={"resource": "secrets"},
                                            requestObject={"data": {"k": "aHVudGVyMg=="}}), "kubeaudit", "n-k8s")
        self.assertNotIn("aHVudGVyMg", events[0]["raw"])

    def test_the_first_stage_is_skipped_and_junk_rejected(self):
        events, rejected = parse_payload(self.line(stage="RequestReceived") + "\nnot json\n{}", "kubeaudit", "n-k8s")
        self.assertEqual((events, len(rejected)), ([], 2))


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs bash on a POSIX system")
class WrapperTests(unittest.TestCase):
    """deploy/agent-verbose-install.sh with stand-in system commands and a stand-in standard installer."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.w = Path(self.tmp.name)
        for folder in ("bin", "bundle"):
            (self.w / folder).mkdir()
        for name, body in {"id": "echo 0", "hostname": "echo kali", "systemctl": ":", "apt-get": ":",
                           "python3": '[ ! -e "$W/no-ebpf" ] || [ "${!#}" != --check ]', "setfacl": ":",
                           "install": 'a=(); while [ $# -gt 0 ]; do [ "$1" = -g ] && shift 2 || { a+=("$1"); shift; }; '
                                      'done; exec /usr/bin/install "${a[@]}"'}.items():
            self.program(self.w / "bin" / name, f'#!/bin/bash\necho "{name} $*" >> "$W/calls"\n{body}\n')
        script = (ROOT / "deploy" / "agent-verbose-install.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
        for name, path in {"SENSOR_BIN": "sensor", "SENSOR_UNIT": "sensor.service", "SENSOR_LOGS": "logs",
                           "PYTHON": "bin/python3"}.items():
            script, found = re.subn(rf"^{name}=\S+", f"{name}={self.w / path}", script, flags=re.M)
            self.assertEqual(found, 1, name)
        self.program(self.w / "bundle" / "install.sh", script)
        self.program(self.w / "bundle" / "standard-install.sh", '#!/bin/bash\necho "standard-install" >> "$W/calls"\necho "$*" > "$W/standard"\n')
        (self.w / "bundle" / "verbose_sensor.py").write_text("x")

    def program(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def install(self, *flags):
        env = {"W": str(self.w), "PATH": f"{self.w / 'bin'}:/usr/bin:/bin"}
        done = subprocess.run(["bash", str(self.w / "bundle" / "install.sh"), *flags], text=True,
                              capture_output=True, env=env, timeout=60)
        return done.returncode, done.stdout + done.stderr

    def standard(self):
        return (self.w / "standard").read_text().split()

    def test_the_sensor_is_installed_and_its_log_handed_to_the_standard_installer(self):
        audit_log = self.w / "k8s.log"
        audit_log.write_text("")
        code, output = self.install("-auth", "-k8s-audit", str(audit_log), "-docker")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.standard(), ["-auth", "-docker", "-audit", "-file", f"{self.w}/logs/sensor.log:docker:kali-sensor",
                                           "-file", f"{audit_log}:kubeaudit:kali-k8s"])
        self.assertTrue((self.w / "sensor.service").exists())
        calls = (self.w / "calls").read_text()
        self.assertLess(calls.index("standard-install"), calls.index("--check"))

    def test_the_normal_agent_stays_when_the_kernel_refuses_the_probes(self):
        (self.w / "no-ebpf").touch()
        code, output = self.install("-auth")
        self.assertEqual(code, 1, output)
        self.assertFalse((self.w / "sensor.service").exists() or (self.w / "sensor").exists())
        self.assertIn("-audit", self.standard())
        self.assertIn("only the sensor is missing", output)

    def test_rollback_removes_the_sensor_and_installs_the_standard_agent(self):
        self.install("-auth")
        code, output = self.install("-rollback", "-auth")
        self.assertEqual(code, 0, output)
        self.assertFalse((self.w / "sensor.service").exists() or (self.w / "sensor").exists())
        self.assertEqual(self.standard(), ["-auth"])


if __name__ == "__main__":
    unittest.main()
