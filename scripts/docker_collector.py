#!/usr/bin/env python3
"""Watchpost Docker collector: writes what containers do to a log file that shipper.py sends.

Standard library only (Python 3.10+). Runs as root, because only root may talk to Docker; it only reads (docker ps,
inspect, events, and /proc) and never changes a container. Environment variables of containers are never written.

One JSON line per record:
  container_start / container_stop  how a container is set up (image, privileged, mounts, capabilities, devices)
  exec                              a command given to `docker exec`, or a health check
  process                           a new process seen inside a container

Processes are found by looking at /proc several times a second, so a command that finishes in between is missed.
Commands run with `docker exec` are always recorded.
"""

import argparse
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

LOG = "/var/log/watchpost-docker/docker.log"
MAX_BYTES = 10 * 1024 * 1024
_CONTAINER = re.compile(r"(?:docker[-/]|containers/)([0-9a-f]{64})")
_SECRET = re.compile(r"((?:password|passwd|secret|token|api[_-]?key)[\w-]*(?:=|\s+))(\S+)", re.I)
# What starts a container's own process: seeing these is how Docker works, not something done inside it.
_RUNTIME = ("runc", "containerd-shim", "containerd-shim-runc-v2", "docker-init")


def redact(text):
    """A first pass before anything is written; the server redacts again."""
    return _SECRET.sub(r"\1[REDACTED]", text)


class Writer:
    def __init__(self, path, host):
        self.path, self.host, self.lock = Path(path), host, threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, kind, container, process=None, ts=None):
        record = {"watchpost_docker": 1, "ts": ts or time.time(), "host": self.host, "kind": kind,
                  "container": container}
        if process:
            record["process"] = process
        line = json.dumps(record) + "\n"
        with self.lock:
            if self.path.exists() and self.path.stat().st_size > MAX_BYTES:
                os.replace(self.path, f"{self.path}.1")   # the shipper finishes the old file first
            handle = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            try:
                os.write(handle, line.encode("utf-8", "replace"))
            finally:
                os.close(handle)


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30, check=True).stdout


def summary(info):
    """The fields of `docker inspect` that the rules read, and nothing else."""
    host, config = info.get("HostConfig") or {}, info.get("Config") or {}
    return {"id": info.get("Id", ""), "name": info.get("Name", "").lstrip("/"), "image": config.get("Image", ""),
            "user": config.get("User", ""), "privileged": bool(host.get("Privileged")),
            "network_mode": host.get("NetworkMode", ""), "cap_add": host.get("CapAdd") or [],
            "devices": [d.get("PathOnHost", "") for d in host.get("Devices") or []],
            "gpu": any((r.get("Driver") == "nvidia" or ["gpu"] in (r.get("Capabilities") or []))
                       for r in host.get("DeviceRequests") or []),
            "mounts": [{"source": m.get("Source", ""), "destination": m.get("Destination", ""), "rw": m.get("RW", False)}
                       for m in info.get("Mounts") or []]}


class Containers:
    """What is known about each container, asked once."""

    def __init__(self):
        self.known, self.upper = {}, {}

    def get(self, container_id, refresh=False):
        if refresh or container_id not in self.known:
            try:
                info = json.loads(docker("inspect", container_id))[0]
            except (subprocess.SubprocessError, OSError, ValueError, IndexError):
                return {"id": container_id}
            self.known[container_id] = summary(info)
            self.upper[container_id] = ((info.get("GraphDriver") or {}).get("Data") or {}).get("UpperDir")
        return self.known[container_id]


def exec_command(action):
    """The command of an `exec_create: sh -c ...` event, or None."""
    verb, _, command = action.partition(": ")
    return command if verb == "exec_create" and command else None


def follow_events(writer, containers):
    while True:
        process = subprocess.Popen(["docker", "events", "--filter", "type=container", "--format", "{{json .}}"],
                                   stdout=subprocess.PIPE, text=True)
        for line in process.stdout:
            try:
                event = json.loads(line)
                action, container_id = event.get("Action") or event.get("status") or "", event["Actor"]["ID"]
                ts = event.get("timeNano", 0) / 1e9 or time.time()
            except (ValueError, KeyError, TypeError):
                continue
            if action == "start":
                writer.write("container_start", containers.get(container_id, refresh=True), ts=ts)
            elif action == "die":
                writer.write("container_stop", containers.get(container_id), ts=ts)
            elif exec_command(action):
                writer.write("exec", containers.get(container_id), {"cmdline": redact(exec_command(action))}, ts=ts)
        process.wait()
        time.sleep(5)   # Docker restarted


def command_of(proc, pid):
    try:
        raw = (proc / str(pid) / "cmdline").read_bytes()
    except OSError:
        return ""
    return redact(shlex.join(part.decode("utf-8", "replace") for part in raw.split(b"\0") if part))[:2000]


def process_record(proc, pid, upper_dir):
    """A process that runs in a container: (container id, its fields), or None."""
    try:
        found = _CONTAINER.search((proc / str(pid) / "cgroup").read_text(errors="replace"))
        if not found:
            return None
        status = dict(line.split(":\t", 1) for line in (proc / str(pid) / "status").read_text().splitlines()
                      if ":\t" in line)
        exe = os.readlink(proc / str(pid) / "exe").removesuffix(" (deleted)")
    except (OSError, ValueError):
        return None
    cmdline = command_of(proc, pid)
    if not cmdline or os.path.basename(exe) in _RUNTIME:
        return None
    ppid = int(status.get("PPid", "0"))
    upper = upper_dir(found[1])
    return found[1], {"pid": pid, "ppid": ppid, "exe": exe, "cmdline": cmdline,
                      "user": "root" if status.get("Uid", "").split()[:1] == ["0"]
                      else f"uid:{(status.get('Uid', '').split() or ['?'])[0]}",
                      "parent_cmdline": command_of(proc, ppid),
                      "upper_layer": bool(upper) and os.path.isfile(upper + exe)}


def watch_processes(writer, containers, interval, proc=Path("/proc")):
    seen = set()
    upper = lambda cid: (containers.get(cid), containers.upper.get(cid))[1]
    first = True
    while True:
        now = {int(name) for name in os.listdir(proc) if name.isdigit()}
        for pid in sorted(now - seen):
            record = None if first else process_record(proc, pid, upper)
            if record:
                writer.write("process", containers.get(record[0]), record[1])
        seen, first = now, False
        time.sleep(interval)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write Docker activity to a log file for the Watchpost shipper.")
    parser.add_argument("--log", default=LOG)
    parser.add_argument("--host", default=socket.gethostname().split(".")[0])
    parser.add_argument("--interval", type=float, default=0.25, help="seconds between looks at /proc")
    args = parser.parse_args(argv)
    writer, containers = Writer(args.log, args.host), Containers()
    try:
        for container_id in docker("ps", "-q", "--no-trunc").split():
            writer.write("container_start", containers.get(container_id))
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"docker collector: cannot talk to Docker: {exc}", file=sys.stderr)
        return 1
    threading.Thread(target=follow_events, args=(writer, containers), daemon=True).start()
    watch_processes(writer, containers, max(0.05, args.interval))


if __name__ == "__main__":
    sys.exit(main())
