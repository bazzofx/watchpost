"""Records written by the Docker collector (scripts/docker_collector.py): one JSON line becomes one event.

Only named fields are kept, so nothing else the sender adds is stored. Container environment variables are never
sent, and secrets in command lines are redacted here, before anything is stored, as for auditd.
"""

import json
import posixpath
import shlex

from .auditd import redact_args, redact_text

OPERATIONS = {"container_start": "Container Started", "container_stop": "Container Stopped",
              "exec": "Container Exec", "process": "Container Process"}
_TEXT, _LIST = 300, 50


def _text(value, limit=_TEXT):
    return redact_text(str(value))[:limit] if value not in (None, "") else ""


def _command(value):
    text = str(value or "")[:4000]
    try:
        argv = shlex.split(text)
    except ValueError:
        argv = text.split()
    return " ".join(f'"{a}"' if " " in a else a for a in redact_args(argv))[:2000]


def _container(data):
    mounts = [{"source": _text(m.get("source")), "destination": _text(m.get("destination")), "rw": bool(m.get("rw"))}
              for m in (data.get("mounts") or [])[:_LIST]]
    return {"id": _text(data.get("id"), 64), "name": _text(data.get("name"), 128), "image": _text(data.get("image")),
            "user": _text(data.get("user"), 64), "privileged": data.get("privileged") is True,
            "gpu": data.get("gpu") is True, "network_mode": _text(data.get("network_mode"), 64),
            "cap_add": [_text(c, 40).upper().removeprefix("CAP_") for c in (data.get("cap_add") or [])[:_LIST]],
            "devices": [_text(d) for d in (data.get("devices") or [])[:_LIST]], "mounts": mounts}


def build_event(record, source, ts):
    operation = OPERATIONS[record["kind"]]
    container, process = _container(record["container"]), record.get("process") or {}
    cmdline = _command(process.get("cmdline")) or None
    exe = _text(process.get("exe")) or (cmdline.split()[0].strip('"') if cmdline else None)
    pid = process.get("pid") if isinstance(process.get("pid"), int) else None
    ppid = process.get("ppid") if isinstance(process.get("ppid"), int) else None
    user = _text(process.get("user") or container["user"], 64) or None
    kept = {"watchpost_docker": 1, "kind": record["kind"], "container": container,
            "process": {"parent_cmdline": _command(process.get("parent_cmdline")),
                        "upper_layer": process.get("upper_layer") is True}}
    name = container["name"] or container["id"][:12]
    what = cmdline or container["image"]
    host = _text(record.get("host"), 128) or source.removesuffix("-docker")
    return {"ts": ts, "source": source, "host": host,
            "event_type": "process_start" if record["kind"] in ("exec", "process") else "other",
            "outcome": "success", "severity": "info", "user": user, "src_ip": None, "dest_ip": None,
            "dest_port": None, "bytes": None, "message": redact_text(f"{operation}: {name}: {what}")[:2000],
            "raw": json.dumps(kept, sort_keys=True)[:16000], "category": "container", "operation": operation,
            "exe": exe, "comm": posixpath.basename(exe)[:15] if exe else None, "cmdline": cmdline, "pid": pid,
            "ppid": ppid,
            "dedup_key": "|".join(("docker", source, container["id"], record["kind"], str(record["ts"]),
                                   str(pid or ""), cmdline or ""))}
