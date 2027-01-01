"""Records written by the Docker collector (scripts/docker_collector.py) and by the Verbose Agent's sensor
(scripts/verbose_sensor.py): one JSON line becomes one event.

Only named fields are kept, so nothing else the sender adds is stored. Of environment variables only those in
ENV_NAMES are kept, and secrets in command lines are redacted here, before anything is stored, as for auditd.
"""

import ipaddress
import json
import posixpath
import re
import shlex

from .auditd import redact_args, redact_text

OPERATIONS = {"container_start": "Container Started", "container_stop": "Container Stopped",
              "exec": "Container Exec", "process": "Container Process",
              "sensor_exec": "Container Process", "sensor_file": "Container File Created",
              "sensor_packet": "Packet Socket Created", "sensor_connect": "Container Connect",
              "sensor_redirect": "Container Stream Redirected"}
HOST_OPERATION = "Process Environment"   # a sensor_exec outside a container
# Keep in step with ENV_NAMES in scripts/verbose_sensor.py. Any other variable is dropped, not stored.
ENV_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "GLIBC_TUNABLES")
_USERINFO = re.compile(r"(://)[^/@\s]+@")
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


def _env(value):
    if not isinstance(value, dict):
        return {}
    return {name: redact_text(_USERINFO.sub(r"\1[REDACTED]@", str(value[name])))[:200]
            for name in ENV_NAMES if name in value}


def _address(value):
    try:
        return str(ipaddress.ip_address(str(value))) if value else None
    except ValueError:
        return None


def build_event(record, source, ts):
    kind = record["kind"]
    operation = OPERATIONS[kind]
    container, process = _container(record["container"]), record.get("process") or {}
    cmdline = _command(process.get("cmdline")) or None
    exe = _text(process.get("exe")) or (cmdline.split()[0].strip('"') if cmdline else None)
    pid = process.get("pid") if isinstance(process.get("pid"), int) else None
    ppid = process.get("ppid") if isinstance(process.get("ppid"), int) else None
    user = _text(process.get("user") or container["user"], 64) or None
    inside = {"parent_cmdline": _command(process.get("parent_cmdline")),
              "upper_layer": process.get("upper_layer") is True}
    env, file_path, dest_ip, dest_port = {}, None, None, None
    on_host = False
    if kind.startswith("sensor_"):
        env = _env(process.get("env"))
        file_path = _text(process.get("file_path"), 1000) or None
        dest_ip = _address(process.get("dest_ip"))
        dest_port = process.get("dest_port") if isinstance(process.get("dest_port"), int) else None
        inside.update(env=env, k8s=process.get("k8s") is True, namespace=_text(process.get("namespace"), 64))
        on_host = not container["id"]
        if on_host:
            if kind != "sensor_exec":
                raise ValueError("only a program start is recorded outside a container")
            operation = HOST_OPERATION
    kept = {"watchpost_docker": 1, "kind": kind, "container": container, "process": inside}
    name = container["name"] or container["id"][:12]
    what = " ".join(filter(None, (file_path, dest_ip and f"{dest_ip} port {dest_port}", cmdline,
                                  " ".join(f"{k}={v}" for k, v in env.items())))) or exe or container["image"]
    host = _text(record.get("host"), 128) or source.removesuffix("-docker").removesuffix("-sensor")
    starts = kind in ("exec", "process", "sensor_exec") and not on_host
    event_type = "process_start" if starts else "file_access" if file_path else "other"
    dedup = [container["id"], kind, str(record["ts"]), str(pid or ""), cmdline or ""]
    if kind.startswith("sensor_"):
        dedup += [file_path or "", str(dest_ip or ""), str(dest_port or ""), str(process.get("fd", ""))]
    return {"ts": ts, "source": source, "host": host, "event_type": event_type,
            "outcome": "success", "severity": "info", "user": user, "src_ip": None, "dest_ip": dest_ip,
            "dest_port": dest_port, "bytes": None,
            "message": redact_text(f"{operation}: {name or host}: {what}")[:2000],
            "raw": json.dumps(kept, sort_keys=True)[:16000], "category": "sensor" if on_host else "container",
            "operation": operation, "exe": exe, "comm": posixpath.basename(exe)[:15] if exe else None,
            "cmdline": cmdline, "pid": pid, "ppid": ppid, "file_path": file_path,
            "dedup_key": "|".join(("docker", source, *dedup))}
