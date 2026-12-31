"""Shared by the detectors. Each detector is `detect(ctx) -> list of hits` and only reads."""

import posixpath
import re

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}
NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "nc.openbsd", "nc.traditional"}


def program(event):
    """The file name of the program an event ran, lower case."""
    return posixpath.basename(event.get("exe") or event.get("comm") or "").lower()


def command(event):
    return event.get("cmdline") or event.get("comm") or event.get("exe") or ""


def is_exec(event):
    return event.get("event_type") == "process_start" and bool(event.get("exe"))


def sudo_command(event):
    """The command of a sudo line from the auth log, without its changing terminal and folder."""
    if event.get("event_type") != "privilege_escalation":
        return None
    found = re.search(r"COMMAND=(.+)$", event.get("message") or "")
    return found[1][:300] if found else None


def baseline_keys(event):
    keys = []
    if is_exec(event):
        keys.append(("exe", event["exe"]))
    if event.get("operation") == "Outbound Connection" and event.get("dest_ip"):
        keys.append(("dest", event["dest_ip"]))
    if sudo_command(event):
        keys.append(("sudo", sudo_command(event)))
    return keys


def hit(detector, event, score, reason, related=(), signature=None, group=None,
        subject=None):
    """One finding lead. `signature` says what happened, so repeats of the same thing are not new evidence.
    `subject` is the event an existing alert would be about, when that is not `event`; the rest is context."""
    events = [*related, event]
    return {
        "detector": detector, "subject_id": event["id"], "alert_subject": (subject or event)["id"], "host": event["host"], "score": score, "reason": reason[:500],
        "event_ids": sorted({e["id"] for e in events}),
        "signature": f"{detector}|{signature or program(event)}"[:300],
        "group": group or event.get("session_id") or f"pid{event.get('ppid') or event.get('pid') or ''}",
        "user": event.get("user") or event.get("effective_user") or "",
        "first_seen": min(e["ts"] for e in events), "last_seen": max(e["ts"] for e in events),
    }


class Context:
    def __init__(self, events, state):
        self.events, self.state = events, state
        self.hosts = {}
        for event in events:
            self.hosts.setdefault(event["host"], []).append(event)
