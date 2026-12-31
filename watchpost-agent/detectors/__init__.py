"""Cheap checks over the window. They find leads; they do not decide that something is an attack."""

from . import (exec_then_egress, login_then_change, persistence_change, rare_program, service_shell,
               suspicious_command)
from .common import Context, command

DETECTORS = {m.__name__.rsplit(".", 1)[1]: m for m in (
    service_shell, suspicious_command, rare_program, login_then_change, persistence_change, exec_then_egress)}


def _suppressed(hit, events, patterns):
    """A pattern is text found in an event's command or message; `host=name text` limits it to one host."""
    for pattern in patterns:
        host = None
        if pattern.startswith("host="):
            host, _, pattern = pattern[5:].partition(" ")
        if host and host.lower() != hit["host"].lower():
            continue
        needle = pattern.lower()
        last = events.get(hit["event_ids"][-1])
        if needle and any(needle in f"{command(e)} {e.get('message') or ''}".lower()
                          for e in [last] if e):
            return True
    return False


def run(events, state, enabled, suppressions=(), allowed=None):
    ctx = Context(events, state)
    by_id = {e["id"]: e for e in events}
    hits = []
    for name, module in DETECTORS.items():
        if enabled.get(name, True):
            hits.extend(module.detect(ctx))
    return [h for h in hits if not _suppressed(h, by_id, suppressions)
            and not (allowed and allowed.hit(h, by_id))]
