"""A program, or a sudo command, that this host has not run before (after 24 hours of history)."""

from .common import command, hit, is_exec, sudo_command

UNUSUAL_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/var/www/")


def detect(ctx):
    hits = []
    for event in ctx.events:
        sudo = sudo_command(event)
        if is_exec(event):
            kind, key = "exe", event["exe"]
        elif sudo:
            kind, key = "sudo", sudo
        else:
            continue
        if ctx.state.first_seen(event["host"], kind, key) != event["id"] or not ctx.state.baseline_ready(event["host"]):
            continue
        if kind == "sudo":
            score, reason = 30, f"first time this sudo command ran on this host: {sudo}"
        else:
            score = 55 if key.startswith(UNUSUAL_DIRS) else 40
            reason = f"first time {key} ran on this host: {command(event)}"
        hits.append(hit("rare_program", event, score, reason, signature=key[:200]))
    return hits
