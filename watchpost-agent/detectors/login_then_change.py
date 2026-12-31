"""Failed logins, then a success, then sudo or an account change on the same host."""

from .common import hit

FAILURES = 3
CHANGES = ("privilege_escalation", "user_created")
ACCOUNT_OPERATIONS = ("User Added", "Group Added", "Password Changed", "Account Changed", "Group Changed")


def _failed(event):
    return event.get("event_type") == "auth_failure" or (
        event.get("outcome") == "failure" and event.get("operation") in ("User Authentication", "User Login"))


def detect(ctx):
    hits = []
    for host, events in ctx.hosts.items():
        failures = {}   # one per account, source and second: auditd and the auth log report the same attempt
        for event in events:
            if _failed(event):
                failures[(event.get("user"), event["ts"][:19])] = event
        if len(failures) < FAILURES:
            continue
        failed = sorted(failures.values(), key=lambda e: (e["ts"], e["id"]))
        start = failed[FAILURES - 1]["ts"]
        success = next((e for e in events if e.get("event_type") == "auth_success" and e["ts"] >= start), None)
        change = next((e for e in events
                       if (e.get("event_type") in CHANGES or e.get("operation") in ACCOUNT_OPERATIONS)
                       and e["ts"] >= (success or failed[-1])["ts"]), None)
        related = failed[-10:]
        if success and change:
            score, last, related = 90, change, [*related, success]
            reason = f"{len(failures)} failed logins, then a successful one, then a privilege or account change"
        elif success:
            score, last = 70, success
            reason = f"{len(failures)} failed logins followed by a successful one"
        elif change:
            score, last = 60, change
            reason = f"{len(failures)} failed logins followed by a privilege or account change"
        else:
            score, last = 35 if len(failures) < 10 else 55, failed[-1]
            related = related[:-1]
            reason = f"{len(failures)} failed logins"
        who = (success or failed[-1]).get("user") or ""
        hits.append(hit("login_then_change", last, score, f"{reason} on {host} (account {who})", related,
                        signature=f"{who}|{score}", group=f"auth:{who}"))
    return hits
