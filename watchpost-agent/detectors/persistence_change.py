"""A change to accounts, SSH, scheduled tasks, services, security settings, the firewall or the kernel."""

from .common import command, hit

CATEGORIES = ("identity", "privilege", "SSH", "scheduled task", "service", "security config", "firewall", "kernel")
CHANGES = ("File Created", "File Modified", "File Renamed", "File Replaced", "File Deleted", "Link Created",
           "File Permissions Changed", "File Ownership Changed", "File Attributes Changed", "Directory Created",
           "Kernel Module Loaded", "User Added", "User Deleted", "Group Added", "Group Deleted", "Password Changed",
           "Account Changed", "Group Changed", "Audit Daemon Stopped", "Audit Rule Removed")
# Loading a module or stopping the audit daemon matters whatever the category says.
HIGH = {"Kernel Module Loaded": 65, "Audit Daemon Stopped": 75, "Audit Rule Removed": 70, "User Added": 65}


def detect(ctx):
    hits = []
    for event in ctx.events:
        operation = event.get("operation")
        if operation not in CHANGES or event.get("outcome") == "failure":
            continue
        category = event.get("category")
        if category not in CATEGORIES and operation not in HIGH:
            continue
        score = HIGH.get(operation, 60 if category in ("SSH", "scheduled task", "privilege") else 50)
        target = event.get("file_path") or event.get("message") or ""
        by = command(event)
        hits.append(hit("persistence_change", event, score,
                        f"{operation} ({category or 'system'}): {target}" + (f" by {by}" if by else ""),
                        [p] if (p := ctx.state.parent(event)) else [], signature=f"{operation}|{target[:200]}"))
    return hits
