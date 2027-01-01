"""Looser links from detections to ATT&CK techniques, shown on the Coverage tab.

A rule's own mapping (rules.techniques) goes on its alerts. A link here does not: it says a detection can
show a sign of the technique, which is weaker. A link never counts as covered. With no rule of its own, a
technique with a running link reads "mapped"; otherwise it stays a gap.
"""

from . import attack
from . import crs
from . import crs_detect

# technique id -> (priority, what would be needed to detect it properly)
REQUESTED = {
    "T1083": ("High", "process or command audit logs from the server"),
    "T1105": ("High", "process and network logs that show a file being fetched"),
    "T1041": ("High", "connection logs with byte counts and threat intelligence on the destination"),
    "T1550": ("High", "authentication logs that name the token, ticket or session used"),
    "T1213": ("High", "audit logs of the database, wiki or file share"),
    "T1059": ("High", "process or command audit logs from the server"),
    "T1018": ("High", "process or command audit logs from the server"),
    "T1049": ("High", "process or command audit logs from the server"),
    "T1552.001": ("High", "file access audit logs"),
    "T1552.004": ("High", "file access audit logs"),
    "T1053": ("Medium", "cron, systemd timer or Task Scheduler logs"),
    "T1543": ("Medium", "service manager logs (systemd, Windows services)"),
    "T1685": ("Medium", "service and security tool logs"),
    "T1686": ("Medium", "command audit logs that show firewall changes"),
    "T1021": ("Medium", "SSH, RDP and SMB logins between internal hosts"),
    "T1570": ("Medium", "file transfer logs between internal hosts"),
    "T1070": ("Medium", "audit logs of log, history and file deletion"),
    "T1567.004": ("Medium", "outbound proxy or DNS logs naming the webhook host"),
    "T1195": ("Medium", "package manager, build and file integrity logs"),
    "T1189": ("Medium", "browser or web proxy logs from user machines"),
    "T1055": ("Medium", "endpoint process monitoring (auditd, Sysmon)"),
    "T1036": ("Medium", "process monitoring with file paths and hashes"),
    "T1027": ("Medium", "file content or command line inspection"),
    "T1499.003": ("Medium", "web server response times and resource metrics"),
    "T1499.004": ("Medium", "application crash and restart logs"),
    "T1110.004": ("Medium", "application login logs checked against leaked credential lists"),
    "T1557": ("Medium", "network, ARP, DHCP or certificate logs"),
    "T1565": ("Medium", "database audit or file integrity logs"),
}

# (technique, "crs_rules" | "crs_categories" | "rules", ids, confidence, what the link shows)
LINKS = (
    ("T1083", "crs_rules", (930100, 930110, 930120), "low",
     "a path traversal or operating system file request looks for files on the server"),
    ("T1105", "crs_rules", (931100, 931110, 931120, 931131), "low",
     "a request asks the application to fetch a file from another server"),
    ("T1105", "rules", ("web_upload_webshell",), "medium", "a server script is uploaded"),
    ("T1041", "rules", ("server_egress_new_dest",), "low",
     "a server connects somewhere new; the logs do not show what was sent"),
    ("T1213", "crs_rules", (942140, 942190), "low", "SQL injection that reads database names and contents"),
    ("T1059", "crs_categories", ("rce", "php"), "low", "a command or code injection attempt in a request"),
    ("T1059", "rules", ("web_command_injection",), "low", "a command injection attempt in a query string"),
    ("T1552.001", "crs_rules", (930120, 930130), "low",
     "a request for files that often hold passwords or keys (.env, wp-config, web.config)"),
    ("T1552.001", "rules", ("web_sensitive_path_hit",), "medium", "the server answered a request for such a file"),
    ("T1552.004", "crs_rules", (930120, 930130), "low", "a request for private key files (id_rsa, .ssh/)"),
    ("T1552.004", "rules", ("web_sensitive_path_hit",), "low", "the server answered a request under /.ssh"),
    ("T1027", "crs_rules", (920260, 920270, 920271, 932200, 932205, 932206, 932207), "low",
     "a request hides its content with unusual encoding or quoting"),
    ("T1499.003", "rules", ("web_flood",), "medium", "one address floods the web server"),
    ("T1499.004", "crs_rules", (934160,), "low", "a payload written to stall a Node.js application"),
    ("T1110.004", "rules", ("password_spray", "web_login_bruteforce"), "low",
     "many logins from one address; the logs do not show whether the passwords were leaked ones"),
)


def for_crs_rule(crs_id, category):
    """The linked techniques of one CRS rule: [{"id", "name", "tactic", "confidence"}]."""
    found = {}
    for technique_id, kind, ids, confidence, _ in LINKS:
        if (kind == "crs_rules" and crs_id in ids) or (kind == "crs_categories" and category in ids):
            found[technique_id] = {**attack.technique(technique_id), "confidence": confidence}
    return list(found.values())


def _state(kind, ids, enabled, settings, disabled):
    """(the ids that are running, why none is)."""
    if kind == "rules":
        running = [i for i in ids if enabled.get(i)]
        return running, None if running else "the rule is turned off"
    if not settings["enabled"]:
        return [], "OWASP CRS is turned off"
    if kind == "crs_categories":
        running = [name for name in ids if enabled.get(crs_detect.rule_id(name))]
        return running, None if running else "the CRS category rule is turned off"
    wanted = set(ids)
    running = [r.id for r in crs.engine().rules
               if r.id in wanted and r.id not in disabled and r.paranoia <= settings["paranoia"]
               and r.status != "unsupported" and enabled.get(crs_detect.rule_id(r.category))]
    return sorted(running), None if running else "these CRS rules are off here (rule or paranoia level)"


def _describe(link):
    names = ", ".join(str(i) for i in link["ids"])
    return {"crs_rules": f"CRS {names}", "crs_categories": f"all CRS {names} rules", "rules": names}[link["kind"]]


def add(conn, cov, rules):
    """`cov`: attack.evidence() output. Returns it with "links", "priority" and "needs" on each technique."""
    enabled = {r["id"]: bool(r["enabled"]) for r in rules}
    settings, disabled = crs_detect.load_settings(conn), crs_detect.disabled_ids(conn)
    items = []
    for item in cov["techniques"]:
        links = []
        for technique_id, kind, ids, confidence, note in LINKS:
            if technique_id != item["id"]:
                continue
            running, off = _state(kind, ids, enabled, settings, disabled)
            links.append({"kind": kind, "ids": list(ids), "confidence": confidence, "note": note,
                          "active": bool(running), "off_reason": off})
        priority, needs = REQUESTED.get(item["id"], (None, None))
        item = {**item, "links": links, "priority": priority, "needs": needs}
        running = [link for link in links if link["active"]]
        if item["level"] == "gap" and running:
            item["level"] = "mapped"
            item["why"] = ("No rule maps here. A looser link does: "
                           + "; ".join(f"{_describe(k)} ({k['confidence']} confidence)" for k in running) + ".")
        items.append(item)
    levels = {lvl: sum(i["level"] == lvl for i in items) for lvl in attack.LEVELS}
    return {**cov, "techniques": items, "summary": {**cov["summary"], "levels": levels}}
