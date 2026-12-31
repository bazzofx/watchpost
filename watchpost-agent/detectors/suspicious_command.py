"""Command lines that are common in attacks and rare in ordinary administration."""

import re

from .common import command, hit, is_exec, sudo_command

_SHELL = r"(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh\b"
PATTERNS = [(re.compile(p, re.I), score, why) for p, score, why in (
    (r"\b(?:curl|wget)\b[^|;&]*\|\s*" + _SHELL, 85, "a download piped into a shell"),
    (r"/dev/(?:tcp|udp)/", 90, "a shell network redirection (/dev/tcp)"),
    (r"\b(?:nc|ncat|netcat)\b[^|;&]*\s-[a-z]*e[\s=]", 90, "netcat running a program"),
    (r"\bsocat\b.*\bexec:", 85, "socat running a program"),
    (r"base64\s+(?:-d|--decode)[^|;&]*\|\s*" + _SHELL, 85, "a decoded payload piped into a shell"),
    (r"\bpython[0-9.]*\b.*\s-c\s.*socket.*(?:subprocess|dup2|pty)", 90, "a Python reverse shell"),
    (r"\bhistory\s+-c\b|\b(?:shred|rm)\b[^|;&]*(?:\.bash_history|/var/log/)", 70, "removal of history or logs"),
    (r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:auditd|rsyslog|ufw|firewalld|watchpost)|\bauditctl\s+-e\s*0\b"
     r"|\bufw\s+disable\b|\biptables\s+(?:-F|--flush)\b", 75, "logging or the firewall being turned off"),
    (r"\b(?:cat|cp|less|head|tail|strings)\b[^|;&]*/etc/shadow\b", 65, "reading the password hashes"),
    (r"\bchmod\s+(?:[ug]*\+[rwx]*s|[4267][0-7]{3})\b", 65, "a set-user-ID bit being added"),
)]
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")


def detect(ctx):
    hits = []
    for event in ctx.events:
        sudo = sudo_command(event)
        if not is_exec(event) and not sudo:
            continue
        text = sudo or command(event)
        found = [(score, why) for pattern, score, why in PATTERNS if pattern.search(text)]
        if (event.get("exe") or "").startswith(TEMP_DIRS):
            found.append((70, "a program run from a temporary folder"))
        if found:
            score, why = max(found)
            hits.append(hit("suspicious_command", event, score, f"{why}: {text}", signature=text[:200]))
    return hits
