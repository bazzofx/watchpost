"""What analysts told the agent, from the Agent page's verdicts (watchpost/agent_memory.py).

A memory names detectors, a server and a program, command, file or address; `*` stands for any text. It labels a
lead, and with `suppress` it drops it. A threat-listed event is never dropped.
"""

import posixpath

from detectors.common import command, is_exec, sudo_command
from exceptions import _address, _glob, peer


class Memory:
    def __init__(self, entry):
        self.id, self.verdict, self.reason = entry["id"], entry["verdict"], entry["reason"]
        self.suppress = bool(entry.get("suppress"))
        self.detectors = set(entry["detectors"])
        self.host = (entry.get("host") or "").lower()
        program = entry.get("program") or ""
        self.program = ("/" in program, _glob(program)) if program else None
        self.command = _glob(entry["command"]) if entry.get("command") else None
        self.file_path = _glob(entry["file_path"]) if entry.get("file_path") else None
        self.address = _address(entry["address"]) if entry.get("address") else None
        # A condition that cannot be read must not leave the memory matching more than it says.
        self.usable = bool(self.program or self.command or self.file_path or self.address) \
            and not (entry.get("address") and self.address is None)

    def runs(self, event):
        """Whether the program, command and file named are this event's."""
        if not (self.program or self.command or self.file_path):
            return True
        if event is None:
            return False
        if self.file_path and not self.file_path.fullmatch(event.get("file_path") or ""):
            return False
        if self.program:
            full, regex = self.program
            exe = event.get("exe") or ""
            if not (exe and regex.fullmatch(exe if full else posixpath.basename(exe))):
                return False
        if self.command:
            line = sudo_command(event) or command(event)
            return bool(line and self.command.fullmatch(line))
        return True


class Memories:
    def __init__(self, entries=()):
        self.all = [m for m in map(Memory, entries or ()) if m.usable]
        self.by_id = {m.id: m for m in self.all}

    def match(self, hit, events):
        """The memories that fit this lead. `events` maps id to event."""
        lead = [events[i] for i in hit["event_ids"] if i in events]
        subject = events.get(hit.get("subject_id"))
        addresses = [a for a in map(peer, lead) if a]
        return [m for m in self.all
                if hit["detector"] in m.detectors and m.host in ("", hit["host"].lower()) and m.runs(subject)
                # Every address in the lead, so a known one cannot carry an unknown one along.
                and (m.address is None or bool(addresses) and all(map(m.address, addresses)))]

    def quiet_event(self, event):
        """For the window review, which has no detector: only a memory naming the whole command applies."""
        if event.get("threat"):
            return False
        return any(m.suppress and m.command and m.host in ("", (event.get("host") or "").lower())
                   and m.address is None and m.runs(event) for m in self.all)


def about(hit, events):
    """What a lead is about, for the verdict form and the notebook: program, command, file and address."""
    lead = [events[i] for i in hit["event_ids"] if i in events]
    subject = events.get(hit.get("subject_id")) or {}
    out = {"detector": hit["detector"]}
    if is_exec(subject):
        out["program"], out["command"] = subject["exe"], command(subject)[:500]
    elif sudo_command(subject):
        out["command"] = sudo_command(subject)
    if subject.get("file_path"):
        out["file_path"] = subject["file_path"][:500]
        if subject.get("exe") and "program" not in out:
            out["program"], out["command"] = subject["exe"], command(subject)[:500]
    connection = next((e for e in lead if e.get("operation") == "Outbound Connection"), None)
    address = peer(connection) if connection else None if "command" in out else peer(subject)
    if address:
        out["address"] = address
    return out if len(out) > 1 else None
