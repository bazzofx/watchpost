"""What raises nothing: the Agent page's global exceptions, and the endpoints' Connections Whitelist.

Addresses are compared as Watchpost's endpoint exceptions compare them (watchpost/endpoints.py), plus `*` for
whole parts of an IPv4 address. In programs and commands `*` stands for any text; everything else is literal.
Excepted events are still cached, so history ("never seen before") is not affected, and an event on a threat
list is never excepted.
"""

import ipaddress
import posixpath
import re

from detectors.common import command, sudo_command


def _glob(pattern):
    return re.compile(".*".join(re.escape(part) for part in pattern.split("*")), re.S)


def _address(pattern):
    """A test for one address, or None when the pattern cannot be read."""
    if "*" in pattern:
        parts = pattern.split(".")
        parts += ["*"] * (4 - len(parts))
        regex = re.compile(r"\.".join(r"\d{1,3}" if p == "*" else re.escape(p) for p in parts))
        return lambda value: bool(regex.fullmatch(value))
    try:
        network = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None

    def inside(value):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return address.version == network.version and address in network
    return inside


def _public(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def peer(event):
    """The other end of the event: where a connection went, else where it came from.

    An internal source must not except a connection that leaves for the internet.
    """
    src, dest = event.get("src_ip"), event.get("dest_ip")
    if dest and (event.get("operation") == "Outbound Connection" or (_public(dest) and not _public(src or ""))):
        return dest
    return src or dest


# A Whitelist entry belongs to one server and one rule. The one detector that looks at what a rule looks at:
DETECTOR_RULES = {"exec_then_egress": "server_egress_new_dest"}
EGRESS_RULE = DETECTOR_RULES["exec_then_egress"]


def _meets(conditions, event):
    """Whether the event meets every condition of a Whitelist entry, as endpoints._matches does."""
    for field, wanted in conditions.items():
        value = event.get(field)
        if value is None:
            return False
        if field in ("src_ip", "dest_ip"):
            test = _address(wanted)
            if not (test and test(value)):
                return False
        elif (value.lower() if field == "user" else value) != wanted:
            return False
    return bool(conditions)


class Exceptions:
    def __init__(self, settings=None, whitelist=()):
        settings = settings or {}
        self.whitelist = {}
        for entry in whitelist or ():
            key = (entry["host"].lower(), entry["rule_id"])
            self.whitelist.setdefault(key, []).append(entry["conditions"])
        self.addresses = [t for t in map(_address, settings.get("ips") or ()) if t]
        # A program pattern without a slash is the file name alone.
        self.programs = [("/" in p, _glob(p)) for p in settings.get("programs") or ()]
        self.commands = [_glob(p) for p in settings.get("commands") or ()]

    def __bool__(self):
        return bool(self.addresses or self.programs or self.commands or self.whitelist)

    def _whitelisted(self, rule_id, event):
        entries = self.whitelist.get(((event.get("host") or "").lower(), rule_id), ())
        return any(_meets(conditions, event) for conditions in entries)

    def _address_listed(self, value):
        return any(test(value) for test in self.addresses)

    def _run_listed(self, event):
        exe = event.get("exe") or ""
        if exe and any(regex.fullmatch(exe if full else posixpath.basename(exe)) for full, regex in self.programs):
            return True
        line = sudo_command(event) or command(event)
        return bool(line) and any(regex.fullmatch(line) for regex in self.commands)

    def event(self, event, rule_id=None):
        """Whether this one event is excepted. `rule_id` is the Whitelist rule it is judged under."""
        if event.get("threat"):
            return False
        if rule_id is None and event.get("operation") == "Outbound Connection":
            rule_id = EGRESS_RULE
        if self._whitelisted(rule_id, event):
            return True
        value = peer(event)
        return bool(value and self._address_listed(value)) or self._run_listed(event)

    def hit(self, hit, events):
        """Whether a detector's lead is excepted. `events` maps id to event.

        By address when every address among its events is listed. By program or command when the event the lead
        is about is listed; a lead about failed logins only goes by address.
        """
        lead = [events[i] for i in hit["event_ids"] if i in events]
        if any(e.get("threat") for e in lead):
            return False
        rule_id = DETECTOR_RULES.get(hit["detector"])
        connections = [e for e in lead if e.get("operation") == "Outbound Connection"]
        if rule_id and connections and all(self._whitelisted(rule_id, e) for e in connections):
            return True
        addresses = [a for a in map(peer, lead) if a]
        if addresses and all(map(self._address_listed, addresses)):
            return True
        subject = events.get(hit.get("subject_id"))
        return bool(subject) and hit["detector"] != "login_then_change" and self._run_listed(subject)

    def alert(self, events, rule_id=None):
        """Whether an alert is excepted: every event of its evidence, as for an endpoint exception."""
        return bool(events) and all(self.event(e, rule_id) for e in events)
