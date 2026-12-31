"""Read-only evidence gathering from the agent's event cache. Each result is bounded.

The model never calls these: the worker picks them by what was detected and puts the results in the bundle.
"""

from datetime import timedelta

from detectors.common import is_exec
from state import iso, parse


def _span(candidate, before, after):
    return (iso(parse(candidate["first_seen"]) - timedelta(minutes=before)),
            iso(parse(candidate["last_seen"]) + timedelta(minutes=after)))


def investigate_process(state, candidate, events):
    """Up to 6 ancestors and 10 children of the programs involved."""
    found = []
    for event in [e for e in events if is_exec(e)][-5:]:
        node = event
        for _ in range(6):
            node = state.parent(node)
            if node is None:
                break
            found.append(node)
        nearby = state.around(candidate["host"], event["ts"], iso(parse(event["ts"]) + timedelta(seconds=60)), 500)
        found += [e for e in nearby if event.get("pid") and e.get("ppid") == event.get("pid")][:10]
    return found


def investigate_identity(state, candidate, events):
    start, end = _span(candidate, 15, 5)
    kinds = ("auth_failure", "auth_success", "privilege_escalation", "user_created", "account_lockout")
    return [e for e in state.around(candidate["host"], start, end) if e.get("event_type") in kinds][-20:]


def investigate_network(state, candidate, events):
    start, end = _span(candidate, 0, 2)
    return [e for e in state.around(candidate["host"], start, end)
            if e.get("dest_ip") and e.get("event_type") in ("fw_allow", "fw_deny", "network_connection")][-15:]


def check_persistence(state, candidate, events):
    start, end = _span(candidate, 5, 10)
    return [e for e in state.around(candidate["host"], start, end)
            if e.get("category") in ("identity", "SSH", "scheduled task", "service", "security config",
                                     "firewall", "kernel") and e.get("file_path")][-15:]


def investigate_web(state, candidate, events):
    start, end = _span(candidate, 2, 1)
    return [e for e in state.around(candidate["host"], start, end)
            if str(e.get("event_type", "")).startswith("web_")][-15:]


def historical_search(state, candidate, events):
    """Facts about how usual the programs are on this host, from the cache and baseline."""
    facts = {}
    for event in events:
        if not is_exec(event) or event["exe"] in facts or len(facts) >= 8:
            continue
        first = state.first_seen(candidate["host"], "exe", event["exe"])
        facts[event["exe"]] = "first ever run on this host" if first == event["id"] else "seen before on this host"
    facts["baseline"] = ("at least 24 hours of history" if state.baseline_ready(candidate["host"])
                         else "under 24 hours of history: 'first seen' means little")
    return facts


BY_DETECTOR = {
    "service_shell": (investigate_process, investigate_web, investigate_network),
    "suspicious_command": (investigate_process, investigate_network, investigate_identity),
    "rare_program": (investigate_process, investigate_network),
    "login_then_change": (investigate_identity, check_persistence),
    "persistence_change": (investigate_process, check_persistence, investigate_identity),
    "exec_then_egress": (investigate_process, investigate_network),
}
DEFAULT_SKILLS = (investigate_process, investigate_identity, investigate_network)


def gather(state, candidate, events):
    """Context events (without those already held) for every detector that fired."""
    chosen = []
    for detector in candidate["detectors"]:
        chosen += [s for s in BY_DETECTOR.get(detector, DEFAULT_SKILLS) if s not in chosen]
    have = {e["id"] for e in events}
    context = {}
    for skill in chosen:
        for event in skill(state, candidate, events):
            if event["id"] not in have:
                context[event["id"]] = event
    return sorted(context.values(), key=lambda e: (e["ts"], e["id"]))
