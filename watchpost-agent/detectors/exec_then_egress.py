"""A shell or network tool, followed by a connection to a destination this host has not used before.

Firewall records carry no process, so this is a link in time only.
"""

from datetime import timedelta

from .common import NET_TOOLS, command, hit, is_exec, program

SECONDS = 120


def detect(ctx):
    from state import iso, parse   # here: state imports detectors.common

    hits = []
    for host, events in ctx.hosts.items():
        if not ctx.state.baseline_ready(host):
            continue
        tools = [e for e in events if is_exec(e) and (
            program(e) in NET_TOOLS or (e.get("exe") or "").startswith(("/tmp/", "/dev/shm/")))]
        if not tools:
            continue
        for event in events:
            if event.get("operation") != "Outbound Connection" or \
                    ctx.state.first_seen(host, "dest", event.get("dest_ip")) != event["id"]:
                continue
            earliest = iso(parse(event["ts"]) - timedelta(seconds=SECONDS))
            before = [e for e in tools if earliest <= e["ts"] <= event["ts"]]
            if before:
                tool = before[-1]
                hits.append(hit("exec_then_egress", tool, 55,
                                f"{command(tool)} ran, then the first connection from this host to "
                                f"{event.get('dest_ip')}:{event.get('dest_port')} (linked by time only)",
                                [event], signature=f"{program(tool)}|{event.get('dest_ip')}", subject=event))
    return hits
