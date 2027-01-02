# Open an incident from the graph

## What changed

- On **Graph**, clicking an incident at the hub of its web opens that incident (`#incidents/<number>`).
- **← Graph** on the incident page returns to the same filters and camera.
- Dragging a hub still moves and pins it without opening it.
- Alerts, hosts, users and source IPs behave as before: a click selects, **Investigate** opens.
- On a touch screen a tap still selects, because there is no hover to read the details; use **Investigate**.

## Where

`static/graph.js` (pointer release). No server change; a browser refresh is enough.
