# Graph

**Overview**

The **Graph** view is a visual map of your detections. It draws alerts,
incidents and the entities in their evidence as nodes and links, so you can see
how one alert connects to another and which hosts, accounts and source IPs
appear across your findings.

**Purpose**

Reading lists of alerts tells you "what"; the graph shows you "how things are
connected". It is the fastest way to grasp the shape of an attack — which
entities recur, which alerts belong to the same incident, and where to dig next.

**How to access**

Click **Graph** in the **Investigate** group of the side rail, or open
`#graph`. Opening an incident from elsewhere can jump straight into the graph
for that incident.

## Interface Overview

- **Header** - the search box finds a node by name, title, number or rule. The
  buttons beside it fit the graph, expand it over the console (press **Esc** to
  return) and show or hide the shared-evidence connections. **Alert range**
  switches between the latest alerts and older ones.
- **Map** - each incident is drawn as a web with the incident at its hub, and
  its alerts and entities pinned to it. Glowing strands join evidence shared
  between incidents. The line at the bottom left shows whether the animation is
  running and how many nodes and links are on screen.
- **Toolbar** - **Pause animation** holds the map still. **Reset** clears the
  filters, search, pins and camera. **Replay capture** animates the newest
  alert on the map again; it is a replay of stored data and adds nothing.
- **Filters & Legend** - filter by incident, entity type and severity. Each
  legend entry shows a count; click one to hide or show that type.
- **Shared entities** - entities that appear in more than one incident. Click
  one to centre it.
- **Selected evidence** - the details of the node under the pointer or the one
  you clicked: type, value, rule, techniques, the incidents it is seen in and
  what it connects to. **Investigate** opens it, an incident tag centres that
  incident, and **x** clears the selection. On a phone or touch screen these
  details appear on the map instead.
- **Activity** - the most recent alerts of the page you are viewing. Click one
  to centre it.

## How to Use

1. Open **Graph**.
2. Optionally set **Severity** (for example **High**) or pick one incident in
   **Filters & Legend** to reduce visual noise.
3. Hover over a node to read it and highlight its neighbours. Click an incident
   hub to open that incident's case; click any other node to keep it selected.
   On a touch screen a tap selects, incidents included.
4. Press **Investigate** to open the selected incident, alert or entity page.
   **← Graph** on that page brings you back to the same filters and camera.
5. Drag a node to pin it, drag the background to pan and scroll to zoom. With
   the map focused, the arrow keys move between nodes, **Enter** opens one and
   **Space** pins it.

## Understanding the Results

- A route between two alerts expresses a shared entity within the incident — a
  quick way to see the "glue" of a case.
- The graph reflects the same correlation the Incidents view uses. It does not
  invent relationships beyond shared evidence entities and incident membership.

## Related Features

- [Incidents](incidents.md)
- [Alerts](alerts.md)
- [Entities](entities.md)
- [Dashboard](../monitor/dashboard.md) — the investigation map.

## Troubleshooting

- **The graph is empty** — no alerts/incidents are stored yet; load demo data or
  ingest.
- **Graph loads slowly on first open** — the graph module and data are fetched
  on demand; a retry button appears if it fails.
