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

- **Nodes** — incidents appear as rings, alerts as diamonds, and entities
  (hosts, accounts, source IPs) as other shapes. Node shape and color encode
  their kind.
- **Links (arcs)** — a gold arc between two alerts usually means their evidence
  shared a host, account or source IP within 30 minutes in the same incident.
- **Filters & legend** — on the phone the **Filters & legend** control exposes
  the type and severity filters and the legend. Use it to show only, say, high
  severity findings and the entities in their evidence.
- **Interaction** — hover or hold a node to highlight its neighbours and read
  its details. With the canvas focused, the arrow keys move and inspect nodes.
  Pan and zoom to inspect a cluster; the camera keeps outer incidents reachable.

## How to Use

1. Open **Graph**.
2. Optionally open **Filters & legend** and set a severity (for example
   **High**) to reduce visual noise.
3. Hover over a node to see its details and highlight its neighbours.
4. Click or tap an **incident ring** to open the incident case.
5. Click an alert node to open the alert; follow its evidence entities to their
   entity pages.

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
