# Investigate

This section covers the views you use to investigate security events: from a
single alert or the events that produced it, up to a correlated incident.

| Guide | What it covers |
| --- | --- |
| [Alerts](alerts.md) | The alert queue, alert detail, evidence, notes, verdicts and playbooks. |
| [Incidents](incidents.md) | Correlation, the incident board, kill chain and case reports. |
| [Entities](entities.md) | Risk scores for accounts, source IPs and hosts. |
| [Graph](graph.md) | The visual investigation graph linking alerts, incidents and entities. |
| [Events](events.md) | Searching and browsing the normalized event store. |
| [Hunt](hunt.md) | Free-text hunting with saved searches and aggregations. |

## The investigation loop

```mermaid
flowchart LR
    A[Events ingested] --> B[Detection rules fire]
    B --> C[Alerts with evidence]
    C --> D[Correlation]
    D --> E[Incidents]
    C --> F[Triage: investigate / note / verdict]
    E --> F
```

A typical investigation starts on an **alert**, pans out to the **incident** it
belongs to (which shows the full kill chain), and uses **Hunt** and **Events**
to pull additional context. **Entities** give you the risk picture of a single
account, address or host.

## Common workflows

- **Single alert triage** — open the alert, read the evidence, check related
  events, add a note, resolve with a verdict.
- **Full case review** — open the incident, follow its kill chain, download the
  case timeline or a PDF report.
- **Hunt for context** — from an entity or event, click **Hunt** to search the
  last 7 days for that account/address/host.
