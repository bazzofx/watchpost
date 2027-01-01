# Operations

This section covers how logs get in and how you keep the system healthy and
demonstrate it.

| Guide | What it covers |
| --- | --- |
| [Ingest](ingest.md) | Upload log files, replay attack simulations, and review ingestion batches. |
| [Linux agent: normal or verbose](linux-agent.md) | The two downloads that send a server's logs: differences, install, rollback. |
| [Endpoints](endpoints.md) | The machines that send logs, learning mode and per-endpoint tuning. |
| [Agentic SOC](agent.md) | The separate agent, its findings and settings. |
| [Agentic SOC features](agent/README.md) | Verdicts, memory, briefing, notebook and the rest, one page each. |
| [Health](health.md) | System health checks and log source health. |
| [Attack storyline](attack-storyline.md) | Real-time replay of a synthetic multi-stage intrusion. |

## Two routes for getting data in

- **From the console** — upload a file or replay an attack simulation
  ([Ingest](ingest.md)).
- **From the API / agents** — programmatic ingestion with an API token, a
  syslog listener, shippers and collectors (see the
  [Live ingestion](../../LIVE_INGEST.md) documentation).
