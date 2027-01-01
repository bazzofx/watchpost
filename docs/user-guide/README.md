# Watchpost User Guide

Welcome to the Watchpost user guide. This is the end-user documentation for
**Watchpost**, a self-contained Security Information and Event Management
(SIAM) console written in pure Python. It is written for people who use the
application — analysts, administrators and anyone triaging security events —
not for developers.

> **Read first.** This guide describes the application as it actually behaves
> in its current implementation. Where a feature is partially implemented,
> experimental or planned, the guide says so explicitly rather than
> describing it as if it were complete.

---

## 1. What is Watchpost?

Watchpost is a **local SIEM (Security Information and Event Management)**
application. It takes in logs — authentication attempts, web requests, firewall
and VPN traffic, cloud audit trails, Linux host activity and more — and turns
them into something an analyst can act on.

In normal operation Watchpost does four things:

1. **Ingests** logs from files, syslog, cloud audit trails or agent scripts and
   normalises them into a single, consistent event format.
2. **Detects** suspicious behaviour with explainable rules. When a rule fires it
   creates an **alert** with the events (evidence) that triggered it.
3. **Correlates** related alerts into **incidents**, so a multi-stage attack
   shows up as one case with a visible kill chain instead of a pile of alerts.
4. **Supports triage**, so you can open an alert, add notes, give it a verdict,
   escalate it, and download reports — from the first signal to a resolution.

Watchpost is **not** a training machine. Rule changes and most security settings
are reviewed by a second person before they take effect, and every meaningful
change is recorded in an audit log. It learns nothing on its own.

### Scope and limits

- Watchpost is designed as a **local lab** and learning tool. It runs in one
  process and stores its data in SQLite.
- All bundled sample data and demo scenarios are **synthetic** and use
  documentation IP ranges. A detection that fires on the demo shows how a rule
  behaves on that input — it is not proof the rule is accurate in real traffic.
- Production monitoring at enterprise scale is outside its tested scope.

---

## 2. Main capabilities at a glance

| Capability | Where it lives in this guide |
| --- | --- |
| Live SOC dashboard with attack map, event stream and ATT&CK matrix | [Monitor: Dashboard](monitor/dashboard.md) |
| Metrics and triage overview | [Monitor: Metrics](monitor/metrics.md) |
| Alerts with evidence, notes, verdicts and reports | [Investigate: Alerts](investigate/alerts.md) |
| Incidents and correlation | [Investigate: Incidents](investigate/incidents.md) |
| Entity risk scores | [Investigate: Entities](investigate/entities.md) |
| Investigation graph | [Investigate: Graph](investigate/graph.md) |
| Event search | [Investigate: Events](investigate/events.md) |
| Free-text hunting and saved searches | [Investigate: Hunt](investigate/hunt.md) |
| Detection rules, tuning and change review | [Detection: Rules & review](detection/rules-and-review.md) |
| Noise lab (false-positive testing) | [Detection: Noise lab](detection/noise-lab.md) |
| Runtime and Docker detection on Linux servers | [Detection: Runtime detection](detection/runtime-detection.md) |
| MITRE ATT&CK coverage | [Detection: Coverage](detection/coverage.md) |
| Importing Sigma rules and promoting saved searches | [Detection: Importing detections](detection/importing-detections.md) |
| Ingest (upload, replay, batches) | [Operations: Ingest](operations/ingest.md) |
| Linux log agent: normal and verbose | [Operations: Linux agent](operations/linux-agent.md) |
| Endpoints and learning mode | [Operations: Endpoints](operations/endpoints.md) |
| Agentic SOC: the companion agent and its findings | [Operations: Agentic SOC](operations/agent.md) |
| System health and log source health | [Operations: Health](operations/health.md) |
| Attack storyline demo | [Operations: Attack storyline](operations/attack-storyline.md) |
| Your account: two-factor, sessions | [Administration: Account security](administration/account-security.md) |
| Admin console: demo data, assets, feeds, retention | [Administration: Admin console](administration/admin-console.md) |
| API tokens for ingestion | [Administration: API tokens](administration/api-tokens.md) |
| Audit log | [Administration: Audit log](administration/audit-log.md) |
| Security settings | [Administration: Security settings](administration/security-settings.md) |
| Keyboard shortcuts | [Reference: Keyboard shortcuts](reference/keyboard-shortcuts.md) |

---

## 3. Getting started

If you just want to see the product working:

1. Run Watchpost locally (see [Quick start](getting-started/quick-start.md)) or
   open the hosted demo.
2. Sign in (see [Sign in and roles](getting-started/sign-in-and-roles.md)).
3. Follow the short walkthrough in
   [First steps](getting-started/first-steps.md) to load the demo data,
   open an alert, and see how alerts become incidents.

The recommended learning path for a new user is:

1. **Getting started** — run the app, sign in, load demo data.
2. **Monitor** — read the dashboard and metrics to understand what is happening.
3. **Investigate** — follow an alert, then an incident, then hunt for events.
4. **Detection** — see how rules work, what the noise lab and coverage mean.
5. **Operations** — ingest your own logs and check health.
6. **Administration** — tokens, settings, audit log (admin users).

---

## 4. Table of contents

- [Getting started](getting-started/README.md)
  - [Quick start](getting-started/quick-start.md)
  - [Sign in and roles](getting-started/sign-in-and-roles.md)
  - [First steps](getting-started/first-steps.md)
- [Monitor](monitor/README.md)
  - [Dashboard](monitor/dashboard.md)
  - [Metrics](monitor/metrics.md)
- [Investigate](investigate/README.md)
  - [Alerts](investigate/alerts.md)
  - [Incidents](investigate/incidents.md)
  - [Entities](investigate/entities.md)
  - [Graph](investigate/graph.md)
  - [Events](investigate/events.md)
  - [Hunt](investigate/hunt.md)
- [Detection](detection/README.md)
  - [Rules & review](detection/rules-and-review.md)
  - [Noise lab](detection/noise-lab.md)
  - [Runtime detection](detection/runtime-detection.md)
  - [Coverage](detection/coverage.md)
  - [Importing detections](detection/importing-detections.md)
  - [OWASP Core Rule Set](detection/owasp-crs.md)
- [Operations](operations/README.md)
  - [Ingest](operations/ingest.md)
  - [Linux agent: normal or verbose](operations/linux-agent.md)
  - [Endpoints](operations/endpoints.md)
  - [Agentic SOC](operations/agent.md)
    - [Features, one page each](operations/agent/README.md)
  - [Health](operations/health.md)
  - [Attack storyline](operations/attack-storyline.md)
- [Administration](administration/README.md)
  - [Account security](administration/account-security.md)
  - [Admin console](administration/admin-console.md)
  - [API tokens](administration/api-tokens.md)
  - [Audit log](administration/audit-log.md)
  - [Security settings](administration/security-settings.md)
- [Reference](reference/README.md)
  - [Keyboard shortcuts](reference/keyboard-shortcuts.md)
  - [Glossary](reference/glossary.md)
  - [Troubleshooting](reference/troubleshooting.md)

---

## 5. Related documentation

This user guide sits alongside the existing technical documentation in the
repository:

- [API reference](../API.md) — the HTTP API and endpoints.
- [Reference](../REFERENCE.md) — the full technical feature and architecture reference.
- [Detection guide](../DETECTION-GUIDE.md) — how detection rules work under the hood.
- [Live ingestion](../LIVE_INGEST.md) — syslog, shippers and collectors.
- [Architecture](../ARCHITECTURE.md) — how the components fit together.
- [Changelog](../../CHANGELOG.md) — feature history.
- [Coverage report](DOCUMENTATION_COVERAGE.md) — which features this guide documents and any gaps.
