# Getting Started with Watchpost

This section gets you running with Watchpost and explains the basics you need
before you start triaging alerts.

| Guide | What it covers |
| --- | --- |
| [Quick start](quick-start.md) | Run Watchpost locally or open the hosted demo. |
| [Sign in and roles](sign-in-and-roles.md) | Login, the three roles (viewer / analyst / admin) and two-factor sign-in. |
| [First steps](first-steps.md) | A short walkthrough: load data, read the dashboard, open and resolve an alert. |

## The minimum you need to know

- Watchpost runs in **one process** and stores everything in a local SQLite
  database. There is nothing to install on the machine that uses it besides
  Python.
- You sign in through a web browser. On each run, Watchpost creates an
  `admin` account (and, optionally, `analyst` and `viewer` accounts) the first
  time it starts. Passwords are written to `data/initial_credentials.txt`
  (mode 0600) and are never printed to the logs.
- There is **no scheduled detection**. Rules run when logs are ingested and
  when you press **Run detection**.

## Roles at a glance

| Role | Can do | Used for |
| --- | --- | --- |
| **viewer** | Read everything: dashboard, events, alerts, incidents, reports, coverage, health. Cannot change anything. | A public or low-trust, read-only login. |
| **analyst** | Everything a viewer can see, plus triage: start investigating, resolve alerts and incidents, add notes, assign, propose rule changes, save searches, import rules, ingest. | Day-to-day investigation. |
| **admin** | Everything an analyst can do, plus approvals, API tokens, demo data, storylines, asset inventory, security settings and the audit log. | Configuration and oversight. |

The safest next step is to [sign in](sign-in-and-roles.md), then follow the
[first steps walkthrough](first-steps.md).

## Suggested path for new users

1. [Quick start](quick-start.md) — get an instance running.
2. [Sign in and roles](sign-in-and-roles.md) — understand accounts.
3. [First steps](first-steps.md) — the app in five minutes.
4. [Monitor: Dashboard](../monitor/dashboard.md) — learn the live view.
5. [Investigate: Alerts](../investigate/alerts.md) — triage your first alert.
6. [Investigate: Incidents](../investigate/incidents.md) — see correlation in action.
