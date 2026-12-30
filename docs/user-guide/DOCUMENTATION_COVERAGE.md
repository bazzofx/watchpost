# Documentation Coverage Report

This file records what the Watchpost **user guide** (this directory)
documents, what is only partially documented, what still needs verification,
what is not yet implemented, and the gaps and limitations found while writing it.

The user guide targets **end users** (analysts and administrators) and covers
the **browser console**. Backend scripts, collectors and deployment are
referenced but not documented here — they are covered by the existing technical
docs (`../REFERENCE.md`, `../LIVE_INGEST.md`, `../API.md`).

---

## 1. Application sections discovered

The console is organised into five navigation groups, which map to the sections
of this guide. Every group is represented.

| Nav group | Views | Guide section |
| --- | --- | --- |
| Monitor | Dashboard, Metrics | [`monitor/`](monitor/README.md) |
| Investigate | Incidents, Alerts, Hunt, Graph, Events | [`investigate/`](investigate/README.md) |
| Detection | Rules & review, Noise lab, Coverage | [`detection/`](detection/README.md) |
| Operations | Ingest, Endpoints, Health | [`operations/`](operations/README.md) |
| Administration | Account, Admin | [`administration/`](administration/README.md) |

Plus cross-cutting: [`getting-started/`](getting-started/README.md) and
[`reference/`](reference/README.md).

All eleven top-level views were mapped by reading `static/app.js`,
`static/dashboard.js` and `static/landing.js` in the repository and verified
against `stdout` from the server's route table. Each guide file names the real
buttons, fields and menu items as rendered by the code.

## 2. Features documented (fully)

| Feature | Guide file |
| --- | --- |
| Sign-in, roles (viewer / analyst / admin), two-factor | `getting-started/sign-in-and-roles.md` |
| Quick start (local / hosted demo) | `getting-started/quick-start.md` |
| First-steps walkthrough | `getting-started/first-steps.md` |
| Dashboard (map, feed, matrix, incident board, top rules, health, entities) | `monitor/dashboard.md` |
| Metrics & triage overview | `monitor/metrics.md` |
| Alert queue, alert detail, evidence, notes, verdicts, playbooks | `investigate/alerts.md` |
| Incident board, incident detail, kill chain, case reports | `investigate/incidents.md` |
| Entity risk scores | `investigate/entities.md` |
| Investigation graph | `investigate/graph.md` |
| Event search | `investigate/events.md` |
| Hunt query language, saved searches, aggregations | `investigate/hunt.md` |
| Rules & review (cards, propose change, backtest, change requests, exceptions, suppression windows, security settings tab) | `detection/rules-and-review.md` |
| Noise lab | `detection/noise-lab.md` |
| ATT&CK coverage view | `detection/coverage.md` |
| Sigma import and promoting saved searches | `detection/importing-detections.md` |
| Ingest (upload, replay, batches) | `operations/ingest.md` |
| Endpoints & learning mode | `operations/endpoints.md` |
| Process behaviour learning and suppression | `operations/endpoints.md` |
| Health & log source health | `operations/health.md` |
| Attack storyline | `operations/attack-storyline.md` |
| Account security (two-factor, sessions) | `administration/account-security.md` |
| Admin console (demo data, assets, tokens, agents, sessions, feeds, retention) | `administration/admin-console.md` |
| API tokens | `administration/api-tokens.md` |
| Audit log & verification | `administration/audit-log.md` |
| Security settings | `administration/security-settings.md` |
| Keyboard shortcuts | `reference/keyboard-shortcuts.md` |
| Glossary | `reference/glossary.md` |
| Troubleshooting | `reference/troubleshooting.md` |

## 3. Features partially documented

These work but were documented at a summary level rather than step-by-step.
They sit behind the operator configuration or the API/scripts rather than the
daily analyst UI, so this guide points to the technical docs for detail.

- **Syslog / shippers / collectors (live ingestion)** — configured via
  environment variables and scripts; the UI shows agent installers and tokens,
  but the full setup lives in `../LIVE_INGEST.md`. (Guide: `operations/ingest.md`,
  `administration/admin-console.md`.)
- **Threat-intelligence feed presets and retention tiers** — visible in Admin;
  the details (feeds table, terms, hot/warm/cold semantics) are from
  `../REFERENCE.md`. The **Import a list** and **Run now** controls are
  documented, the deep parameterisation is not.
- **Host telemetry (auditd)** — the extra **Host telemetry** fields on an event
  detail page are documented in `investigate/events.md`; the installer/agent
  setup is in `../HOST-TELEMETRY.md`.

## 4. Features requiring further verification

These could not be confirmed end-to-end from the code alone and are marked
with "see the technical reference" or best-effort descriptions:

1. **The exact current list of built-in detection rules.** The technical
   `../REFERENCE.md#detection-rules` table and the `../TOUR.md` disagree about
   whether `server_egress_new_dest` is included in the default rule table. The
   detector function **does exist** in `watchpost/rules.py` (verified), but the
   guide deliberately avoids hard rule counts so it stays correct either way.
2. **Which security settings are shown** on the **Security settings** tab. The
   three documented (`lockout_threshold`, `lockout_duration`, `viewer_masking`,
   `playbook_automation`) have code/reference support, but the exact set shown
   depends on the run's settings registry; the guide says "commonly include".
3. **The live "HQ" / Live Feed map settings** on the Admin view are documented
   only in passing — their exact behaviour is covered by reference/API docs and
   was not exhaustively traced.
4. **`server_egress_new_dest`** — the rule's behaviour is referenced in the
   Changelog (endpoint learning) and by the `-egress` agent flag, and its
   function exists, but it is not detailed in the official reference detection
   table; treat its documented description as needing confirmation against a
   future reference update.

## 5. Features not implemented / not available

From `../REFERENCE.md` "What is real vs. synthetic vs. future" and the code:

- **Scheduled detection** — detection runs on ingest and on demand; there is no
  scheduler. (Reported accurately in the guide.)
- **User-management UI** — only seeded accounts (admin / analyst / optional
  viewer) exist; no user-management page or API. The guide reflects this.
- **GeoIP and general threat-intel enrichment** (real geo lookup) — the map is
  synthetic-only.
- **Rule suppression/`ignore_ips` as a standalone control** — there is **no**
  "add ignore IPs" button; the only mechanisms are the **Propose
  exception…** and **Schedule suppression…** dialogs. The guide correctly uses
  those names and does *not* invent an ignore-IP control.
- **No enable/disable rule toggle button** — "Enabled" is changed *inside* the
  **Propose change…** dialog, and enabling imported/Promoted rules only happens
  after their labeled sample passes. The guide states this.
- **Windows agent installer** — marked **not available yet** on the Admin page.
- **WEF collector / WEC forwarder** — experimental and outside the analyst UI.

## 6. Gaps and limitations

1. **No screenshots.** The guide intentionally contains no fabricated images.
   It uses descriptive tables and one Mermaid workflow instead. Real screenshots
   exist under `../screenshots/` and could be linked in future.
2. **Backend/ops not user-guide scope.** Scripts, deployment and API use are
   intentionally out of scope for an end-user guide and are linked to the
   existing technical docs instead.
3. **Synthetic-data honesty.** Demonstration behaviour (storyline, demo data,
   map geo) is clearly labelled synthetic throughout the guide so a reader is
   not misled.
4. **Reference/code drift.** The `server_egress_new_dest` rule-count
   discrepancy between `../REFERENCE.md#detection-rules` and `../TOUR.md` is the
   one place the guide avoids being prescriptive (see §4 item 1), pending an
   update to the technical reference.

## 7. Verification performed

- Every view function was read in `static/app.js` / `static/dashboard.js` /
  `static/landing.js`, and the server's route table in `watchpost/server.py`
  was used to cross-check roles and endpoints.
- Every internal Markdown link in the guide was checked to resolve to an
  existing file; all `docs/*.md`, `GLOSSARY.md` and `CHANGELOG.md` targets were
  confirmed present.
- No application code was modified; this task only adds documentation under
  `docs/user-guide/`.
