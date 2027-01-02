# Trained Telemetry Pool

## What changed

- **Admin → Trained telemetry**: a shipped list of 233 reviewed commands with an **Off / Shadow / On** switch,
  switches for each category and rule, match counts, and **Preview on stored events**. It starts Off.
- **Shadow** counts matches and stores everything. **On** counts matches and does not store them.
- A command matches on any server, user or folder. Failed runs, terminal runs, programs not owned by root, threat
  matches and anything a detection rule matches are always stored.
- `scripts/ttp_add.py` adds rows from a text file, without AI.

## Limits

- While On, someone running one of these exact commands in the background is not logged.
- Filtering is on the server: endpoints still send the events.
- A changed rule file needs a restart.
- Not built: filtering on the endpoint, aggregate mode, organisation and endpoint pools, alert suppression, a Noise
  Lab section.

## Where

`watchpost/trained_pool.py`, `watchpost/trained_pool.json`, `watchpost/process_learning.py`,
`static/app/views/admin/trained.js`, `GET|POST /api/trained-pool`, `GET /api/trained-pool/preview`.
User guide: `docs/user-guide/administration/trained-telemetry.md`. Restart Watchpost, then refresh the browser.
