# Troubleshooting

Common issues with Watchpost and how to resolve them.

## Startup and environment

**"Watchpost needs Python 3.10+" or a SQLite 3.35+ error**
Watchpost uses only the Python standard library but requires Python 3.10+ with
SQLite 3.35+. Install a current Python 3.10+ and retry.

**Passwords not working / generated passwords unknown**
On the first start, Watchpost writes the generated `admin` (and optional
`analyst`) passwords to **`data/initial_credentials.txt`** (mode 0600). The
password environment variables are ignored once the database is not empty. To
start over, stop the server and delete the database file, then start again.

**The server will not bind a port**
Watchpost binds `127.0.0.1:8080` by default. If the port is in use, set
`SIEM_PORT` (or the `PORT` env var) to another port, and change any proxy
config accordingly.

## Signing in

**"Account locked" / 429 on login**
Five failed sign-ins lock an account for 15 minutes. Both values are security
settings and change only through a reviewed proposal. Wait, or have an admin
review the lockout settings.

**I lost my authenticator (two-factor)**
There are no recovery codes. An admin must reset your two-factor from
**Admin → Sign-in sessions → Reset two-factor**; you then sign in with the
password alone until you re-enroll.

**I see a "Masked view" pill**
The `viewer_masking` security setting is on: viewer responses show usernames
and internal IPs as stable pseudonyms. Filtering and pivots on a pseudonym
still work.

## Data and dashboard

**The dashboard shows the empty card**
No events are stored. Load demo data (admin → **Demo data**) or ingest logs
(**Ingest**).

**Detection shows `failed` for a batch**
The events are still stored. As an analyst/admin open **Health** and press
**Run detection (full scan)** to process the backlog; the batch is then marked
recovered.

**A log source shows "silent"**
The source has stopped sending by arrival time. Check the forwarder/agent,
and whether a maintenance window applies. Use **Hunt its events** for context.

**A demo only loads once / "Load another copy?"**
A demo dataset is already present; confirm to replace it.

## Alerts and incidents

**A single alert did not open an incident**
That is expected — an incident needs two related alerts or one critical alert.

**I cannot resolve or investigate**
Those actions need the **analyst** role or higher; viewers are read-only. The
buttons are hidden/disabled for viewers.

**Approve is disabled on a change request**
Approval requires an **admin** and must come from a **different** admin than
the proposer. Rejections also need an admin.

**An approval is refused saying the evidence changed**
The evidence was refreshed after you viewed it. Re-open the change request and
review the fresh evidence (upload the new digest).

## Reports and exports

**A report download fails for a viewer**
Reports are available to all roles, but if viewer masking is on the report is
rendered from the masked model. Confirm your session is valid; expired sessions
must re-authenticate.

**The Navigator layer / rules JSON is blank for a viewer**
Exports are GETs available to all roles; re-check that you are signed in and
data exists.

## Integrations

**401 `invalid or revoked API token`**
The token is missing, revoked, or expired. Create a new token under
**Admin → Role-scoped API tokens** and copy it immediately.

**403 `does not have the required capability`**
The token's capabilities do not cover the call (for example `ingest` vs
`read`). Create a token with the right capabilities.

**My uploaded file was rejected**
Check the **Rejection reasons** in **Ingest → Recent batches** — each names the
record index and why it failed. Reduce the file under the 5 MB limit if needed.

## Where to get more help

- The technical [Reference](../../REFERENCE.md) and [API](../../API.md) documents.
- The [Changelog](../../../CHANGELOG.md) for feature history.
