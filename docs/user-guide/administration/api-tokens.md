# API Tokens

**Overview**

**API tokens** let programs (log shippers, collectors, scripts) talk to
Watchpost over HTTP without a browser login. A token is an `wp_...` bearer
credential with a **role** and a chosen set of **capabilities**.

**Purpose**

When you point a machine at Watchpost (or post events programmatically), you
need a way to authenticate that is not an interactive login. Tokens give
non-interactive, revocable access scoped to the minimum the integration needs.

**How to access**

Open **Admin → Role-scoped API tokens**. Tokens are created and revoked here;
they do not appear on the Account view.

## Create a token

1. In the **Role-scoped API tokens** card, fill in a **Token name** (for
   example `web01-forwarder`).
2. Choose a **Role**:
   - **Analyst** — receives only the capabilities you tick.
   - **Viewer** — read-only (`read` only).
3. Tick the **Capabilities** you need:

   | Capability | Allows |
   | --- | --- |
   | `read` | GET requests (a viewer token is exactly `read`). |
   | `ingest` | `POST /api/ingest` and `POST /api/ingest/upload`. |
   | `triage` | Alert notes/status/assign and incident status. |
   | `agent` | Lets [`watchpost-agent`](../operations/agent.md) write its findings and run reports. |

   (`ingest` is checked by default; choosing **Viewer** locks the token to
   read-only.)
4. Optionally set **Expires after (days)** (1–365).
5. Press **Create token**. Watchpost shows the token **once**: *"Copy this now;
   it will not be shown again."*

## Using a token

Send it as a bearer token, for example to ingest:

```bash
curl -X POST http://127.0.0.1:8080/api/ingest \
  -H "Authorization: Bearer $SIEM_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source":"vpn01","events":[...]}'
```

No CSRF header is needed for token calls. (The same example is on the Ingest
page.)

## Manage tokens

The token table shows **Name**, **Role / capabilities**, **Prefix**, **Created**,
**Expires**, **Last used** and **Status** (active / expired / revoked). To stop
one, press **Revoke** on its row.

## Understanding the Results

- **Only the prefix is stored**, never the secret, so a revoked token cannot be
  re-read. Copy the token when it is created.
- The **token role must still meet the route's minimum** — for example a viewer
  token cannot call an analyst-only or admin-only route even if given extra
  capabilities.
- Tokens are the authentication the shippers and collectors use; see
  [`../../LIVE_INGEST.md`](../../LIVE_INGEST.md).

## Related Features

- [Ingest](../operations/ingest.md)
- [Endpoints](../operations/endpoints.md)
- [Sign in and roles](../getting-started/sign-in-and-roles.md)

## Troubleshooting

- **I lost a token's value** — it is shown only once. Revoke it and create a new
  one.
- **`401 invalid or revoked API token`** — the token is missing, revoked or
  expired; check its status.
- **`403 … does not have the required capability`** — the token's capabilities
  do not cover the call; create a token with the right capability.
