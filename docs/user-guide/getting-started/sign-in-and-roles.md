# Sign In and Roles

This page explains how you sign in to Watchpost and what each account role is
allowed to do.

## Signing in

Open the console URL (usually `http://127.0.0.1:8080`). You will see one of two
things:

- **The sign-in card** — enter your **Username** and **Password** and press
  **Sign in**.
- **A live landing page** — on a server configured for public demo access
  (`SIEM_PUBLIC_DEMO`), visitors land on an animated attack map. Press
  **Enter the console** to open the read-only dashboard directly.

On a password-protected installation, sign in with the account and password
your administrator gave you. Seeded accounts are created by an administrator;
see [Quick start](quick-start.md).

## Two-factor sign-in

Analysts and admins can add a **TOTP** second factor from an authenticator
app. If an account has two-factor switched on, sign-in has two steps:

1. Enter your **Username** and **Password**, then **Sign in**.
2. Enter the **6-digit code** from your authenticator app (the field accepts
   `[0-9]{6}`), then **Verify**.

There are **no recovery codes**. If you lose your authenticator, an admin
resets your two-factor from the Admin console (see
[Account security](../administration/account-security.md)).

The read-only `viewer` role cannot add two-factor, so a public demo login stays
a single password step.

## Roles

Watchpost has three roles, from least to most privilege.

### viewer (read-only)

Viewers can **read** everything: the dashboard, events, alerts, incidents,
reports, ATT&CK coverage, health, rules, saved searches and metrics. They
**cannot change anything** — no ingesting, triage, rule changes, or
administration. Any attempt to write returns a `403` error.

Viewers get no triage shortcut keys (`a`, `r`) and no **Admin** or **Account**
menu items. Their sign-in also shows a **read-only** label in the side rail.

### analyst

Analysts can do everything a viewer can, plus the **triage** actions:

- Start investigating, resolve and reopen alerts and incidents.
- Assign alerts, add notes and apply verdicts.
- Save and delete saved searches, promote a search to a detection.
- Import rules and Sigma rules, propose rule changes, exceptions and
  suppression windows.
- Ingest files, replay attack simulations and run detection (the analyst role
  covers ingestion; on a fresh install the seeded subject is `analyst`).
- Start playbooks on alerts and check off playbook steps.

Analysts **cannot approve** change requests, and they **cannot load the demo
dataset or start storylines** — those are admin actions.

### admin

Admins can do everything an analyst can, plus **administration**:

- Approve and reject change requests (a change **cannot** be approved by the
  person who proposed it).
- Manage API tokens, security settings, the asset inventory, threat
  intelligence feeds, retention and the audit log.
- Load demo data and start/stop the attack storyline.
- Revoke or reset sessions and two-factor.
- See every user's active sessions.

## How roles are enforced

- The **side rail** shows only the views your role may open. Analyst-only and
  admin-only buttons are hidden or disabled for lower roles.
- On the server, every route declares a minimum role, and a `viewer` session is
  read-only *on every route* by definition. API tokens carry their own
  capabilities (see [API tokens](../administration/api-tokens.md)).
- Viewers are redirected away from **Admin** and **Account**.

## Signing out

Use **Sign out** in the side rail (next to your name). Signing out lands on
the operator sign-in card.

## Related

- [Two-factor and sessions](../administration/account-security.md)
- [API tokens](../administration/api-tokens.md)
- [Keyboard shortcuts](../reference/keyboard-shortcuts.md)
