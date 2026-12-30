# Audit Log

**Overview**

Watchpost records what its users and admins did in an **audit log**. Each entry
is chained to the one before it, so any edit or deletion after the fact can be
detected — hence a "tamper-evident" audit log.

**Purpose**

You should be able to answer "who changed the rule, and when?" or "who revoked
that session?". The audit log is the append-only record of those actions, and
the hash chain makes silent tampering detectable.

**How to access**

Open **Admin → Audit log**. The card shows a **Chain** badge:

- **Chain verified** — every entry is chained and intact.
- A partial result means the chain is intact from some entry onward, but older
  entries are not verified (for example, a database upgraded from an older
  version that predates the chain).

## What the card shows

The audit log table lists **When**, **Actor**, **Action**, **Target** and
**Detail** for each record. Examples of recorded actions include `login_failed`,
`login_success`, `note_added`, `alert_resolved`, `rule_update`, `setting_changed`,
`session_revoked`, `case_exported`, `playbook_action_requested`,
`archive_created`, `rules_imported`, and the two-person review decisions.

## Verification

- The chain badge is the result of `GET /api/audit/verify` (admin): it walks
  the log and reports **verified**, **partial**, or **broken** with the first
  break.
- Each entry stores a `prev_hash` and `hash`; the hash covers the previous hash
  plus the entry's content. The server reads the previous hash and writes the
  new entry in the same transaction, so concurrent writers cannot fork the
  chain.
- If an operator set `SIEM_AUDIT_KEY`, the chain is HMAC-SHA256 keyed; without
  a key it uses plain SHA-256 (which still catches careless edits, but not a
  full rewrite by someone who can write the database file).

### What it does *not* detect

- Deleting the **newest** entries (the remainder is still a valid, shorter
  chain).
- A full rewrite **without** a key, or by anyone who **has** the key.

For the strongest guarantee, set `SIEM_AUDIT_KEY` to a long random value before
first start, keep it, and record the chain head somewhere the database cannot
reach.

## Understanding the Results

- **Users and admins cannot delete or edit audit entries through the UI.** The
  log grows as you (or the API) act.
- The badge's **keyed/unkeyed** note tells you whether a signing key is in use.

## Related Features

- [Security settings](security-settings.md) — the `SIEM_AUDIT_KEY` is set via configuration, not the UI.
- [Rules & review](../detection/rules-and-review.md) — every two-person review decision is audited.

## Troubleshooting

- **The badge reads "Chain intact from entry #X but earlier entries are not
  verified"** — that is a real `partial` result from a legacy/upgraded
  database, not a fault.
- **The badge reports a break** — an entry was edited or removed. Check the
  reported first break and investigate.
