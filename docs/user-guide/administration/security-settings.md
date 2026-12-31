# Security Settings

**Overview**

**Security settings** are a handful of reviewed configuration values that
control behaviours such as account lockout, viewer data masking, and playbook
automation. Because they are security-relevant, changing one goes
through a **change request**: an admin proposes, then approves it (no second
person is needed).

**How to access**

Open **Rules & review → Security settings** tab. (In the **Detection** group
or `#rules`.)

## What is on the tab

A table of settings, each showing its **key**, a description, its current
**Value**, the **Allowed** range, and **Last changed** (time and by whom). An
admin can press **Propose…** on a row to propose a new value.

The settings present depend on the build, but commonly include:

| Setting | What it controls |
| --- | --- |
| `lockout_threshold` / `lockout_duration` | How many failed sign-ins lock an account, and for how long. |
| `viewer_masking` | Whether viewer responses show usernames/internal IPs as pseudonyms. |
| `playbook_automation` | Whether automatic playbook steps run. |

## The review flow

1. As an admin, press **Propose…** on the setting.
2. Enter a **New value** (within the allowed range) and a **Reason**.
3. Press **Submit for review**. The proposal becomes a change request.
4. An **admin** (you may approve your own) approves or rejects it under **Rules & review →
   Change requests**. Approval applies the change and records it in the audit
   log.

## Viewer data masking

`viewer_masking` defaults to **off**. When it is switched on (0 → 1), every
response to a **viewer** account shows known usernames and internal IP
addresses as stable pseudonyms — `user-3f9a2c1b`, `internal-8b21e0d4` —
everywhere, including reports and live-stream frames. Public IPs stay visible
on purpose (they are the attacker side). A viewer with masking on sees a
**Masked view** pill in the header.

This is **presentation masking**, not anonymization: it is reversible by
anyone holding the key, and context (timestamps, host names, counts) still
identifies people. Analyst and admin responses are never masked.

## Understanding the Results

- **Security setting changes never apply instantly by a single admin.** The
  proposal→approve flow applies to settings just as it does to rule changes.
- The **audit log** records each proposal and approval (`setting_changed`).

## Related Features

- [Rules & review](../detection/rules-and-review.md) — the change-request flow.
- [Audit log](audit-log.md)
- [Account security](account-security.md) — two-factor for your own account.

## Troubleshooting

- **I changed a setting but it did nothing** — it was probably still a pending
  change request; approve it under **Rules & review → Change requests**.
