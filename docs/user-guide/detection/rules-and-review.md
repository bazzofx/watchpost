# Rules & Review

**Overview**

**Rules & review** is where you see every detection rule, how it is performing,
and the change requests that would tune it. It is the "Detection" control room
of the console.

**Purpose**

Detection rules are explainable functions over events. Because changing a rule
can change what you detect, Watchpost routes every change through a
**change review**: an analyst or admin proposes, an admin approves (an admin
may approve their own proposal). This
view shows both sides — the current rules and the pending changes.

**How to access**

Click **Detection rules** in the **Detection** group, or open `#matrix`. The view
has tabs: **Coverage**, **Rules**, **OWASP CRS**, **Changes**, **Exceptions**
(tuning exceptions and suppression windows). The [Noise Lab](noise-lab.md) has its own page, which also
holds the evaluation history.

## Detection rules at a glance

Each rule is a card. Its closed row shows the rule's ATT&CK **tactics** next to
its name.

### Filter by tactic

Above the cards, the buttons **All**, **Reconnaissance**, **Initial Access** and
so on follow the tactic columns of the **Coverage** tab, each with its number of
rules. Click one to list only those rules; click it again, **All** or **Clear**
to show every rule. The filter combines with the search box. A rule with
techniques under several tactics is listed under each, and a rule with no
technique appears only under **All**. A tactic with no rules is greyed out.

Each card shows:

- Its **name**, enabled/disabled state, **severity** and its **noise-lab
  verdict** pill.
- A **plain-English description**, its **MITRE ATT&CK** techniques, and its
  **alert grouping** fields (deduplication only — incident correlation is
  separate).
- **Parameters** (for built-ins), or a read-only **Sigma/YAML** or **Query**
  block (for imported rules and promoted searches).
- **Analyst feedback** — alerts, open/investigating, true positives, false
  positives, benign, and **precision (TP ÷ (TP + FP))**.
- **Latest scenario evaluation** — detected, missed, false positives, recall,
  precision.

Per-rule actions:

| Button | Role | What it does |
| --- | --- | --- |
| **Propose change…** | analyst/admin | Open the change dialog (parameters, grouping, enabled, reason) with a **Preview backtest**. |
| **Propose exception…** | analyst/admin | Skip findings of this rule for one group key until expiry. |
| **Schedule suppression…** | analyst/admin | Pause all findings of this rule for a planned window. |
| **Labeled sample…** | analyst/admin | For Sigma/promoted-search rules: attach or replace the labeled sample. |
| **History** | everyone | Show the rule's parameter version history. |

### Propose change…

1. Press **Propose change…**.
2. Edit the **Parameter changes (JSON)** (only the keys you want to change),
   the **Alert grouping fields**, and/or **Enabled**.
3. Add a **Reason** (required).
4. Press **Preview backtest** to replay the change over stored events (7 days
   by default) and see **kept / new / lost** findings — including any **open
   alerts the change would lose**.
5. Press **Submit for review**. An admin must approve the resulting change
   request.

### Backtesting

A backtest replays the proposed rule parameters over stored events and reports
findings as:

- **Kept** — fire today and with the change.
- **New** — fire only with the change.
- **Lost** — fire only today. If a lost finding would have raised a still-open
  alert, approving the change requires an explicit acknowledgement.

A backtest cannot predict traffic you have not stored yet.

## Change requests

The **Change requests** tab lists pending and recent proposals. Each row shows
the **target** (rule, exception, suppression window, Sigma import, promoted
search, asset, or security setting), the **change**, the **scenario impact
(before → after)**, the proposer and the reviewer.

- Analysts and admins **propose**; an admin approves or rejects, including their
  own proposals.
- Approvals send the reviewer's **evidence digest**; if the evidence changed in
  the meantime, the approval is refused and the reviewer must look again.
- Approving a change that loses a **labeled attack** or an **open alert**
  requires checking a box to acknowledge that detection loss.
- The evaluation against labeled scenarios (TP/FP/missed) appears in the
  evidence.

## Tuning exceptions

An exception skips findings of **one rule for one group key** until it expires
(1–90 days) or an admin revokes it. Use it for known, legitimate activity — for
example an internal scanner.

> A special case: `data_exfil_volume` is **not** skipped by an exception.
> Instead, an approved exception puts the principal into **baseline mode** — it
> is compared against its own history rather than blanked out.

To propose: press **Propose exception…** on a rule, enter the **Group key**
(from an alert), an expiry in days, and a reason. When you resolve alerts and
copy the group key from one, that is the exact value to use.

## Rule suppression windows

A **suppression window** pauses *every* finding of one rule between explicit
start and expiry times (at most 30 days) — for a planned change window. Because
it hides detections, approving one requires an admin to explicitly acknowledge
the labeled attacks that would be missed. Active, upcoming, expired and ended
windows stay visible; an admin can **End** a window early.

## Security settings

**Security settings** are on **Admin → Access & audit**. The card lists reviewed settings (for example lockout
threshold and duration, `viewer_masking`, `playbook_automation`). Each has a
value, its allowed range, and when it last changed. An admin can **Propose…**
a new value; an admin approves it. See
[Security settings](../administration/security-settings.md).

## Evaluation history

Shown at the bottom of the [Noise Lab](noise-lab.md) page.
Records every evaluation run: when it ran, its trigger, who ran it, and the
per-rule summary (`TP / FN / FP`).

## Export and import tuning

- **Export rules (JSON)** downloads a JSON document of each rule's parameters
  and enabled state. Detection *logic* stays in code and is not exported.
- **Import rules…** (analyst/admin) takes such a file. An import can only
  retune rules this instance already has; each differing rule becomes a change
  request — it never applies anything by itself.
- **Import Sigma rule…** and **Promote to detection** are covered in
  [Importing detections](importing-detections.md).

## How rules change (the "Suggest improvements" pipeline)

Analyst verdicts feed the feedback numbers above. Pressing **Suggest
improvements** runs fixed, transparent heuristics — for example, if ≥ 2 false
positives share an account that never appears in a true positive, it proposes
excluding that account; otherwise it may propose a higher threshold. Each
suggestion is scored against the labeled scenarios before and after, and goes
through the same change review.

## Understanding the Results

- **Precision = TP ÷ (TP + FP)** from analyst verdicts, per rule.
- **Recall and precision in the scenario evaluation** measure each rule against
  the hand-labeled synthetic scenarios only — they say nothing about real-world
  accuracy on your network.
- A rule's **noise-lab verdict** (Quiet / Noisy / Blind / Disabled / Untested)
  is detailed in the [Noise lab](noise-lab.md).

## Related Features

- [Noise lab](noise-lab.md)
- [Coverage](coverage.md)
- [Importing detections](importing-detections.md)
- [Alerts](../investigate/alerts.md) — open the alerts a rule produced.

## Troubleshooting

- **I can't approve a change** — approving needs the admin role.
- **Approval refused** — the evidence changed after you viewed it; re-open the
  change request and review the fresh evidence.
- **No "Propose change" on a rule** — you are signed in as a viewer; proposals
  need the analyst role or higher.
