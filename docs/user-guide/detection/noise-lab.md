# Noise Lab

**Overview**

The **Noise lab** shows how each detection rule performs against **benign
look-alike** scenarios — situations that look similar to an attack but are
legitimate. It measures **recall** (does it catch its attack?) and **precision**
(does it stay quiet on normal activity?).

**Purpose**

A rule that fires on every backup is "noisy" even if it catches real attacks.
The noise lab publishes exactly how noisy each rule is, so you can decide which
rules to tune and which exceptions to grant. It does not hide false positives
inside a precision chart — it lists them.

**How to access**

Click **Detection rules** in the **Detection** group, then the **Noise lab** tab
(or open `#noise`).

## Interface Overview

- **Summary strip** — a **pass** / **fail** pill, plus **Scenarios**,
  **Detected attacks** (`X of Y`) and **False positives** counts.
- **"Where the rules get noisy"** — a paragraph summarising how many of the
  rules fire on benign activity. It explains that each rule is run *in
  isolation* against its attacks and look-alikes, using current parameters and
  approved exceptions.
- **"Rules against their look-alikes"** — one card per rule:
  - **Look-alikes tested** and **Benign scenarios that fired**.
  - **Recall** and **Precision** percentages, and **Excepted** (suppressed)
    count.
  - A verdict pill: **Quiet**, **Noisy**, **Blind**, **Disabled** or
    **Untested**.
  - A short **summary** sentence.
  - **Smoke test (N)** (analyst/admin) replays the rule's labeled scenarios and
    reports the results; **How to reproduce** shows the exact replay command.
- **"Scenarios and MITRE ATT&CK"** — every scenario with its kind, its ATT&CK
  techniques (each links to the technique panel), the rule it was written for,
  what happens, and its own **Smoke test** button. A look-alike lists the
  technique it resembles, which proves nothing.
- The technique panel on the Coverage matrix lists the same scenarios and has a
  **Smoke test (N)** button that replays them all.
- A smoke test stores synthetic events and can raise alerts in this instance.

## Verdict meanings

| Verdict | Meaning |
| --- | --- |
| **Quiet** | Catches its attack and stays silent on its look-alikes. |
| **Noisy** | Catches its attack but also fires on benign activity. |
| **Blind** | Misses a labeled attack. |
| **Disabled** | The rule is not currently running. |
| **Untested** | No look-alike has been written (or it is an imported rule proved by its own sample, not this lab). |

## How to Use

1. Open **Detection rules → Noise lab** and read the summary strip.
2. Scan the per-rule verdicts. Note any **Noisy** or **Blind** rule.
3. Open that rule's card to see which benign scenarios fired and why.
4. As an analyst/admin, press **Smoke test (N)** to replay the rule's labeled
   scenarios and confirm the on-screen figures on your own data.

## Understanding the Results

- **It is a pass only when every labeled attack is detected and no benign
  scenario fires.**
- An approved **tuning exception** can change the verdict (for example
  `data_exfil_volume` stays quiet for a nightly backup once the backup
  principal has an approved exception, which turns on its baseline).
- Scores are measured against the **hand-labeled synthetic scenarios** only.

## Related Features

- [Rules & review](rules-and-review.md)
- [Coverage](coverage.md)
- [Alerts](../investigate/alerts.md) — where a noisy rule's fires appear.

## Troubleshooting

- **A rule shows "Untested"** — it may be an imported Sigma rule or a promoted
  saved search; those are proved by their own labeled sample, not this lab.
