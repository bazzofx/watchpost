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

Click **Noise Lab** in the **Detection** group (or open `#noise`).

## Interface Overview

- **Toolbar** — **All Groups**, **Noisy Only** and **Has Off Rules** dim the groups that do not match. The totals
  show rules, noisy rules and rules that are off. Search covers group names, ATT&CK techniques, rule names,
  ids and verdicts.
- **Rule wheel** — every rule in one of twelve groups: Sign-in and accounts, Web attacks, Network and data leaving,
  Cloud, Suspicious programs, Privilege escalation, Persistence, Secrets and sensitive files, System file changes,
  Covering tracks and damage, Container setup and Inside containers. An amber group holds a noisy rule. The thin
  inner arc shows its noisy, quiet and off share. The centre shows the totals, or the group under the pointer.
  Click a group (or press **Enter** on it) to open it.
- **Group panel** — the group's description, its most common ATT&CK techniques (each links to the technique panel),
  counts, the noise ratio and its rules, noisy first. Click a rule to open it; the first rule starts open.
  An open rule shows:
  - **Look-alikes tested** and **Benign scenarios that fired**, with a short summary sentence.
  - **Smoke test (N)** (analyst/admin) replays the rule's labeled scenarios; **How to reproduce** shows the
    exact replay command.
- **Detonate Sector Smoke Test** (analyst/admin) — replays every labeled scenario of every rule in the open group.
  **RUNS** counts the scenarios replayed this way since the page was loaded.
- **Noise Lab Summary** — below the wheel: a **pass** / **fail** pill, **Scenarios**, **Detected attacks**
  (`X of Y`, with the recall) and **False positives** (the bar is the share of benign scenarios that fired).
- **Folded sections** — click to open:
  - **Scenarios and MITRE ATT&CK**: every scenario with its kind, techniques, the rule it was written for, what
    happens, and its own **Smoke test** button. A look-alike lists the technique it resembles, which proves nothing.
  - **Runtime detection** and **Docker detection**.
  - **Evaluation history**: one row per stored scenario evaluation.
- The technique panel on the Coverage matrix lists the same scenarios and has a **Smoke test (N)** button.
- A smoke test stores synthetic events and can raise alerts in this instance.
- With reduced motion set in the operating system, the wheel's rings do not turn and there is no spark effect.

## Runtime and Docker detection

The **Runtime detection** and **Docker detection** cards test those rules on stored events; they are turned on and off
under **Detection rules**, **Runtime** and **Dockers**. While a collection is off, its rules show on the wheel as
**off**. While a collection is on, a rule of it that is switched off
(noisy ones start off) is shown as **disabled** and its attack counts as missed in the summary. See
[Runtime detection](runtime-detection.md).

## OWASP CRS rules

Once [OWASP CRS](owasp-crs.md) is turned on, each of its category rules (`crs_sqli`, `crs_xss` and the rest) has
two scenarios of its own: `<rule>_attack` and `<rule>_lookalike`. They check the URL and User-Agent with the CRS
engine, at the paranoia level set for CRS. CRS rules are tested against these scenarios only, and matching another
category's attack is not counted against them. A **Quiet** result says the rule ignored that one look-alike, not
that it will ignore your traffic.

A smoke test raises alerts only while CRS is turned on.

## Verdict meanings

| Verdict | Meaning |
| --- | --- |
| **Quiet** | Catches its attack and stays silent on its look-alikes. |
| **Noisy** | Catches its attack but also fires on benign activity. |
| **Blind** | Misses a labeled attack. |
| **Disabled** | The rule is not currently running. |
| **Off** | On the wheel: a disabled rule, or a rule of a collection that is off. |
| **Untested** | No look-alike has been written (or it is an imported rule proved by its own sample, not this lab). |

## How to Use

1. Open **Noise Lab** and read the summary.
2. Pick an amber group on the wheel. Note any **Noisy** or **Blind** rule.
3. Open that rule's row to see which benign scenarios fired and why.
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
