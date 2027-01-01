# Coverage

**Overview**

The **Coverage** tab of **Detection rules** grades every MITRE ATT&CK technique in a small static catalog
against the evidence Watchpost actually has. A rule mapping a technique to a
technique is a claim; Coverage shows whether that claim is proven.

**Purpose**

"Which techniques can Watchpost detect?" — Coverage answers with an evidence
grade rather than a list of technique ids. Only techniques a rule detects on a
labeled scenario count as covered, so the matrix is honest about what the
labels prove.

**How to access**

Click **Detection rules** in the **Detection** group, then **Coverage**, or open `#matrix/coverage`. A small
**coverage chip** also links there whenever a dashboard saved view hides the
matrix.

## The four grades

| Grade | Meaning |
| --- | --- |
| **Validated** | An enabled rule maps to it *and* detects a labeled malicious scenario that exercises it. |
| **Mapped only** | An enabled rule maps to it, but no labeled scenario proves detection. Not counted as covered. |
| **Disabled** | Only disabled rules map to it. |
| **Gap** | No rule maps to it. |

## Interface Overview

- **Level tiles** — the count for each grade, with its meaning.
- **Tactics × techniques** — an ATT&CK-style matrix grid. Each cell is a
  technique button coloured by its grade.
- **Technique detail** (on selection) — the level and meaning, live alert count,
  proving scenarios and the mapped rules. A **mapped** technique adds a one-line
  reason for why it is not validated.
- **Rules with no ATT&CK technique** — rules the matrix cannot show.

## How to Use

1. Open **Detection rules → Coverage** and read the level tiles.
2. Click a technique — start with one cell that is **Validated** and one that is
   **Mapped only** (or a **Gap**).
3. In the detail, read the proving scenarios (or the `why` sentence for a
   mapped-only technique) and the mapped rules.
4. Click a rule to open its side panel.
5. To download the grades as a MITRE ATT&CK Navigator JSON layer, use
   **Export Navigator layer** on the dashboard.

## Understanding the Results

- **Only Validated counts as covered.** With the default rules, most catalog
  techniques are validated; a few are mapped only (for example a web scanner
  that probes but never exploits a technique is "mapped", not "validated").
- **Validated means the rule detects the project's own synthetic scenario**, not
  that it would catch the technique in real traffic.
- **Looser links.** Some techniques were added to be tracked without a rule of their own. A link lists an OWASP
  CRS rule or built-in rule that can show a sign of one, with a confidence. It is not put on alerts and never
  counts as covered: with a running link the technique reads **mapped**, otherwise **gap**. CRS links run only
  when OWASP CRS is on, and read the URL, User-Agent and Referer only. Each such technique also shows its
  priority and the log source needed to detect it properly.
- The catalog holds only tracked techniques and those a Watchpost rule maps to, so the counts are
  not a measure against all of ATT&CK.

## Related Features

- [Rules & review](rules-and-review.md)
- [Noise lab](noise-lab.md)
- [Dashboard](../monitor/dashboard.md) — the same matrix live.

## Troubleshooting

- **A technique is "Gap"** — no rule maps to it; this is expected for techniques
  Watchpost does not cover. Gap cells are marked in the matrix.
