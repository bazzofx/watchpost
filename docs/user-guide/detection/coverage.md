# Coverage

**Overview**

**Coverage** grades every MITRE ATT&CK technique in a small static catalog
against the evidence Watchpost actually has. A rule mapping a technique to a
technique is a claim; Coverage shows whether that claim is proven.

**Purpose**

"Which techniques can Watchpost detect?" — Coverage answers with an evidence
grade rather than a list of technique ids. Only techniques a rule detects on a
labeled scenario count as covered, so the matrix is honest about what the
labels prove.

**How to access**

Click **Coverage** in the **Detection** group, or open `#coverage`. A small
**coverage chip** also links here whenever a dashboard saved view hides the
matrix.

## The four grades

| Grade | Meaning |
| --- | --- |
| **Validated** | An enabled rule maps to it *and* detects a labeled malicious scenario that exercises it. |
| **Mapped only** | An enabled rule maps to it, but no labeled scenario proves detection. Not counted as covered. |
| **Disabled** | Only disabled rules map to it. |
| **Gap** | No rule maps to it. |

## Interface Overview

- **Summary line** — `N of M catalog techniques validated · N mapped only · N
  disabled · N gaps`.
- **Legend** — a pill per level with its meaning.
- **Tactics × techniques** — an ATT&CK-style matrix grid. Each cell is a
  technique button coloured by its grade; empty tactics are still shown on the
  kill chain. Select a cell to read its detail.
- **Technique detail** (on selection) — the level and meaning, proving
  scenarios, and a table of the mapped rules with their enabled state,
  noise-lab verdict, benign scenarios that fired, whether they prove the
  technique, and live alert counts. A **mapped** technique adds a one-line
  reason for why it is not validated.
- **Gaps: not validated** — a list of everything that is mapped only, disabled
  or a gap, each linking to its cell.

## How to Use

1. Open **Coverage** and read the summary.
2. Click a technique — start with one cell that is **Validated** and one that is
   **Mapped only** (or a **Gap**).
3. In the detail, read the **Proving scenarios** (or the `why` sentence for a
   mapped-only technique) and the mapped rules.
4. Click a rule to open it in **Rules & review**.
5. Use **Export Navigator layer** to download the grades as a MITRE ATT&CK
   Navigator JSON layer (same on the dashboard).

## Understanding the Results

- **Only Validated counts as covered.** With the default rules, most catalog
  techniques are validated; a few are mapped only (for example a web scanner
  that probes but never exploits a technique is "mapped", not "validated").
- **Validated means the rule detects the project's own synthetic scenario**, not
  that it would catch the technique in real traffic.
- The catalog holds only techniques a Watchpost rule maps to, so the counts are
  not a measure against all of ATT&CK.

## Related Features

- [Rules & review](rules-and-review.md)
- [Noise lab](noise-lab.md)
- [Dashboard](../monitor/dashboard.md) — the same matrix live.

## Troubleshooting

- **A technique is "Gap"** — no rule maps to it; this is expected for techniques
  Watchpost does not cover. The list under **Gaps: not validated** names them.
