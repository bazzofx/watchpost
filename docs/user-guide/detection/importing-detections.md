# Importing Detections

**Overview**

Watchpost ships with a set of built-in rules. Two features let you *add* your
own detections without writing Python code:

- **Import a Sigma rule** — bring in a real-world detection from the Sigma
  ruleset.
- **Promote a saved search** — turn a Hunt filter into a threshold rule.

**Purpose**

Built-in rules cover common attacks, but every environment is different.
Sigma rules let you reuse the community's detection content; a promoted saved
search lets you alert on a pattern you already hunt for. Both go through the
same change review as any other change.

**Important limits**

- No feature can change how an existing built-in rule *detects* — only its
  parameters, via a normal `rule_update` proposal (see
  [Rules & review](rules-and-review.md)). The log calls are the only way to add
  new detection logic.
- Both added detections are imported **disabled**, and can be enabled only once
  a labeled sample passes.

## Sigma rule import

Sigma is a YAML format for writing detections. Watchpost supports a deliberate,
documented subset. Anything outside it is refused with a reason that names the
problem — nothing is silently approximated.

The workflow:

1. In **Rules & review**, press **Import Sigma rule…** (analyst/admin).
2. Either choose a Sigma file or paste the **Sigma rule (YAML)**. Add a
   **Labeled sample (JSON, optional)** — `{"malicious": [events], "benign":
   [events]}` with Watchpost field names — and an optional **Reason**.
3. Press **Dry run**. Watchpost compiles the rule and previews it on stored
   events, returning the compiled conditions, any warnings, the sample result,
   and a preview of findings. Nothing has been created.
4. Press **Submit for review**. This creates a change request.
5. An **admin** approves it (you may approve your own). The rule is added **disabled**.
6. Attach a labeled sample (see below), then enable the rule with a normal
   **Propose change…** — enabling is refused unless the stored sample passes.

**Findings:** every matching event is evidence (there is no threshold). Matching
events are grouped by source IP, then host, then user. The rule id becomes
`sigma_<title>`.

### The labeled sample gate

- A Sigma rule has no built-in scenario, so it brings its own sample: malicious
  events that must match, and benign look-alikes that must not.
- You can attach or replace the sample any time with **Labeled sample…** on the
  rule card (a change request, analyst proposes / admin approves).
- The rule can be **enabled only while its stored sample passes**. Until then
  its ATT&CK techniques count as **mapped**, not validated.

## Promote a saved search to a threshold rule

A hunt that finds something worth watching can become a *threshold* rule: it
fires when at least **N** matching events share one **group-by** value within a
sliding **window** of **W** minutes.

1. **Save** the hunt (see [Hunt](../investigate/hunt.md)).
2. In **Saved searches**, click **Promote to detection…** (analyst/admin).
3. Fill in:
   - **Rule name** (defaults to the saved search's name).
   - **Group by** — `src_ip`, `user`, `host`, `dest_ip`, `source`,
     `event_type` or `dest_port`.
   - **Threshold (events)** — 1–100000 (default 5).
   - **Window (minutes)** — 1–1440 (default 10).
   - **Severity** and optional **ATT&CK technique ids**.
   - Optional **Labeled sample (JSON)** and a **Reason**.
4. Press **Dry run** to preview findings on stored events, then **Submit for
   review**.
5. An admin approves; the rule is added disabled as
   `search_<name>`.
6. Attach/enable a labeled sample as above; `threshold` and `window_seconds`
   remain tunable through a normal proposal.

**Notes on the query:** a promoted search uses the filter only — time terms
(`last:`, `since:`, `until:`) and `|` stages are refused (the window replaces
them). The query is copied at promotion time; editing the saved search later
does not change the rule. `outcome`, `severity` and `batch_id` are refused too.

## Related Features

- [Rules & review](rules-and-review.md)
- [Hunt](../investigate/hunt.md)
- [Coverage](coverage.md) — how imported and promoted techniques get graded.

## Troubleshooting

- **"Refused" with a Sigma reason** — the rule uses a syntax Watchpost does not
  support (for example the `re` modifier, aggregations, or a field with no
  Watchpost counterpart). The reason names the problem.
- **I cannot enable my imported rule** — its labeled sample is missing or
  failing; attach a passing sample first.
- **A promoted search ignores my time terms** — time terms are intentionally
  refused; the sliding window replaces them.
