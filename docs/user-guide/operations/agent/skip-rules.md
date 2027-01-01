# Skip rules

The **Skip rules** tab shows what the agent drops before it asks the model.

Logs arrive, the detectors flag what looks suspicious, and the skip rules are checked. A match is skipped
without the model. No match goes to the model and becomes a finding. A threat-listed item is never skipped.

## What it shows (analyst)

- A diagram of that flow.
- Rules in use, times skipped, rules that never matched, how many never expire or expire within 7 days.
- How many memories the agent is sent. It receives the newest 200, skipping and labelling together; older ones
  are marked **over the limit** and are not applied.
- One row per rule: server, power, what must match, where it was marked, why, expiry and how often it matched.
  **Stop skipping** removes a rule.
- The latest skips from the agent's activity, including **Exceptions**.

Rules are made with **Normal behaviour** on a finding (no expiry) or **Normal** on a note (30 days). See
[agent memory](memory.md).
