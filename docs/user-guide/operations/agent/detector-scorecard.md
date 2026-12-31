# Power scorecard

At the top of the **Findings** tab: for each power, how many findings it was part of and how your
[verdicts](verdicts.md) came out (true, false, benign).

## Using it

A power with many false positives is noisy. You can:

- add **Don't raise again** to the repeating cases;
- add an exception in the agent's [settings](../agent.md#settings);
- untick it in the [Powers](powers.md) tab.

## Limits

- A finding from several powers counts once for each.
- Findings without a verdict count only in **Findings**.
- It covers the agent's powers, not Watchpost's rules.
