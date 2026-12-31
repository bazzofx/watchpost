# Detector scorecard

At the top of the **Findings** tab: for each detector, how many findings it was part of and how your
[verdicts](verdicts.md) came out (true, false, benign).

## Using it

A detector with many false positives is noisy. You can:

- add **Don't raise again** to the repeating cases;
- add an exception in the agent's [settings](../agent.md#settings);
- untick the detector.

## Limits

- A finding with several detectors counts once for each.
- Findings without a verdict count only in **Findings**.
- It covers the agent's detectors, not Watchpost's rules.
