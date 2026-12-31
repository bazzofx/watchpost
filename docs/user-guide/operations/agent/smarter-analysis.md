# Smarter analysis

When something looks like a case you already judged, you and the model are both told.

## On the finding

A matching [memory](memory.md) adds a line such as:

> You closed something similar as false positive: nightly backup job (analyst, date)

## In the model's question

The agent adds `analyst_history` to what it sends the model:

- up to 3 matching memories (verdict and your reason);
- up to 3 closed Watchpost alerts of the same rule on the same server, from the last 90 days, for alert
  investigations and for new outbound destinations.

The model is told this comes from the people who run the servers, is not log data, and that it should say what
differs when the case is not the same. It can still raise a finding's severity, never lower it below what the
detectors set.

## Limits

A small local model may ignore or over-trust a past verdict. Check the evidence before acting. The model is
asked again only when a finding gains a new kind of evidence, so a new verdict does not rewrite an analysis
already made.
