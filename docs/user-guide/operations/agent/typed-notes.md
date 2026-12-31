# Notes you type

On **Agent > Memory**, an analyst or admin can tell the agent something in their own words: planned work, how a
server is used, an edge case to watch.

## What happens when you add one

1. A safety check, by fixed patterns and then the local model. Notes that tell the agent to ignore or hide
   activity, or that hold a password or key, are refused. If the model cannot be reached, nothing is saved.
2. The note becomes one line. Up to 180 characters are kept as typed; a longer note is summarised and the
   summary is checked again. Read the saved line.

## What it does

The agent reads the notes at its next check and gives them to the model with each case it analyses. A note is
context only: it drops no finding and changes no detector. To stop something being raised, use
[verdicts](verdicts.md) or the Connections Whitelist.

Notes can be removed, not edited. 20 can be in force at once. Adding, refusing and removing are audited.

## Limits

- The safety check is a small model: it can be wrong both ways.
- A note could still sway how severe the model finds something in the routine window review.
