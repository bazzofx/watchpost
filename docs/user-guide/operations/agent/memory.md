# Agent memory

What your [verdicts](verdicts.md) taught the agent, listed on the **Memory** tab.

## When a memory matches

All of these must hold:

- the same detector;
- the same server (a blank server means every server);
- the program, command and file you named, on the event the lead is about;
- if an address is named, every address in the lead.

`*` matches any text. A memory needs at least a program, command, file or address, and a pattern that is nearly all
`*` is refused.

## What a match does

| Memory | Effect |
| --- | --- |
| Ordinary | The finding is still raised, labelled with your verdict, and the model is told |
| **Don't raise again** | The lead is dropped, and the [Activity timeline](activity-timeline.md) says so |

A lead that holds a threat-listed event is never dropped.

## Managing it (analyst)

Each entry shows its reason, server, how many events it matched, who made it and when it expires. Open it to
change the reason, scope, **Don't raise again** or expiry, or choose **Forget**. The agent reads changes at its
next check.

**Normal behaviour** on a finding makes a **Don't raise again** memory that does not expire. One made from the Notes
tab expires after 30 days.

## Why log text cannot teach it

Only signed-in users write memories. The agent's token reads them and cannot create or change them.

## Limits

- Findings that only investigate a Watchpost alert cannot be remembered.
- The window review has no detector: it only honours **Don't raise again** memories that name a command.
- The count includes the event the memory was made from.
- The agent reads the 200 newest active memories.
