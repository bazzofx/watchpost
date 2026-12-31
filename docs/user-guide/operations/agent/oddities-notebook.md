# Oddities notebook

The **Notes** tab (analyst) holds things too weak to be findings but worth a glance.

## What goes in

- **Weak leads:** detector leads under the finding score, for example a program run for the first time. A note
  updates when the lead gains a new kind of evidence.
- **Minor model remarks:** with the window review on, answers rated low or higher that did not become a finding.
- **New kinds of log line:** lines Watchpost could not classify, in a shape the server has not sent before. They
  start after 24 hours of history, at most 10 per check.

## Deciding (analyst)

| Button | Effect |
| --- | --- |
| Worry | Makes a medium finding from the note |
| Normal | Remembers it as benign and does not raise it for 30 days |
| Ignore | Hides the note |

A note keeps your answer when the agent sends it again. **Normal** on a log line only closes the note, because
there is no program or address to remember; that shape is not noted again. Watchpost keeps the newest 1,000
notes.
