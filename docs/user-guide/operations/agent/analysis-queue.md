# Analysis queue

Every finding is sent to the model as it arrives. There is no limit on calls or tokens, as the model runs on your
own machine.

## Order

Each time the agent checks (every 30 seconds by default) it asks the model about at most **5** waiting findings,
the highest score first, then the oldest. Then it reads new events again. The rest are on the page while they
wait, marked *not analysed*.

A finding is asked about again only when a new kind of evidence joins it.

## On the Findings tab

A line above the findings shows how many wait and when the next run is, for example
`7 findings waiting for analysis · next run in 12s`. It reads *analysing now* while the model works. Above 20 it
turns red and says the queue is long. The page redraws when a finding leaves the queue.

## Not analysed

| Shown | Meaning |
| --- | --- |
| not analysed | Waiting its turn, Ollama is not running, **Ask the model for a hypothesis** is off, or its answers were unusable 3 times (tried again when the agent restarts) |
| cannot be analysed | The agent no longer holds the events, so the model is not asked, now or after a restart |

A finding that cannot be analysed and is no longer listed here is only logged, on the **Activity** tab.

**Analyse now** is unchanged: it asks for a full run at the next check.
