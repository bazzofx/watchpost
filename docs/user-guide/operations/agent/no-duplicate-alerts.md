# No duplicate alerts

Activity that already has a Watchpost alert is left to the **Alerts** page. The agent does not raise it again
as a finding.

## How it works

Before it raises anything, the agent asks `POST /api/agent/alerted` which of the events already belong to an
alert, whatever that alert's status.

- A detector lead is dropped when the event it is about has an alert. Other events in the lead are context and
  do not count: a tool that ran before an alerted connection does not keep the lead alive.
- The optional window review skips events that have an alert.
- While **Investigate Watchpost alerts** is off, alert investigations queued earlier are not posted.

The [Activity timeline](activity-timeline.md) shows each lead dropped this way as **Not raised: already an
alert**.

## Limits

- Against a Watchpost that was not restarted since this check was added, the agent carries on without it, so a
  repeat is possible.
- An alert created after the finding does not remove the finding.
