# Health briefing

The first tab of the Agent page, **Today** (analyst), lists what needs a person, worst first. Watchpost builds it
from what it already holds. No model is asked, and demo data is left out.

| Item | Priority |
| --- | --- |
| A Watchpost health check is failing / degraded | high / medium |
| Log sources silent / late (not in maintenance) | high / medium |
| Detection runs failed in 24 hours | high |
| Errors logged in 24 hours, by component | medium |
| The agent stopped reporting | high |
| The agent is off, has never reported, or its last run had errors | medium |

"Stopped reporting" means no run for more than three intervals, and at least 15 minutes.

Follow an item's link to deal with it, and choose **Refresh** to read again. See also
[You may have missed](missed-items.md), shown in the same list, and [Health](../health.md).

The tab works as soon as Watchpost is restarted; the agent does not need to be running.
