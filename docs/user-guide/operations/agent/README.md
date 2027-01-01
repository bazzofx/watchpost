# Agentic SOC features

One page per feature. For setup, powers, settings and exceptions see the [Agentic SOC guide](../agent.md).

| Feature | Where | What it does |
| --- | --- | --- |
| [Powers](powers.md) | **Powers** tab | What the agent watches the logs for |
| [Analysis queue](analysis-queue.md) | **Findings** tab | Every finding goes to the model, a few at a time, with a countdown |
| [No duplicate alerts](no-duplicate-alerts.md) | the agent | Raises nothing for what already has an alert |
| [Verdicts](verdicts.md) | **Findings** tab | True positive, false positive or benign, with a reason |
| [Agent memory](memory.md) | **Memory** tab | What your verdicts taught it |
| [Notes you type](typed-notes.md) | **Memory** tab | Planned work and edge cases you tell it |
| [Smarter analysis](smarter-analysis.md) | each finding | Past verdicts shown to you and to the model |
| [Activity timeline](activity-timeline.md) | **Activity** tab | What it raised, and what it did not and why |
| [Power scorecard](detector-scorecard.md) | **Findings** tab | Your verdicts counted per power |
| [Health briefing](health-briefing.md) | **Today** tab | What is broken, silent or late |
| [Ask why, and dismiss](ask-and-dismiss.md) | **Today** tab | The reason for an item, a chat about it, and Dismiss |
| [Skip rules](skip-rules.md) | **Skip rules** tab | What is dropped before the model, and how often |
| [You may have missed](missed-items.md) | **Today** tab | Unattended work and new things |
| [Oddities notebook](oddities-notebook.md) | **Notes** tab | Things too weak to be findings |

The agent investigates and records. It takes no action on any server and changes no alert or rule.
